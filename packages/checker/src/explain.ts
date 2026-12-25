/**
 * @edgecap/checker — SQL EXPLAIN gate EC104/EC105 (issue #5).
 *
 * Pure, offline, deterministic, same shape as the wrangler snapshot rules
 * (#3): the caller supplies already-collected evidence — SQLite/D1
 * `EXPLAIN QUERY PLAN` detail rows, the statement kind, its LIMIT, whether
 * a write carries an owner predicate, declared bounded-table cardinalities,
 * and actual D1 `meta` row counts when a local run produced them. This
 * module never opens a database, never executes SQL, and never calls
 * Cloudflare. Extracting queries from TypeScript source (AST rules) is
 * issue #4; this analyzer is the gate that extraction will feed, and it is
 * usable standalone on Hono/raw projects that can print a query plan.
 *
 * Honest boundary: a plan row proves how SQLite chose to run one statement
 * shape against one schema; it does not prove production cardinality.
 * Unknown/unrecognized plan steps are therefore warnings ("not proven
 * indexed"), a missing plan is an error ("UNVERIFIED", never presumed
 * indexed), and declared tiny-table bounds are trusted only up to
 * TINY_TABLE_MAX_ROWS — the declaration is the caller's claim, surfaced as
 * a warning so it stays visible in review.
 */
import type { CheckResult, Diagnostic } from "./index.js";

/** List queries must carry LIMIT 1..50 (issue #5 acceptance). */
export const MAX_LIST_LIMIT = 50;
/** A declared table bound at or below this makes a SCAN a warning, not an error. */
export const TINY_TABLE_MAX_ROWS = 100;
/**
 * Default per-query D1 rows-read budget. This is an edgecap guardrail, not
 * a Cloudflare limit: Free allows 5M rows read/day per account, so one
 * query shape reading >1000 rows per call burns the day in <5000 calls.
 * Callers with a measured reason may raise it explicitly via maxRowsRead.
 */
export const DEFAULT_MAX_ROWS_READ = 1000;

export interface ExplainPlanRow {
  /** One `detail` value from EXPLAIN QUERY PLAN, e.g. "SEARCH t USING INDEX i (owner_id=?)". */
  detail: string;
}

export interface BoundedTable {
  table: string;
  /** Caller-declared hard cardinality bound (e.g. a seeded lookup table). */
  maxRows: number;
}

export interface ExplainQueryInput {
  /** Stable query name used as the diagnostic path, e.g. "listProducts". */
  name: string;
  /** "select" | "update" | "delete" (case-insensitive). Anything else fails closed. */
  statement: string;
  /** SELECT only: required integer 1..MAX_LIST_LIMIT. null/omitted = unbounded. */
  limit?: number | null;
  /** UPDATE/DELETE only: must be exactly true (owner-scoped write). */
  ownerPredicate?: boolean;
  /** Equality/range filter columns, used only to suggest a concrete index. */
  filterColumns?: readonly string[];
  /** ORDER BY columns, appended to the suggested index after filter columns. */
  orderByColumns?: readonly string[];
  /** LIKE patterns used by the query; a leading % or _ defeats index prefix search. */
  likePatterns?: readonly string[];
  /** Tables the caller declares cardinality-bounded (tiny lookup tables). */
  boundedTables?: readonly BoundedTable[];
  /** EXPLAIN QUERY PLAN rows. Missing/empty = UNVERIFIED error, never presumed indexed. */
  plan?: readonly ExplainPlanRow[];
  /**
   * Actual D1 meta from a local/seeded run, when available. Omitted =
   * no local run yet (allowed); supplied meta must be this record shape —
   * explicit null/array/string/number/boolean fails closed (EC105),
   * it is never reclassified as omitted.
   */
  meta?: { rowsRead?: number; rowsWritten?: number };
}

export interface ExplainCheckInput {
  queries: readonly ExplainQueryInput[];
  /** Per-query rows-read budget override; must be a positive integer. */
  maxRowsRead?: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** JSON-render a malformed-evidence value for a diagnostic; never throws. */
function showValue(value: unknown): string {
  try {
    return JSON.stringify(value ?? null) ?? "null";
  } catch {
    return typeof value;
  }
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Strip SQLite quoting ("t", `t`, [t]) and return the bare name if it is a plain identifier. */
function bareIdentifier(raw: string): string | undefined {
  const unquoted = raw.replace(/^["`[]/, "").replace(/["`\]]$/, "");
  return IDENT.test(unquoted) ? unquoted : undefined;
}

function suggestedIndexFix(query: ExplainQueryInput, table: string | undefined): string {
  // Raw (untyped JSON) callers can supply non-array column evidence.
  // Never spread it: non-iterables (number/object/boolean/null) would
  // throw instead of returning the EC104 diagnostic, and a string would
  // iterate per character into nonsense columns. Malformed column
  // evidence also means no concrete index is guessed from the other half.
  const malformedColumns =
    (query.filterColumns !== undefined && !Array.isArray(query.filterColumns)) ||
    (query.orderByColumns !== undefined && !Array.isArray(query.orderByColumns));
  const columns: string[] = [];
  if (!malformedColumns) {
    for (const col of [...(query.filterColumns ?? []), ...(query.orderByColumns ?? [])]) {
      // Only plain identifiers may enter suggested SQL; anything else is
      // dropped rather than echoed into a copy-pasteable statement.
      if (typeof col === "string" && IDENT.test(col) && !columns.includes(col)) columns.push(col);
    }
  }
  if (table !== undefined && columns.length > 0) {
    return (
      `Add an index covering the filter/order columns, e.g. ` +
      `CREATE INDEX idx_${table}_${columns.join("_")} ON ${table}(${columns.join(", ")}); ` +
      `then re-run EXPLAIN QUERY PLAN and confirm SEARCH ... USING INDEX.`
    );
  }
  return (
    "Add an index on the equality filter columns first, then the ORDER BY columns, " +
    "and re-run EXPLAIN QUERY PLAN until the plan shows SEARCH ... USING INDEX instead of SCAN. " +
    "(No concrete CREATE INDEX is suggested: table/column names were missing, malformed, or not plain identifiers.)"
  );
}

function boundedBound(
  query: ExplainQueryInput,
  table: string | undefined,
): { declared: boolean; maxRows: number | undefined } {
  if (table === undefined || !Array.isArray(query.boundedTables)) {
    return { declared: false, maxRows: undefined };
  }
  for (const entry of query.boundedTables) {
    if (isRecord(entry) && typeof entry.table === "string" && entry.table.toLowerCase() === table.toLowerCase()) {
      return {
        declared: true,
        maxRows: typeof entry.maxRows === "number" ? entry.maxRows : undefined,
      };
    }
  }
  return { declared: false, maxRows: undefined };
}

function checkPlan(query: ExplainQueryInput, path: string, out: Diagnostic[]): void {
  const plan = query.plan;
  if (!Array.isArray(plan) || plan.length === 0) {
    out.push({
      code: "EC104",
      severity: "error",
      path,
      message:
        "No EXPLAIN QUERY PLAN rows supplied: index usage is UNVERIFIED, not presumed indexed. " +
        "A list/write query without plan evidence cannot pass the Free rows-read gate.",
      fix: "Run EXPLAIN QUERY PLAN against the local D1/SQLite schema with production-shaped indexes and pass its detail rows to the checker.",
    });
    return;
  }
  for (const row of plan) {
    const detail = isRecord(row) ? row.detail : undefined;
    if (typeof detail !== "string" || detail.trim() === "") {
      out.push({
        code: "EC104",
        severity: "error",
        path,
        message: `Malformed EXPLAIN QUERY PLAN row ${JSON.stringify(row ?? null)}: expected { detail: string }.`,
        fix: "Pass the detail column of EXPLAIN QUERY PLAN verbatim, one row per plan step.",
      });
      continue;
    }
    const text = detail.trim();
    if (/^SCAN CONSTANT ROW\b/i.test(text)) continue;
    const scan = /^SCAN\s+(\S+)(?:\s+AS\s+\S+)?(?:\s+USING\s+(COVERING INDEX|INDEX)\s+(\S+))?/i.exec(text);
    if (scan && !/^SCAN\s+(SUBQUERY|CONSTANT)\b/i.test(text)) {
      const table = bareIdentifier(scan[1] ?? "");
      const indexName = scan[3] !== undefined ? bareIdentifier(scan[3]) : undefined;
      const bound = boundedBound(query, table);
      if (bound.declared && bound.maxRows !== undefined && Number.isInteger(bound.maxRows) && bound.maxRows >= 0 && bound.maxRows <= TINY_TABLE_MAX_ROWS) {
        out.push({
          code: "EC104",
          severity: "warning",
          path,
          message:
            `Plan step "${text}" scans ${table ?? "a table"} declared bounded at <=${bound.maxRows} rows ` +
            `(tiny-table threshold ${TINY_TABLE_MAX_ROWS}): not an error while the bound holds, but the bound is a caller claim, not plan proof.`,
          fix: "Keep the table seeded/bounded at that cardinality, or add an index and remove the bound declaration.",
        });
        continue;
      }
      if (scan[2] !== undefined) {
        // Full index scan: cheaper than a table scan and can stop at LIMIT
        // when ordering matches, but with a skipping filter it can still
        // walk the whole index. Surfaced, not auto-failed.
        out.push({
          code: "EC104",
          severity: "warning",
          path,
          message:
            `Plan step "${text}" is a full ${scan[2].toLowerCase()} scan${indexName ? ` of ${indexName}` : ""}: ` +
            "bounded only by LIMIT/order match, not proven to stop early. Rows read grow with table size when a filter skips rows.",
          fix: "Prefer SEARCH ... USING INDEX with an equality/range predicate on the leading index column; keep LIMIT <= 50 and watch actual meta rowsRead.",
        });
        continue;
      }
      const boundNote = bound.declared
        ? ` Declared bound ${JSON.stringify(bound.maxRows ?? null)} does not qualify as tiny (integer 0..${TINY_TABLE_MAX_ROWS}), so it does not excuse the scan.`
        : "";
      out.push({
        code: "EC104",
        severity: "error",
        path,
        message:
          `Plan step "${text}" is a full table SCAN${table ? ` of ${table}` : ""}: every row is read on every call, ` +
          `burning the D1 Free rows-read budget as the table grows.${boundNote}`,
        fix: suggestedIndexFix(query, table),
      });
      continue;
    }
    if (/^SEARCH\b/i.test(text)) {
      if (/USING\s+AUTOMATIC\b/i.test(text)) {
        out.push({
          code: "EC104",
          severity: "warning",
          path,
          message:
            `Plan step "${text}" uses an AUTOMATIC index: SQLite builds a transient index on every execution, ` +
            "so the read cost is paid per call instead of once at migration time.",
          fix: "Create the index permanently in a migration so the plan shows SEARCH ... USING INDEX with a named index.",
        });
      } else if (!/USING\s+(COVERING INDEX|INDEX|INTEGER PRIMARY KEY)\b/i.test(text)) {
        out.push({
          code: "EC104",
          severity: "warning",
          path,
          message: `Plan step "${text}" is a SEARCH without a recognized index form: index usage is not proven by this checker.`,
          fix: "Confirm the plan shows SEARCH ... USING INDEX / COVERING INDEX / INTEGER PRIMARY KEY, or treat the query as unindexed.",
        });
      }
      continue;
    }
    if (/^USE TEMP B-TREE\b/i.test(text)) {
      out.push({
        code: "EC104",
        severity: "warning",
        path,
        message:
          `Plan step "${text}": SQLite materializes a temp B-tree to sort/group, so cost grows with matched rows, not with LIMIT.`,
        fix: "Add an index whose column order matches the WHERE equality columns then ORDER BY, so sorting comes from the index.",
      });
      continue;
    }
    if (/^MULTI-INDEX OR\b/i.test(text)) continue;
    out.push({
      code: "EC104",
      severity: "warning",
      path,
      message: `Unrecognized EXPLAIN QUERY PLAN step "${text}": this checker cannot prove it is indexed or bounded.`,
      fix: "Simplify the query until every plan step is SEARCH ... USING INDEX (or a declared tiny-table SCAN), or review this step manually before deploy.",
    });
  }
}

function checkBounds(
  query: ExplainQueryInput,
  path: string,
  maxRowsRead: number,
  out: Diagnostic[],
): void {
  const statement = typeof query.statement === "string" ? query.statement.trim().toLowerCase() : "";
  if (statement !== "select" && statement !== "update" && statement !== "delete") {
    out.push({
      code: "EC105",
      severity: "error",
      path,
      message:
        `Unsupported statement ${JSON.stringify(query.statement ?? null)}: the EXPLAIN gate covers SELECT/UPDATE/DELETE ` +
        "and fails closed on anything else instead of presuming it bounded.",
      fix: 'Pass statement "select" | "update" | "delete" with its plan; other statements need their own reviewed gate.',
    });
  } else if (statement === "select") {
    const limit = query.limit;
    if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > MAX_LIST_LIMIT) {
      out.push({
        code: "EC105",
        severity: "error",
        path,
        message:
          `SELECT limit ${JSON.stringify(limit ?? null)} is not an integer in 1..${MAX_LIST_LIMIT}: ` +
          "an unbounded list reads and returns every matching row, burning D1 rows-read and Worker CPU on Free.",
        fix: `Add LIMIT <= ${MAX_LIST_LIMIT} with keyset/cursor pagination (WHERE (created_at, id) < (?, ?) ORDER BY created_at DESC, id DESC), never OFFSET over a growing table.`,
      });
    }
  } else if (query.ownerPredicate !== true) {
    out.push({
      code: "EC105",
      severity: "error",
      path,
      message:
        `${statement.toUpperCase()} without a proven owner predicate (ownerPredicate=${JSON.stringify(query.ownerPredicate ?? null)}): ` +
        "a write/delete not scoped to the owning user/tenant can touch every matching row across owners.",
      fix: "Scope the write with the owner column in WHERE (e.g. WHERE id = ? AND owner_id = ?) backed by an index, and pass ownerPredicate: true only when that predicate is really present.",
    });
  }

  // Same malformed-evidence seam as meta below: a supplied non-array
  // likePatterns (or non-string entry) must not silently hide a possible
  // leading-wildcard pattern. Omitted is allowed; malformed fails closed.
  if (query.likePatterns !== undefined && !Array.isArray(query.likePatterns)) {
    out.push({
      code: "EC105",
      severity: "error",
      path,
      message:
        `likePatterns ${showValue(query.likePatterns)} is not an array of pattern strings: ` +
        "the checker cannot verify the query has no leading-wildcard LIKE.",
      fix: 'Pass likePatterns as an array of the literal LIKE patterns used (e.g. ["kopi%"]), or omit it when the query has no LIKE.',
    });
  }
  for (const pattern of Array.isArray(query.likePatterns) ? query.likePatterns : []) {
    if (typeof pattern !== "string") {
      out.push({
        code: "EC105",
        severity: "error",
        path,
        message:
          `LIKE pattern ${showValue(pattern)} is not a string: ` +
          "the checker cannot verify it has no leading wildcard.",
        fix: 'Pass likePatterns as an array of the literal LIKE pattern strings used (e.g. ["kopi%"]).',
      });
    } else if (pattern.startsWith("%") || pattern.startsWith("_")) {
      out.push({
        code: "EC105",
        severity: "error",
        path,
        message:
          `LIKE pattern ${JSON.stringify(pattern)} starts with a wildcard: no B-tree index can seek a leading %/_ pattern, ` +
          "so the query degenerates to scanning candidate rows.",
        fix: "Use a prefix pattern (\"kopi%\") on an indexed column, a normalized search-key column, or defer substring search; do not ship leading-wildcard LIKE on a growing table.",
      });
    }
  }

  // Omitted meta is allowed (no local run yet); supplied meta must be a
  // record. Explicit null/array/string/number/boolean is malformed
  // evidence and fails closed instead of being reclassified as absent.
  let meta: Record<string, unknown> | undefined;
  if (query.meta !== undefined) {
    if (isRecord(query.meta)) {
      meta = query.meta;
    } else {
      out.push({
        code: "EC105",
        severity: "error",
        path,
        message:
          `D1 meta ${showValue(query.meta)} is not an object { rowsRead?, rowsWritten? }: ` +
          "actual row cost cannot be verified from malformed meta, and supplied malformed meta is not the same as omitted meta.",
        fix: "Pass meta verbatim from the D1 result of a local seeded run, or omit meta entirely when no local run produced it.",
      });
    }
  }
  for (const [field, value] of [
    ["rowsRead", meta?.rowsRead],
    ["rowsWritten", meta?.rowsWritten],
  ] as const) {
    if (value !== undefined && (typeof value !== "number" || !Number.isInteger(value) || value < 0)) {
      out.push({
        code: "EC105",
        severity: "error",
        path,
        message: `D1 meta ${field} ${JSON.stringify(value)} is not a non-negative integer: actual row cost cannot be verified from malformed meta.`,
        fix: "Pass meta.rowsRead/rowsWritten verbatim from the D1 result of a local seeded run.",
      });
    }
  }
  const rowsRead = meta?.rowsRead;
  if (typeof rowsRead === "number" && Number.isInteger(rowsRead) && rowsRead > maxRowsRead) {
    out.push({
      code: "EC105",
      severity: "error",
      path,
      message:
        `Actual D1 meta rowsRead=${rowsRead} exceeds the per-query budget of ${maxRowsRead}: ` +
        "the plan may look indexed while the seeded run already reads too much; on Free (5M rows read/day) this shape exhausts the day quickly.",
      fix: "Narrow the predicate/index so rowsRead approaches the LIMIT, or raise maxRowsRead explicitly with a measured reason recorded in review.",
    });
  }
}

/**
 * Run the EXPLAIN gate over caller-supplied query evidence.
 * Deterministic order: queries in input order; within a query EC104 plan
 * diagnostics (plan order) before EC105 bound diagnostics.
 * ok = no error diagnostics; warnings (tiny-table SCAN, covering-index
 * scan, temp B-tree, unrecognized step) stay visible but do not fail.
 */
export function checkExplainPlans(input: ExplainCheckInput): CheckResult {
  const diagnostics: Diagnostic[] = [];
  if (!isRecord(input) || !Array.isArray(input.queries)) {
    return {
      ok: false,
      diagnostics: [
        {
          code: "EC104",
          severity: "error",
          path: "queries",
          message: "Missing queries array: the EXPLAIN gate cannot verify any query plan.",
          fix: "Pass { queries: [{ name, statement, limit/ownerPredicate, plan }] } with EXPLAIN QUERY PLAN detail rows per query.",
        },
      ],
    };
  }
  let maxRowsRead = DEFAULT_MAX_ROWS_READ;
  if (input.maxRowsRead !== undefined) {
    if (typeof input.maxRowsRead !== "number" || !Number.isInteger(input.maxRowsRead) || input.maxRowsRead < 1) {
      diagnostics.push({
        code: "EC105",
        severity: "error",
        path: "maxRowsRead",
        message: `maxRowsRead ${JSON.stringify(input.maxRowsRead)} is not a positive integer: the rows-read budget cannot be verified.`,
        fix: `Omit maxRowsRead for the default budget (${DEFAULT_MAX_ROWS_READ}) or pass a positive integer with a measured reason.`,
      });
    } else {
      maxRowsRead = input.maxRowsRead;
    }
  }
  for (const [i, query] of input.queries.entries()) {
    if (!isRecord(query)) {
      diagnostics.push({
        code: "EC104",
        severity: "error",
        path: `queries[${i}]`,
        message: `Malformed query entry ${JSON.stringify(query ?? null)}: expected an ExplainQueryInput object.`,
        fix: "Pass one object per query with name, statement, and plan rows.",
      });
      continue;
    }
    const q = query as unknown as ExplainQueryInput;
    const path = typeof q.name === "string" && q.name.trim() !== "" ? q.name : `queries[${i}]`;
    checkPlan(q, path, diagnostics);
    checkBounds(q, path, maxRowsRead, diagnostics);
  }
  return { ok: diagnostics.every((d) => d.severity !== "error"), diagnostics };
}
