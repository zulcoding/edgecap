/**
 * @edgecap/dev — zero-account local preview on embedded Miniflare.
 *
 * Local-only by construction:
 * - No Cloudflare account id / API token is accepted (options or env).
 * - Production env markers are hard-rejected before Miniflare starts.
 * - Worker outbound fetch is blocked (no internet from the preview).
 * - D1 state is a local SQLite file under `stateDir`; seed credentials are
 *   stored only there, hashed, and never exported.
 *
 * This is a dev tool. It is not a deploy path and must never be pointed at
 * production data.
 */
import { createHash } from "node:crypto";
import { mkdir, readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { hudJson, renderHudHtml, type HudState } from "./hud.js";
import {
  QUOTA_HEADER,
  QuotaTracker,
  emptyCounts,
  parseQuotaHeader,
  quotaModules,
  type QuotaDiagnostics,
  type RouteBudget,
} from "./quota.js";
import {
  summarizeTiming,
  type TimingKind,
  type TimingScope,
  type TimingSummary,
} from "./timing.js";
import {
  WatchSession,
  nodeWatchSource,
  type BuildDiagnostic,
  type BuildFn,
  type BuildOutput,
  type WatchSource,
  type WatchState,
} from "./watch.js";

export {
  escapeHtml,
  hudJson,
  renderHudHtml,
  type HudState,
} from "./hud.js";
export {
  MIN_TIMING_RUNS,
  RELOAD_ONLY_LABEL,
  SHARED_MACHINE_LABEL,
  TIMING_THRESHOLDS,
  formatTimingReport,
  percentile,
  runAlternatingTiming,
  runTimingScenario,
  summarizeTiming,
  type AlternatingTiming,
  type TimingKind,
  type TimingScope,
  type TimingSummary,
  type TimingThreshold,
  type TimingVerdict,
} from "./timing.js";
export {
  WatchSession,
  nodeWatchSource,
  type BuildDiagnostic,
  type BuildFn,
  type BuildOutput,
  type WatchSessionOptions,
  type WatchSource,
  type WatchState,
} from "./watch.js";

export {
  FREE_LIMITS,
  N_PLUS_ONE_THRESHOLD,
  QUOTA_HEADER,
  RING_SIZE,
  QuotaTracker,
  emptyCounts,
  evaluateBudget,
  parseQuotaHeader,
  quotaModules,
  QUOTA_STREAM_DRAIN_DEADLINE_MS,
  QUOTA_STREAM_DRAIN_MAX_BYTES,
  QUOTA_WAIT_UNTIL_DEADLINE_MS,
  QUOTA_WRAPPER_SOURCE,
  type BudgetExceeded,
  type QuotaCounts,
  type QuotaDiagnostics,
  type QuotaFlag,
  type RequestQuotaRecord,
  type RouteBudget,
} from "./quota.js";

export const PACKAGE_NAME = "@edgecap/dev" as const;

export class LocalOnlyError extends Error {
  override readonly name = "LocalOnlyError";
}

export interface Migration {
  /** Sortable unique name, e.g. "0001_init.sql". Applied in name order. */
  name: string;
  sql: string;
}

export interface SeedCredentials {
  username: string;
  password: string;
}

export interface DevOptions {
  /** Worker module source (ES module with a default fetch export). */
  script: string;
  /** Local state root. D1 persists under `<stateDir>/d1`. */
  stateDir: string;
  /** Optional static assets directory, served without invoking the Worker. */
  assetsDir?: string;
  /**
   * Path patterns routed to the Worker when `assetsDir` is set.
   * Everything else is served as a static asset (bypasses the Worker).
   * Default: ["/api/*"].
   */
  workerRoutes?: string[];
  migrations?: Migration[];
  /**
   * Deterministic seed SQL. Applied only on first initialization of a
   * fresh stateDir and on reset() — never on reopen, so local edits to
   * seeded rows survive restarts.
   */
  seedSql?: string;
  /**
   * Local-only seed login, stored SHA-256 hashed in the local DB only.
   * Applied on first initialization and reset(), like seedSql.
   */
  seedCredentials?: SeedCredentials;
  compatibilityDate?: string;
  /** Bind a local KV namespace as env.KV (persisted under stateDir). */
  kv?: boolean;
  /**
   * Quota proxy/telemetry (default true): wraps env.DB/env.KV/fetch/
   * Cache API in the Worker and records per-request counts, exposed
   * via handle.quota() and GET /__edgecap/quota. Quota-enabled dispatch
   * is sequential and tracked ctx.waitUntil() work is awaited before
   * fetch() returns, so global instrumentation cannot leak across
   * overlapping requests and background work is not reported as zero.
   * Disable only to run the user script completely unwrapped; records
   * are then telemetryPartial and any user-supplied quota header is
   * neither trusted nor stripped.
   */
  quota?: boolean;
  /**
   * Per-route budgets for exceeded flags, keyed "METHOD /path" or
   * "/path" (exact path match; method key wins).
   */
  quotaBudgets?: Record<string, RouteBudget>;
  /**
   * Additional environment restrictions for the local-only guard. The
   * real process environment is always checked too: injected env can
   * tighten the guard, never loosen it.
   */
  env?: Record<string, string | undefined>;
}

/** Structural subset of D1Database used here (avoids a workers-types dep). */
export interface D1Like {
  prepare(sql: string): {
    bind(...values: unknown[]): {
      first<T = Record<string, unknown>>(): Promise<T | null>;
      all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
      run(): Promise<unknown>;
    };
    first<T = Record<string, unknown>>(): Promise<T | null>;
    all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
    run(): Promise<unknown>;
  };
  exec(sql: string): Promise<unknown>;
  batch(statements: unknown[]): Promise<unknown>;
}

/** Structural subset of KVNamespace used here. */
export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  list(): Promise<{ keys: { name: string }[] }>;
}

export interface DevHandle {
  /** Quota diagnostics: totals, free limits, last 20 requests. */
  quota(): QuotaDiagnostics;
  /** Local KV handle when options.kv is set, else undefined. */
  kv: KVLike | undefined;
  /** Dispatch a request to the local preview (assets + Worker routing). */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /** Local D1 database handle (binding name "DB" inside the Worker). */
  db: D1Like;
  /**
   * Wipe local D1 state, re-apply migrations + seed, return measured ms.
   * The Worker/assets configuration is unchanged.
   */
  reset(): Promise<{ ms: number }>;
  /**
   * Deterministic SQL export of user tables (schema + rows, sorted).
   * Local credential hashes are never exported.
   */
  exportSql(): Promise<string>;
  /** Replace local user tables with an export produced by exportSql(). */
  importSql(sql: string): Promise<void>;
  /**
   * Hot-swap the Worker script in place (Miniflare setOptions, same
   * stateDir): local D1/KV rows survive, no runtime restart. New
   * migrations (by name) apply before the swap, but only after
   * expand-only admission (assertExpandOnlyMigration) validates every
   * pending migration before any migration write: destructive or
   * contract SQL (DROP/DELETE/UPDATE/destructive ALTER/...) is
   * rejected with diagnostics, because restoring the old script
   * cannot restore deleted local data. A changed applied migration
   * is an error, as at startup. If the swap (setOptions or the
   * bindings refresh after it) fails, the last-good script is
   * restored and bindings refreshed again before the error is
   * rethrown; if that restore also fails the error and HUD
   * diagnostics say the preview may be down instead of claiming
   * last-good. Returns measured reload-only ms (excludes FS watch,
   * debounce, build, and any verified fetch — not a PRD gate sample)
   * and whether this was a handler-only or schema reload. Concurrent
   * fetch() calls wait out the swap instead of hitting a half-swapped
   * runtime.
   */
  reload(
    script: string,
    options?: { migrations?: Migration[] },
  ): Promise<{ ms: number; kind: "handler" | "schema" }>;
  /**
   * Watch files and rebuild+hot-swap on change. `build` is injected
   * (wire checker/compiler in the caller); error diagnostics or a
   * throwing build keep the last-good Worker and surface in the HUD
   * overlay. Pass `paths` for the real fs watcher or a fake
   * `source` in tests.
   */
  watch(options: {
    build: BuildFn;
    paths?: readonly string[];
    source?: WatchSource;
    debounceMs?: number;
  }): WatchSession;
  /** HUD payload: quota estimate + diagnostics + watch + timings. */
  hud(): HudState;
  dispose(): Promise<void>;
  /** Measured create+migrate+seed time of this handle. */
  coldMs: number;
}

const FORBIDDEN_ENV = [
  "CLOUDFLARE_API_TOKEN",
  "CF_API_TOKEN",
  "CLOUDFLARE_ACCOUNT_ID",
  "CF_ACCOUNT_ID",
] as const;

const FORBIDDEN_OPTION_KEYS = [
  "accountId",
  "account_id",
  "apiToken",
  "api_token",
  "authToken",
] as const;

/**
 * Hard local-only guard. Throws LocalOnlyError for production markers or
 * any Cloudflare credential presence. Called before Miniflare starts.
 */
export function assertLocalOnly(
  env: Record<string, string | undefined>,
  options?: object,
): void {
  for (const key of ["NODE_ENV", "EDGECAP_ENV"] as const) {
    const value = env[key]?.toLowerCase();
    if (value === "production" || value === "prod") {
      throw new LocalOnlyError(
        `@edgecap/dev refuses to run with ${key}=${env[key]}: local preview only, never production.`,
      );
    }
  }
  for (const key of FORBIDDEN_ENV) {
    if (env[key]) {
      throw new LocalOnlyError(
        `@edgecap/dev refuses to run while ${key} is set: zero account/token by design. Unset it for local preview.`,
      );
    }
  }
  if (options) {
    for (const key of FORBIDDEN_OPTION_KEYS) {
      if (key in options && (options as Record<string, unknown>)[key]) {
        throw new LocalOnlyError(
          `@edgecap/dev does not accept a "${key}" option: zero account/token by design.`,
        );
      }
    }
  }
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

/**
 * Split SQL into statements on top-level semicolons. Handles quoted
 * strings/identifiers, line/block comments, and CREATE TRIGGER bodies
 * (BEGIN/CASE ... END depth tracking) so migrations, seed, and imports
 * can run as one atomic D1 batch() instead of exec().
 */
export function splitSql(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let depth = 0;
  let i = 0;
  const push = () => {
    const stmt = current.trim();
    if (stmt) statements.push(stmt);
    current = "";
    depth = 0;
  };
  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1] ?? "";
    if (ch === "'" || ch === '"' || ch === "`") {
      // Quoted string/identifier; doubled quote is an escape.
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === ch) {
          if (sql[j + 1] === ch) j += 2;
          else break;
        } else j++;
      }
      current += sql.slice(i, Math.min(j + 1, sql.length));
      i = j + 1;
      continue;
    }
    if (ch === "-" && next === "-") {
      const end = sql.indexOf("\n", i);
      const stop = end === -1 ? sql.length : end;
      current += sql.slice(i, stop);
      i = stop;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = sql.indexOf("*/", i + 2);
      const stop = end === -1 ? sql.length : end + 2;
      current += sql.slice(i, stop);
      i = stop;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < sql.length && /[A-Za-z0-9_]/.test(sql[j]!)) j++;
      const word = sql.slice(i, j).toUpperCase();
      if (word === "BEGIN" || word === "CASE") depth++;
      else if (word === "END" && depth > 0) depth--;
      current += sql.slice(i, j);
      i = j;
      continue;
    }
    if (ch === ";" && depth === 0) {
      push();
      i++;
      continue;
    }
    current += ch;
    i++;
  }
  push();
  return statements;
}

function quoteIdent(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

const MIGRATION_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.sql$/;

export function sortMigrations(migrations: Migration[]): Migration[] {
  const seen = new Set<string>();
  for (const m of migrations) {
    if (!MIGRATION_NAME.test(m.name)) {
      throw new Error(`invalid migration name: ${JSON.stringify(m.name)}`);
    }
    if (seen.has(m.name)) throw new Error(`duplicate migration: ${m.name}`);
    seen.add(m.name);
  }
  return [...migrations].sort((a, b) => (a.name < b.name ? -1 : 1));
}

/** Load `*.sql` migrations from a directory, in deterministic name order. */
export async function loadMigrations(dir: string): Promise<Migration[]> {
  const entries = await readdir(dir);
  const names = entries.filter((n) => n.endsWith(".sql")).sort();
  const migrations: Migration[] = [];
  for (const name of names) {
    migrations.push({ name, sql: await readFile(join(dir, name), "utf8") });
  }
  return sortMigrations(migrations);
}

/**
 * Strip string literals and comments for statement classification,
 * keeping quoted identifiers as bare words so reserved-name checks
 * still see them. Classification only — never executed.
 */
function sqlForClassification(statement: string): string {
  let out = "";
  let i = 0;
  while (i < statement.length) {
    const ch = statement[i]!;
    const next = statement[i + 1] ?? "";
    if (ch === "-" && next === "-") {
      const end = statement.indexOf("\n", i);
      i = end === -1 ? statement.length : end;
      out += " ";
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = statement.indexOf("*/", i + 2);
      i = end === -1 ? statement.length : end + 2;
      out += " ";
      continue;
    }
    if (ch === "'") {
      let j = i + 1;
      while (j < statement.length) {
        if (statement[j] === "'") {
          if (statement[j + 1] === "'") j += 2;
          else break;
        } else j++;
      }
      out += " '' ";
      i = j + 1;
      continue;
    }
    if (ch === '"' || ch === "`" || ch === "[") {
      const close = ch === "[" ? "]" : ch;
      const end = statement.indexOf(close, i + 1);
      const stop = end === -1 ? statement.length : end;
      out += ` ${statement.slice(i + 1, stop).replace(/[^A-Za-z0-9_]/g, "_")} `;
      i = stop + 1;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

const EXPAND_ONLY_ALLOWED =
  "allowed: CREATE TABLE/INDEX/VIEW, ALTER TABLE ... ADD COLUMN " +
  "(nullable, or NOT NULL with DEFAULT) — schema-only DDL, no DML";

/**
 * Expand-only admission for a migration that would run against a
 * database holding local rows (hot-swap reload, or reopen with a new
 * migration). Migrations commit before the new script is proven, and
 * restoring the last-good script cannot restore deleted data, so
 * anything destructive/contract — or not provably expand-only — is
 * rejected before any migration write. Fail closed: unknown
 * statement heads, triggers (bodies can mutate/delete on future
 * writes), CTE-fronted writes, PRAGMA/ATTACH/VACUUM, and references
 * to reserved `_edgecap_`/`sqlite_` objects are all refused. INSERT
 * is refused too, even plain INSERT: an existing UNIQUE/PK
 * ON CONFLICT REPLACE policy or an INSERT trigger on the target can
 * replace/mutate/delete pre-existing rows, and a later script-swap
 * failure cannot undo that. Hot migrations are schema-only additive
 * DDL; data backfill belongs in an explicit separate step (seed on
 * fresh/reset, or a snapshot-backed operation), never a save.
 * Destructive schema changes remain possible only through an
 * explicit reset() of the local DB, never as a side effect of a save.
 */
export function assertExpandOnlyMigration(migration: Migration): void {
  const statements = splitSql(migration.sql);
  statements.forEach((statement, index) => {
    const normalized = sqlForClassification(statement).toUpperCase();
    const words = normalized.match(/[A-Z_][A-Z0-9_]*/g) ?? [];
    if (!words.length) return; // comment-only statement: no-op
    const reject = (reason: string): never => {
      throw new Error(
        `migration ${migration.name} statement ${index + 1} rejected ` +
          `before any migration write: ${reason}. Migrations applied ` +
          `to existing local data must be expand-only (${EXPAND_ONLY_ALLOWED}); ` +
          "split destructive/contract changes into an explicit local " +
          "reset() instead of a hot-swap. Last-good worker and local " +
          "rows are unchanged.",
      );
    };
    if (words.some((w) => w.startsWith("_EDGECAP_") || w.startsWith("SQLITE_"))) {
      reject("references a reserved _edgecap_/sqlite_ object");
    }
    const head = words[0]!;
    const has = (...seq: string[]) =>
      words.some((_, i) => seq.every((w, j) => words[i + j] === w));
    switch (head) {
      case "CREATE": {
        const kind = words[1] === "UNIQUE" ? words[2] : words[1];
        if (kind === "TABLE" && words[1] !== "UNIQUE") {
          if (
            /^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[A-Z_][A-Z0-9_]*(?:\s*\.\s*[A-Z_][A-Z0-9_]*)?\s+AS\s+/.test(
              normalized,
            )
          ) {
            reject("CREATE TABLE ... AS SELECT copies data; hot migrations are schema-only DDL, backfill separately");
          }
          return;
        }
        if (kind === "INDEX" || kind === "VIEW") return;
        reject(
          kind === "TRIGGER"
            ? "CREATE TRIGGER is not verifiably expand-only (its body can update/delete on future writes)"
            : `CREATE ${kind ?? ""} is not expand-only`.trim(),
        );
        break;
      }
      case "ALTER": {
        if (
          !/^\s*ALTER\s+TABLE\s+(?:[A-Z_][A-Z0-9_]*\s*\.\s*)?[A-Z_][A-Z0-9_]*\s+ADD\s+(?:COLUMN\s+)?/.test(
            normalized,
          )
        ) {
          reject("only ALTER TABLE ... ADD COLUMN is expand-only (DROP/RENAME COLUMN/TABLE are contract changes)");
        }
        if (has("PRIMARY", "KEY") || has("UNIQUE")) {
          reject("ADD COLUMN with PRIMARY KEY/UNIQUE constrains existing rows");
        }
        if (has("NOT", "NULL") && !has("DEFAULT")) {
          reject("ADD COLUMN NOT NULL without DEFAULT cannot be satisfied by existing rows");
        }
        return;
      }
      case "INSERT":
        // Even plain INSERT is not provably additive against an
        // existing DB: a UNIQUE/PK ON CONFLICT REPLACE policy or an
        // INSERT trigger on the target can replace/mutate/delete
        // pre-existing rows before the new script is proven.
        reject(
          "INSERT (data-mutating DML) is not schema-only expand DDL: " +
            "an existing ON CONFLICT REPLACE policy or INSERT trigger " +
            "can replace/delete pre-existing rows; backfill via an " +
            "explicit separate/snapshot step, not a hot migration",
        );
        break;
      case "DROP":
      case "DELETE":
      case "UPDATE":
      case "REPLACE":
        reject(`${head} destroys or overwrites existing local data`);
        break;
      case "WITH":
        reject("CTE-fronted statements can hide UPDATE/DELETE/INSERT; hot migrations are schema-only DDL, backfill separately");
        break;
      default:
        reject(`${head} is not a provably expand-only migration statement`);
    }
  });
}

/** Restore of the last-good worker also failed: preview may be down. */
export class SwapRestoreError extends Error {
  override readonly name = "SwapRestoreError";
  readonly previewMayBeDown = true;
}

/**
 * Swap transaction boundary: apply the new script AND refresh
 * bindings inside the rollback try. A bindings-refresh failure after
 * a successful setOptions is a failed swap, not a success — the
 * last-good script is restored and bindings refreshed again. Only
 * if that restore path also fails is SwapRestoreError thrown, so
 * callers report "preview may be down" instead of claiming the
 * last-good worker is serving. Exported as the test seam for the
 * refresh-failure paths Miniflare cannot be made to produce.
 */
export async function swapWorkerWithRestore(steps: {
  apply: () => Promise<void>;
  refresh: () => Promise<void>;
  restore: () => Promise<void>;
}): Promise<void> {
  try {
    await steps.apply();
    await steps.refresh();
  } catch (swapError) {
    try {
      await steps.restore();
      await steps.refresh();
    } catch (restoreError) {
      throw new SwapRestoreError(
        "reload failed and restoring the last-good worker also " +
          "failed; preview may be down, dispose and recreate. " +
          `Reload: ${swapError instanceof Error ? swapError.message : String(swapError)}; ` +
          `restore: ${restoreError instanceof Error ? restoreError.message : String(restoreError)}`,
      );
    }
    throw swapError;
  }
}

async function applyMigrationsAndSeed(
  db: D1Like,
  options: DevOptions,
  mode: "initial" | "reset" | "reload",
): Promise<void> {
  await db.exec(
    "CREATE TABLE IF NOT EXISTS _edgecap_migrations " +
      "(name TEXT PRIMARY KEY, sha256 TEXT NOT NULL)",
  );
  await db.exec(
    "CREATE TABLE IF NOT EXISTS _edgecap_meta " +
      "(key TEXT PRIMARY KEY, value TEXT NOT NULL)",
  );
  // Initialization is complete only when the marker was committed
  // atomically with seed/credentials. Ledger existence alone does not
  // count: a failed first migration/seed must retry seeding, while a
  // completed initialization never reseeds on reopen.
  const marker = await db
    .prepare("SELECT value FROM _edgecap_meta WHERE key='initialized'")
    .first<{ value: string }>();
  const initialized = marker !== null;
  const applied = await db
    .prepare("SELECT name, sha256 FROM _edgecap_migrations")
    .all<{ name: string; sha256: string }>();
  const appliedByName = new Map(applied.results.map((r) => [r.name, r.sha256]));
  // Admission before writes: validate the whole pending set (changed
  // applied migrations, then expand-only when existing local rows are
  // at stake) before applying any of it, so a destructive later
  // migration cannot leave an earlier one committed behind a failed
  // swap. Fresh first-init (no marker, nothing applied, no rows to
  // lose) and explicit reset() (the user asked to wipe) are the only
  // unrestricted paths; reload and reopen-with-new-migration are not.
  // Only the idempotent ledger/meta CREATE IF NOT EXISTS above
  // precedes admission, so the pending set is knowable.
  const protectExisting =
    mode === "reload" ||
    (mode !== "reset" && (initialized || appliedByName.size > 0));
  const pending: { migration: Migration; digest: string }[] = [];
  for (const migration of sortMigrations(options.migrations ?? [])) {
    const digest = sha256(migration.sql);
    const prior = appliedByName.get(migration.name);
    if (prior !== undefined) {
      if (prior !== digest) {
        throw new Error(
          `migration ${migration.name} changed after being applied ` +
            `(applied sha256 ${prior}, current ${digest}); ` +
            "add a new migration or reset the local DB",
        );
      }
      continue;
    }
    if (protectExisting) assertExpandOnlyMigration(migration);
    pending.push({ migration, digest });
  }
  for (const { migration, digest } of pending) {
    // Atomic: migration statements + ledger row commit or roll back
    // together (D1 batch), so a failed migration cannot half-apply.
    await db.batch([
      ...splitSql(migration.sql).map((stmt) => db.prepare(stmt)),
      db
        .prepare("INSERT INTO _edgecap_migrations (name, sha256) VALUES (?, ?)")
        .bind(migration.name, digest),
    ]);
  }
  if (mode !== "reset" && initialized) return;
  // Seed + credentials + completion marker commit atomically: any
  // failure leaves the marker absent so the next start retries.
  const seedBatch: unknown[] = [];
  if (options.seedSql) {
    seedBatch.push(...splitSql(options.seedSql).map((stmt) => db.prepare(stmt)));
  }
  if (options.seedCredentials) {
    const { username, password } = options.seedCredentials;
    if (!username || !password) {
      throw new Error("seedCredentials requires non-empty username and password");
    }
    seedBatch.push(
      db.prepare(
        "CREATE TABLE IF NOT EXISTS _edgecap_local_credentials " +
          "(username TEXT PRIMARY KEY, password_sha256 TEXT NOT NULL)",
      ),
      db
        .prepare(
          "INSERT OR REPLACE INTO _edgecap_local_credentials " +
            "(username, password_sha256) VALUES (?, ?)",
        )
        .bind(username, sha256(password)),
    );
  }
  seedBatch.push(
    db.prepare(
      "INSERT OR REPLACE INTO _edgecap_meta (key, value) " +
        "VALUES ('initialized', '1')",
    ),
  );
  await db.batch(seedBatch);
}

interface SchemaObject {
  type: string;
  name: string;
  tbl_name: string;
  sql: string | null;
}

async function schemaObjects(db: D1Like): Promise<SchemaObject[]> {
  const rows = await db
    .prepare(
      "SELECT type, name, tbl_name, sql FROM sqlite_master " +
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .all<SchemaObject>();
  return rows.results;
}

/**
 * Drop views, triggers, then tables (indexes go with their tables).
 * With includeCredentials=false the local credential table is kept.
 * Runs as one atomic batch with foreign keys off for drop ordering.
 */
async function dropAllObjects(
  db: D1Like,
  includeCredentials: boolean,
): Promise<void> {
  const objects = await schemaObjects(db);
  const keep = (o: SchemaObject) =>
    !includeCredentials &&
    (o.name === "_edgecap_local_credentials" ||
      o.tbl_name === "_edgecap_local_credentials");
  const order = ["view", "trigger", "table"];
  const drops: string[] = [];
  for (const type of order) {
    for (const o of objects) {
      if (o.type !== type || keep(o)) continue;
      drops.push(`DROP ${type.toUpperCase()} IF EXISTS ${quoteIdent(o.name)}`);
    }
  }
  if (!drops.length) return;
  await db.exec("PRAGMA foreign_keys=OFF");
  try {
    await db.batch(drops.map((stmt) => db.prepare(stmt)));
  } finally {
    await db.exec("PRAGMA foreign_keys=ON");
  }
}

function sqlLiteral(value: unknown): string {
  if (value === null || value === undefined) return "NULL";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("cannot export non-finite number");
    return String(value);
  }
  if (typeof value === "boolean") return value ? "1" : "0";
  if (
    Array.isArray(value) &&
    value.every(
      (b) => typeof b === "number" && Number.isInteger(b) && b >= 0 && b <= 255,
    )
  ) {
    // D1 returns BLOB columns as plain byte arrays.
    return `X'${value.map((b) => b.toString(16).padStart(2, "0")).join("")}'`;
  }
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    const bytes = new Uint8Array(
      value instanceof ArrayBuffer ? value : value.buffer,
    );
    return `X'${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}'`;
  }
  return `'${String(value).replaceAll("'", "''")}'`;
}

async function exportSql(db: D1Like): Promise<string> {
  const objects = (await schemaObjects(db)).filter(
    (o) =>
      o.name !== "_edgecap_local_credentials" &&
      o.tbl_name !== "_edgecap_local_credentials",
  );
  const virtual = objects.filter((o) =>
    /^CREATE\s+VIRTUAL\s+TABLE/i.test(o.sql ?? ""),
  );
  if (virtual.length) {
    throw new Error(
      "export refuses virtual tables (unsupported round-trip): " +
        virtual.map((o) => o.name).join(", "),
    );
  }
  const allTables = objects.filter((o) => o.type === "table" && o.sql);
  // Foreign-key dependency order (parents first) so CREATE/INSERT
  // replay does not depend on PRAGMA foreign_keys persisting across
  // D1 exec calls. Alphabetical tie-break keeps export deterministic;
  // FK cycles fall back to alphabetical for the remaining tables.
  const tableNames = new Set(allTables.map((t) => t.name));
  const deps = new Map<string, Set<string>>();
  for (const table of allTables) {
    const fks = await db
      .prepare(`PRAGMA foreign_key_list(${quoteIdent(table.name)})`)
      .all<{ table: string }>();
    deps.set(
      table.name,
      new Set(
        fks.results
          .map((r) => r.table)
          .filter((n) => tableNames.has(n) && n !== table.name),
      ),
    );
  }
  const tables: SchemaObject[] = [];
  const placed = new Set<string>();
  const remaining = [...allTables].sort((a, b) =>
    a.name < b.name ? -1 : 1,
  );
  while (remaining.length) {
    const idx = remaining.findIndex((t) =>
      [...(deps.get(t.name) ?? [])].every((d) => placed.has(d)),
    );
    const [next] = remaining.splice(idx === -1 ? 0 : idx, 1);
    tables.push(next!);
    placed.add(next!.name);
  }
  const lines: string[] = [];
  for (const table of tables) {
    lines.push(`${table.sql};`);
    // table_xinfo: hidden 2/3 = generated columns, excluded from INSERT.
    const cols = await db
      .prepare(`PRAGMA table_xinfo(${quoteIdent(table.name)})`)
      .all<{ name: string; hidden: number }>();
    const insertCols = cols.results.filter((c) => c.hidden === 0);
    const withoutRowid = /WITHOUT\s+ROWID/i.test(table.sql ?? "");
    const orderBy = withoutRowid
      ? insertCols.map((c) => quoteIdent(c.name)).join(", ")
      : "rowid";
    const rows = await db
      .prepare(
        `SELECT ${insertCols.map((c) => quoteIdent(c.name)).join(", ")} ` +
          `FROM ${quoteIdent(table.name)} ORDER BY ${orderBy}`,
      )
      .all<Record<string, unknown>>();
    for (const row of rows.results) {
      const values = insertCols.map((c) => sqlLiteral(row[c.name]));
      lines.push(
        `INSERT INTO ${quoteIdent(table.name)} ` +
          `(${insertCols.map((c) => quoteIdent(c.name)).join(", ")}) ` +
          `VALUES (${values.join(", ")});`,
      );
    }
  }
  // Indexes, views, triggers after data so triggers do not fire on
  // import and unique indexes validate the final rows.
  for (const type of ["index", "view", "trigger"]) {
    for (const o of objects) {
      if (o.type === type && o.sql) lines.push(`${o.sql};`);
    }
  }
  const body = `${lines.join("\n")}\n`;
  const digest = sha256(body);
  const bytes = new TextEncoder().encode(body).length;
  // Envelope with verified hash+length footer: a dump truncated at a
  // valid statement boundary (or tampered) is rejected on import
  // before any live table is touched.
  return (
    `-- edgecap-export v1 sha256:${digest} bytes:${bytes}\n` +
    body +
    `-- edgecap-export-end sha256:${digest} bytes:${bytes}\n`
  );
}

const EXPORT_HEADER =
  /^-- edgecap-export v1 sha256:([0-9a-f]{64}) bytes:(\d+)\n/;
const EXPORT_FOOTER =
  /-- edgecap-export-end sha256:([0-9a-f]{64}) bytes:(\d+)\n$/;

function parseExportEnvelope(sql: string): string {
  const header = EXPORT_HEADER.exec(sql);
  const footer = EXPORT_FOOTER.exec(sql);
  if (!header || !footer) {
    throw new Error(
      "import rejected, existing local data unchanged: missing " +
        "edgecap-export v1 envelope (only complete exportSql() dumps " +
        "are importable, arbitrary SQL is not a backup format)",
    );
  }
  const body = sql.slice(header[0].length, sql.length - footer[0].length);
  const digest = sha256(body);
  const bytes = new TextEncoder().encode(body).length;
  if (
    header[1] !== digest ||
    footer[1] !== digest ||
    Number(header[2]) !== bytes ||
    Number(footer[2]) !== bytes
  ) {
    throw new Error(
      "import rejected, existing local data unchanged: export envelope " +
        "hash/length mismatch (truncated or tampered dump)",
    );
  }
  return body;
}

async function validateImportCandidate(sql: string): Promise<void> {
  // Prove the candidate applies cleanly on a disposable empty D1
  // before any live table is touched.
  const mf = new Miniflare(
    convertV4MiniflareOptions({
      modules: true,
      script: "export default { fetch: () => new Response('check') };",
      compatibilityDate: "2025-01-01",
      d1Databases: { DB: "edgecap-import-check" },
    }),
  );
  try {
    const checkDb = (await mf.getD1Database("DB")) as unknown as D1Like;
    await checkDb.exec("PRAGMA foreign_keys=OFF");
    await checkDb.batch(splitSql(sql).map((stmt) => checkDb.prepare(stmt)));
  } finally {
    await mf.dispose();
  }
}

async function importSql(db: D1Like, sql: string): Promise<void> {
  const body = parseExportEnvelope(sql);
  if (/\b(ATTACH|DETACH)\b/i.test(body) || /\bVACUUM\s+INTO\b/i.test(body)) {
    throw new Error("import refuses ATTACH/DETACH/VACUUM INTO statements");
  }
  if (/_edgecap_local_credentials/i.test(body)) {
    throw new Error(
      "import refuses _edgecap_local_credentials: local credentials are never imported",
    );
  }
  if (/CREATE\s+VIRTUAL\s+TABLE/i.test(body)) {
    throw new Error("import refuses virtual tables (unsupported round-trip)");
  }
  if (!splitSql(body).length) throw new Error("import refuses empty SQL");
  try {
    await validateImportCandidate(body);
  } catch (error) {
    throw new Error(
      "import rejected, existing local data unchanged: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
  await db.exec("PRAGMA foreign_keys=OFF");
  try {
    // Atomic replacement: drops + candidate in one D1 batch. If the
    // batch fails it rolls back, preserving the original data — no
    // destructive backup re-import is attempted.
    const objects = await schemaObjects(db);
    const drops: string[] = [];
    for (const type of ["view", "trigger", "table"]) {
      for (const o of objects) {
        if (o.type !== type) continue;
        if (
          o.name === "_edgecap_local_credentials" ||
          o.tbl_name === "_edgecap_local_credentials"
        ) {
          continue;
        }
        drops.push(
          `DROP ${type.toUpperCase()} IF EXISTS ${quoteIdent(o.name)}`,
        );
      }
    }
    await db.batch([
      ...drops.map((stmt) => db.prepare(stmt)),
      ...splitSql(body).map((stmt) => db.prepare(stmt)),
    ]);
  } catch (error) {
    throw new Error(
      "import failed and rolled back, prior local data preserved: " +
        (error instanceof Error ? error.message : String(error)),
    );
  } finally {
    await db.exec("PRAGMA foreign_keys=ON");
  }
}

export async function createDev(options: DevOptions): Promise<DevHandle> {
  // Real environment always checked; injected env can only tighten.
  assertLocalOnly(process.env, options);
  if (options.env) assertLocalOnly(options.env, options);
  await mkdir(options.stateDir, { recursive: true });

  let mf: Miniflare | undefined;
  let db: D1Like;
  let kv: KVLike | undefined;
  const tracker = new QuotaTracker();
  const quotaEnabled = options.quota !== false;

  // Last-good script/migrations: reload() swaps these only after the
  // new script is live, and restores them if a swap fails.
  let currentScript = options.script;
  let currentMigrations: Migration[] = [...(options.migrations ?? [])];
  let lastDiagnostics: BuildDiagnostic[] = [];
  const timingSamples: Record<TimingKind, number[]> = {
    cold: [],
    handler: [],
    schema: [],
  };
  const watchSessions = new Set<WatchSession>();

  const mfOptions = (script: string) =>
    convertV4MiniflareOptions({
        ...(quotaEnabled
          ? { modules: quotaModules(script) }
          : { modules: true, script }),
        compatibilityDate: options.compatibilityDate ?? "2025-01-01",
        // Stable local id so reopening the same stateDir reuses the
        // same SQLite file instead of minting a fresh database.
        d1Databases: { DB: "edgecap-local" },
        ...(options.kv ? { kvNamespaces: { KV: "edgecap-local-kv" } } : {}),
        // Miniflare persists D1 SQLite under <stateDir>/d1.
        resourcePersistencePath: options.stateDir,
        // Zero internet: any Worker outbound fetch is refused locally.
        outboundService: async () =>
          new Response("edgecap dev: outbound internet is disabled", {
            status: 403,
          }),
        ...(options.assetsDir
          ? {
              assets: {
                directory: options.assetsDir,
                routerConfig: {
                  has_user_worker: true,
                  static_routing: {
                    user_worker: options.workerRoutes ?? ["/api/*"],
                  },
                },
              },
            }
          : {}),
    });

  const refreshBindings = async (): Promise<void> => {
    db = (await mf!.getD1Database("DB")) as unknown as D1Like;
    if (options.kv) {
      kv = (await mf!.getKVNamespace("KV")) as unknown as KVLike;
    }
  };

  const start = async (): Promise<void> => {
    mf = new Miniflare(mfOptions(currentScript));
    await refreshBindings();
    await applyMigrationsAndSeed(db, options, "initial");
  };

  const t0 = performance.now();
  try {
    await start();
  } catch (error) {
    // Never leak a running Miniflare instance on a failed start
    // (e.g. changed migration, invalid seed).
    try {
      await mf?.dispose();
    } catch {
      // Instance may not have finished starting; original error wins.
    }
    throw error;
  }
  const coldMs = performance.now() - t0;
  timingSamples.cold.push(coldMs);

  let disposed = false;
  // Swap gate: fetch/reset/export/import register as active ops;
  // reload() waits for them to drain and new ops wait out the swap,
  // so nothing dispatches into a half-swapped runtime. Check +
  // increment happen in one synchronous block (no await between), so
  // a reload starting in the same tick cannot slip past a fetch.
  let activeOps = 0;
  let swapping: Promise<void> | null = null;
  let drainWaiters: (() => void)[] = [];
  const enterOp = async <T>(fn: () => Promise<T>): Promise<T> => {
    while (swapping) await swapping;
    if (disposed) throw new Error("@edgecap/dev handle is disposed");
    activeOps++;
    try {
      return await fn();
    } finally {
      activeOps--;
      if (activeOps === 0) {
        const waiters = drainWaiters;
        drainWaiters = [];
        for (const wake of waiters) wake();
      }
    }
  };
  let reloadQueue: Promise<void> = Promise.resolve();
  const reload = (
    script: string,
    reloadOptions?: { migrations?: Migration[] },
  ): Promise<{ ms: number; kind: "handler" | "schema" }> => {
    const run = reloadQueue.then(async () => {
      if (disposed) throw new Error("@edgecap/dev handle is disposed");
      const migrations = reloadOptions?.migrations ?? currentMigrations;
      const fingerprint = (list: readonly Migration[]) =>
        list.map((m) => `${m.name}:${sha256(m.sql)}`).join("\n");
      const kind: "handler" | "schema" =
        fingerprint(migrations) === fingerprint(currentMigrations)
          ? "handler"
          : "schema";
      // Expand-only admission for every new/changed migration BEFORE
      // the swap gate and before any DB write: a destructive save is
      // rejected while the last-good worker keeps serving untouched.
      // (applyMigrationsAndSeed re-checks the pending set against the
      // ledger; already-applied migrations are not re-admitted, so a
      // pre-existing initial schema never blocks later reloads.)
      let releaseSwap: (() => void) | null = null;
      try {
        if (kind === "schema") {
          const currentByName = new Map(
            currentMigrations.map((m) => [m.name, sha256(m.sql)]),
          );
          for (const migration of sortMigrations(migrations)) {
            if (currentByName.get(migration.name) !== sha256(migration.sql)) {
              assertExpandOnlyMigration(migration);
            }
          }
        }
        const t0 = performance.now();
        swapping = new Promise<void>((resolve) => {
          releaseSwap = resolve;
        });
        while (activeOps > 0) {
          await new Promise<void>((resolve) => drainWaiters.push(resolve));
        }
        if (kind === "schema") {
          // Admitted expand-only migrations first: new code may need
          // the new schema, and expand-only schema is safe for the
          // last-good script if the swap then fails. If this throws,
          // the old script is still serving; already-applied
          // migrations are ledger-skipped on retry.
          await applyMigrationsAndSeed(
            db,
            { ...options, migrations },
            "reload",
          );
        }
        // setOptions + bindings refresh are one swap transaction: a
        // refresh failure after a successful setOptions restores the
        // last-good script (and refreshes again) instead of reporting
        // success with stale bindings.
        await swapWorkerWithRestore({
          apply: () => mf!.setOptions(mfOptions(script)),
          refresh: refreshBindings,
          restore: () => mf!.setOptions(mfOptions(currentScript)),
        });
        currentScript = script;
        currentMigrations = [...migrations];
        lastDiagnostics = [];
        // Reload-only sample: reload start -> setOptions/bindings.
        // Excludes FS watch, debounce, build, and the verified fetch,
        // so hudState() labels it reload-only / not-a-gate.
        const ms = performance.now() - t0;
        const samples = timingSamples[kind];
        samples.push(ms);
        if (samples.length > 50) samples.splice(0, samples.length - 50);
        return { ms, kind };
      } catch (error) {
        const previewMayBeDown = error instanceof SwapRestoreError;
        lastDiagnostics = [
          {
            code: "RELOAD_FAILED",
            severity: "error",
            message:
              error instanceof Error ? error.message : String(error),
            fix: previewMayBeDown
              ? "Preview may be down: dispose and recreate the dev handle. Script restore does not roll back local D1 rows."
              : "Fix the error and save again; the last-good worker is still serving.",
          },
        ];
        throw error;
      } finally {
        if (releaseSwap) {
          swapping = null;
          releaseSwap();
        }
      }
    });
    reloadQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
  const hudState = (): HudState => {
    const session = [...watchSessions].at(-1);
    const timings: TimingSummary[] = (
      Object.keys(timingSamples) as TimingKind[]
    )
      .filter((kind) => timingSamples[kind].length > 0)
      .map((kind) =>
        summarizeTiming(kind, timingSamples[kind], { scope: "reload-only" }),
      );
    return {
      quota: tracker.diagnostics(),
      diagnostics: session
        ? session.state().lastDiagnostics
        : lastDiagnostics,
      watch: session ? session.state() : null,
      timings,
    };
  };
  // Quota instrumentation patches Worker globals per request. Serialize
  // public dispatch (and DB mutations) while quota is enabled so two
  // overlapping fetch() calls can never install/restore wrappers in
  // reverse order and leak a stale request context into the next call.
  let dispatchQueue: Promise<void> = Promise.resolve();
  const runExclusive = async <T>(fn: () => Promise<T>): Promise<T> => {
    if (!quotaEnabled) return fn();
    let release!: () => void;
    const previous = dispatchQueue;
    dispatchQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await fn();
    } finally {
      release();
    }
  };
  return {
    coldMs,
    get db() {
      return db;
    },
    quota: () => tracker.diagnostics(),
    get kv() {
      return kv;
    },
    async fetch(path, init) {
      const url = new URL(path, "http://localhost");
      const isGet = (init?.method ?? "GET").toUpperCase() === "GET";
      if (url.pathname === "/__edgecap/quota" && isGet) {
        return Response.json(tracker.diagnostics());
      }
      if (url.pathname === "/__edgecap/hud" && isGet) {
        const accept = new Headers(init?.headers).get("accept") ?? "";
        if (
          url.searchParams.get("format") === "json" ||
          accept.includes("application/json")
        ) {
          return Response.json(hudJson(hudState()), {
            headers: { "cache-control": "no-store" },
          });
        }
        return new Response(renderHudHtml(hudState()), {
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
          },
        });
      }
      return enterOp(() => runExclusive(async () => {
      const method = (init?.method ?? "GET").toUpperCase();
      const workerRoutes = options.workerRoutes ?? ["/api/*"];
      const isWorkerRoute = workerRoutes.some((pattern) =>
        pattern.endsWith("/*")
          ? url.pathname.startsWith(pattern.slice(0, -1))
          : url.pathname === pattern,
      );
      const routeKind =
        options.assetsDir && !isWorkerRoute ? "static_free" : "worker";
      const t0 = performance.now();
      const response = (await mf!.dispatchFetch(
        url,
        // Miniflare's RequestInit (workers-types) vs Node/DOM lib types.
        init as never,
      )) as Response;
      const durationMs = performance.now() - t0;
      // Only the instrumentation wrapper may produce trusted counts.
      // With quota disabled the script is unwrapped, so a user-forged
      // reserved header is ignored for telemetry and left untouched.
      const headerCounts = quotaEnabled
        ? parseQuotaHeader(response.headers.get(QUOTA_HEADER))
        : null;
      // Header presence proves the Worker actually ran (e.g. asset
      // miss falling through); only headerless asset responses are
      // static_free zero-quota.
      const kind = headerCounts ? "worker" : routeKind;
      const counts = headerCounts ?? {
        ...emptyCounts(),
        // Worker ran (or may have run) without instrumentation, or the
        // wrapper header was missing/malformed: explicit partial, never
        // a false exact zero. Static assets stay exact zero.
        telemetryPartial: kind === "worker",
      };
      const budget =
        options.quotaBudgets?.[`${method} ${url.pathname}`] ??
        options.quotaBudgets?.[url.pathname];
      tracker.record({
        method,
        path: url.pathname,
        kind,
        status: response.status,
        durationMs,
        counts,
        ...(budget ? { budget } : {}),
      });
      if (!quotaEnabled || !response.headers.has(QUOTA_HEADER)) {
        return response;
      }
      const headers = new Headers(response.headers);
      headers.delete(QUOTA_HEADER);
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
      }));
    },
    reload,
    watch(watchOptions) {
      if (disposed) throw new Error("@edgecap/dev handle is disposed");
      const source =
        watchOptions.source ??
        nodeWatchSource(watchOptions.paths ?? ["."]);
      const session = new WatchSession({
        source,
        build: watchOptions.build,
        ...(watchOptions.debounceMs !== undefined
          ? { debounceMs: watchOptions.debounceMs }
          : {}),
        swap: async (output: BuildOutput) => {
          const result = await reload(
            output.script,
            output.migrations
              ? { migrations: [...output.migrations] }
              : undefined,
          );
          return { ms: result.ms };
        },
      });
      watchSessions.add(session);
      return session.start();
    },
    hud: hudState,
    async reset() {
      return enterOp(() => runExclusive(async () => {
      // In-place DB reset: drop every local schema object (views,
      // triggers, tables incl. migration/credential bookkeeping),
      // then re-apply migrations + seed. The Miniflare instance stays
      // up, so reset is a SQLite operation, not a runtime restart.
      const startMs = performance.now();
      await dropAllObjects(db, true);
      // Reset re-applies the *current* (possibly hot-swapped)
      // migrations, not the ones the handle was created with.
      await applyMigrationsAndSeed(
        db,
        { ...options, migrations: currentMigrations },
        "reset",
      );
      return { ms: performance.now() - startMs };
      }));
    },
    exportSql: () => enterOp(() => runExclusive(() => exportSql(db))),
    importSql: (sql) =>
      enterOp(() => runExclusive(() => importSql(db, sql))),
    async dispose() {
      if (disposed) return;
      disposed = true;
      for (const session of watchSessions) session.close();
      watchSessions.clear();
      // Wait out an in-flight swap and active ops; enterOp would
      // reject now that disposed is set, so drain manually.
      if (swapping) await swapping.catch(() => undefined);
      while (activeOps > 0) {
        await new Promise<void>((resolve) => drainWaiters.push(resolve));
      }
      await mf?.dispose();
    },
  };
}
