/**
 * @edgecap/checker — wrangler/assets snapshot rules (issue #3).
 *
 * Pure, offline, deterministic: the input is an already-parsed wrangler
 * config snapshot plus account usage declared by the caller. This module
 * never reads files, never executes config code, and never calls the
 * Cloudflare network. The SQL EXPLAIN gate EC104/EC105 lives in
 * ./explain.ts (issue #5); AST/source rules live in ./ast.ts (#4).
 *
 * Rule registry reconciliation: EC205 was an early duplicate ID for the
 * Workers Cache + assets trap. It is retired as an alias of EC107 and is
 * never emitted, so one trap always produces exactly one diagnostic code.
 * EC207 (compiler route collision) stays with the compiler slice; the
 * config-level run_worker_first/asset collision here is EC108.
 */
export const PACKAGE_NAME = "@edgecap/checker" as const;

/** Cloudflare Free plan: at most 10 D1 databases per account. */
export const FREE_D1_DATABASE_LIMIT = 10;
/** Cloudflare Free plan: 10ms CPU per invocation. */
export const FREE_CPU_MS_LIMIT = 10;

export type DiagnosticSeverity = "error" | "warning";
export type DiagnosticCode =
  | "EC101"
  | "EC102"
  | "EC103"
  | "EC106"
  | "EC109"
  | "EC110"
  | "EC111"
  | "EC201"
  | "EC202"
  | "EC203"
  | "EC204"
  | "EC104"
  | "EC105"
  | "EC107"
  | "EC108"
  | "EC112"
  | "EC113"
  | "EC114"
  | "EC115"
  | "EC206";

export interface Diagnostic {
  code: DiagnosticCode;
  severity: DiagnosticSeverity;
  /** Snapshot path that triggered the rule, e.g. "assets.run_worker_first". */
  path: string;
  message: string;
  /** Concrete replacement/fix, safe to show to a non-dev builder or an AI. */
  fix: string;
  /** Source rules (#4) only: file of the diagnostic. */
  file?: string;
  line?: number;
  column?: number;
}

export interface RuleInfo {
  code: DiagnosticCode;
  severity: DiagnosticSeverity;
  title: string;
  /** Retired duplicate IDs that map to this rule and are never emitted. */
  aliases: readonly string[];
}

export const RULES: readonly RuleInfo[] = [
  { code: "EC101", severity: "error", title: "Auth/mutating route with public cache (nonsuppressible)", aliases: [] },
  { code: "EC102", severity: "error", title: "Raw unbounded request body read", aliases: [] },
  { code: "EC103", severity: "error", title: "SQL string interpolation/concatenation", aliases: [] },
  { code: "EC106", severity: "error", title: "N+1 I/O inside loop/map (incl. 2-hop helper)", aliases: [] },
  { code: "EC109", severity: "error", title: "KV session write or KV write in GET/auth route (1k writes/day)", aliases: [] },
  { code: "EC110", severity: "error", title: "Safe-mode reject: any/suppression/dynamic/unproven import or raw bypass", aliases: [] },
  { code: "EC111", severity: "error", title: "Body/upload cap over Free limits (JSON 64KiB, upload 512KiB)", aliases: [] },
  { code: "EC201", severity: "warning", title: "Public GET without cache policy burns Worker quota", aliases: [] },
  { code: "EC202", severity: "warning", title: "External fetch UNPROVEN vs 50 subrequest limit / redirects", aliases: [] },
  { code: "EC203", severity: "warning", title: "KV write against 1,000/day Free limit", aliases: [] },
  { code: "EC204", severity: "warning", title: "Declared budget over Free subrequest limits (50 external / 1000 internal)", aliases: [] },
  {
    code: "EC104",
    severity: "error",
    title: "EXPLAIN plan full table SCAN / unverified index usage (tiny bounded table = warning)",
    aliases: [],
  },
  {
    code: "EC105",
    severity: "error",
    title: "Unbounded query: LIMIT missing/>50, write without owner predicate, leading-wildcard LIKE, or meta rowsRead over budget",
    aliases: [],
  },
  {
    code: "EC107",
    severity: "error",
    title: "Workers Cache enabled together with static assets or service bindings",
    aliases: ["EC205"],
  },
  {
    code: "EC108",
    severity: "error",
    title: "run_worker_first / asset routing collision",
    aliases: [],
  },
  {
    code: "EC112",
    severity: "error",
    title: "D1 databases exceed the Cloudflare Free account limit (10)",
    aliases: [],
  },
  {
    code: "EC114",
    severity: "warning",
    title: "Snapshot incomplete: plan/capacity UNVERIFIED, not presumed Free-qualified",
    aliases: [],
  },
  {
    code: "EC113",
    severity: "error",
    title: "Paid-plan configuration refused (edgecap targets $0 Free only)",
    aliases: [],
  },
  {
    code: "EC115",
    severity: "error",
    title: "Invalid contract expressiveness field (status/errorShape/csrf value, 204 with a body schema, or unknown route/app field)",
    aliases: [],
  },
  {
    code: "EC206",
    severity: "warning",
    title: "Relaxed CSRF policy (same-origin-or-absent) allows cookie mutations with absent Origin/Sec-Fetch-Site",
    aliases: [],
  },
];

/** Retired duplicate IDs -> canonical rule. EC205 is never emitted. */
export const RETIRED_RULE_ALIASES: Readonly<Record<string, DiagnosticCode>> = {
  EC205: "EC107",
};

export interface WranglerAssetsSnapshot {
  directory?: string;
  binding?: string;
  /** Wrangler: true = Worker runs before every asset; array = path patterns. */
  run_worker_first?: boolean | readonly string[];
  html_handling?: string;
  not_found_handling?: string;
}

export interface WranglerD1Snapshot {
  binding?: string;
  database_name?: string;
  database_id?: string;
}

export interface WranglerServiceSnapshot {
  binding?: string;
  service?: string;
}

export interface WranglerSnapshot {
  name?: string;
  main?: string;
  compatibility_date?: string;
  /** Workers Cache toggle as declared in config/dashboard snapshot. */
  workers_cache?: boolean | { enabled?: boolean };
  assets?: WranglerAssetsSnapshot;
  services?: readonly WranglerServiceSnapshot[];
  d1_databases?: readonly WranglerD1Snapshot[];
  limits?: { cpu_ms?: number };
  vars?: Readonly<Record<string, string>>;
}

export interface AccountSnapshot {
  /** e.g. "free" | "workers_paid" | "paid". Unknown values are not assumed paid. */
  plan?: string;
  /** Total D1 databases on the whole account, all apps included. */
  d1_database_count?: number;
  /** Existing declared apps on this account before this plan (1 D1 per app). */
  declared_app_count?: number;
  /** "create" = this app needs a NEW dedicated D1; "reuse" = its own existing DB. */
  d1_mode?: "create" | "reuse";
  /** Planned NEW D1 databases (defaults to 1 when d1_mode is "create", else 0). */
  planned_new_d1_databases?: number;
}

export interface CheckerInput {
  framework?: "edgecap" | "hono" | "raw";
  wrangler: WranglerSnapshot;
  account?: AccountSnapshot;
  /**
   * Worker-owned route prefixes that must reach the Worker, e.g. ["/api/"].
   * Compared against assets.run_worker_first coverage.
   */
  worker_routes?: readonly string[];
  /** Known static asset paths, e.g. ["/index.html", "/app.css"]. */
  asset_paths?: readonly string[];
}

export interface CheckResult {
  ok: boolean;
  diagnostics: Diagnostic[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function workersCacheEnabled(w: WranglerSnapshot): boolean {
  if (w.workers_cache === true) return true;
  return isRecord(w.workers_cache) && w.workers_cache.enabled === true;
}

function hasAssets(w: WranglerSnapshot): boolean {
  return isRecord(w.assets) && (typeof w.assets.directory === "string" || typeof w.assets.binding === "string");
}

/** Glob-lite: exact path, or a single trailing "/*" prefix pattern. */
function patternMatches(pattern: string, path: string): boolean {
  if (pattern.endsWith("/*")) return path.startsWith(pattern.slice(0, -1));
  return pattern === path;
}

/** True when `pattern` covers every path under `prefix` ("/api/" style). */
function patternCoversPrefix(pattern: string, prefix: string): boolean {
  if (pattern === "/*") return true;
  if (!pattern.endsWith("/*")) return false;
  const patternPrefix = pattern.slice(0, -1); // "/api/"
  return prefix.startsWith(patternPrefix);
}

function checkWorkersCache(input: CheckerInput, out: Diagnostic[]): void {
  const w = input.wrangler;
  if (!workersCacheEnabled(w)) return;
  const assets = hasAssets(w);
  const services = Array.isArray(w.services) && w.services.length > 0;
  if (!assets && !services) return;
  out.push({
    code: "EC107",
    severity: "error",
    path: "workers_cache",
    message:
      "Workers Cache is enabled together with " +
      (assets && services ? "static assets and service bindings" : assets ? "static assets" : "service bindings") +
      ". Cache hits are then billed as Worker requests, so free static traffic burns the 100k/day quota.",
    fix: "Disable Workers Cache. Serve static files from assets (free, unlimited) and cache only bounded public GET API responses with the Cache API.",
  });
}

function checkRunWorkerFirst(input: CheckerInput, out: Diagnostic[]): void {
  const w = input.wrangler;
  const assets = isRecord(w.assets) ? w.assets : undefined;
  const rwf = assets?.run_worker_first;
  const workerRoutes = Array.isArray(input.worker_routes) ? input.worker_routes : [];
  const assetPaths = Array.isArray(input.asset_paths) ? input.asset_paths : [];

  if (rwf === true) {
    out.push({
      code: "EC108",
      severity: "error",
      path: "assets.run_worker_first",
      message:
        "run_worker_first = true sends every request, including static assets, through the Worker first. Static traffic then burns Worker quota/CPU instead of being served free from assets.",
      fix: 'Scope it to Worker-owned routes only, e.g. run_worker_first = ["/api/*"].',
    });
    return;
  }

  if (rwf !== undefined && rwf !== false && !Array.isArray(rwf)) {
    out.push({
      code: "EC108",
      severity: "error",
      path: "assets.run_worker_first",
      message: `Malformed run_worker_first ${JSON.stringify(rwf)}: expected true, false, or an array of path patterns.`,
      fix: 'Use run_worker_first = ["/api/*"] scoped to Worker routes.',
    });
  }
  const patterns: readonly string[] = Array.isArray(rwf) ? rwf : [];

  if (patterns.length > 100) {
    out.push({
      code: "EC108",
      severity: "error",
      path: "assets.run_worker_first",
      message: `run_worker_first has ${patterns.length} patterns, over the Cloudflare limit of 100.`,
      fix: "Reduce run_worker_first to at most 100 patterns; prefer one prefix per Worker route group (e.g. \"/api/*\").",
    });
  }
  const seen = new Set<string>();
  for (const pattern of patterns) {
    const unsupportedGlob =
      typeof pattern === "string" &&
      (pattern.startsWith("!") ||
        pattern.includes("?") ||
        (pattern.includes("*") && !(pattern.endsWith("/*") && pattern.indexOf("*") === pattern.length - 1)));
    if (typeof pattern !== "string" || !pattern.startsWith("/") || unsupportedGlob) {
      out.push({
        code: "EC108",
        severity: "error",
        path: "assets.run_worker_first",
        message: `Unsupported run_worker_first pattern ${JSON.stringify(pattern)}: this checker only models exact paths or a single trailing "/*" prefix and fails closed on other Cloudflare glob syntax (e.g. "/api*" also matches "/api.css") and negative patterns.`,
        fix: 'Use absolute patterns like "/api/*"; remove wildcards other than one trailing "/*".',
      });
      continue;
    }
    if (seen.has(pattern)) {
      out.push({
        code: "EC108",
        severity: "error",
        path: "assets.run_worker_first",
        message: `Duplicate run_worker_first pattern ${JSON.stringify(pattern)}.`,
        fix: "Remove the duplicate pattern.",
      });
    }
    seen.add(pattern);
    for (const assetPath of assetPaths) {
      if (patternMatches(pattern, assetPath)) {
        out.push({
          code: "EC108",
          severity: "error",
          path: "assets.run_worker_first",
          message: `run_worker_first pattern ${JSON.stringify(pattern)} collides with static asset ${JSON.stringify(assetPath)}: the Worker shadows the asset, so it is billed and may never be served as a file.`,
          fix: "Move the asset outside the Worker prefix, or narrow run_worker_first so it only covers Worker routes (e.g. \"/api/*\").",
        });
      }
    }
  }

  if (assets !== undefined) {
    for (const route of workerRoutes) {
      if (typeof route !== "string" || !route.startsWith("/")) {
        out.push({
          code: "EC108",
          severity: "error",
          path: "worker_routes",
          message: `Invalid worker route ${JSON.stringify(route)}: routes must be absolute paths; end with "/" for a prefix or omit it for one exact path.`,
          fix: 'Use "/api/" for a route prefix or "/api" for exactly that path.',
        });
        continue;
      }
      const isPrefix = route.endsWith("/");
      // "/api/*" covers "/api/..." but NOT bare "/api"; exact routes need an
      // exact pattern (or "/*"). Canonical asset aliases (/api.html,
      // /api/index.html) can otherwise shadow the bare path.
      const covered = patterns.some(
        (p) =>
          typeof p === "string" &&
          (isPrefix ? patternCoversPrefix(p, route) : p === route || p === "/*"),
      );
      if (!covered) {
        const alias = isPrefix
          ? undefined
          : assetPaths.find((a) => a === `${route}.html` || a === `${route}/index.html`);
        out.push({
          code: "EC108",
          severity: "error",
          path: "assets.run_worker_first",
          message: `Worker route ${JSON.stringify(route)} is not covered by run_worker_first while assets are configured: asset handling can shadow the Worker route${alias ? ` (canonical asset alias ${JSON.stringify(alias)} exists)` : ""}.`,
          fix: isPrefix
            ? `Add ${JSON.stringify(`${route}*`)} to assets.run_worker_first.`
            : `Add exact ${JSON.stringify(route)} to assets.run_worker_first (a ${JSON.stringify(`${route}/*`)} prefix does not cover the bare path).`,
        });
      }
    }
  }

  // Binding-name collisions across assets / D1 / services.
  const bindings = new Map<string, string>();
  const declare = (name: unknown, where: string): void => {
    if (typeof name !== "string" || name.length === 0) return;
    const prev = bindings.get(name);
    if (prev !== undefined) {
      out.push({
        code: "EC108",
        severity: "error",
        path: where,
        message: `Binding name ${JSON.stringify(name)} is declared by both ${prev} and ${where}; one silently shadows the other at runtime.`,
        fix: `Rename one of the ${JSON.stringify(name)} bindings so every binding name is unique.`,
      });
    } else {
      bindings.set(name, where);
    }
  };
  declare(assets?.binding, "assets.binding");
  for (const [i, db] of (Array.isArray(w.d1_databases) ? w.d1_databases : []).entries()) declare(db?.binding, `d1_databases[${i}].binding`);
  for (const [i, svc] of (Array.isArray(w.services) ? w.services : []).entries()) declare(svc?.binding, `services[${i}].binding`);
}

function checkD1AccountLimit(input: CheckerInput, out: Diagnostic[]): void {
  const account = isRecord(input.account) ? input.account : {};
  const total = account.d1_database_count;
  const declaredApps = account.declared_app_count;
  const plannedRaw = account.planned_new_d1_databases;
  const mode = account.d1_mode;
  if (mode !== undefined && mode !== "create" && mode !== "reuse") {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.d1_mode",
      message: `Unknown d1_mode ${JSON.stringify(mode)}: expected "create" (new dedicated DB) or "reuse" (this same app's existing DB); capacity cannot be verified.`,
      fix: 'Set d1_mode to "create" or "reuse" explicitly.',
    });
    return;
  }
  if (mode === "create" && plannedRaw === 0) {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.planned_new_d1_databases",
      message:
        'Contradictory D1 plan: d1_mode "create" means this app needs a NEW dedicated database, but planned_new_d1_databases is 0, which would bypass the Free capacity check.',
      fix: "Either set planned_new_d1_databases >= 1 for create, or use d1_mode reuse only for the existing database of this same app.",
    });
    return;
  }
  if (mode === "reuse" && typeof plannedRaw === "number" && plannedRaw > 0) {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.planned_new_d1_databases",
      message: `Contradictory D1 plan: d1_mode "reuse" means no new database, but planned_new_d1_databases is ${plannedRaw}.`,
      fix: 'Either set planned_new_d1_databases to 0 for "reuse", or use d1_mode "create" so projected capacity is checked.',
    });
    return;
  }
  const planned =
    typeof plannedRaw === "number" && Number.isFinite(plannedRaw)
      ? plannedRaw
      : mode === "create"
        ? 1
        : 0;
  for (const [path, value] of [
    ["account.d1_database_count", total],
    ["account.declared_app_count", declaredApps],
    ["account.planned_new_d1_databases", plannedRaw],
  ] as const) {
    if (value !== undefined && (typeof value !== "number" || !Number.isInteger(value) || value < 0)) {
      out.push({
        code: "EC112",
        severity: "error",
        path,
        message: `${path} must be a non-negative integer count, got ${JSON.stringify(value)}; capacity cannot be verified from a malformed snapshot.`,
        fix: "Pass exact integer account counts from the account inventory snapshot.",
      });
      return;
    }
  }
  const refuse =
    "Reuse this same app's existing D1 database only, or have the account owner remove an unused database first. Never share another app's database (one database per app isolation). edgecap will not suggest a paid plan.";
  if (typeof total === "number" && total + planned > FREE_D1_DATABASE_LIMIT) {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.d1_database_count",
      message:
        planned > 0
          ? `Account has ${total} D1 databases in total (all apps) and this plan creates ${planned} new one(s): ${total}+${planned} exceeds the Cloudflare Free limit of ${FREE_D1_DATABASE_LIMIT} per account.`
          : `Account already has ${total} D1 databases in total (all apps), over the Cloudflare Free limit of ${FREE_D1_DATABASE_LIMIT} per account.`,
      fix: refuse,
    });
    return;
  }
  if (typeof declaredApps === "number" && declaredApps + planned > FREE_D1_DATABASE_LIMIT) {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.declared_app_count",
      message: `${declaredApps} existing declared apps plus ${planned} planned new D1 database(s) exceed the Cloudflare Free limit of ${FREE_D1_DATABASE_LIMIT} D1 databases per account (one database per app)${typeof total === "number" ? `; account total currently ${total}` : ""}.`,
      fix: refuse,
    });
    return;
  }
  if (planned > 0 && typeof total !== "number") {
    out.push({
      code: "EC114",
      severity: "warning",
      path: "account.d1_database_count",
      message: `Planning ${planned} new D1 database(s) but total account D1 usage is unknown: Free capacity is UNVERIFIED, not qualified. Declared apps alone cannot prove the account total.`,
      fix: "Supply account.d1_database_count (total across all apps) before deploy; refuse creation until current + planned <= 10 is proven.",
    });
  }
}

function checkPaidPlanRefusal(input: CheckerInput, out: Diagnostic[]): void {
  const plan = input.account?.plan;
  if (typeof plan === "string" && /(^|[_-])paid($|[_-])/i.test(plan.trim())) {
    out.push({
      code: "EC113",
      severity: "error",
      path: "account.plan",
      message: `Account plan ${JSON.stringify(plan)} is a paid plan. edgecap targets Cloudflare Free ($0) only and refuses paid-plan configuration instead of upselling.`,
      fix: "Use a Free-plan account, or remove edgecap's free-tier guarantees explicitly outside edgecap. No paid upgrade is suggested.",
    });
  }
  if (typeof plan !== "string" || plan.trim() === "" || !/free/i.test(plan)) {
    if (!(typeof plan === "string" && /(^|[_-])paid($|[_-])/i.test(plan.trim()))) {
      out.push({
        code: "EC114",
        severity: "warning",
        path: "account.plan",
        message: `Account plan ${JSON.stringify(plan ?? null)} is unknown: Free-plan qualification is UNVERIFIED, not presumed free. This offline snapshot check is not deployment qualification.`,
        fix: "Supply the verified account plan in the snapshot; deploy-time verification must confirm Free limits before provisioning.",
      });
    }
  }
  const cpuMs = isRecord(input.wrangler.limits) ? input.wrangler.limits.cpu_ms : undefined;
  if (typeof cpuMs === "number" && cpuMs > FREE_CPU_MS_LIMIT) {
    out.push({
      code: "EC113",
      severity: "error",
      path: "limits.cpu_ms",
      message: `limits.cpu_ms = ${cpuMs} exceeds the Cloudflare Free limit of ${FREE_CPU_MS_LIMIT}ms CPU per invocation; that setting only takes effect on a paid plan.`,
      fix: `Remove limits.cpu_ms or set it to at most ${FREE_CPU_MS_LIMIT}, and keep handlers inside the Free CPU budget. No paid upgrade is suggested.`,
    });
  }
}

/**
 * Run the wrangler/assets snapshot rules. Deterministic order:
 * EC107, EC108, EC112, EC113 (insertion order within a rule is stable).
 */
export function checkWranglerSnapshot(input: CheckerInput): CheckResult {
  const diagnostics: Diagnostic[] = [];
  if (!isRecord(input) || !isRecord(input.wrangler)) {
    return {
      ok: false,
      diagnostics: [
        {
          code: "EC108",
          severity: "error",
          path: "wrangler",
          message: "Missing wrangler config snapshot: checker cannot verify assets/run_worker_first routing.",
          fix: "Pass the parsed wrangler config snapshot (name, main, assets, bindings) to the checker.",
        },
      ],
    };
  }
  checkWorkersCache(input, diagnostics);
  checkRunWorkerFirst(input, diagnostics);
  checkD1AccountLimit(input, diagnostics);
  checkPaidPlanRefusal(input, diagnostics);
  return { ok: diagnostics.every((d) => d.severity !== "error"), diagnostics };
}

/** One-line, AI-repair-friendly rendering: code, path, message, replacement. */
export function formatDiagnostic(d: Diagnostic): string {
  return `${d.code} ${d.severity} ${d.path}: ${d.message} Fix: ${d.fix}`;
}

export function formatCheckResult(result: CheckResult): string {
  if (result.diagnostics.length === 0) return "OK: no wrangler/assets diagnostics";
  return result.diagnostics.map(formatDiagnostic).join("\n");
}

/** SQL EXPLAIN gate EC104/EC105 (issue #5); see ./explain.ts. */
export * from "./explain.js";
/** TS AST/source rules EC101-EC111/EC115/EC201-EC204/EC206 (issue #4); see ./ast.ts. */
export * from "./ast.js";
