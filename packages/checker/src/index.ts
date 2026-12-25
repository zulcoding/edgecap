/**
 * @edgecap/checker — wrangler/assets snapshot rules (issue #3).
 *
 * Pure, offline, deterministic: the input is an already-parsed wrangler
 * config snapshot plus account usage declared by the caller. This module
 * never reads files, never executes config code, and never calls the
 * Cloudflare network. AST/source rules (EC101-EC106, EC109-EC111,
 * EC201-EC204) and EXPLAIN gates are later slices (#4/#5).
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
export type DiagnosticCode = "EC107" | "EC108" | "EC112" | "EC113";

export interface Diagnostic {
  code: DiagnosticCode;
  severity: DiagnosticSeverity;
  /** Snapshot path that triggered the rule, e.g. "assets.run_worker_first". */
  path: string;
  message: string;
  /** Concrete replacement/fix, safe to show to a non-dev builder or an AI. */
  fix: string;
}

export interface RuleInfo {
  code: DiagnosticCode;
  severity: DiagnosticSeverity;
  title: string;
  /** Retired duplicate IDs that map to this rule and are never emitted. */
  aliases: readonly string[];
}

export const RULES: readonly RuleInfo[] = [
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
    code: "EC113",
    severity: "error",
    title: "Paid-plan configuration refused (edgecap targets $0 Free only)",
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
  /** Apps the caller declares it manages on this account (1 D1 per app). */
  declared_app_count?: number;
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
  const workerRoutes = input.worker_routes ?? [];
  const assetPaths = input.asset_paths ?? [];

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

  const patterns: readonly string[] = Array.isArray(rwf) ? rwf : [];

  const seen = new Set<string>();
  for (const pattern of patterns) {
    if (typeof pattern !== "string" || !pattern.startsWith("/") || pattern.includes("**") || pattern.includes("?")) {
      out.push({
        code: "EC108",
        severity: "error",
        path: "assets.run_worker_first",
        message: `Invalid run_worker_first pattern ${JSON.stringify(pattern)}: patterns must be absolute paths or a single trailing "/*" prefix.`,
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
      const prefix = route.endsWith("/") ? route : `${route}/`;
      if (!patterns.some((p) => typeof p === "string" && patternCoversPrefix(p, prefix))) {
        out.push({
          code: "EC108",
          severity: "error",
          path: "assets.run_worker_first",
          message: `Worker route ${JSON.stringify(route)} is not covered by run_worker_first while assets are configured: asset handling can shadow the Worker route.`,
          fix: `Add ${JSON.stringify(`${prefix}*`)} to assets.run_worker_first.`,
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
  for (const [i, db] of (w.d1_databases ?? []).entries()) declare(db?.binding, `d1_databases[${i}].binding`);
  for (const [i, svc] of (w.services ?? []).entries()) declare(svc?.binding, `services[${i}].binding`);
}

function checkD1AccountLimit(input: CheckerInput, out: Diagnostic[]): void {
  const account = input.account ?? {};
  const total = account.d1_database_count;
  const declaredApps = account.declared_app_count;
  if (typeof total === "number" && total > FREE_D1_DATABASE_LIMIT) {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.d1_database_count",
      message: `Account already has ${total} D1 databases in total (all apps), over the Cloudflare Free limit of ${FREE_D1_DATABASE_LIMIT} per account. A new app database cannot be created on Free.`,
      fix: "Reuse an existing D1 database, delete an unused one, or consolidate apps. edgecap will not suggest a paid plan.",
    });
    return;
  }
  if (typeof declaredApps === "number" && declaredApps > FREE_D1_DATABASE_LIMIT) {
    out.push({
      code: "EC112",
      severity: "error",
      path: "account.declared_app_count",
      message: `${declaredApps} declared apps at one D1 database each exceed the Cloudflare Free limit of ${FREE_D1_DATABASE_LIMIT} D1 databases per account${typeof total === "number" ? ` (account total currently ${total})` : ""}.`,
      fix: "Keep at most 10 apps with their own D1 database on this Free account, or share/consolidate databases. edgecap will not suggest a paid plan.",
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
  const cpuMs = input.wrangler.limits?.cpu_ms;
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
