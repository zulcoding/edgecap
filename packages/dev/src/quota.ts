/**
 * Quota proxy/telemetry for local preview (issue #7 part 1).
 *
 * The user Worker runs behind an instrumentation wrapper module inside
 * Miniflare. The wrapper proxies the D1 (`env.DB`) and KV (`env.KV`)
 * bindings, the global `fetch`, and the Cache API (`caches.default`),
 * counting per request:
 *
 * - D1 queries and rows read/written from result `meta` (rows scanned,
 *   matching how D1 free quota is charged; `first()`/`raw()` expose no
 *   meta, so those mark `rowsReadPartial` instead of guessing),
 * - internal subrequests (D1 + KV ops; CF free allows 1,000 to
 *   internal services) vs external subrequests (fetch; free allows 50),
 * - Cache API calls, charged +2 external subrequests each (match/put
 *   round trips count against the external budget in our model),
 * - KV writes, tracked cumulatively against the 1,000/day free limit,
 * - repeated identical SQL fingerprints (N+1 suspicion).
 *
 * Counts travel back to the host in an `x-edgecap-quota` response header
 * that `createDev().fetch()` strips before returning the response, so
 * user code and tests never see it. Static assets bypass the Worker
 * entirely and are recorded host-side as `static_free` with zero Worker
 * quota. Everything here is a local estimate for the future HUD — it is
 * not Cloudflare billing and never talks to Cloudflare.
 */

export interface RouteBudget {
  /** Max internal subrequests (D1 + KV ops) per request. */
  internal?: number;
  /** Max external subrequests (fetch + 2 per Cache API call). */
  external?: number;
  /** Max KV writes per request. */
  kvWrites?: number;
  /** Max D1 rows read (scanned) per request. */
  d1RowsRead?: number;
  /** Max D1 rows written per request. */
  d1RowsWritten?: number;
}

export interface QuotaCounts {
  d1Queries: number;
  d1RowsRead: number;
  d1RowsWritten: number;
  /** True when first()/raw() hid row counts (meta unavailable). */
  rowsReadPartial: boolean;
  kvReads: number;
  kvWrites: number;
  kvDeletes: number;
  cacheApiCalls: number;
  fetchCalls: number;
  internalSubrequests: number;
  externalSubrequests: number;
  /** Most-repeated normalized SQL fingerprint in this request. */
  maxRepeatedSql: number;
}

export function emptyCounts(): QuotaCounts {
  return {
    d1Queries: 0,
    d1RowsRead: 0,
    d1RowsWritten: 0,
    rowsReadPartial: false,
    kvReads: 0,
    kvWrites: 0,
    kvDeletes: 0,
    cacheApiCalls: 0,
    fetchCalls: 0,
    internalSubrequests: 0,
    externalSubrequests: 0,
    maxRepeatedSql: 0,
  };
}

export const FREE_LIMITS = {
  workerRequestsPerDay: 100_000,
  externalSubrequestsPerRequest: 50,
  internalSubrequestsPerRequest: 1_000,
  kvWritesPerDay: 1_000,
  kvReadsPerDay: 100_000,
  d1RowsReadPerDay: 5_000_000,
  d1RowsWrittenPerDay: 100_000,
} as const;

/** Same normalized SQL this many times in one request => N+1 suspicion. */
export const N_PLUS_ONE_THRESHOLD = 3;

export type QuotaFlag =
  | "n_plus_one_suspected"
  | "kv_write_in_get"
  | "kv_writes_over_daily_free"
  | "external_subrequests_over_free"
  | "internal_subrequests_over_free"
  | "rows_read_partial";

export interface BudgetExceeded {
  field: keyof RouteBudget;
  limit: number;
  actual: number;
}

export function evaluateBudget(
  counts: QuotaCounts,
  budget: RouteBudget | undefined,
): BudgetExceeded[] {
  if (!budget) return [];
  const actual: Record<keyof RouteBudget, number> = {
    internal: counts.internalSubrequests,
    external: counts.externalSubrequests,
    kvWrites: counts.kvWrites,
    d1RowsRead: counts.d1RowsRead,
    d1RowsWritten: counts.d1RowsWritten,
  };
  const exceeded: BudgetExceeded[] = [];
  for (const field of Object.keys(actual) as (keyof RouteBudget)[]) {
    const limit = budget[field];
    if (limit !== undefined && actual[field] > limit) {
      exceeded.push({ field, limit, actual: actual[field] });
    }
  }
  return exceeded;
}

export interface RequestQuotaRecord {
  id: number;
  method: string;
  path: string;
  kind: "worker" | "static_free";
  status: number;
  durationMs: number;
  /** Worker requests billed against the 100k/day free quota: 1 or 0. */
  workerQuota: 0 | 1;
  counts: QuotaCounts;
  flags: QuotaFlag[];
  budgetExceeded: BudgetExceeded[];
}

export interface QuotaDiagnostics {
  /** Local estimate only — not Cloudflare billing. */
  estimate: true;
  limits: typeof FREE_LIMITS;
  totals: QuotaCounts & {
    workerRequests: number;
    staticFreeRequests: number;
    /** Cumulative KV writes this dev session vs the 1,000/day free cap. */
    kvWritesSession: number;
  };
  /** Ring buffer, newest last, capped at RING_SIZE. */
  lastRequests: RequestQuotaRecord[];
}

export const RING_SIZE = 20;

export class QuotaTracker {
  #ring: RequestQuotaRecord[] = [];
  #nextId = 1;
  #totals = emptyCounts();
  #workerRequests = 0;
  #staticFreeRequests = 0;
  #kvWritesSession = 0;

  record(input: {
    method: string;
    path: string;
    kind: "worker" | "static_free";
    status: number;
    durationMs: number;
    counts: QuotaCounts;
    budget?: RouteBudget;
  }): RequestQuotaRecord {
    const counts = { ...input.counts };
    if (input.kind === "static_free") {
      // Assets never invoke the Worker: zero quota by construction,
      // whatever the caller passed in.
      Object.assign(counts, emptyCounts());
      this.#staticFreeRequests++;
    } else {
      this.#workerRequests++;
    }
    this.#kvWritesSession += counts.kvWrites;
    for (const key of Object.keys(this.#totals) as (keyof QuotaCounts)[]) {
      if (key === "rowsReadPartial") {
        this.#totals.rowsReadPartial ||= counts.rowsReadPartial;
      } else if (key === "maxRepeatedSql") {
        this.#totals.maxRepeatedSql = Math.max(
          this.#totals.maxRepeatedSql,
          counts.maxRepeatedSql,
        );
      } else {
        this.#totals[key] += counts[key];
      }
    }
    const flags: QuotaFlag[] = [];
    if (counts.maxRepeatedSql >= N_PLUS_ONE_THRESHOLD) {
      flags.push("n_plus_one_suspected");
    }
    if (
      (input.method === "GET" || input.method === "HEAD") &&
      counts.kvWrites + counts.kvDeletes > 0
    ) {
      flags.push("kv_write_in_get");
    }
    if (this.#kvWritesSession > FREE_LIMITS.kvWritesPerDay) {
      flags.push("kv_writes_over_daily_free");
    }
    if (
      counts.externalSubrequests >
      FREE_LIMITS.externalSubrequestsPerRequest
    ) {
      flags.push("external_subrequests_over_free");
    }
    if (
      counts.internalSubrequests >
      FREE_LIMITS.internalSubrequestsPerRequest
    ) {
      flags.push("internal_subrequests_over_free");
    }
    if (counts.rowsReadPartial) flags.push("rows_read_partial");
    const record: RequestQuotaRecord = {
      id: this.#nextId++,
      method: input.method,
      path: input.path,
      kind: input.kind,
      status: input.status,
      durationMs: input.durationMs,
      workerQuota: input.kind === "worker" ? 1 : 0,
      counts,
      flags,
      budgetExceeded: evaluateBudget(counts, input.budget),
    };
    this.#ring.push(record);
    if (this.#ring.length > RING_SIZE) this.#ring.shift();
    return record;
  }

  diagnostics(): QuotaDiagnostics {
    return {
      estimate: true,
      limits: FREE_LIMITS,
      totals: {
        ...this.#totals,
        workerRequests: this.#workerRequests,
        staticFreeRequests: this.#staticFreeRequests,
        kvWritesSession: this.#kvWritesSession,
      },
      lastRequests: [...this.#ring],
    };
  }
}

/** Header the instrumentation wrapper uses; stripped host-side. */
export const QUOTA_HEADER = "x-edgecap-quota";

/**
 * Parse + validate the wrapper's counts header. Returns null on any
 * malformed value (user code could forge the header; never trust it
 * beyond local diagnostics, and never crash the preview over it).
 */
export function parseQuotaHeader(value: string | null): QuotaCounts | null {
  if (!value) return null;
  try {
    const raw = JSON.parse(value) as Record<string, unknown>;
    const counts = emptyCounts();
    for (const key of Object.keys(counts) as (keyof QuotaCounts)[]) {
      const v = raw[key];
      if (key === "rowsReadPartial") {
        if (typeof v !== "boolean") return null;
        counts.rowsReadPartial = v;
      } else {
        if (typeof v !== "number" || !Number.isFinite(v) || v < 0) {
          return null;
        }
        counts[key] = Math.floor(v);
      }
    }
    return counts;
  } catch {
    return null;
  }
}

/**
 * Instrumentation wrapper module source. Imports the user module as
 * `./user.js`, proxies bindings/globals per request, and reports counts
 * in QUOTA_HEADER. Written as a plain string: it runs inside workerd,
 * not Node, so it cannot import this file.
 *
 * Caveat: global fetch/cache patching is restored in `finally`; truly
 * concurrent overlapping requests could cross-attribute fetch/cache
 * counts. Local preview dispatch is normally sequential, and D1/KV
 * binding counts (the quota-critical ones) are per-request exact.
 */
export const QUOTA_WRAPPER_SOURCE = `
import user from "./user.js";

function fingerprint(sql) {
  return String(sql).replace(/\\s+/g, " ").trim().toLowerCase()
    .replace(/\\b\\d+\\b/g, "?").replace(/'[^']*'/g, "?");
}

const statementOriginals = new WeakMap();
function wrapStatement(stmt, sql, counts, seen) {
  const note = () => {
    counts.d1Queries++;
    counts.internalSubrequests++;
    const fp = fingerprint(sql);
    const n = (seen.get(fp) ?? 0) + 1;
    seen.set(fp, n);
    if (n > counts.maxRepeatedSql) counts.maxRepeatedSql = n;
  };
  const meta = (result) => {
    const m = result && result.meta;
    if (m) {
      counts.d1RowsRead += m.rows_read ?? 0;
      counts.d1RowsWritten += m.rows_written ?? 0;
    }
    return result;
  };
  const wrap = (s) => {
    const wrapped = {
      bind: (...values) => wrap(s.bind(...values)),
      first: async (...args) => { note(); counts.rowsReadPartial = true; return s.first(...args); },
      all: async (...args) => { note(); return meta(await s.all(...args)); },
      run: async (...args) => { note(); return meta(await s.run(...args)); },
      raw: async (...args) => { note(); counts.rowsReadPartial = true; return s.raw(...args); },
    };
    // batch() needs the real prepared statement, not our proxy object.
    statementOriginals.set(wrapped, s);
    return wrapped;
  };
  return wrap(stmt);
}

function wrapDb(db, counts, seen) {
  return new Proxy(db, {
    get(target, prop) {
      if (prop === "prepare") {
        return (sql) => wrapStatement(target.prepare(sql), sql, counts, seen);
      }
      if (prop === "exec") {
        return async (sql) => {
          counts.d1Queries++;
          counts.internalSubrequests++;
          counts.rowsReadPartial = true;
          const result = await target.exec(sql);
          const m = result && result.meta;
          if (m) {
            counts.d1RowsRead += m.rows_read ?? 0;
            counts.d1RowsWritten += m.rows_written ?? 0;
          }
          return result;
        };
      }
      if (prop === "batch") {
        return async (statements) => {
          // Statements arrive already wrapped via prepare(); batch
          // itself is one internal subrequest per statement in CF's
          // model, already counted at execution below via meta.
          const results = await target.batch(
            statements.map((s) => statementOriginals.get(s) ?? s),
          );
          for (const r of results ?? []) {
            counts.d1Queries++;
            counts.internalSubrequests++;
            const m = r && r.meta;
            if (m) {
              counts.d1RowsRead += m.rows_read ?? 0;
              counts.d1RowsWritten += m.rows_written ?? 0;
            }
          }
          return results;
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function wrapKv(kv, counts) {
  return new Proxy(kv, {
    get(target, prop) {
      if (prop === "get" || prop === "getWithMetadata" || prop === "list") {
        return async (...args) => {
          counts.kvReads++;
          counts.internalSubrequests++;
          return target[prop](...args);
        };
      }
      if (prop === "put") {
        return async (...args) => {
          counts.kvWrites++;
          counts.internalSubrequests++;
          return target.put(...args);
        };
      }
      if (prop === "delete") {
        return async (...args) => {
          counts.kvDeletes++;
          counts.internalSubrequests++;
          return target.delete(...args);
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

export default {
  async fetch(request, env, ctx) {
    const counts = {
      d1Queries: 0, d1RowsRead: 0, d1RowsWritten: 0,
      rowsReadPartial: false, kvReads: 0, kvWrites: 0, kvDeletes: 0,
      cacheApiCalls: 0, fetchCalls: 0, internalSubrequests: 0,
      externalSubrequests: 0, maxRepeatedSql: 0,
    };
    const seen = new Map();
    const wrappedEnv = new Proxy(env ?? {}, {
      get(target, prop) {
        const value = Reflect.get(target, prop, target);
        if (prop === "DB" && value && typeof value.prepare === "function") {
          return wrapDb(value, counts, seen);
        }
        if (prop === "KV" && value && typeof value.get === "function") {
          return wrapKv(value, counts);
        }
        return value;
      },
    });
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (...args) => {
      counts.fetchCalls++;
      counts.externalSubrequests++;
      return originalFetch(...args);
    };
    let restoreCache = null;
    try {
      const cache = globalThis.caches && globalThis.caches.default;
      if (cache) {
        const originals = {};
        for (const method of ["match", "put", "delete"]) {
          if (typeof cache[method] !== "function") continue;
          originals[method] = cache[method].bind(cache);
          cache[method] = async (...args) => {
            counts.cacheApiCalls++;
            counts.externalSubrequests += 2;
            return originals[method](...args);
          };
        }
        restoreCache = () => {
          for (const [method, fn] of Object.entries(originals)) {
            cache[method] = fn;
          }
        };
      }
    } catch {
      restoreCache = null;
    }
    try {
      const response = await user.fetch(request, wrappedEnv, ctx);
      const headers = new Headers(response.headers);
      headers.set("${QUOTA_HEADER}", JSON.stringify(counts));
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    } catch (error) {
      const headers = new Headers({ "content-type": "text/plain" });
      headers.set("${QUOTA_HEADER}", JSON.stringify(counts));
      return new Response(
        "edgecap dev worker error: " +
          (error instanceof Error ? error.message : String(error)),
        { status: 500, headers },
      );
    } finally {
      globalThis.fetch = originalFetch;
      if (restoreCache) restoreCache();
    }
  },
};
`;

/** Miniflare modules array: instrumentation wrapper + user script. */
export function quotaModules(script: string): {
  type: "ESModule";
  path: string;
  contents: string;
}[] {
  return [
    { type: "ESModule", path: "index.js", contents: QUOTA_WRAPPER_SOURCE },
    { type: "ESModule", path: "user.js", contents: script },
  ];
}
