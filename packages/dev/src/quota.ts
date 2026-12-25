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
 *
 * Exactness contract: with quota enabled, host dispatch is sequential
 * and tracked `ctx.waitUntil()` work is awaited — bounded by
 * QUOTA_WAIT_UNTIL_DEADLINE_MS — before the response is returned to
 * the host, so background D1/KV/fetch/cache work is counted in the
 * originating request instead of silently reporting zero. If global
 * instrumentation cannot be installed/restored transactionally,
 * background work rejects, or a deadline expires, `telemetryPartial`
 * is set explicitly; a deadline never stalls the serialized dispatch
 * queue (or dispose behind it) on unresolved background work.
 * Floating promises that bypass `ctx.waitUntil()` cannot be tracked.
 * Lazy response streams are drained via a clone (up to
 * QUOTA_STREAM_DRAIN_MAX_BYTES, within QUOTA_STREAM_DRAIN_DEADLINE_MS)
 * while instrumentation is installed; event streams, oversize bodies
 * and long-lived/stalled streams are explicit `telemetryPartial`
 * instead of false exact counts. The clone reader is never awaited on
 * cancel: cancelling one tee branch can wait for the other branch,
 * which the host cannot consume until fetch returns, so an awaited
 * cancel would deadlock the queue. Cancel is fire-and-forget with a
 * swallowed rejection; the original branch stays host-readable.
 * Abandoned late work (timed-out waitUntil, undrained stream) is
 * registered isolate-globally: while it can still call the patched
 * globals during a later request, that later request is marked
 * telemetryPartial instead of reporting exact counts contaminated by
 * the earlier request's late fetch/cache calls. The mark clears only
 * when the late promise settles / the returned stream ends or is
 * cancelled by the host.
 */

/** Max clone-drain bytes for lazy stream counting before partial. */
export const QUOTA_STREAM_DRAIN_MAX_BYTES = 8 * 1024 * 1024;
/** Wall-clock bound for the clone drain; expiry marks partial. */
export const QUOTA_STREAM_DRAIN_DEADLINE_MS = 1_000;
/** Wall-clock bound for tracked waitUntil drain; expiry marks partial. */
export const QUOTA_WAIT_UNTIL_DEADLINE_MS = 2_000;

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
  /** Tracked ctx.waitUntil() tasks registered by this request. */
  backgroundTasks: number;
  /**
   * True when counts may be incomplete: instrumentation install/restore
   * failed, tracked background work rejected, or quota was disabled.
   * Never treat a partial record as an exact budget conclusion.
   */
  telemetryPartial: boolean;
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
    backgroundTasks: 0,
    telemetryPartial: false,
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
  | "rows_read_partial"
  | "telemetry_partial"
  | "background_work";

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
      if (key === "rowsReadPartial" || key === "telemetryPartial") {
        this.#totals[key] ||= counts[key];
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
    if (counts.telemetryPartial) flags.push("telemetry_partial");
    if (counts.backgroundTasks > 0) flags.push("background_work");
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
      if (key === "rowsReadPartial" || key === "telemetryPartial") {
        if (typeof v !== "boolean") return null;
        counts[key] = v;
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
 * Global fetch/cache patching is transactional: original property
 * descriptors are captured before any mutation, a failed install rolls
 * back every already-installed wrapper to its exact original descriptor
 * (or deletes the own property when it was inherited/absent), and a
 * failed restore marks telemetryPartial. Host dispatch serializes
 * quota-enabled requests and this wrapper awaits tracked waitUntil
 * work, so wrappers cannot leak across overlapping public requests.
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

function restoreProperty(target, prop, descriptor) {
  if (descriptor) {
    Object.defineProperty(target, prop, descriptor);
  } else if (!delete target[prop]) {
    throw new Error("could not restore " + String(prop));
  }
}

function installGlobals(counts) {
  const installed = [];
  const rollback = () => {
    let ok = true;
    for (const item of installed.reverse()) {
      try {
        restoreProperty(item.target, item.prop, item.descriptor);
      } catch {
        ok = false;
      }
    }
    installed.length = 0;
    if (!ok) counts.telemetryPartial = true;
    return ok;
  };
  try {
    const originalFetch = globalThis.fetch;
    if (typeof originalFetch !== "function") {
      throw new Error("global fetch unavailable");
    }
    const fetchDescriptor = Object.getOwnPropertyDescriptor(globalThis, "fetch");
    globalThis.fetch = async (...args) => {
      counts.fetchCalls++;
      counts.externalSubrequests++;
      return originalFetch(...args);
    };
    installed.push({ target: globalThis, prop: "fetch", descriptor: fetchDescriptor });

    const cache = globalThis.caches && globalThis.caches.default;
    if (cache) {
      for (const method of ["match", "put", "delete"]) {
        if (typeof cache[method] !== "function") continue;
        const descriptor = Object.getOwnPropertyDescriptor(cache, method);
        const original = cache[method].bind(cache);
        cache[method] = async (...args) => {
          counts.cacheApiCalls++;
          counts.externalSubrequests += 2;
          return original(...args);
        };
        installed.push({ target: cache, prop: method, descriptor });
      }
    }
  } catch {
    // Partial installation must not leak: roll back fetch/cache wrappers
    // already installed, run unwrapped for globals, and say so explicitly.
    rollback();
    counts.telemetryPartial = true;
    return () => {};
  }
  let restored = false;
  return () => {
    if (restored) return;
    restored = true;
    rollback();
  };
}

// Late work abandoned by an earlier request (deadline-expired
// waitUntil, undrained stream producer) can still call the patched
// isolate globals while a later request's wrappers are installed,
// incrementing that request's counts. Track it isolate-globally and
// mark overlapping later requests partial until it cannot contaminate.
function lateWorkRegistry() {
  if (!globalThis.__edgecapQuotaLateWork) {
    globalThis.__edgecapQuotaLateWork = new Set();
  }
  return globalThis.__edgecapQuotaLateWork;
}
function registerLateWork(promise) {
  const registry = lateWorkRegistry();
  const entry = Promise.resolve(promise).catch(() => {});
  registry.add(entry);
  entry.finally(() => { registry.delete(entry); });
}

export default {
  async fetch(request, env, ctx) {
    const counts = {
      d1Queries: 0, d1RowsRead: 0, d1RowsWritten: 0,
      rowsReadPartial: false, kvReads: 0, kvWrites: 0, kvDeletes: 0,
      cacheApiCalls: 0, fetchCalls: 0, internalSubrequests: 0,
      externalSubrequests: 0, maxRepeatedSql: 0,
      backgroundTasks: 0, telemetryPartial: false,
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

    const background = new Set();
    // Once this request is abandoned (deadline expiry / undrained
    // stream / response returned), any further ctx.waitUntil
    // registration — including nested registration from late work
    // after the parent promise settles — is late work immediately,
    // so it cannot escape the registry by registering after the
    // deadline snapshot.
    let abandoned = false;
    const wrappedCtx = new Proxy(ctx ?? {}, {
      get(target, prop) {
        if (prop === "waitUntil") {
          return (promise) => {
            counts.backgroundTasks++;
            const tracked = Promise.resolve(promise)
              .catch(() => { counts.telemetryPartial = true; })
              .finally(() => { background.delete(tracked); });
            background.add(tracked);
            if (abandoned) registerLateWork(tracked);
            try {
              if (typeof target.waitUntil === "function") {
                return target.waitUntil(tracked);
              }
            } catch {
              counts.telemetryPartial = true;
            }
            return undefined;
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });

    if (lateWorkRegistry().size > 0) {
      // Earlier abandoned work may call patched globals during this
      // request; counts cannot be claimed exact for this request.
      counts.telemetryPartial = true;
    }
    let streamLate = false;
    const restoreGlobals = installGlobals(counts);
    let response;
    let failure;
    try {
      response = await user.fetch(request, wrappedEnv, wrappedCtx);
    } catch (error) {
      failure = error;
    }
    if (!failure && response && response.body) {
      const contentType = response.headers.get("content-type") ?? "";
      if (contentType.includes("text/event-stream")) {
        counts.telemetryPartial = true;
        streamLate = true;
        abandoned = true;
      } else {
        // A lazy stream producer can call fetch/D1/KV while the host
        // consumes the body, after a header snapshot would have been
        // taken. Drain a clone now so that work is counted; the
        // original branch remains readable by the host. The drain is
        // bounded in bytes AND wall-clock: an oversize or long-lived
        // stream marks partial and returns instead of stalling the
        // serialized dispatch queue. The clone reader cancel is
        // fire-and-forget, never awaited — cancelling one tee branch
        // can wait for the other branch, which the host cannot
        // consume until this fetch returns (awaited cancel deadlocks).
        try {
          const reader = response.clone().body.getReader();
          const abandon = () => {
            counts.telemetryPartial = true;
            streamLate = true;
            abandoned = true;
            try {
              const cancelled = reader.cancel();
              if (cancelled && typeof cancelled.catch === "function") {
                cancelled.catch(() => {});
              }
            } catch {}
          };
          let bytes = 0;
          const deadline = Date.now() + ${QUOTA_STREAM_DRAIN_DEADLINE_MS};
          for (;;) {
            const remaining = deadline - Date.now();
            if (remaining <= 0) {
              abandon();
              break;
            }
            let timer;
            const timedOut = new Promise((resolve) => {
              timer = setTimeout(() => resolve("timeout"), remaining);
            });
            const result = await Promise.race([reader.read(), timedOut]);
            clearTimeout(timer);
            if (result === "timeout") {
              abandon();
              break;
            }
            if (result.done) break;
            bytes += result.value.byteLength;
            if (bytes > ${QUOTA_STREAM_DRAIN_MAX_BYTES}) {
              abandon();
              break;
            }
          }
        } catch {
          counts.telemetryPartial = true;
          streamLate = true;
          abandoned = true;
        }
      }
    }
    // Dev exactness over production timing, bounded: drain tracked
    // background work (including nested waitUntil registrations)
    // while global wrappers are still installed and host dispatch is
    // serialized, but never past the deadline — an unresolved
    // waitUntil marks partial and frees the queue/dispose instead of
    // blocking every later preview call. Work settling after the
    // deadline is uncounted (hence partial), never false-exact.
    const backgroundDeadline = Date.now() + ${QUOTA_WAIT_UNTIL_DEADLINE_MS};
    while (background.size > 0) {
      const remaining = backgroundDeadline - Date.now();
      if (remaining <= 0) {
        counts.telemetryPartial = true;
        abandoned = true;
        for (const pending of background) registerLateWork(pending);
        break;
      }
      let timer;
      const timedOut = new Promise((resolve) => {
        timer = setTimeout(() => resolve("timeout"), remaining);
      });
      const result = await Promise.race([
        Promise.allSettled([...background]).then(() => "settled"),
        timedOut,
      ]);
      clearTimeout(timer);
      if (result === "timeout") {
        counts.telemetryPartial = true;
        abandoned = true;
        for (const pending of background) registerLateWork(pending);
        break;
      }
    }
    restoreGlobals();
    abandoned = true;

    if (failure) {
      const headers = new Headers({ "content-type": "text/plain" });
      headers.set("${QUOTA_HEADER}", JSON.stringify(counts));
      return new Response(
        "edgecap dev worker error: " +
          (failure instanceof Error ? failure.message : String(failure)),
        { status: 500, headers },
      );
    }
    const headers = new Headers(response.headers);
    headers.set("${QUOTA_HEADER}", JSON.stringify(counts));
    let outBody = response.body;
    if (streamLate && outBody) {
      // Observe stream end/cancel/error host-side consumption so the
      // late-work mark clears exactly when the producer can no longer
      // call patched globals; until then later requests stay partial.
      const reader = outBody.getReader();
      let finish;
      registerLateWork(new Promise((resolve) => { finish = resolve; }));
      outBody = new ReadableStream({
        async pull(controller) {
          try {
            const { done, value } = await reader.read();
            if (done) {
              finish();
              controller.close();
            } else {
              controller.enqueue(value);
            }
          } catch (error) {
            finish();
            controller.error(error);
          }
        },
        cancel(reason) {
          // Keep the late-work mark until asynchronous cancellation
          // actually settles (producer may still call globals until
          // then); do not block the host's cancel on it.
          reader.cancel(reason).catch(() => {}).finally(() => finish());
        },
      });
    }
    return new Response(outBody, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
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
