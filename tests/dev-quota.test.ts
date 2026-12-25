import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  QuotaTracker,
  createDev,
  emptyCounts,
  evaluateBudget,
  parseQuotaHeader,
  type DevHandle,
} from "../packages/dev/src/index.js";

const WORKER = `
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/api/n-plus-one") {
      const ids = [1, 2, 3, 4];
      const names = [];
      for (const id of ids) {
        const { results } = await env.DB.prepare(
          "SELECT name FROM items WHERE id = ?",
        ).bind(id).all();
        names.push(results[0]?.name);
      }
      return Response.json(names);
    }
    if (url.pathname === "/api/scan") {
      const { results } = await env.DB.prepare(
        "SELECT id FROM items WHERE name LIKE '%a%'",
      ).all();
      return Response.json({ n: results.length });
    }
    if (url.pathname === "/api/kv-write") {
      await env.KV.put("seen", "1");
      return new Response("ok");
    }
    if (url.pathname === "/api/cache") {
      const cache = caches.default;
      await cache.put("http://localhost/cached", new Response("A"));
      const hit = await cache.match("http://localhost/cached");
      return new Response(hit ? "hit" : "miss");
    }
    if (url.pathname === "/api/batch") {
      const results = await env.DB.batch([
        env.DB.prepare("INSERT INTO items (id, name) VALUES (?, ?)").bind(10, "x"),
        env.DB.prepare("INSERT INTO items (id, name) VALUES (?, ?)").bind(11, "y"),
      ]);
      return Response.json({ n: results.length });
    }
    if (url.pathname === "/api/slow-global") {
      await new Promise((resolve) => setTimeout(resolve, 60));
      await fetch("https://example.com/slow");
      await caches.default.put("http://localhost/slow", new Response("S"));
      return new Response("slow");
    }
    if (url.pathname === "/api/fast-global") {
      await caches.default.put("http://localhost/fast", new Response("F"));
      return new Response("fast");
    }
    if (url.pathname === "/api/background") {
      ctx.waitUntil((async () => {
        await new Promise((resolve) => setTimeout(resolve, 20));
        await env.KV.put("bg", "done");
        await env.DB.prepare("SELECT id FROM items WHERE id = 1").all();
        await fetch("https://example.com/background");
        ctx.waitUntil(env.KV.put("bg-nested", "done"));
      })());
      return new Response("bg-started");
    }
    if (url.pathname === "/api/background-reject") {
      ctx.waitUntil(Promise.reject(new Error("bg boom")));
      return new Response("bg-reject-started");
    }
    if (url.pathname === "/api/lazy-stream") {
      let pulls = 0;
      const stream = new ReadableStream({
        async pull(controller) {
          pulls++;
          if (pulls === 1) {
            controller.enqueue(new TextEncoder().encode("first-"));
          } else if (pulls === 2) {
            await env.KV.put("stream", "done");
            await fetch("https://example.com/stream");
            controller.enqueue(new TextEncoder().encode("second"));
            controller.close();
          }
        },
      });
      return new Response(stream, {
        headers: { "content-type": "text/plain" },
      });
    }
    if (url.pathname === "/api/oversize-stream") {
      // >8MiB across chunks; the pull after the cap is only driven by
      // the host consuming the original tee branch, so an awaited
      // clone-branch cancel (or unbounded drain) would stall fetch.
      let pulls = 0;
      const stream = new ReadableStream({
        pull(controller) {
          pulls++;
          if (pulls === 1) {
            controller.enqueue(new Uint8Array(5 * 1024 * 1024).fill(97));
          } else if (pulls === 2) {
            controller.enqueue(new Uint8Array(5 * 1024 * 1024).fill(98));
          } else {
            controller.enqueue(new TextEncoder().encode("-tail-end-123456"));
            controller.close();
          }
        },
      });
      return new Response(stream, {
        headers: { "content-type": "application/octet-stream" },
      });
    }
    if (url.pathname === "/api/stalled-stream") {
      let pulls = 0;
      const stream = new ReadableStream({
        async pull(controller) {
          pulls++;
          if (pulls === 1) {
            controller.enqueue(new TextEncoder().encode("start-"));
          } else {
            await new Promise((resolve) => setTimeout(resolve, 4000));
            controller.enqueue(new TextEncoder().encode("end"));
            controller.close();
          }
        },
      });
      return new Response(stream, {
        headers: { "content-type": "text/plain" },
      });
    }
    if (url.pathname === "/api/background-stuck") {
      ctx.waitUntil(new Promise((resolve) => setTimeout(resolve, 4000)));
      return new Response("bg-stuck-started");
    }
    if (url.pathname === "/api/background-late-fetch") {
      ctx.waitUntil((async () => {
        await new Promise((resolve) => setTimeout(resolve, 3000));
        await fetch("https://example.com/late-a");
      })());
      return new Response("late-a-started");
    }
    if (url.pathname === "/api/slow-own") {
      await new Promise((resolve) => setTimeout(resolve, 1500));
      const res = await fetch("https://example.com/own-b");
      return new Response(String(res.status));
    }
    if (url.pathname === "/api/background-nested-late") {
      ctx.waitUntil((async () => {
        await new Promise((resolve) => setTimeout(resolve, 3000));
        // Nested registration AFTER A's 2s deadline, then parent settles.
        ctx.waitUntil((async () => {
          await new Promise((resolve) => setTimeout(resolve, 1500));
          await fetch("https://example.com/late-nested");
        })());
      })());
      return new Response("nested-late-started");
    }
    if (url.pathname === "/api/forged-quota") {
      return new Response("forged", {
        headers: {
          "x-edgecap-quota": JSON.stringify({
            d1Queries: 99, d1RowsRead: 99, d1RowsWritten: 99,
            rowsReadPartial: false, kvReads: 99, kvWrites: 99,
            kvDeletes: 0, cacheApiCalls: 99, fetchCalls: 99,
            internalSubrequests: 99, externalSubrequests: 99,
            maxRepeatedSql: 99, backgroundTasks: 99,
            telemetryPartial: false,
          }),
        },
      });
    }
    if (url.pathname === "/api/outbound") {
      const res = await fetch("https://example.com/");
      return new Response(String(res.status));
    }
    return new Response("worker:" + url.pathname);
  },
};
`;

const MIGRATIONS = [
  {
    name: "0001_init.sql",
    sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);",
  },
];
const SEED =
  "INSERT INTO items (id, name) VALUES " +
  "(1,'kopi'),(2,'teh'),(3,'susu'),(4,'gula'),(5,'garam');";

let dirs: string[] = [];
let handles: DevHandle[] = [];

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "edgecap-quota-"));
  dirs.push(dir);
  return dir;
}

afterEach(async () => {
  for (const h of handles) await h.dispose();
  handles = [];
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  dirs = [];
});

async function makeDev(extra: object = {}): Promise<DevHandle> {
  const dev = await createDev({
    script: WORKER,
    stateDir: await tempDir(),
    migrations: MIGRATIONS,
    seedSql: SEED,
    kv: true,
    env: {},
    ...extra,
  });
  handles.push(dev);
  return dev;
}

describe("quota tracker unit", () => {
  it("ring buffer caps at 20, static_free forced zero, budget flags", () => {
    const tracker = new QuotaTracker();
    for (let i = 0; i < 25; i++) {
      tracker.record({
        method: "GET",
        path: `/api/${i}`,
        kind: "worker",
        status: 200,
        durationMs: 1,
        counts: { ...emptyCounts(), d1Queries: 1, internalSubrequests: 1 },
      });
    }
    tracker.record({
      method: "GET",
      path: "/hello.txt",
      kind: "static_free",
      status: 200,
      durationMs: 1,
      // Caller-supplied counts must be discarded for static assets.
      counts: { ...emptyCounts(), d1Queries: 99, kvWrites: 99 },
    });
    const diag = tracker.diagnostics();
    expect(diag.estimate).toBe(true);
    expect(diag.lastRequests).toHaveLength(20);
    expect(diag.totals.workerRequests).toBe(25);
    expect(diag.totals.staticFreeRequests).toBe(1);
    expect(diag.totals.d1Queries).toBe(25);
    expect(diag.totals.kvWritesSession).toBe(0);
    const last = diag.lastRequests.at(-1)!;
    expect(last.kind).toBe("static_free");
    expect(last.workerQuota).toBe(0);
    expect(last.counts.d1Queries).toBe(0);
  });

  it("evaluateBudget and parseQuotaHeader fail closed", () => {
    const counts = {
      ...emptyCounts(),
      internalSubrequests: 5,
      externalSubrequests: 3,
      kvWrites: 2,
    };
    expect(
      evaluateBudget(counts, { internal: 4, external: 3, kvWrites: 1 }),
    ).toEqual([
      { field: "internal", limit: 4, actual: 5 },
      { field: "kvWrites", limit: 1, actual: 2 },
    ]);
    expect(evaluateBudget(counts, undefined)).toEqual([]);
    expect(parseQuotaHeader(null)).toBeNull();
    expect(parseQuotaHeader("not json")).toBeNull();
    expect(parseQuotaHeader('{"d1Queries":-1}')).toBeNull();
    expect(parseQuotaHeader(JSON.stringify(counts))?.kvWrites).toBe(2);
  });
});

describe("quota proxy in Miniflare", () => {
  it(
    "counts N+1 repeated SQL, rows scanned, batch, outbound fetch",
    async () => {
      const dev = await makeDev({
        quotaBudgets: { "GET /api/n-plus-one": { internal: 2 } },
      });
      const res = await dev.fetch("/api/n-plus-one");
      expect(res.headers.get("x-edgecap-quota")).toBeNull();
      expect(await res.json()).toEqual(["kopi", "teh", "susu", "gula"]);

      let diag = dev.quota();
      let last = diag.lastRequests.at(-1)!;
      expect(last.kind).toBe("worker");
      expect(last.workerQuota).toBe(1);
      expect(last.counts.d1Queries).toBe(4);
      expect(last.counts.internalSubrequests).toBe(4);
      expect(last.counts.maxRepeatedSql).toBe(4);
      expect(last.flags).toContain("n_plus_one_suspected");
      expect(last.budgetExceeded).toEqual([
        { field: "internal", limit: 2, actual: 4 },
      ]);
      expect(last.counts.d1RowsRead).toBeGreaterThanOrEqual(4);

      // Unindexed LIKE scan: rows_read counts scanned rows, not the
      // single matching row ('garam' contains a; all 5 are scanned).
      await dev.fetch("/api/scan");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.d1Queries).toBe(1);
      expect(last.counts.d1RowsRead).toBeGreaterThanOrEqual(5);

      await dev.fetch("/api/batch", { method: "POST" });
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.d1Queries).toBe(2);
      expect(last.counts.d1RowsWritten).toBe(2);

      const outbound = await dev.fetch("/api/outbound");
      expect(await outbound.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.externalSubrequests).toBe(1);
      diag = dev.quota();
      expect(diag.totals.workerRequests).toBe(4);
    },
    60_000,
  );

  it(
    "KV write in GET flagged vs 1000/day, cache API charges +2 each",
    async () => {
      const dev = await makeDev();
      await dev.fetch("/api/kv-write");
      let last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.kvWrites).toBe(1);
      expect(last.flags).toContain("kv_write_in_get");
      expect(dev.quota().totals.kvWritesSession).toBe(1);
      expect(dev.quota().limits.kvWritesPerDay).toBe(1000);
      expect(await dev.kv?.get("seen")).toBe("1");

      await dev.fetch("/api/cache");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.cacheApiCalls).toBe(2);
      expect(last.counts.externalSubrequests).toBe(4);
      expect(last.counts.fetchCalls).toBe(0);
    },
    60_000,
  );

  it(
    "static asset is static_free zero quota; diagnostics endpoint JSON",
    async () => {
      const assetsDir = await tempDir();
      await writeFile(join(assetsDir, "hello.txt"), "hello-asset");
      const dev = await makeDev({ assetsDir });
      const asset = await dev.fetch("/hello.txt");
      expect(await asset.text()).toBe("hello-asset");
      const last = dev.quota().lastRequests.at(-1)!;
      expect(last.kind).toBe("static_free");
      expect(last.workerQuota).toBe(0);
      expect(last.counts).toEqual(emptyCounts());
      expect(dev.quota().totals.workerRequests).toBe(0);

      const diagRes = await dev.fetch("/__edgecap/quota");
      expect(diagRes.status).toBe(200);
      const diag = (await diagRes.json()) as {
        estimate: boolean;
        totals: { staticFreeRequests: number };
        lastRequests: unknown[];
      };
      expect(diag.estimate).toBe(true);
      expect(diag.totals.staticFreeRequests).toBe(1);
      // Diagnostics endpoint itself is not recorded.
      expect(diag.lastRequests).toHaveLength(1);
    },
    60_000,
  );

  it(
    "overlapping quota requests serialize; no stale global context leaks to C",
    async () => {
      const dev = await makeDev();
      const [slow, fast] = await Promise.all([
        dev.fetch("/api/slow-global"),
        dev.fetch("/api/fast-global"),
      ]);
      expect(await slow.text()).toBe("slow");
      expect(await fast.text()).toBe("fast");
      const after = await dev.fetch("/api/outbound");
      expect(await after.text()).toBe("403");

      const records = dev.quota().lastRequests;
      expect(records.map((r) => r.path)).toEqual([
        "/api/slow-global",
        "/api/fast-global",
        "/api/outbound",
      ]);
      expect(records[0]!.counts.fetchCalls).toBe(1);
      expect(records[0]!.counts.cacheApiCalls).toBe(1);
      expect(records[0]!.counts.externalSubrequests).toBe(3);
      expect(records[1]!.counts.fetchCalls).toBe(0);
      expect(records[1]!.counts.cacheApiCalls).toBe(1);
      expect(records[1]!.counts.externalSubrequests).toBe(2);
      // Request C proves wrappers from A/B did not remain installed:
      // exactly its own outbound fetch, no inherited cache/fetch counts.
      expect(records[2]!.counts.fetchCalls).toBe(1);
      expect(records[2]!.counts.cacheApiCalls).toBe(0);
      expect(records[2]!.counts.externalSubrequests).toBe(1);
      expect(records.every((r) => !r.counts.telemetryPartial)).toBe(true);
    },
    60_000,
  );

  it(
    "waitUntil background work is awaited and counted, rejection is partial",
    async () => {
      const dev = await makeDev({
        quotaBudgets: { "GET /api/background": { kvWrites: 1 } },
      });
      const res = await dev.fetch("/api/background");
      expect(await res.text()).toBe("bg-started");
      // By the time fetch() returns, tracked background work has settled.
      expect(await dev.kv?.get("bg")).toBe("done");
      expect(await dev.kv?.get("bg-nested")).toBe("done");
      let last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.backgroundTasks).toBe(2);
      expect(last.counts.kvWrites).toBe(2);
      expect(last.counts.d1Queries).toBe(1);
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(false);
      expect(last.flags).toContain("background_work");
      expect(last.budgetExceeded).toEqual([
        { field: "kvWrites", limit: 1, actual: 2 },
      ]);

      const rejected = await dev.fetch("/api/background-reject");
      expect(rejected.status).toBe(200);
      expect(await rejected.text()).toBe("bg-reject-started");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.backgroundTasks).toBe(1);
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.flags).toContain("telemetry_partial");
    },
    60_000,
  );

  it(
    "cache partial-install failure rolls back globals and marks partial",
    async () => {
      const script = `
        Object.defineProperty(caches.default, "put", {
          value: caches.default.put.bind(caches.default),
          writable: false,
          configurable: false,
        });
        export default {
          async fetch(req) {
            const url = new URL(req.url);
            if (url.pathname === "/api/outbound") {
              const res = await fetch("https://example.com/");
              return new Response(String(res.status));
            }
            return new Response("ok");
          },
        };
      `;
      const dev = await makeDev({ script });
      const first = await dev.fetch("/api/outbound");
      expect(await first.text()).toBe("403");
      let last = dev.quota().lastRequests.at(-1)!;
      // Install failed at cache.put after fetch+match were patched:
      // transactional rollback means fetch ran unwrapped (not counted)
      // and the record is explicitly partial, never a false exact zero.
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.flags).toContain("telemetry_partial");
      expect(last.counts.fetchCalls).toBe(0);

      const second = await dev.fetch("/api/outbound");
      expect(await second.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.counts.fetchCalls).toBe(0);
      expect(dev.quota().totals.fetchCalls).toBe(0);
    },
    60_000,
  );

  it(
    "lazy response stream work is counted before snapshot",
    async () => {
      const dev = await makeDev();
      const res = await dev.fetch("/api/lazy-stream");
      const last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.kvWrites).toBe(1);
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(false);
      expect(await res.text()).toBe("first-second");
      expect(await dev.kv?.get("stream")).toBe("done");
    },
    60_000,
  );

  it(
    "oversize stream: fetch terminates, partial, bytes intact, C unblocked",
    async () => {
      const dev = await makeDev();
      const started = performance.now();
      const res = await Promise.race([
        dev.fetch("/api/oversize-stream"),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("oversize fetch stalled")), 15_000),
        ),
      ]);
      // Bounded drain returns promptly; it must not wait for the host
      // to consume the original tee branch.
      expect(performance.now() - started).toBeLessThan(10_000);
      let last = dev.quota().lastRequests.at(-1)!;
      expect(last.path).toBe("/api/oversize-stream");
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.flags).toContain("telemetry_partial");

      const body = new Uint8Array(await res.arrayBuffer());
      expect(body.byteLength).toBe(10 * 1024 * 1024 + 16);
      expect(body[0]).toBe(97);
      expect(body[5 * 1024 * 1024]).toBe(98);
      expect(new TextDecoder().decode(body.subarray(-16))).toBe(
        "-tail-end-123456",
      );

      // Request C proves the serialized queue was freed and wrappers
      // restored: exactly its own outbound fetch, not partial.
      const after = await dev.fetch("/api/outbound");
      expect(await after.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.path).toBe("/api/outbound");
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(false);
    },
    60_000,
  );

  it(
    "stalled non-SSE stream and stuck waitUntil hit deadlines, queue frees",
    async () => {
      const dev = await makeDev();

      let started = performance.now();
      const stalled = await dev.fetch("/api/stalled-stream");
      // Drain deadline (1s) bounds this, not the producer's 4s sleep.
      expect(performance.now() - started).toBeLessThan(3_000);
      let last = dev.quota().lastRequests.at(-1)!;
      expect(last.path).toBe("/api/stalled-stream");
      expect(last.counts.telemetryPartial).toBe(true);
      await stalled.body?.cancel().catch(() => {});

      started = performance.now();
      const stuck = await dev.fetch("/api/background-stuck");
      expect(await stuck.text()).toBe("bg-stuck-started");
      // waitUntil deadline (2s) bounds this, not the task's 4s sleep.
      expect(performance.now() - started).toBeLessThan(3_500);
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.path).toBe("/api/background-stuck");
      expect(last.counts.backgroundTasks).toBe(1);
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.flags).toContain("background_work");

      // Request C after both stalls: queue freed, but abandoned late
      // work (stuck waitUntil settling at 4s) can still call patched
      // globals during C, so C is honestly partial, never exact.
      const after = await dev.fetch("/api/outbound");
      expect(await after.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(true);

      // Once late work has settled (4s task) and the stalled stream
      // was host-cancelled, exact counting resumes.
      await new Promise((resolve) => setTimeout(resolve, 2_500));
      const clean = await dev.fetch("/api/outbound");
      expect(await clean.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(false);
    },
    60_000,
  );

  it(
    "late waitUntil fetch during next request marks it partial, then exact",
    async () => {
      const dev = await makeDev();
      // A: waitUntil sleeps 3s then global fetch; A returns at the 2s
      // deadline partial. B starts immediately and runs 1.5s, so A's
      // late fetch lands while B's global wrapper is installed.
      const a = await dev.fetch("/api/background-late-fetch");
      expect(await a.text()).toBe("late-a-started");
      let last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.counts.backgroundTasks).toBe(1);

      const b = await dev.fetch("/api/slow-own");
      expect(await b.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.path).toBe("/api/slow-own");
      // B's own fetch counted; A's late fetch may also have landed in
      // B's counts — either way B must not claim exact.
      expect(last.counts.fetchCalls).toBeGreaterThanOrEqual(1);
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.flags).toContain("telemetry_partial");

      // After A's late work settles, exact counting resumes.
      await new Promise((resolve) => setTimeout(resolve, 500));
      const d = await dev.fetch("/api/outbound");
      expect(await d.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(false);
    },
    60_000,
  );

  it(
    "nested waitUntil registered after deadline still marks next partial",
    async () => {
      const dev = await makeDev();
      const a = await dev.fetch("/api/background-nested-late");
      expect(await a.text()).toBe("nested-late-started");
      let last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.telemetryPartial).toBe(true);
      // Parent wakes at 3s (A returned at 2s deadline), registers the
      // nested task and settles; nested fetch lands at 4.5s. Start B
      // after parent settlement, overlapping the nested delay.
      await new Promise((resolve) => setTimeout(resolve, 1_500));
      const b = await dev.fetch("/api/slow-own");
      expect(await b.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.path).toBe("/api/slow-own");
      expect(last.counts.fetchCalls).toBeGreaterThanOrEqual(1);
      expect(last.counts.telemetryPartial).toBe(true);

      await new Promise((resolve) => setTimeout(resolve, 500));
      const d = await dev.fetch("/api/outbound");
      expect(await d.text()).toBe("403");
      last = dev.quota().lastRequests.at(-1)!;
      expect(last.counts.fetchCalls).toBe(1);
      expect(last.counts.telemetryPartial).toBe(false);
    },
    60_000,
  );

  it(
    "quota:false neither trusts nor strips a forged quota header",
    async () => {
      const dev = await makeDev({ quota: false });
      const res = await dev.fetch("/api/forged-quota");
      expect(await res.text()).toBe("forged");
      expect(res.headers.get("x-edgecap-quota")).toContain('"kvWrites":99');
      const last = dev.quota().lastRequests.at(-1)!;
      expect(last.kind).toBe("worker");
      expect(last.counts.kvWrites).toBe(0);
      expect(last.counts.fetchCalls).toBe(0);
      expect(last.counts.telemetryPartial).toBe(true);
      expect(last.flags).toContain("telemetry_partial");
      expect(dev.quota().totals.kvWritesSession).toBe(0);
    },
    60_000,
  );
});
