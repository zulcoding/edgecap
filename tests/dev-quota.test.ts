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
  async fetch(req, env) {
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
});
