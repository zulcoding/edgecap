import { describe, expect, it } from "vitest";
import {
  checkWranglerSnapshot,
  formatCheckResult,
  RETIRED_RULE_ALIASES,
  RULES,
  type CheckerInput,
} from "../packages/checker/src/index.js";

const codes = (input: CheckerInput): string[] =>
  checkWranglerSnapshot(input).diagnostics.map((d) => d.code);

/** Positive fixture: edgecap-generated shape (assets + scoped /api/*). */
const edgecapOk: CheckerInput = {
  framework: "edgecap",
  wrangler: {
    name: "toko-budi",
    main: ".edge/worker.ts",
    compatibility_date: "2026-12-25",
    assets: { directory: "./public", binding: "ASSETS", run_worker_first: ["/api/*"] },
    d1_databases: [{ binding: "DB", database_name: "toko-budi-db" }],
  },
  account: { plan: "free", d1_database_count: 3, declared_app_count: 3 },
  worker_routes: ["/api/"],
  asset_paths: ["/index.html", "/app.css", "/logo.png"],
};

/** Positive fixture: hand-written Hono app, same safe routing shape. */
const honoOk: CheckerInput = {
  framework: "hono",
  wrangler: {
    name: "hono-shop",
    main: "src/index.ts",
    assets: { directory: "./static", binding: "ASSETS", run_worker_first: ["/api/*", "/auth/*"] },
    d1_databases: [{ binding: "DB", database_name: "hono-shop-db" }],
  },
  account: { plan: "free", d1_database_count: 10, declared_app_count: 10 },
  worker_routes: ["/api/", "/auth/"],
  asset_paths: ["/index.html", "/favicon.ico"],
};

describe("checker wrangler/assets (issue #3)", () => {
  it("accepts edgecap and Hono positive fixtures with zero diagnostics", () => {
    for (const fixture of [edgecapOk, honoOk]) {
      const result = checkWranglerSnapshot(fixture);
      expect(result.ok).toBe(true);
      expect(result.diagnostics).toEqual([]);
      expect(formatCheckResult(result)).toContain("OK");
    }
  });

  it("EC107: Workers Cache + assets is an error, emitted once (EC205 retired)", () => {
    const input: CheckerInput = {
      ...honoOk,
      wrangler: { ...honoOk.wrangler, workers_cache: { enabled: true } },
    };
    const result = checkWranglerSnapshot(input);
    expect(result.ok).toBe(false);
    expect(codes(input)).toEqual(["EC107"]);
    expect(result.diagnostics[0]?.message).toContain("billed");
    expect(RETIRED_RULE_ALIASES.EC205).toBe("EC107");
    expect(RULES.find((r) => r.code === "EC107")?.aliases).toEqual(["EC205"]);
    expect(RULES.some((r) => (r.code as string) === "EC205")).toBe(false);
  });

  it("EC107: Workers Cache + service bindings (no assets) is an error; cache alone is fine", () => {
    expect(
      codes({
        wrangler: { name: "svc", workers_cache: true, services: [{ binding: "API", service: "api" }] }, account: { plan: "free" },
      }),
    ).toEqual(["EC107"]);
    expect(codes({ wrangler: { name: "api-only", workers_cache: true }, account: { plan: "free" } })).toEqual([]);
    expect(
      codes({ wrangler: { ...edgecapOk.wrangler, workers_cache: { enabled: false } }, account: { plan: "free" }, worker_routes: ["/api/"] }),
    ).toEqual([]);
  });

  it("EC108: run_worker_first = true shadows all static assets", () => {
    const input: CheckerInput = {
      framework: "hono",
      wrangler: { name: "hono-shop", assets: { directory: "./static", run_worker_first: true } }, account: { plan: "free" },
      asset_paths: ["/index.html"],
    };
    expect(codes(input)).toEqual(["EC108"]);
    expect(checkWranglerSnapshot(input).diagnostics[0]?.fix).toContain("/api/*");
  });

  it("EC108: pattern colliding with a known asset path", () => {
    const input: CheckerInput = {
      framework: "edgecap",
      wrangler: {
        name: "toko-budi",
        assets: { directory: "./public", binding: "ASSETS", run_worker_first: ["/api/*", "/*"] },
      },
      account: { plan: "free" },
      worker_routes: ["/api/"],
      asset_paths: ["/index.html", "/app.css"],
    };
    const result = checkWranglerSnapshot(input);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC108", "EC108"]);
    expect(result.diagnostics[0]?.message).toContain("/index.html");
  });

  it("EC108: worker route not covered by run_worker_first while assets exist", () => {
    const input: CheckerInput = {
      framework: "hono",
      wrangler: { name: "hono-shop", assets: { directory: "./static", binding: "ASSETS" } }, account: { plan: "free" },
      worker_routes: ["/api/"],
      asset_paths: ["/index.html"],
    };
    const result = checkWranglerSnapshot(input);
    expect(codes(input)).toEqual(["EC108"]);
    expect(result.diagnostics[0]?.fix).toContain('"/api/*"');
  });

  it("EC108: invalid/duplicate patterns and binding-name collisions", () => {
    expect(
      codes({
        wrangler: {
          assets: { directory: "./public", run_worker_first: ["api/*", "/api/**", "/api/*", "/api/*"] },
        }, account: { plan: "free" },
        worker_routes: ["/api/"],
      }),
    ).toEqual(["EC108", "EC108", "EC108"]);
    expect(
      codes({
        wrangler: {
          assets: { directory: "./public", binding: "DB", run_worker_first: ["/api/*"] },
          d1_databases: [{ binding: "DB", database_name: "x-db" }],
          services: [{ binding: "DB", service: "api" }],
        }, account: { plan: "free" },
        worker_routes: ["/api/"],
      }),
    ).toEqual(["EC108", "EC108"]);
  });

  it("EC112: >10 D1 total on account, even when declared apps are few", () => {
    const input: CheckerInput = {
      ...edgecapOk,
      account: { plan: "free", d1_database_count: 11, declared_app_count: 2 },
    };
    const result = checkWranglerSnapshot(input);
    expect(codes(input)).toEqual(["EC112"]);
    expect(result.diagnostics[0]?.message).toContain("11");
    expect(result.diagnostics[0]?.message).toContain("all apps");
    expect(result.diagnostics[0]?.fix).not.toMatch(/upgrade to|paid plan gives/i);
  });

  it("EC112: >10 existing declared apps (1 D1 each); exactly 10 existing + reuse is allowed", () => {
    expect(codes({ ...edgecapOk, account: { plan: "free", d1_database_count: 4, declared_app_count: 11 } })).toEqual([
      "EC112",
    ]);
    expect(codes({ ...edgecapOk, account: { plan: "free", d1_database_count: 10, declared_app_count: 10 } })).toEqual(
      [],
    );
  });

  it("EC113: paid plan and paid-only cpu_ms are refused without upsell", () => {
    const paid = checkWranglerSnapshot({ ...edgecapOk, account: { plan: "workers_paid", d1_database_count: 1 } });
    expect(paid.diagnostics.map((d) => d.code)).toEqual(["EC113"]);
    expect(paid.diagnostics[0]?.message).toContain("refuses paid-plan");
    expect(paid.diagnostics[0]?.fix).toContain("No paid upgrade is suggested");

    expect(codes({ wrangler: { name: "x", limits: { cpu_ms: 50 } }, account: { plan: "free" } })).toEqual(["EC113"]);
    expect(codes({ wrangler: { name: "x", limits: { cpu_ms: 10 } }, account: { plan: "free" } })).toEqual([]);
    // Unknown plan strings are not assumed paid — but labeled UNVERIFIED.
    const unknown = checkWranglerSnapshot({ wrangler: { name: "x" }, account: { plan: "unpaid-trial" } });
    expect(unknown.ok).toBe(true);
    expect(unknown.diagnostics.map((d) => d.code)).toEqual(["EC114"]);
    expect(unknown.diagnostics[0]?.message).toContain("UNVERIFIED");
  });

  it("combined negative fixture: deterministic EC107/EC108/EC112/EC113 order", () => {
    const input: CheckerInput = {
      framework: "hono",
      wrangler: {
        name: "trap-shop",
        workers_cache: true,
        assets: { directory: "./static", binding: "ASSETS", run_worker_first: true },
        limits: { cpu_ms: 30 },
      },
      account: { plan: "paid", d1_database_count: 14, declared_app_count: 14 },
      asset_paths: ["/index.html"],
    };
    const result = checkWranglerSnapshot(input);
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC107", "EC108", "EC112", "EC113", "EC113"]);
    expect(formatCheckResult(result)).toContain("EC107 error workers_cache:");
  });


  it("EC108: unsupported CF glob /api* fails closed (Dot R1 repro)", () => {
    const input: CheckerInput = {
      framework: "hono",
      wrangler: {
        name: "hono-shop",
        assets: { directory: "./static", binding: "ASSETS", run_worker_first: ["/api/*", "/api*"] },
      },
      account: { plan: "free" },
      worker_routes: ["/api/"],
      asset_paths: ["/api.css"],
    };
    const result = checkWranglerSnapshot(input);
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC108"]);
    expect(result.diagnostics[0]?.message).toContain("/api.css");
    expect(codes({ ...input, wrangler: { assets: { directory: "./s", run_worker_first: ["!/api/internal", "/api/*"] } } })).toEqual(["EC108"]);
  });

  it("EC108: bare /api is not covered by /api/*; exact pattern covers it", () => {
    const base: CheckerInput = {
      wrangler: { assets: { directory: "./public", binding: "ASSETS", run_worker_first: ["/api/*"] } },
      account: { plan: "free" },
      worker_routes: ["/api"],
      asset_paths: ["/api.html"],
    };
    const result = checkWranglerSnapshot(base);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC108"]);
    expect(result.diagnostics[0]?.message).toContain("/api.html");
    expect(result.diagnostics[0]?.fix).toContain('"/api"');
    expect(
      codes({
        ...base,
        wrangler: { assets: { directory: "./public", binding: "ASSETS", run_worker_first: ["/api", "/api/*"] } },
      }),
    ).toEqual([]);
  });

  it("EC108: more than 100 run_worker_first patterns", () => {
    const patterns = Array.from({ length: 101 }, (_, i) => `/r${i}/*`);
    const result = checkWranglerSnapshot({
      wrangler: { assets: { directory: "./public", run_worker_first: patterns } },
      account: { plan: "free" },
    });
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC108"]);
    expect(result.diagnostics[0]?.message).toContain("100");
  });

  it("EC112: projected capacity — total 10 + create new DB refused; reuse allowed", () => {
    const create: CheckerInput = {
      ...edgecapOk,
      account: { plan: "free", d1_database_count: 10, declared_app_count: 1, d1_mode: "create" },
    };
    const result = checkWranglerSnapshot(create);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC112"]);
    expect(result.diagnostics[0]?.message).toContain("10+1");
    expect(result.diagnostics[0]?.fix).toContain("same app's existing");
    expect(result.diagnostics[0]?.fix).not.toMatch(/share\/consolidate|consolidate apps/i);
    expect(codes({ ...create, account: { plan: "free", d1_database_count: 10, declared_app_count: 1, d1_mode: "reuse" } })).toEqual([]);
    expect(codes({ ...create, account: { plan: "free", d1_database_count: 9, declared_app_count: 9, planned_new_d1_databases: 1 } })).toEqual([]);
    expect(codes({ ...create, account: { plan: "free", d1_database_count: 9, declared_app_count: 9, planned_new_d1_databases: 2 } })).toEqual(["EC112"]);
  });

  it("EC114: creating without known account total is UNVERIFIED, malformed counts fail closed", () => {
    const unknown = checkWranglerSnapshot({
      ...edgecapOk,
      account: { plan: "free", declared_app_count: 2, d1_mode: "create" },
    });
    expect(unknown.ok).toBe(true);
    expect(unknown.diagnostics.map((d) => d.code)).toEqual(["EC114"]);
    expect(unknown.diagnostics[0]?.message).toContain("UNVERIFIED");
    expect(codes({ ...edgecapOk, account: { plan: "free", d1_database_count: 3.5 } })).toEqual(["EC112"]);
    expect(codes({ ...edgecapOk, account: { plan: "free", d1_database_count: -1 } })).toEqual(["EC112"]);
    // Malformed snapshot shapes error instead of crashing.
    const malformed = checkWranglerSnapshot({
      wrangler: { assets: { directory: "./p", run_worker_first: "/api/*" }, d1_databases: "DB" },
      account: { plan: "free" },
    } as unknown as CheckerInput);
    expect(malformed.ok).toBe(false);
    expect(malformed.diagnostics.map((d) => d.code)).toEqual(["EC108"]);
  });


  it("EC112: contradictory mode/count cannot bypass capacity (Dot R2 repro)", () => {
    const full: CheckerInput = {
      wrangler: { name: "shop" },
      account: { plan: "free", d1_database_count: 10, d1_mode: "create", planned_new_d1_databases: 0 },
    };
    const result = checkWranglerSnapshot(full);
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toEqual(["EC112"]);
    expect(result.diagnostics[0]?.message).toContain("Contradictory");
    // Same contradiction at unknown total must not bypass EC114 either.
    expect(
      codes({ wrangler: { name: "shop" }, account: { plan: "free", d1_mode: "create", planned_new_d1_databases: 0 } }),
    ).toEqual(["EC112"]);
    expect(
      codes({
        wrangler: { name: "shop" },
        account: { plan: "free", d1_database_count: 3, d1_mode: "reuse", planned_new_d1_databases: 1 },
      }),
    ).toEqual(["EC112"]);
    expect(
      codes({
        wrangler: { name: "shop" },
        account: { plan: "free", d1_database_count: 3, d1_mode: "share" as never },
      }),
    ).toEqual(["EC112"]);
    // Consistent explicit counts still pass.
    expect(
      codes({
        wrangler: { name: "shop" },
        account: { plan: "free", d1_database_count: 9, d1_mode: "create", planned_new_d1_databases: 1 },
      }),
    ).toEqual([]);
    expect(
      codes({
        wrangler: { name: "shop" },
        account: { plan: "free", d1_database_count: 10, d1_mode: "reuse", planned_new_d1_databases: 0 },
      }),
    ).toEqual([]);
  });

  it("missing snapshot fails closed instead of silently passing", () => {
    const result = checkWranglerSnapshot({} as CheckerInput);
    expect(result.ok).toBe(false);
    expect(result.diagnostics[0]?.code).toBe("EC108");
  });
});
