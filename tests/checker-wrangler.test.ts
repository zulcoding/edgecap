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
        wrangler: { name: "svc", workers_cache: true, services: [{ binding: "API", service: "api" }] },
      }),
    ).toEqual(["EC107"]);
    expect(codes({ wrangler: { name: "api-only", workers_cache: true } })).toEqual([]);
    expect(
      codes({ wrangler: { ...edgecapOk.wrangler, workers_cache: { enabled: false } }, worker_routes: ["/api/"] }),
    ).toEqual([]);
  });

  it("EC108: run_worker_first = true shadows all static assets", () => {
    const input: CheckerInput = {
      framework: "hono",
      wrangler: { name: "hono-shop", assets: { directory: "./static", run_worker_first: true } },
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
      wrangler: { name: "hono-shop", assets: { directory: "./static", binding: "ASSETS" } },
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
        },
        worker_routes: ["/api/"],
      }),
    ).toEqual(["EC108", "EC108", "EC108"]);
    expect(
      codes({
        wrangler: {
          assets: { directory: "./public", binding: "DB", run_worker_first: ["/api/*"] },
          d1_databases: [{ binding: "DB", database_name: "x-db" }],
          services: [{ binding: "DB", service: "api" }],
        },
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

  it("EC112: >10 declared apps (1 D1 each); exactly 10 is allowed", () => {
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

    expect(codes({ wrangler: { name: "x", limits: { cpu_ms: 50 } } })).toEqual(["EC113"]);
    expect(codes({ wrangler: { name: "x", limits: { cpu_ms: 10 } }, account: { plan: "free" } })).toEqual([]);
    // Unknown plan strings are not assumed paid.
    expect(codes({ wrangler: { name: "x" }, account: { plan: "unpaid-trial" } })).toEqual([]);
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

  it("missing snapshot fails closed instead of silently passing", () => {
    const result = checkWranglerSnapshot({} as CheckerInput);
    expect(result.ok).toBe(false);
    expect(result.diagnostics[0]?.code).toBe("EC108");
  });
});
