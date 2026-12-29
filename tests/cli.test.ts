/**
 * CLI thin local (issue #19): check/build/dev/export/import/doctor on a
 * fixture app in a temp dir. Local only — Miniflare on localhost, no
 * Cloudflare network, no credentials.
 */
import {
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  writeFile,
  mkdir,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  bundleWorker,
  loadApp,
  runCli,
  startDevServer,
  type CliIo,
  type DevServer,
} from "../packages/cli/src/index.js";

const APP = `
import { defineApp, route, s } from "@edgecap/contract";
import { adminStatus, listProducts } from "./handlers.js";
export default defineApp({
  routes: [
    route({
      method: "GET", path: "/api/products", auth: "public",
      cache: { browser: 60, swr: 300 },
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({ items: s.arr(s.obj({ id: s.str({ max: 64 }), name: s.str({ max: 160 }) }), { max: 50 }) }),
      handler: listProducts,
    }),
    route({
      method: "GET", path: "/api/admin/status", auth: { role: "owner" },
      cache: "none",
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({ ok: s.bool() }),
      handler: adminStatus,
    }),
  ],
});
`;

const HANDLERS = `
import { sql } from "@edgecap/contract";
export async function listProducts(ctx) {
  const rows = await ctx.db.query(sql\`SELECT id, name FROM products ORDER BY name LIMIT 50\`);
  return { items: rows };
}
export async function adminStatus(ctx) {
  return { ok: ctx.user !== null && ctx.user.role === "owner" };
}
`;

const MIGRATION = `
CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL,
  password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE TABLE products (id TEXT PRIMARY KEY, name TEXT NOT NULL);
INSERT INTO products (id, name) VALUES ('p1', 'Kopi Arabika');
`;

let dirs: string[] = [];
let servers: DevServer[] = [];

afterEach(async () => {
  for (const s of servers) await s.close();
  servers = [];
  for (const d of dirs) await rm(d, { recursive: true, force: true });
  dirs = [];
});

async function fixtureApp(
  appSource = APP,
  handlersSource = HANDLERS,
  extraFiles: Record<string, string> = {},
): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "edgecap-cli-"));
  dirs.push(dir);
  await mkdir(join(dir, "src"), { recursive: true });
  await mkdir(join(dir, "migrations"), { recursive: true });
  await writeFile(join(dir, "src/app.ts"), appSource);
  await writeFile(join(dir, "src/handlers.ts"), handlersSource);
  for (const [rel, source] of Object.entries(extraFiles))
    await writeFile(join(dir, rel), source);
  await writeFile(join(dir, "migrations/0001_init.sql"), MIGRATION);
  return dir;
}

const exists = async (path: string): Promise<boolean> => {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
};

function io(cwd: string): CliIo & { out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  return {
    out,
    err,
    stdout: (t) => out.push(t),
    stderr: (t) => err.push(t),
    env: {},
    cwd,
  };
}

describe("edgecap CLI local (issue #19)", () => {
  it("check --json emits machine-readable diagnostics and exit 0", async () => {
    const dir = await fixtureApp();
    const capture = io(dir);
    const code = await runCli(["check", "--dir", dir, "--json"], capture);
    expect(code).toBe(0);
    const parsed = JSON.parse(capture.out.join(""));
    expect(parsed.ok).toBe(true);
    for (const d of parsed.diagnostics) {
      expect(d).toHaveProperty("code");
      expect(d).toHaveProperty("route");
      expect(d).toHaveProperty("path");
      expect(d).toHaveProperty("reason");
      expect(d).toHaveProperty("suggestedFix");
      expect(d.severity).toBe("warning");
    }
  });

  it("check fails exit 1 on auth+public-cache (EC101)", async () => {
    const bad = APP.replace('cache: "none"', "cache: { browser: 60, swr: 300 }");
    const dir = await fixtureApp(bad);
    const capture = io(dir);
    const code = await runCli(["check", "--dir", dir, "--json"], capture);
    expect(code).toBe(1);
    const parsed = JSON.parse(capture.out.join(""));
    expect(parsed.ok).toBe(false);
    expect(parsed.diagnostics.some((d: { code: string }) => d.code === "EC101")).toBe(true);
  });

  it("build is deterministic and bundle has no unresolved imports", async () => {
    const dir = await fixtureApp();
    const first = io(dir);
    expect(await runCli(["build", "--dir", dir, "--json"], first)).toBe(0);
    const bundle1 = await readFile(join(dir, ".edge/bundle.js"), "utf8");
    const manifest1 = await readFile(join(dir, ".edge/manifest.json"), "utf8");
    const second = io(dir);
    expect(await runCli(["build", "--dir", dir, "--json"], second)).toBe(0);
    const bundle2 = await readFile(join(dir, ".edge/bundle.js"), "utf8");
    expect(bundle2).toBe(bundle1);
    expect(JSON.parse(second.out.join("")).bundleSha256).toBe(
      JSON.parse(first.out.join("")).bundleSha256,
    );
    expect(bundle1).not.toMatch(/^import\s/m);
    expect(bundle1).toContain("LOCAL-ONLY auth stub");
    expect(bundle1).toContain("listProducts");
    expect(JSON.parse(manifest1).routes).toHaveLength(2);
    for (const name of ["worker.ts", "validators.ts", "client.ts"])
      expect((await readFile(join(dir, ".edge", name), "utf8")).length).toBeGreaterThan(0);
  });

  it("dev smoke: public route, seeded owner session, 401 without, HUD", async () => {
    const dir = await fixtureApp();
    const server = await startDevServer({ dir, port: 0, seedOwner: true, io: io(dir) });
    servers.push(server);
    expect(server.sessionToken).toBeTruthy();

    const products = await fetch(`${server.url}/api/products`);
    expect(products.status).toBe(200);
    expect(await products.json()).toEqual({ items: [{ id: "p1", name: "Kopi Arabika" }] });

    const denied = await fetch(`${server.url}/api/admin/status`);
    expect(denied.status).toBe(401);

    const allowed = await fetch(`${server.url}/api/admin/status`, {
      headers: { cookie: `edgecap_session=${server.sessionToken}` },
    });
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toEqual({ ok: true });

    const hud = await fetch(`${server.url}/__edgecap/hud?format=json`);
    expect(hud.status).toBe(200);
  }, 60_000);

  it("export/import roundtrip restores sources, refuses overwrite", async () => {
    const dir = await fixtureApp();
    const capture = io(dir);
    expect(
      await runCli(["export", "--dir", dir, "--name", "fixture-app", "--out", "app.zip"], capture),
    ).toBe(0);
    const outDir = join(dir, "restored");
    expect(await runCli(["import", "--in", "app.zip", "--out", outDir], io(dir))).toBe(0);
    expect(await readFile(join(outDir, "src/app.ts"), "utf8")).toContain("defineApp");
    expect(await readFile(join(outDir, "migrations/0001_init.sql"), "utf8")).toContain(
      "CREATE TABLE products",
    );
    // second import into same dir must refuse to overwrite
    expect(await runCli(["import", "--in", "app.zip", "--out", outDir], io(dir))).toBe(1);
  });

  it("doctor --json reports budget and password-off warning; deploy gated", async () => {
    const dir = await fixtureApp();
    const capture = io(dir);
    expect(await runCli(["doctor", "--dir", dir, "--json"], capture)).toBe(0);
    const report = JSON.parse(capture.out.join(""));
    expect(report.nodeOk).toBe(true);
    expect(report.routes).toBe(2);
    expect(report.authModes).toContain("role:owner");
    expect(report.budget.freeLimits.cpuMs).toBe(10);
    expect(report.warnings.join(" ")).toMatch(/password login is OFF/);

    const deploy = io(dir);
    expect(await runCli(["deploy"], deploy)).toBe(2);
    expect(deploy.err.join(" ")).toMatch(/NOT IMPLEMENTED/);
    expect(await runCli(["nonsense"], io(dir))).toBe(2);
  });

  it("named supplied clean handler passes; named raw-fetch handler refuses check/build/dev", async () => {
    const cleanDir = await fixtureApp();
    const clean = io(cleanDir);
    expect(await runCli(["check", "--dir", cleanDir, "--json"], clean)).toBe(0);
    const cleanParsed = JSON.parse(clean.out.join(""));
    expect(cleanParsed.ok).toBe(true);
    expect(
      cleanParsed.diagnostics.some(
        (d: { code: string; severity: string }) =>
          d.code === "EC110" && d.severity === "error",
      ),
    ).toBe(false);

    // Same named-exported form, but the supplied body uses a raw
    // capability: extractor name resolution must not downgrade EC110.
    const rawHandlers = `
export async function listProducts(ctx) {
  const res = await fetch("https://example.com/products");
  return { items: [] };
}
export async function adminStatus(ctx) {
  return { ok: true };
}
`;
    const rawDir = await fixtureApp(APP, rawHandlers);
    const check = io(rawDir);
    expect(await runCli(["check", "--dir", rawDir, "--json"], check)).toBe(1);
    const parsed = JSON.parse(check.out.join(""));
    expect(parsed.ok).toBe(false);
    expect(
      parsed.diagnostics.some(
        (d: { code: string; severity: string }) =>
          d.code === "EC110" && d.severity === "error",
      ),
    ).toBe(true);
    expect(await runCli(["build", "--dir", rawDir, "--json"], io(rawDir))).toBe(1);
    expect(await exists(join(rawDir, ".edge/bundle.js"))).toBe(false);
    await expect(
      startDevServer({ dir: rawDir, port: 0, io: io(rawDir) }),
    ).rejects.toThrow(/build refused/);
  });

  it("handler importing a constant binds its own module, shared dep deduped, HTTP value exact", async () => {
    const app = `
import { defineApp, route, s } from "@edgecap/contract";
import { getLabel } from "./handlers.js";
export default defineApp({
  routes: [
    route({
      method: "GET", path: "/api/label", auth: "public",
      cache: { browser: 60, swr: 300 },
      budget: { internal: 60, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({ label: s.str({ max: 64 }) }),
      handler: getLabel,
    }),
  ],
});
`;
    const handlers = `
import { LABEL } from "./labels.js";
import { SUFFIX } from "./shared.js";
export async function getLabel(ctx) {
  return { label: LABEL + "-" + SUFFIX };
}
`;
    const dir = await fixtureApp(app, handlers, {
      "src/labels.ts": `
import { PREFIX } from "./shared.js";
export const LABEL = PREFIX + "-kopi";
`,
      "src/shared.ts": `
export const PREFIX = "shared-marker";
export const SUFFIX = "susu";
`,
    });
    expect(await runCli(["build", "--dir", dir, "--json"], io(dir))).toBe(0);
    const bundle = await readFile(join(dir, ".edge/bundle.js"), "utf8");
    // Shared dependency emitted exactly once despite two importers.
    expect(bundle.split("shared-marker")).toHaveLength(2);

    const server = await startDevServer({ dir, port: 0, io: io(dir) });
    servers.push(server);
    const res = await fetch(`${server.url}/api/label`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ label: "shared-marker-kopi-susu" });
  }, 60_000);

  it("import refuses symlinked parent/destination/dangling link, outside untouched", async () => {
    const dir = await fixtureApp();
    expect(
      await runCli(["export", "--dir", dir, "--name", "fixture-app", "--out", "app.zip"], io(dir)),
    ).toBe(0);
    const outside = await mkdtemp(join(tmpdir(), "edgecap-outside-"));
    dirs.push(outside);
    await writeFile(join(outside, "sentinel.txt"), "keep-me");

    // Linked parent component: link-parent -> outside.
    await symlink(outside, join(dir, "link-parent"), "dir");
    expect(
      await runCli(["import", "--in", "app.zip", "--out", join(dir, "link-parent/restored")], io(dir)),
    ).toBe(1);
    // Destination itself is a symlink to an existing outside dir.
    await symlink(outside, join(dir, "link-dest"), "dir");
    expect(
      await runCli(["import", "--in", "app.zip", "--out", join(dir, "link-dest")], io(dir)),
    ).toBe(1);
    // Dangling destination symlink (stat would miss it; lstat must not).
    await symlink(join(outside, "nope"), join(dir, "dangling"), "dir");
    expect(
      await runCli(["import", "--in", "app.zip", "--out", join(dir, "dangling")], io(dir)),
    ).toBe(1);

    expect((await readdir(outside)).sort()).toEqual(["sentinel.txt"]);
    expect(await readFile(join(outside, "sentinel.txt"), "utf8")).toBe("keep-me");
    expect(await exists(join(outside, "nope"))).toBe(false);
    // No staging leftovers in the fixture dir.
    expect((await readdir(dir)).some((n) => n.includes(".import-"))).toBe(false);

    // An existing EMPTY real directory is a valid destination.
    const emptyOut = join(dir, "empty-out");
    await mkdir(emptyOut);
    expect(await runCli(["import", "--in", "app.zip", "--out", emptyOut], io(dir))).toBe(0);
    expect(await readFile(join(emptyOut, "src/app.ts"), "utf8")).toContain("defineApp");
  });

  it("export --with-db omits confirmed-absent tables, fails on existing-table read error", async () => {
    // No dev run yet: every exportable table is confirmed absent.
    const freshDir = await fixtureApp();
    expect(
      await runCli(
        ["export", "--dir", freshDir, "--name", "fixture-app", "--out", "absent.zip", "--with-db"],
        io(freshDir),
      ),
    ).toBe(0);
    expect(await exists(join(freshDir, "absent.zip"))).toBe(true);

    const dir = await fixtureApp();
    const server = await startDevServer({ dir, port: 0, io: io(dir) });
    await server.close();
    // products exists (migration) with a row; other exportable tables
    // are absent and omitted. Archive must carry the present table.
    expect(
      await runCli(
        ["export", "--dir", dir, "--name", "fixture-app", "--out", "ok.zip", "--with-db"],
        io(dir),
      ),
    ).toBe(0);
    const restored = join(dir, "restored-db");
    expect(await runCli(["import", "--in", "ok.zip", "--out", restored], io(dir))).toBe(0);
    expect(await readFile(join(restored, "db/data.sql"), "utf8")).toContain("Kopi Arabika");

    // Existing schema object named products whose read fails: export
    // must refuse before writing, not silently omit the table.
    const server2 = await startDevServer({ dir, port: 0, io: io(dir) });
    await server2.handle.db.prepare("DROP TABLE products").run();
    await server2.handle.db
      .prepare("CREATE VIEW products AS SELECT * FROM missing_table_xyz")
      .run();
    await server2.close();
    const broken = io(dir);
    expect(
      await runCli(
        ["export", "--dir", dir, "--name", "fixture-app", "--out", "broken.zip", "--with-db"],
        broken,
      ),
    ).toBe(1);
    expect(broken.err.join(" ")).toMatch(/existing table "products"/);
    expect(broken.err.join(" ")).toMatch(/no archive written/);
    expect(await exists(join(dir, "broken.zip"))).toBe(false);
  }, 60_000);
  it("bundles a multi-star handler barrel and wrapped namespace fail()", async () => {
    const app = `
import { defineApp, route, s } from "@edgecap/contract";
import { getThing } from "./barrel.js";
export default defineApp({
  routes: [
    route({
      method: "GET", path: "/api/thing", auth: "public", cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: { query: s.obj({ kind: s.opt(s.str({ max: 16 })) }) },
      output: s.obj({ ok: s.bool() }),
      handler: getThing,
    }),
  ],
});
`;
    const handlers = `
import * as ec from "@edgecap/contract";
export function getThing(ctx) {
  if (ctx.input.query.kind === "bad") return ((ec)["fail"])(415, "unsupported_type");
  return { ok: true };
}
`;
    const dir = await fixtureApp(
      app.replace('from "./barrel.js"', "from './barrel.js'"),
      handlers.replace('from "@edgecap/contract"', "from '@edgecap/contract'"),
      {
        // Single-quoted specifiers survive TS transpile: star/named
        // re-exports must not be dropped from the bundle.
        "src/barrel.ts":
          `export * from './handlers.js';\nexport { unrelated } from './other.js';\n`,
        "src/other.ts": `export const unrelated = 1;\n`,
      },
    );
    expect(await runCli(["build", "--dir", dir, "--json"], io(dir))).toBe(0);
    const bundle = await readFile(join(dir, ".edge/bundle.js"), "utf8");
    expect(bundle).not.toMatch(/^export\s+\*/m);
    const worker = (await import(pathToFileURL(join(dir, ".edge/bundle.js")).href))
      .default as { fetch: (req: Request, env: object) => Promise<Response> };
    const ok = await worker.fetch(new Request("http://local/api/thing"), {});
    expect(ok.status).toBe(200);
    await expect(ok.json()).resolves.toEqual({ ok: true });
    const refused = await worker.fetch(
      new Request("http://local/api/thing?kind=bad"), {});
    expect(refused.status).toBe(415);
  }, 60_000);

  it("bundles same-binding diamond: named-default + named export via two barrels", async () => {
    // Dot P2: `export default function getThing` + `export { getThing }`
    // is one binding; re-exporting it as `default as getThing` through
    // one barrel and `getThing` through another, then star-merging both
    // barrels, is unambiguous in ESM. Origin identity module:default vs
    // module:getThing made it false-ambiguous and dropped the handler.
    const app = `
import { defineApp, route, s } from "@edgecap/contract";
import { getThing } from "./barrel.js";
export default defineApp({
  routes: [
    route({
      method: "GET", path: "/api/thing", auth: "public", cache: "none",
      budget: { internal: 10, external: 0, maxBytes: 1024 },
      input: {},
      output: s.obj({ ok: s.bool() }),
      handler: getThing,
    }),
  ],
});
`;
    const handlers = `
export default function getThing(ctx) { return { ok: true }; }
export { getThing };
`;
    const dir = await fixtureApp(app, handlers, {
      "src/barrel-a.ts": `export { default as getThing } from "./handlers.js";\n`,
      "src/barrel-b.ts": `export { getThing } from "./handlers.js";\n`,
      "src/barrel.ts":
        `export * from "./barrel-a.js";\nexport * from "./barrel-b.js";\n`,
    });
    expect(await runCli(["build", "--dir", dir, "--json"], io(dir))).toBe(0);
    const worker = (await import(pathToFileURL(join(dir, ".edge/bundle.js")).href))
      .default as { fetch: (req: Request, env: object) => Promise<Response> };
    const ok = await worker.fetch(new Request("http://local/api/thing"), {});
    expect(ok.status).toBe(200);
    await expect(ok.json()).resolves.toEqual({ ok: true });
  }, 60_000);

  it("propagates nested star-export ambiguity and rejects named imports", async () => {
    await expect(bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import { label } from "./outer.js"; export const value = label;',
        "src/outer.ts": 'export * from "./inner.js"; export * from "./left.js";',
        "src/inner.ts": 'export * from "./left.js"; export * from "./right.js";',
        "src/left.ts": 'export const label = "left";',
        "src/right.ts": 'export const label = "right";',
      },
    }, {
      code: 'import { value } from "../src/app.js"; export default value;',
      validators: "export function validateInput() { return true; }",
    })).rejects.toThrow(/ambiguous in .*outer/);
  });

  it("contract star and local stars follow native ambiguity and override rules", async () => {
    const app = (barrel: string) => ({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import { fail, handler } from "./barrel.js"; export const value = [fail(), handler()];',
        "src/barrel.ts": `${barrel} export { handler } from "./local.js";`,
        "src/local.ts": "export function fail() { return 'local'; } export function handler() { return 'handler'; }",
        "src/other.ts": "export function fail() { return 'other'; }",
      },
    });
    const emitted = {
      code: 'import { value } from "../src/app.js"; export default { fetch: async () => Response.json({ value }) };',
      validators: "export function validateInput() { return true; }",
    };
    const bundle = await bundleWorker(app('export * from "@edgecap/contract"; export { fail } from "./local.js";'), emitted);
    const dir = await mkdtemp(join(tmpdir(), "edgecap-contract-star-"));
    try {
      const path = join(dir, "bundle.mjs");
      await writeFile(path, bundle);
      const worker = (await import(pathToFileURL(path).href)).default as { fetch: (req: Request, env: object) => Promise<Response> };
      await expect((await worker.fetch(new Request("http://local/"), {})).json())
        .resolves.toEqual({ value: ["local", "handler"] });
    } finally { await rm(dir, { recursive: true, force: true }); }
    await expect(bundleWorker(app('export * from "@edgecap/contract"; export * from "./local.js"; export * from "./other.js";'), emitted))
      .rejects.toThrow(/ambiguous in .*barrel/);
  });

  it("contract star tracks defineApp/route/s origins; contract namespace is prototype-safe", async () => {
    const emitted = {
      code: 'import { value } from "../src/app.js"; export default { fetch: async () => Response.json({ value }) };',
      validators: "export function validateInput() { return true; }",
    };
    const run = async (files: Record<string, string>) => {
      const bundle = await bundleWorker({ dir: "/tmp/edgecap-app", entry: "src/app.ts", files }, emitted);
      const dir = await mkdtemp(join(tmpdir(), "edgecap-contract-ns-"));
      try {
        const path = join(dir, "bundle.mjs"); await writeFile(path, bundle);
        const worker = (await import(pathToFileURL(path).href)).default as { fetch: (req: Request, env: object) => Promise<Response> };
        return (await worker.fetch(new Request("http://local/"), {})).json();
      } finally { await rm(dir, { recursive: true, force: true }); }
    };
    // Local route collides with contract route: namespace omits it.
    await expect(run({
      "src/app.ts": 'import * as ns from "./barrel.js"; export const value = [ns.route, typeof ns.fail];',
      "src/barrel.ts": 'export * from "@edgecap/contract"; export * from "./local.js";',
      "src/local.ts": 'export const route = "local";',
    })).resolves.toEqual({ value: [null, "function"] });
    // Named import of the ambiguous route fails closed.
    await expect(bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import { route } from "./barrel.js"; export const value = route;',
        "src/barrel.ts": 'export * from "@edgecap/contract"; export * from "./local.js";',
        "src/local.ts": 'export const route = "local";',
      },
    }, emitted)).rejects.toThrow(/ambiguous/);
    // Explicit local override wins over contract star.
    await expect(run({
      "src/app.ts": 'import { route } from "./barrel.js"; export const value = route;',
      "src/barrel.ts": 'export * from "@edgecap/contract"; export { route } from "./local.js";',
      "src/local.ts": 'export const route = "local";',
    })).resolves.toEqual({ value: "local" });
    // Sole unsupported contract name: named import/re-export rejects
    // like direct contract import; namespace access throws (getter),
    // never an observable stub value.
    await expect(bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import { s } from "./barrel.js"; export const value = typeof s;',
        "src/barrel.ts": 'export * from "@edgecap/contract";',
      },
    }, emitted)).rejects.toThrow(/no runtime/);
    await expect(bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import { s } from "./outer.js"; export const value = typeof s;',
        "src/outer.ts": 'export { s } from "./barrel.js";',
        "src/barrel.ts": 'export * from "@edgecap/contract";',
      },
    }, emitted)).rejects.toThrow(/no runtime/);
    await expect(run({
      "src/app.ts": 'import * as ns from "./barrel.js"; const spread = { ...ns }; export const value = [typeof spread.fail, ns.s, Object.keys(ns).sort()];',
      "src/barrel.ts": 'export * from "@edgecap/contract";',
    })).resolves.toEqual({ value: ["function", null, ["fail", "sql"]] });
    // Generated __mod_N shadowed by user declaration in barrel scope.
    await expect(run({
      "src/app.ts": 'import { label } from "./barrel.js"; export const value = label;',
      "src/barrel.ts": 'export { label } from "./dep.js"; const __mod_0 = { label: "shadow" };',
      "src/dep.ts": 'export const label = "dependency";',
    })).resolves.toEqual({ value: "dependency" });
    // Namespace re-export vs import+export are distinct bindings:
    // star-merging both wrappers omits ns as ambiguous.
    await expect(run({
      "src/app.ts": 'import * as barrel from "./barrel.js"; export const value = typeof barrel.ns;',
      "src/barrel.ts": 'export * from "./a.js"; export * from "./b.js";',
      "src/a.ts": 'export * as ns from "./dep.js";',
      "src/b.ts": 'import * as ns from "./dep.js"; export { ns };',
      "src/dep.ts": "export const x = 1;",
    })).resolves.toEqual({ value: "undefined" });
    // Generated alias must not capture an ambient user reference.
    await expect(run({
      "src/app.ts": 'import { label, ambient } from "./barrel.js"; export const value = [label, ambient];',
      "src/barrel.ts": 'export { label } from "./dep.js"; const __mod_0 = { label: "shadow" }; export const ambient = __mod_0$;',
      "src/dep.ts": '(globalThis as Record<string, unknown>).__mod_0$ = "host"; export const label = "dependency";',
    })).resolves.toEqual({ value: ["dependency", "host"] });
    // Same-form namespace wrappers in two barrels are distinct too.
    await expect(run({
      "src/app.ts": 'import * as barrel from "./barrel.js"; export const value = typeof barrel.ns;',
      "src/barrel.ts": 'export * from "./a.js"; export * from "./b.js";',
      "src/a.ts": 'export * as ns from "./dep.js";',
      "src/b.ts": 'export * as ns from "./dep.js";',
      "src/dep.ts": "export const x = 1;",
    })).resolves.toEqual({ value: "undefined" });
    // Namespace exports are frozen (native ESM assignment rejects).
    await expect(run({
      "src/app.ts": 'import * as ns from "./dep.js"; let caught = false; try { (ns as { x: number }).x = 2; } catch { caught = true; } export const value = [caught, ns.x];',
      "src/dep.ts": "export const x = 1;",
    })).resolves.toEqual({ value: [true, 1] });
    // Live export through namespace getter after updater reassigns.
    await expect(run({
      "src/app.ts": 'import * as ns from "./dep.js"; ns.rename(); export const value = ns.label.name;',
      "src/dep.ts": "export let label = function label() {}; export const rename = () => { label = function renamed() {}; };",
    })).resolves.toEqual({ value: "renamed" });
    // User __freeze binding does not break generated freeze alias.
    await expect(run({
      "src/app.ts": 'import { value } from "./dep.js"; export { value };',
      "src/dep.ts": "const __freeze = 1; export const value = __freeze;",
    })).resolves.toEqual({ value: 1 });
    // Escaped identifier ambient reference not captured by alias.
    await expect(run({
      "src/app.ts": 'import { label, ambient } from "./barrel.js"; export const value = [label, ambient];',
      "src/barrel.ts": 'export { label } from "./dep.js"; const __mod_0 = { label: "shadow" }; export const ambient = \\u005f_mod_0$;',
      "src/dep.ts": '(globalThis as Record<string, unknown>).__mod_0$ = "host"; export const label = "dependency";',
    })).resolves.toEqual({ value: ["dependency", "host"] });
    // Named + default imports are live bindings too; descriptor data.
    await expect(run({
      "src/app.ts": 'import label, { rename } from "./dep.js"; import * as ns from "./dep.js"; rename(); const d = Object.getOwnPropertyDescriptor(ns, "label"); export const value = [label.name, ns.label.name, d?.value?.name, d?.writable, d?.configurable, Object.getPrototypeOf(ns), ns[Symbol.toStringTag]];',
      "src/dep.ts": "export let label = function label() {}; export const rename = () => { label = function renamed() {}; }; export default label;",
    })).resolves.toEqual({ value: ["label", "renamed", "renamed", true, false, null, "Module"] });
    // Rewrite: destructuring key + break label untouched, param
    // default reads import, imported call has no receiver.
    await expect(run({
      "src/app.ts": 'import { label, probe } from "./dep.js"; const { label: renamed } = { label: "key" }; let out = ""; label: for (const x of [1]) { out = renamed; break label; } function get(value = label) { var label = "body"; return value; } export const value = [out, get(), probe()];',
      "src/dep.ts": 'export const label = "import"; export function probe() { return this === undefined ? "unbound" : "bound"; }',
    })).resolves.toEqual({ value: ["key", "import", "unbound"] });
    // Namespace reflection: sorted keys, non-extensible, own tag.
    await expect(run({
      "src/app.ts": 'import * as ns from "./dep.js"; const d = Object.getOwnPropertyDescriptor(ns, Symbol.toStringTag); export const value = [Object.keys(ns), Object.isExtensible(ns), d?.value, d?.enumerable];',
      "src/dep.ts": "export const z = 1; export const a = 2;",
    })).resolves.toEqual({ value: [["a", "z"], false, "Module", false] });
    // Invalid unicode-looking literal text does not abort bundling.
    await expect(run({
      "src/app.ts": 'export const value = "\\\\u{110000}";',
    })).resolves.toEqual({ value: "\\u{110000}" });
    // Ambient __freeze reference not captured by generated helper.
    await expect(run({
      "src/app.ts": 'import "./dep.js"; export const value = typeof __freeze;',
      "src/dep.ts": '(globalThis as Record<string, unknown>).__freeze = "host"; export const x = 1;',
    })).resolves.toEqual({ value: "string" });
    // Generated-worker import of unsupported sole s rejects early.
    await expect(bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": "export const value = 1;",
        "src/barrel.ts": 'export * from "@edgecap/contract";',
      },
    }, {
      code: 'import { s } from "../src/barrel.js"; export default { fetch: async () => Response.json({ s }) };',
      validators: "export function validateInput() { return true; }",
    })).rejects.toThrow(/no runtime/);
    // Direct + re-exported contract namespace: no inherited proto members.
    await expect(run({
      "src/app.ts": 'import * as ec from "@edgecap/contract"; import { ec as ec2 } from "./barrel.js"; export const value = [typeof ec.fail, ec.constructor, ec.__proto__, typeof ec2.sql, ec2.constructor, ec2.__proto__];',
      "src/barrel.ts": 'export * as ec from "@edgecap/contract";',
    })).resolves.toEqual({ value: ["function", null, null, "function", null, null] });
  });

  it("namespace exports omit inherited ambiguity but retain explicit overrides and prototype-safe names", async () => {
    const bundle = await bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import * as ns from "./outer.js"; import * as clean from "./left.js"; import { constructor as ctor, __proto__ as proto, prototype } from "./outer.js"; export const value = [ns.label, clean.constructor, clean.__proto__, ns.constructor, ns.__proto__, ctor, proto, prototype];',
        "src/outer.ts": 'export * from "./inner.js"; export * from "./left.js"; export { constructor, __proto__, prototype } from "./own.js";',
        "src/inner.ts": 'export * from "./left.js"; export * from "./right.js";',
        "src/left.ts": 'export const label = "left";',
        "src/right.ts": 'export const label = "right";',
        "src/own.ts": 'export const constructor = "own-constructor"; export const __proto__ = "own-proto"; export const prototype = "own-prototype";',
      },
    }, {
      code: 'import { value } from "../src/app.js"; export default { fetch: async () => Response.json({ value }) };',
      validators: "export function validateInput() { return true; }",
    });
    const dir = await mkdtemp(join(tmpdir(), "edgecap-namespace-"));
    try {
      const path = join(dir, "bundle.mjs"); await writeFile(path, bundle);
      const worker = (await import(pathToFileURL(path).href)).default as { fetch: (req: Request, env: object) => Promise<Response> };
      await expect((await worker.fetch(new Request("http://local/"), {})).json())
        .resolves.toEqual({ value: [null, null, null, "own-constructor", "own-proto", "own-constructor", "own-proto", "own-prototype"] });
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  it("namespace construction survives a user binding named Object", async () => {
    const bundle = await bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import * as ns from "./mod.js"; export const value = [ns.Object, ns.constructor, ns.__proto__];',
        "src/mod.ts": "const Object = 42; export { Object };",
      },
    }, {
      code: 'import { value } from "../src/app.js"; export default { fetch: async () => Response.json({ value }) };',
      validators: "export function validateInput() { return true; }",
    });
    const dir = await mkdtemp(join(tmpdir(), "edgecap-object-shadow-"));
    try {
      const path = join(dir, "bundle.mjs"); await writeFile(path, bundle);
      const worker = (await import(pathToFileURL(path).href)).default as { fetch: (req: Request, env: object) => Promise<Response> };
      await expect((await worker.fetch(new Request("http://local/"), {})).json())
        .resolves.toEqual({ value: [42, null, null] });
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  it("keeps contract-like lines inside handler template literal data unchanged", async () => {
    const text = "first\nimport './contract/src/index.js';\nlast";
    // Through loadApp so normalizeSpecifier actually runs (P3).
    const appDir = await mkdtemp(join(tmpdir(), "edgecap-template-app-"));
    await mkdir(join(appDir, "src"), { recursive: true });
    await writeFile(join(appDir, "src/app.ts"),
      'import { handler } from "./handler.js"; export const value = handler();');
    await writeFile(join(appDir, "src/handler.ts"),
      `export const handler = () => \`${text}\`;`);
    const app = await loadApp(appDir);
    const bundle = await bundleWorker(app, {
      code: 'import { value } from "../src/app.js"; export default { fetch: async () => new Response(value) };',
      validators: "export function validateInput() { return true; }",
    });
    const dir = await mkdtemp(join(tmpdir(), "edgecap-template-normalize-"));
    try {
      const path = join(dir, "bundle.mjs"); await writeFile(path, bundle);
      const worker = (await import(pathToFileURL(path).href)).default as { fetch: (req: Request, env: object) => Promise<Response> };
      expect(await (await worker.fetch(new Request("http://local/"), {})).text()).toBe(text);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  it("emits re-exported __proto__ as an own property", async () => {
    const bundle = await bundleWorker({
      dir: "/tmp/edgecap-app", entry: "src/app.ts",
      files: {
        "src/app.ts": 'import { __proto__ } from "./barrel.js"; export const value = __proto__;',
        "src/barrel.ts": 'export * from "./value.js";',
        "src/value.ts": 'export const __proto__ = "declared-string";',
      },
    }, {
      code: 'import { value } from "../src/app.js"; export default { fetch: async () => Response.json({ value }) };',
      validators: "export function validateInput() { return true; }",
    });
    const dir = await mkdtemp(join(tmpdir(), "edgecap-bundle-proto-"));
    try {
      const path = join(dir, "bundle.mjs");
      await writeFile(path, bundle);
      const worker = (await import(pathToFileURL(path).href)).default as {
        fetch: (req: Request, env: object) => Promise<Response>;
      };
      await expect((await worker.fetch(new Request("http://local/"), {})).json())
        .resolves.toEqual({ value: "declared-string" });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("bundle inlines single-quoted side-effect imports", async () => {
    const bundle = await bundleWorker(
      {
        dir: "/tmp/edgecap-app",
        entry: "src/app.ts",
        files: {
          "src/app.ts": "import { h } from './handlers.js'; export const y = h;",
          "src/handlers.ts":
            "import './side.js';\nexport const h = () => ({ ok: true });",
          "src/side.ts": `export const sideMarker = "single-quote-side-effect";`,
        },
      },
      {
        code: 'import { h } from "../src/handlers.js";\nexport default h;',
        validators: "export function validateInput() { return true; }",
      },
    );
    expect(bundle).toContain("single-quote-side-effect");
    expect(bundle).not.toMatch(/^import\s+['"]/m);
  });
  it("bundle executes worker when imports carry trailing comments", async () => {
    // Dot P2: `import './side.js'; // init module` + next-line export
    // was missed by import recognition and then deleted together with
    // the export line by the broader stripping regex. The regression
    // must execute the resulting worker, not check marker presence.
    const bundle = await bundleWorker(
      {
        dir: "/tmp/edgecap-app",
        entry: "src/app.ts",
        files: {
          "src/app.ts": "import { h } from './handlers.js'; export const y = h;",
          "src/handlers.ts": [
            "import './side.js'; // init module",
            "import { label } from './label.js'; // label module",
            "export const h = () => ({ ok: true, label });",
          ].join("\n"),
          "src/side.ts":
            "globalThis.__edgecapOrder = [...(globalThis.__edgecapOrder ?? []), 'side'];\n" +
            "export const sideMarker = 'side-ran';",
          "src/label.ts":
            "globalThis.__edgecapOrder = [...(globalThis.__edgecapOrder ?? []), 'label'];\n" +
            "export const label = 'from-label';",
        },
      },
      {
        code:
          'import { h } from "../src/handlers.js";\n' +
          "export default { fetch: async () => Response.json({ ...h(), order: globalThis.__edgecapOrder }) };",
        validators: "export function validateInput() { return true; }",
      },
    );
    expect(bundle).toContain("// init module");
    const dir = await mkdtemp(join(tmpdir(), "edgecap-bundle-exec-"));
    try {
      const bundlePath = join(dir, "bundle.mjs");
      await writeFile(bundlePath, bundle);
      const worker = (await import(pathToFileURL(bundlePath).href)).default as {
        fetch: (req: Request, env: object) => Promise<Response>;
      };
      const res = await worker.fetch(new Request("http://local/"), {});
      expect(res.status).toBe(200);
      // h survived, named binding resolved, deps evaluated in order.
      await expect(res.json()).resolves.toEqual({
        ok: true,
        label: "from-label",
        order: ["side", "label"],
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
      delete (globalThis as Record<string, unknown>).__edgecapOrder;
    }
  });
  it("bundle executes default-exported handler imported by generated worker", async () => {
    // Neon P2s at 19fb6c61: (1) the compiler emits
    // `import alias from "..."` for a default-exported handler, but
    // bundleWorker rejected every generated default import;
    // (2) `export default function handler() {}` was rewritten to
    // `const __default = function handler() {}`, unbinding `handler`
    // for the rest of the module (probe below would ReferenceError).
    const bundle = await bundleWorker(
      {
        dir: "/tmp/edgecap-app",
        entry: "src/app.ts",
        files: {
          "src/app.ts": "import handler from './handlers.js'; export const y = handler;",
          "src/handlers.ts": [
            "export const probe = () => handler();",
            "export default function handler() { return { ok: true, via: 'default-handler' }; }",
          ].join("\n"),
        },
      },
      {
        code:
          'import handler, { probe } from "../src/handlers.js";\n' +
          "export default { fetch: async () => Response.json({ ...handler(), probe: probe() }) };",
        validators: "export function validateInput() { return true; }",
      },
    );
    const dir = await mkdtemp(join(tmpdir(), "edgecap-bundle-default-"));
    try {
      const bundlePath = join(dir, "bundle.mjs");
      await writeFile(bundlePath, bundle);
      const worker = (await import(pathToFileURL(bundlePath).href)).default as {
        fetch: (req: Request, env: object) => Promise<Response>;
      };
      const res = await worker.fetch(new Request("http://local/"), {});
      expect(res.status).toBe(200);
      await expect(res.json()).resolves.toEqual({
        ok: true,
        via: "default-handler",
        probe: { ok: true, via: "default-handler" },
      });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
  it("bundle default rewrite avoids __default collision and duplicate defaults fail closed", async () => {
    const app = (handlers: string) => ({
      dir: "/tmp/edgecap-app",
      entry: "src/app.ts",
      files: {
        "src/app.ts": "import h from './handlers.js'; export const y = h;",
        "src/handlers.ts": handlers,
      },
    });
    const emitted = {
      code:
        'import h from "../src/handlers.js";\n' +
        "export default { fetch: async () => Response.json({ value: h() }) };",
      validators: "export function validateInput() { return true; }",
    };
    // A user module may declare its own __default; the introduced
    // default const must take a fresh name instead of colliding.
    const bundle = await bundleWorker(
      app("const __default = 'user-binding';\nexport default () => __default;"),
      emitted,
    );
    const dir = await mkdtemp(join(tmpdir(), "edgecap-bundle-collision-"));
    try {
      const bundlePath = join(dir, "bundle.mjs");
      await writeFile(bundlePath, bundle);
      const worker = (await import(pathToFileURL(bundlePath).href)).default as {
        fetch: (req: Request, env: object) => Promise<Response>;
      };
      const res = await worker.fetch(new Request("http://local/"), {});
      await expect(res.json()).resolves.toEqual({ value: "user-binding" });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
    await expect(
      bundleWorker(app("export default () => 1;\nexport default () => 2;"), emitted),
    ).rejects.toThrow(/duplicate default export/);
    await expect(
      bundleWorker(app("export { missing };"), emitted),
    ).rejects.toThrow(/"missing" is not defined/);
  });
  it("bundle refuses relative imports escaping app src/", async () => {
    await expect(
      bundleWorker(
        {
          dir: "/tmp/edgecap-app",
          entry: "src/app.ts",
          files: {
            "src/app.ts": 'import { x } from "./handlers.js"; export const y = x;',
            "src/handlers.ts":
              'import { x } from "../../outside.js"; export const h = x;',
          },
        },
        {
          code: 'import { h } from "../src/handlers.js";\nexport default h;',
          validators: "export function validateInput() { return true; }",
        },
      ),
    ).rejects.toThrow(/escapes app src/);
  });
  it("loadApp refuses symlinked source files escaping src/", async () => {
    const dir = await fixtureApp();
    const outside = join(dir, "outside.ts");
    await writeFile(outside, "export const secret = 1;");
    await symlink(outside, join(dir, "src/evil.ts"));
    await expect(loadApp(dir)).rejects.toThrow(/symlink refused/);
  });
});
