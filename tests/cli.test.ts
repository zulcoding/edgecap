/**
 * CLI thin local (issue #19): check/build/dev/export/import/doctor on a
 * fixture app in a temp dir. Local only — Miniflare on localhost, no
 * Cloudflare network, no credentials.
 */
import { mkdtemp, readFile, rm, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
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

async function fixtureApp(appSource = APP): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "edgecap-cli-"));
  dirs.push(dir);
  await mkdir(join(dir, "src"), { recursive: true });
  await mkdir(join(dir, "migrations"), { recursive: true });
  await writeFile(join(dir, "src/app.ts"), appSource);
  await writeFile(join(dir, "src/handlers.ts"), HANDLERS);
  await writeFile(join(dir, "migrations/0001_init.sql"), MIGRATION);
  return dir;
}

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
});
