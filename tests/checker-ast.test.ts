import { describe, expect, it } from "vitest";
import { checkSourceFiles, type SourceFileInput } from "../packages/checker/src/index.js";

const run = (source: string, path = "src/app.ts") =>
  checkSourceFiles({ files: [{ path, source }] });
const codes = (source: string, path?: string): string[] =>
  run(source, path).diagnostics.map((d) => d.code);

const routeHead = `import { route, s, sql } from "@edgecap/contract";\n`;

describe("checker AST rules (issue #4)", () => {
  it("positive edgecap route: public cached GET + session no-store, zero diagnostics", () => {
    const src = routeHead + `
export const list = route({ method: "GET", path: "/api/products", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: true }) });
export const update = route({ method: "PUT", path: "/api/products/:id", auth: "session",
  cache: "none", budget: { internal: 2, external: 0, maxBytes: 16384 },
  input: { body: s.obj({ name: s.str({ max: 80 }) }) }, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => {
    const q = sql\`UPDATE products SET name = \${ctx.input.body.name} WHERE id = ? AND owner_id = \${ctx.user.id}\`;
    return { ok: true };
  } });`;
    const r = run(src);
    expect(r.diagnostics).toEqual([]);
    expect(r.ok).toBe(true);
  });

  it("EC101 auth+public cache error, nonsuppressible", () => {
    const src = routeHead + `
export const me = route({ method: "GET", path: "/api/me", auth: "session",
  // edgecap-disable-next-line EC101
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`;
    const c = codes(src);
    expect(c).toContain("EC101");
    expect(c).toContain("EC110"); // suppression itself rejected
    expect(run(src).ok).toBe(false);
    const d = run(src).diagnostics.find((x) => x.code === "EC101");
    expect(d?.file).toBe("src/app.ts");
    expect(d?.line).toBeGreaterThan(1);
    expect(d?.fix).toContain("cache");
  });

  it("EC102 raw unbounded body (Hono) vs bounded ctx.input", () => {
    expect(codes(`import { Hono } from "hono"; const app = new Hono();
      app.post("/x", async (c) => { const b = await c.req.json(); return c.json(b); });`)).toContain("EC102");
    expect(codes(routeHead + `export const r = route({ method: "POST", path: "/x", auth: "public",
      cache: "none", budget: { internal: 1, external: 0, maxBytes: 4096 },
      input: { body: s.obj({ n: s.str({ max: 10 }) }) }, output: s.obj({ ok: s.bool() }),
      handler: async (ctx) => ({ ok: ctx.input.body.n.length > 0 }) });`)).not.toContain("EC102");
  });

  it("EC103 SQL interpolation vs bound params / sql tag", () => {
    expect(codes(`export async function f(env, id) {
      return env.DB.prepare(\`SELECT * FROM t WHERE id = \${id}\`).first(); }`)).toContain("EC103");
    expect(codes(`export async function f(env, id) {
      return env.DB.prepare("SELECT * FROM t WHERE id = " + id).first(); }`)).toContain("EC103");
    expect(codes(`export async function f(env, id) {
      return env.DB.prepare("SELECT * FROM t WHERE id = ?").bind(id).first(); }`)).not.toContain("EC103");
  });

  it("EC106 N+1 loop/map + 2-hop helper vs batch", () => {
    expect(codes(`export async function f(env, ids) {
      for (const id of ids) { await env.DB.prepare("SELECT ?").bind(id).first(); } }`)).toContain("EC106");
    expect(codes(`async function loadOne(env, id) { return env.DB.prepare("SELECT ?").bind(id).first(); }
      export async function f(env, ids) { return Promise.all(ids.map((id) => loadOne(env, id))); }`)).toContain("EC106");
    expect(codes(`export async function f(env, ids) {
      return env.DB.prepare("SELECT * FROM t WHERE id IN (?)").bind(ids.join(",")).all(); }`)).not.toContain("EC106");
  });

  it("EC109 KV session / GET write error; EC203 rare KV write warning", () => {
    expect(codes(`export async function f(env, v) { await env.SESSION_KV.put("s1", v); }`)).toContain("EC109");
    expect(codes(`import { Hono } from "hono"; const app = new Hono();
      app.get("/x", async (c) => { await c.env.MY_KV.put("k", "v"); return c.text("ok"); });`)).toContain("EC109");
    const warn = run(`export async function f(env) { await env.MY_KV.put("flag", "1"); }`);
    expect(warn.diagnostics.map((d) => d.code)).toContain("EC203");
    expect(warn.ok).toBe(true);
  });

  it("EC110 any/suppression/dynamic/transitive/unapproved/raw bypass; supplied local import ok", () => {
    expect(codes(`export const x: any = 1;`)).toContain("EC110");
    expect(codes(`export async function f() { return import("./lazy.js"); }`)).toContain("EC110");
    expect(codes(`import { helper } from "./helper.js"; export const y = helper;`)).toContain("EC110");
    expect(codes(`import _ from "lodash"; export const y = _;`)).toContain("EC110");
    expect(codes(`import fs from "node:fs"; export const y = fs;`)).toContain("EC110");
    const supplied: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { helper } from "./helper.js"; export const y = helper;` },
      { path: "src/helper.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: supplied }).diagnostics).toEqual([]);
    expect(codes(routeHead + `export const r = route({ method: "GET", path: "/x", auth: "public",
      cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
      input: {}, output: s.obj({ ok: s.bool() }),
      handler: async () => { const v = env.SECRET; return new Response(v); } });`)).toContain("EC110");
  });

  it("EC111 maxBytes/file caps", () => {
    expect(codes(routeHead + `export const r = route({ method: "POST", path: "/x", auth: "public",
      cache: "none", budget: { internal: 1, external: 0, maxBytes: 1048576 },
      input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`)).toContain("EC111");
    expect(codes(routeHead + `export const f = s.file({ max: 2097152 });`)).toContain("EC111");
    expect(codes(routeHead + `export const f = s.file({ max: 262144 });`)).not.toContain("EC111");
  });

  it("EC201 public GET no cache warning; cached ok", () => {
    const warn = run(routeHead + `export const r = route({ method: "GET", path: "/x", auth: "public",
      cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
      input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`);
    expect(warn.diagnostics.map((d) => d.code)).toEqual(["EC201"]);
    expect(warn.ok).toBe(true);
  });

  it("EC202 external fetch warning; EC204 budget over Free limits", () => {
    expect(codes(`export async function f() { return fetch("https://api.example.com/x"); }`)).toContain("EC202");
    expect(codes(routeHead + `export const r = route({ method: "GET", path: "/x", auth: "public",
      cache: { browser: 60 }, budget: { internal: 2000, external: 80, maxBytes: 0 },
      input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`)
      .filter((c) => c === "EC204")).toHaveLength(2);
  });

  it("standalone Hono fixture catches N+1/SQLi/raw body/KV session together", () => {
    const src = `import { Hono } from "hono"; const app = new Hono();
app.post("/orders", async (c) => {
  const body = await c.req.json();
  for (const item of body.items) {
    await c.env.DB.prepare(\`INSERT INTO o VALUES (\${item.id})\`).run();
  }
  await c.env.SESSION_KV.put("s", "1");
  return c.json({ ok: true });
});`;
    const c = codes(src);
    for (const code of ["EC102", "EC103", "EC106", "EC109"]) expect(c).toContain(code);
  });

  it("unknown/non-literal route policy rejected safe mode; empty input fails closed", () => {
    expect(codes(routeHead + `const policy = "public";
      export const r = route({ method: "GET", path: "/x", auth: policy,
      cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
      input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`)).toContain("EC110");
    expect(checkSourceFiles({ files: [] }).ok).toBe(false);
  });
});
