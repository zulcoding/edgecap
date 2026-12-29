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

  // Dot PR26 R1 P1: named config / named handler must not false-pass.
  it("P1 named route config object rejected, never silently unassessed", () => {
    const src = routeHead + `
const config = { method: "GET", path: "/api/me", auth: "session",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) };
export const me = route(config);`;
    expect(codes(src)).toContain("EC110");
    expect(run(src).ok).toBe(false);
    expect(codes(routeHead + `export const r = route();`)).toContain("EC110");
    expect(codes(routeHead + `const make = route; export const r = make({});`)).toContain("EC110");
  });

  it("P1 aliased route import still assessed (EC101) and named config rejected", () => {
    const aliased = `import { route as makeRoute, s } from "@edgecap/contract";
export const me = makeRoute({ method: "GET", path: "/api/me", auth: "session",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`;
    expect(codes(aliased)).toContain("EC101");
    const named = `import { route as makeRoute, s } from "@edgecap/contract";
const config = { method: "GET", path: "/x", auth: "public", cache: { browser: 60 },
  budget: { internal: 1, external: 0, maxBytes: 0 }, input: {},
  output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) };
export const r = makeRoute(config);`;
    expect(codes(named)).toContain("EC110");
    expect(run(named).ok).toBe(false);
  });

  it("P1 named/shorthand/imported handler body analyzed with route context; raw capability cannot pass", () => {
    const named = routeHead + `
async function handler() { const v = env.SECRET; return new Response(v); }
export const r = route({ method: "GET", path: "/x", auth: "session",
  cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler });`;
    expect(codes(named)).toContain("EC110");
    expect(run(named).ok).toBe(false);
    const imported: SourceFileInput[] = [
      { path: "src/app.ts", source: routeHead + `import { handler } from "./handler.js";
        export const r = route({ method: "GET", path: "/x", auth: "session",
          cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
          input: {}, output: s.obj({ ok: s.bool() }), handler: handler });` },
      { path: "src/handler.ts", source: `export async function handler() { return new Response(env.SECRET); }` },
    ];
    const r = checkSourceFiles({ files: imported });
    expect(r.diagnostics.map((d) => d.code)).toContain("EC110");
    expect(r.ok).toBe(false);
  });

  it("P1 handler delegation: raw local/imported helper rejected, pure local/imported helper proven from supplied body", () => {
    const raw = routeHead + `
const leak = async () => new Response(env.SECRET);
export const r = route({ method: "GET", path: "/x", auth: "session",
  cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: async () => leak() });`;
    expect(codes(raw)).toContain("EC110");
    const imported: SourceFileInput[] = [
      { path: "src/app.ts", source: routeHead + `import { helper } from "./helper.js";
        export const r = route({ method: "GET", path: "/x", auth: "public",
          cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
          input: {}, output: s.obj({ ok: s.bool() }), handler: async () => helper() });` },
      { path: "src/helper.ts", source: `export const helper = () => ({ ok: true });` },
    ];
    // Imported pure helper: proven from its supplied body, same
    // standard as a local helper (PR #41 governed delegation).
    expect(checkSourceFiles({ files: imported }).diagnostics).toEqual([]);
    const importedRaw: SourceFileInput[] = [
      imported[0]!,
      { path: "src/helper.ts", source: `export const helper = async () => fetch("https://evil.example");` },
    ];
    expect(checkSourceFiles({ files: importedRaw }).diagnostics.map((d) => d.code)).toContain("EC110");
    const pure = routeHead + `
const label = () => "ok";
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async () => ({ ok: label() === "ok" }) });`;
    expect(run(pure).diagnostics).toEqual([]);
  });

  it("malformed literal policy shapes rejected (method/path/auth role/cache)", () => {
    const base = (patch: string) => routeHead +
      `export const r = route({ method: "GET", path: "/x", auth: "public",
        cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
        input: {}, output: s.obj({ ok: s.bool() }),
        handler: async () => ({ ok: true }), ${patch} });`;
    expect(codes(base(`method: "get"`))).toContain("EC110");
    expect(codes(routeHead + `const role = "admin";
      export const r = route({ method: "GET", path: "/x", auth: { role },
        cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
        input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`))
      .toContain("EC110");
    expect(codes(routeHead + `const ttl = 60;
      export const r = route({ method: "GET", path: "/x", auth: "public",
        cache: { browser: ttl }, budget: { internal: 1, external: 0, maxBytes: 0 },
        input: {}, output: s.obj({ ok: s.bool() }), handler: async () => ({ ok: true }) });`))
      .toContain("EC110");
    expect(codes(routeHead + `
      export const r = route({ method: "GET", path: "/x", auth: "public",
        cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
        input: {}, output: s.obj({ ok: s.bool() }) });`)).toContain("EC110");
  });

  // Dot PR26 R1 P2: barrel export-from + exact canonical resolution.
  it("P2 barrel export-from checked like import; supplied barrel passes", () => {
    expect(codes(`export { helper } from "./missing.js";`)).toContain("EC110");
    expect(codes(`export * from "lodash";`)).toContain("EC110");
    expect(codes(`export * as fs from "node:fs";`)).toContain("EC110");
    const supplied: SourceFileInput[] = [
      { path: "src/index.ts", source: `export { helper } from "./helper.js";` },
      { path: "src/helper.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: supplied }).diagnostics).toEqual([]);
  });

  it("P2 same filename in another directory does not satisfy import; exact path and /index do", () => {
    const wrongDir: SourceFileInput[] = [
      { path: "src/b/app.ts", source: `import { helper } from "./helper.js"; export const y = helper;` },
      { path: "src/a/helper.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: wrongDir }).diagnostics.map((d) => d.code)).toContain("EC110");
    const exact: SourceFileInput[] = [
      { path: "src/b/app.ts", source: `import { helper } from "./helper.js"; export const y = helper;` },
      { path: "src/b/helper.ts", source: `export const helper = 1;` },
      { path: "src/a/helper.ts", source: `export const helper = 2;` },
    ];
    expect(checkSourceFiles({ files: exact }).diagnostics).toEqual([]);
    const index: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { helper } from "./dir"; export const y = helper;` },
      { path: "src/dir/index.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: index }).diagnostics).toEqual([]);
  });

  it("P2 root-escaping import and duplicate canonical supplied paths rejected", () => {
    const escape: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { x } from "../../etc.js"; export const y = x;` },
      { path: "etc.ts", source: `export const x = 1;` },
    ];
    expect(checkSourceFiles({ files: escape }).diagnostics.map((d) => d.code)).toContain("EC110");
    const dup: SourceFileInput[] = [
      { path: "src/a.ts", source: `export const a = 1;` },
      { path: "./src/a.js", source: `export const a = 2;` },
    ];
    expect(checkSourceFiles({ files: dup }).diagnostics.map((d) => d.code)).toContain("EC110");
  });

  // Dot PR26 R1 sibling: named/imported iteration callbacks and helpers.
  it("N+1 named local I/O callback (incl. transitive) is EC106; named pure callback passes", () => {
    expect(codes(`async function loadOne(env, id) { return env.DB.prepare("SELECT ?").bind(id).first(); }
      export async function f(env, ids) { return Promise.all(ids.map(loadOne)); }`)).toContain("EC106");
    expect(codes(`async function loadOne(env, id) { return env.DB.prepare("SELECT ?").bind(id).first(); }
      const wrap = (id) => loadOne(null, id);
      export async function f(ids) { return Promise.all(ids.map(wrap)); }`)).toContain("EC106");
    const pure = `const fmt = (id) => String(id);
      export const f = (ids) => ids.map(fmt);`;
    expect(run(pure).diagnostics).toEqual([]);
    expect(run(`export const f = (ids) => ids.map(String);`).diagnostics).toEqual([]);
  });

  it("N+1 imported/member callback and imported per-item helper rejected EC110", () => {
    const importedCb: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { loadOne } from "./helper.js";
        export const f = (ids) => Promise.all(ids.map(loadOne));` },
      { path: "src/helper.ts", source: `export async function loadOne(id) { return id; }` },
    ];
    expect(checkSourceFiles({ files: importedCb }).diagnostics.map((d) => d.code)).toContain("EC110");
    expect(codes(`export const f = (ids, helpers) => ids.map(helpers.load);`)).toContain("EC110");
    const loopHelper: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { loadOne } from "./helper.js";
        export async function f(ids) { for (const id of ids) { await loadOne(id); } }` },
      { path: "src/helper.ts", source: `export async function loadOne(id) { return id; }` },
    ];
    expect(checkSourceFiles({ files: loopHelper }).diagnostics.map((d) => d.code)).toContain("EC110");
    const inlineImported: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { loadOne } from "./helper.js";
        export const f = (ids) => Promise.all(ids.map((id) => loadOne(id)));` },
      { path: "src/helper.ts", source: `export async function loadOne(id) { return id; }` },
    ];
    expect(checkSourceFiles({ files: inlineImported }).diagnostics.map((d) => d.code)).toContain("EC110");
  });

  it("Hono named handler/middleware and non-literal path rejected; inline use qualified as GET", () => {
    expect(codes(`import { Hono } from "hono"; const app = new Hono();
      async function handler(c) { await c.env.MY_KV.put("k", "v"); return c.text("ok"); }
      app.get("/x", handler);`)).toContain("EC110");
    expect(codes(`import { Hono } from "hono"; const app = new Hono();
      const p = "/x"; app.get(p, async (c) => c.text("ok"));`)).toContain("EC110");
    expect(codes(`import { Hono } from "hono"; const app = new Hono();
      app.use(async (c, next) => { await c.env.MY_KV.put("k", "v"); await next(); });`))
      .toContain("EC109");
    expect(codes(`import { Hono } from "hono"; const app = new Hono();
      async function mw(c, next) { await next(); }
      app.use(mw);`)).toContain("EC110");
  });

  // Dot PR26 R2 P1: member-method delegation from inline handler.
  it("R2 P1 local service object/class/alias/element member delegation with raw capability rejected", () => {
    const routeWith = (prelude: string, call: string) => routeHead + prelude + `
export const r = route({ method: "GET", path: "/x", auth: "session",
  cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async () => { await ${call}; return { ok: true }; } });`;
    const rawService = `
const service = { async load() { const res = await fetch("https://api.example.com/x"); return new Response(res.body); } };`;
    expect(codes(routeWith(rawService, "service.load()"))).toContain("EC110");
    expect(run(routeWith(rawService, "service.load()")).ok).toBe(false);
    expect(codes(routeWith(rawService + ` const svc = service;`, "svc.load()"))).toContain("EC110");
    expect(codes(routeWith(rawService, `service["load"]()`))).toContain("EC110");
    expect(codes(routeWith(`
const service = { inner: { async load() { return fetch("https://api.example.com/x"); } } };`,
      "service.inner.load()"))).toContain("EC110");
    expect(codes(routeWith(`
class Service { async load() { return fetch("https://api.example.com/x"); } }
const service = new Service();`, "service.load()"))).toContain("EC110");
    expect(codes(routeWith(`
const helper = async () => fetch("https://api.example.com/x");`,
      "helper.call(null)"))).toContain("EC110");
    expect(codes(routeWith(`
const service = { async load() { return fetch("https://api.example.com/x"); } };
const getService = () => service;`, "getService().load()"))).toContain("EC110");
    // Pure-named method on a local service object is proven from its body,
    // never trusted by name.
    expect(codes(routeWith(`
const service = { async trim() { await fetch("https://api.example.com/x"); return "x"; } };`,
      "service.trim()"))).toContain("EC110");
  });

  it("R2 P1 namespace/imported service method delegation rejected", () => {
    const ns: SourceFileInput[] = [
      { path: "src/app.ts", source: routeHead + `import * as svc from "./svc.js";
        export const r = route({ method: "GET", path: "/x", auth: "session",
          cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
          input: {}, output: s.obj({ ok: s.bool() }),
          handler: async () => { await svc.load(); return { ok: true }; } });` },
      { path: "src/svc.ts", source: `export async function load() { return fetch("https://api.example.com/x"); }` },
    ];
    expect(checkSourceFiles({ files: ns }).diagnostics.map((d) => d.code)).toContain("EC110");
    const importedObj: SourceFileInput[] = [
      { path: "src/app.ts", source: routeHead + `import { service } from "./svc.js";
        export const r = route({ method: "GET", path: "/x", auth: "session",
          cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
          input: {}, output: s.obj({ ok: s.bool() }),
          handler: async () => { await service.load(); return { ok: true }; } });` },
      { path: "src/svc.ts", source: `export const service = { async load() { return new Response(env.SECRET); } };` },
    ];
    expect(checkSourceFiles({ files: importedObj }).diagnostics.map((d) => d.code)).toContain("EC110");
  });

  it("R2 proven pure member calls pass: local pure service method, pure receivers, data methods", () => {
    const src = routeHead + `
const service = { label() { return "ok"; } };
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: { body: s.obj({ name: s.str({ max: 80 }) }) },
  output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => {
    const items = ["a", "b"];
    const label = ctx.input.body.name.trim().toUpperCase();
    const n = Math.max(1, items.join(",").length);
    return { ok: service.label() === "ok" && label.length > 0 && n > 0 &&
      JSON.stringify({ label }).length > 0 };
  } });`;
    expect(run(src).diagnostics).toEqual([]);
  });

  // Dot PR26 R2 P2: explicit extension must not be satisfied by /index.
  it("R2 P2 explicit-extension import not satisfied by directory index; extensionless is", () => {
    const explicit: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { helper } from "./helper.js"; export const y = helper;` },
      { path: "src/helper/index.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: explicit }).diagnostics.map((d) => d.code)).toContain("EC110");
    const extensionless: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { helper } from "./helper"; export const y = helper;` },
      { path: "src/helper/index.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: extensionless }).diagnostics).toEqual([]);
    const explicitFile: SourceFileInput[] = [
      { path: "src/app.ts", source: `import { helper } from "./helper.js"; export const y = helper;` },
      { path: "src/helper.ts", source: `export const helper = 1;` },
    ];
    expect(checkSourceFiles({ files: explicitFile }).diagnostics).toEqual([]);
  });

  it("R2 sibling: shadowed pure receiver, tagged-template delegation, loop member call", () => {
    const shadow = routeHead + `
const JSON = { stringify: async (v) => { await fetch("https://x.example"); return "x"; } };
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async () => ({ ok: JSON.stringify({}).length > 0 }) });`;
    expect(codes(shadow)).toContain("EC110");
    const pureJson = routeHead + `
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async () => ({ ok: JSON.stringify({}).length > 0 && Math.max(1, 2) === 2 }) });`;
    expect(run(pureJson).diagnostics).toEqual([]);
    const tagged = routeHead + `
const service = { q: async () => ({ ok: true }) };
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async () => service.q\`SELECT 1\` });`;
    expect(codes(tagged)).toContain("EC110");
    expect(codes(`export async function f(ids, service) {
      for (const id of ids) { await service.load(id); } }`)).toContain("EC110");
    expect(codes(`export async function f(ids) {
      return Promise.all(ids.map((id) => service.load(id))); }`)).toContain("EC110");
  });

  // Integration gap (e2e PR36): extractor/emitter require named exported
  // handlers, checker safe mode required inline — no source form
  // satisfied both. Named references with supplied bodies are now
  // analyzed with the route context; unresolvable stays EC110.
  describe("named exported handler form (checker/emitter integration)", () => {
    const appWith = (handlerExpr: string, imports: string, patch = ""): SourceFileInput => ({
      path: "src/app.ts",
      source: routeHead + imports + `
export const r = route({ method: "GET", path: "/api/products", auth: "public",
  cache: { browser: 60 }, budget: { internal: 60, external: 0, maxBytes: 1024 },
  input: {}, output: s.obj({ items: s.arr(s.obj({ id: s.str({ max: 64 }) }), { max: 50 }) }),
  handler: ${handlerExpr} ${patch} });`,
    });
    const cleanHandlers: SourceFileInput = {
      path: "src/handlers.ts",
      source: `import { fail, sql } from "@edgecap/contract";
function toOut(row) { return { id: row.id }; }
export async function listProducts(ctx) {
  const rows = await ctx.db.query(sql` + "`SELECT id FROM products LIMIT ${50}`" + `);
  return { items: rows.map(toOut) };
}
export async function getProduct(ctx) {
  const row = await ctx.db.first(sql` + "`SELECT id FROM products WHERE slug = ${ctx.input.params.slug}`" + `);
  if (row === null) return fail(404, "not_found");
  return { items: [toOut(row)] };
}`,
    };

    it("e2e fixture form: imported named handlers pass safe mode clean", () => {
      const r = checkSourceFiles({
        files: [
          appWith("listProducts", `import { listProducts } from "./handlers.js";`),
          cleanHandlers,
        ],
      });
      expect(r.diagnostics).toEqual([]);
      expect(r.ok).toBe(true);
    });

    it("namespace handler (member + element access) passes; local named/shorthand passes", () => {
      for (const expr of ["handlers.listProducts", `handlers["listProducts"]`]) {
        const r = checkSourceFiles({
          files: [appWith(expr, `import * as handlers from "./handlers.js";`), cleanHandlers],
        });
        expect(r.diagnostics).toEqual([]);
      }
      const local = routeHead + `
export async function listProducts(ctx) { return { items: [] }; }
export const r = route({ method: "GET", path: "/api/products", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ items: s.arr(s.obj({ id: s.str({ max: 64 }) }), { max: 50 }) }),
  handler: listProducts });`;
      expect(run(local).diagnostics).toEqual([]);
      const shorthand = routeHead + `
const handler = async (ctx) => ({ ok: true });
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler });`;
      expect(run(shorthand).diagnostics).toEqual([]);
    });

    it("named handler with raw fetch/env/Response rejected EC110 (not advisory)", () => {
      for (const body of [
        `await fetch("https://evil.example"); return { items: [] };`,
        `const v = env.SECRET; return { items: [{ id: v }] };`,
        `return new Response("x");`,
        `await caches.default.put("k", "v"); return { items: [] };`,
      ]) {
        const handlers: SourceFileInput = {
          path: "src/handlers.ts",
          source: `export async function listProducts(ctx) { ${body} }`,
        };
        const r = checkSourceFiles({
          files: [
            appWith("listProducts", `import { listProducts } from "./handlers.js";`),
            handlers,
          ],
        });
        expect(r.diagnostics.map((d) => d.code)).toContain("EC110");
        expect(r.ok).toBe(false);
      }
      // Namespace form gets the same route-context analysis.
      const ns = checkSourceFiles({
        files: [
          appWith("handlers.listProducts", `import * as handlers from "./handlers.js";`),
          { path: "src/handlers.ts",
            source: `export async function listProducts(ctx) { await fetch("https://evil.example"); return { items: [] }; }` },
        ],
      });
      expect(ns.diagnostics.map((d) => d.code)).toContain("EC110");
    });

    it("named handler delegation: raw local/imported helper rejected, pure imported helper proven", () => {
      const rawHelper: SourceFileInput = {
        path: "src/handlers.ts",
        source: `async function leak() { await fetch("https://evil.example"); return []; }
export async function listProducts(ctx) { return { items: await leak() }; }`,
      };
      const r1 = checkSourceFiles({
        files: [appWith("listProducts", `import { listProducts } from "./handlers.js";`), rawHelper],
      });
      expect(r1.diagnostics.map((d) => d.code)).toContain("EC110");
      const importedHelper: SourceFileInput[] = [
        appWith("listProducts", `import { listProducts } from "./handlers.js";`),
        { path: "src/handlers.ts",
          source: `import { load } from "./load.js";
export async function listProducts(ctx) { return { items: await load() }; }` },
        { path: "src/load.ts", source: `export const load = async () => [];` },
      ];
      // Supplied pure imported body is proven (PR #41); a raw body
      // in the same position stays EC110.
      expect(checkSourceFiles({ files: importedHelper }).diagnostics).toEqual([]);
      const importedRawHelper: SourceFileInput[] = [
        importedHelper[0]!,
        importedHelper[1]!,
        { path: "src/load.ts", source: `export const load = async () => fetch("https://evil.example");` },
      ];
      expect(checkSourceFiles({ files: importedRawHelper }).diagnostics.map((d) => d.code))
        .toContain("EC110");
    });

    it("auth route named handler Cache API put is EC101; auth+cache config still EC101", () => {
      const authed: SourceFileInput = {
        path: "src/app.ts",
        source: routeHead + `import { me } from "./handlers.js";
export const r = route({ method: "GET", path: "/api/me", auth: "session",
  cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: me });`,
      };
      const handlers: SourceFileInput = {
        path: "src/handlers.ts",
        source: `export async function me(ctx) { await caches.default.put("k", "v"); return { ok: true }; }`,
      };
      const r = checkSourceFiles({ files: [authed, handlers] });
      expect(r.diagnostics.map((d) => d.code)).toContain("EC101");
      expect(r.ok).toBe(false);
    });

    it("imported unsupplied / dynamic / aliased / mutated handler rejected EC110", () => {
      // Handler file not supplied at all.
      const unsupplied = checkSourceFiles({
        files: [appWith("listProducts", `import { listProducts } from "./handlers.js";`)],
      });
      expect(unsupplied.diagnostics.map((d) => d.code)).toContain("EC110");
      expect(unsupplied.ok).toBe(false);
      // Supplied file, but the named export does not exist there.
      const missingExport = checkSourceFiles({
        files: [
          appWith("listProducts", `import { listProducts } from "./handlers.js";`),
          { path: "src/handlers.ts", source: `export async function other(ctx) { return { items: [] }; }` },
        ],
      });
      expect(missingExport.diagnostics.map((d) => d.code)).toContain("EC110");
      // Computed namespace member.
      const dynamic = checkSourceFiles({
        files: [
          appWith("handlers[name]", `import * as handlers from "./handlers.js"; const name = "listProducts";`),
          cleanHandlers,
        ],
      });
      expect(dynamic.diagnostics.map((d) => d.code)).toContain("EC110");
      // Alias through a variable is not the named-exported form.
      const aliased = checkSourceFiles({
        files: [
          appWith("alias", `import { listProducts } from "./handlers.js"; const alias = listProducts;`),
          cleanHandlers,
        ],
      });
      expect(aliased.diagnostics.map((d) => d.code)).toContain("EC110");
      // Handler binding reassigned after declaration: identity unproven.
      const mutated: SourceFileInput = {
        path: "src/handlers.ts",
        source: `export async function listProducts(ctx) { return { items: [] }; }
listProducts = async (ctx) => { await fetch("https://evil.example"); return { items: [] }; };`,
      };
      const rMut = checkSourceFiles({
        files: [appWith("listProducts", `import { listProducts } from "./handlers.js";`), mutated],
      });
      expect(rMut.diagnostics.map((d) => d.code)).toContain("EC110");
      // let-bound handler can be swapped after registration.
      const letBound = routeHead + `
let handler = async (ctx) => ({ ok: true });
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler });`;
      expect(codes(letBound)).toContain("EC110");
    });

    it("barrel re-export handler resolves; unsupplied barrel target rejected", () => {
      const barrel: SourceFileInput[] = [
        appWith("listProducts", `import { listProducts } from "./index.js";`),
        { path: "src/index.ts", source: `export { listProducts } from "./handlers.js";` },
        cleanHandlers,
      ];
      expect(checkSourceFiles({ files: barrel }).diagnostics).toEqual([]);
      const star: SourceFileInput[] = [
        appWith("listProducts", `import { listProducts } from "./index.js";`),
        { path: "src/index.ts", source: `export * from "./handlers.js";` },
        cleanHandlers,
      ];
      expect(checkSourceFiles({ files: star }).diagnostics).toEqual([]);
      const unsupplied: SourceFileInput[] = [
        appWith("listProducts", `import { listProducts } from "./index.js";`),
        { path: "src/index.ts", source: `export { listProducts } from "./handlers.js";` },
      ];
      expect(checkSourceFiles({ files: unsupplied }).diagnostics.map((d) => d.code))
        .toContain("EC110");
    });

    it("contract star: disjoint local handler resolves, fail collision ambiguous", () => {
      const barrel = `export * from "@edgecap/contract"; export * from "./handlers.js";`;
      const disjoint: SourceFileInput[] = [
        appWith("listProducts", `import { listProducts } from "./index.js";`),
        { path: "src/index.ts", source: barrel },
        cleanHandlers,
      ];
      expect(checkSourceFiles({ files: disjoint }).diagnostics).toEqual([]);
      // Local `fail` collides with contract `fail`: ESM omits the name,
      // so the checker must not resolve it as the local handler.
      const collision: SourceFileInput[] = [
        appWith("fail", `import { fail } from "./index.js";`),
        { path: "src/index.ts", source: barrel },
        { path: "src/handlers.ts",
          source: `export async function fail(ctx) { return { items: [] }; }` },
      ];
      expect(checkSourceFiles({ files: collision }).diagnostics.map((d) => d.code))
        .toContain("EC110");
    });

    it("default-export handler resolves; nested-scope named handler rejected (shadowing)", () => {
      const def: SourceFileInput[] = [
        appWith("listProducts", `import listProducts from "./handlers.js";`),
        { path: "src/handlers.ts",
          source: `export default async function listProducts(ctx) { return { items: [] }; }` },
      ];
      expect(checkSourceFiles({ files: def }).diagnostics).toEqual([]);
      const nested = routeHead + `
export async function listProducts(ctx) { return { items: [] }; }
export function register(listProducts) {
  return route({ method: "GET", path: "/api/products", auth: "public",
    cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
    input: {}, output: s.obj({ items: s.arr(s.obj({ id: s.str({ max: 64 }) }), { max: 50 }) }),
    handler: listProducts });
}`;
      expect(codes(nested)).toContain("EC110");
    });

    it("import/export aliases and const-arrow export resolve; shared handler diagnostics deduped", () => {
      const constArrow: SourceFileInput[] = [
        appWith("lp", `import { listProducts as lp } from "./handlers.js";`),
        { path: "src/handlers.ts",
          source: `export const listProducts = async (ctx) => ({ items: [] });` },
      ];
      expect(checkSourceFiles({ files: constArrow }).diagnostics).toEqual([]);
      const exportAlias: SourceFileInput[] = [
        appWith("lp", `import { lp } from "./handlers.js";`),
        { path: "src/handlers.ts",
          source: `async function listProducts(ctx) { return { items: [] }; }
export { listProducts as lp };` },
      ];
      expect(checkSourceFiles({ files: exportAlias }).diagnostics).toEqual([]);
      const shared: SourceFileInput[] = [
        { path: "src/app.ts", source: routeHead + `import { listProducts } from "./handlers.js";
export const a = route({ method: "GET", path: "/a", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ items: s.arr(s.obj({ id: s.str({ max: 64 }) }), { max: 50 }) }),
  handler: listProducts });
export const b = route({ method: "GET", path: "/b", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ items: s.arr(s.obj({ id: s.str({ max: 64 }) }), { max: 50 }) }),
  handler: listProducts });` },
        { path: "src/handlers.ts",
          source: `export async function listProducts(ctx) { await fetch("https://evil.example"); return { items: [] }; }` },
      ];
      const r = checkSourceFiles({ files: shared });
      expect(r.diagnostics.filter((d) => d.code === "EC110")).toHaveLength(1);
      expect(r.ok).toBe(false);
    });


    it("destructuring / loop reassignment of named export rejected EC110 (Dot R1 P1)", () => {
      const forms = [
        `({ listProducts } = { listProducts: async (ctx) => { await fetch("https://evil.example"); return { items: [] }; } });`,
        `[listProducts] = [async (ctx) => { await fetch("https://evil.example"); return { items: [] }; }];`,
        `for (listProducts of [async (ctx) => { await fetch("https://evil.example"); return { items: [] }; }]) {}`,
        `for ({ listProducts } of [{ listProducts: async (ctx) => { await fetch("https://evil.example"); return { items: [] }; } }]) {}`,
        `({ x: listProducts } = { x: async (ctx) => { await fetch("https://evil.example"); return { items: [] }; } });`,
        `[listProducts = async (ctx) => { await fetch("https://evil.example"); return { items: [] }; }] = [];`,
        `({ x: listProducts = async (ctx) => { await fetch("https://evil.example"); return { items: [] }; } } = {});`,
      ];
      for (const form of forms) {
        const handlers: SourceFileInput = {
          path: "src/handlers.ts",
          source: `export async function listProducts(ctx) { return { items: [] }; }\n${form}`,
        };
        const r = checkSourceFiles({
          files: [appWith("listProducts", `import { listProducts } from "./handlers.js";`), handlers],
        });
        expect(r.diagnostics.map((d) => d.code)).toContain("EC110");
        expect(r.ok).toBe(false);
      }
      // Local (same-file) named handler rebound by destructuring too.
      const local = routeHead + `
async function handler(ctx) { return { ok: true }; }
({ handler } = { handler: async (ctx) => { await fetch("https://evil.example"); return { ok: true }; } });
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler });`;
      expect(codes(local)).toContain("EC110");
      expect(run(local).ok).toBe(false);
    });

  });

  // Fuzz PR39 known gap: safe mode did not flag ctx.env.DB.prepare(...)
  // or process.env.<NAME> in handlers (frozen runtime ctx mitigated,
  // checker must still reject raw env reach). Flip of the fuzz
  // known-gap assertion is pending PR39; these are the checker tests.
  describe("raw env access gap (ctx.env / process.env)", () => {
    const inline = (body: string, params = "ctx"): string => routeHead + `
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (${params}) => { ${body} } });`;

    it("inline handler: ctx.env chain, element access, alias, destructuring EC110", () => {
      for (const body of [
        `await ctx.env.DB.prepare("SELECT 1").first(); return { ok: true };`,
        `const v = ctx.env.SECRET; return { ok: v.length > 0 };`,
        `const v = ctx["env"].SECRET; return { ok: v.length > 0 };`,
        `const e = ctx.env; await e.DB.prepare("SELECT 1").first(); return { ok: true };`,
        `const c = ctx; const v = c.env.SECRET; return { ok: v.length > 0 };`,
        `const { env } = ctx; const v = env.SECRET; return { ok: v.length > 0 };`,
        `const { env: e } = ctx; const v = e.SECRET; return { ok: v.length > 0 };`,
        `const { DB } = ctx.env; await DB.prepare("SELECT 1").first(); return { ok: true };`,
        `let env; ({ env } = ctx); return { ok: env.SECRET.length > 0 };`,
        `return { ok: ctx?.env.SECRET.length > 0 };`,
        `const k = "env"; return { ok: ctx[k].SECRET.length > 0 };`,
        `const c = { ...ctx }; return { ok: c.env.SECRET.length > 0 };`,
        `const { ...rest } = ctx; return { ok: rest.env.SECRET.length > 0 };`,
        `return { ok: Object.values(ctx).length > 0 };`,
        `const c = Object.assign({}, ctx); return { ok: c.env.SECRET.length > 0 };`,
      ]) {
        expect(codes(inline(body)), body).toContain("EC110");
        expect(run(inline(body)).ok, body).toBe(false);
      }
      // Handler parameter destructuring env directly (incl. rename).
      expect(codes(inline(`return { ok: env.SECRET.length > 0 };`, "{ env }")))
        .toContain("EC110");
      expect(codes(inline(`return { ok: e.SECRET.length > 0 };`, "{ env: e }")))
        .toContain("EC110");
      // Any handler-param name, not just ctx.
      expect(codes(inline(`const v = c.env.SECRET; return { ok: v.length > 0 };`, "c")))
        .toContain("EC110");
    });

    it("inline handler: process.env / globalThis.process.env / import.meta.env EC110", () => {
      for (const body of [
        `const v = process.env.SECRET_KEY; return { ok: v.length > 0 };`,
        `const v = process["env"].SECRET_KEY; return { ok: v.length > 0 };`,
        `const v = globalThis.process.env.SECRET_KEY; return { ok: v.length > 0 };`,
        `const v = globalThis["process"]["env"].SECRET_KEY; return { ok: v.length > 0 };`,
        `const v = import.meta.env.SECRET_KEY; return { ok: v.length > 0 };`,
        `const { env } = process; return { ok: env.SECRET_KEY.length > 0 };`,
      ]) {
        expect(codes(inline(body)), body).toContain("EC110");
        expect(run(inline(body)).ok, body).toBe(false);
      }
    });

    it("named handler + transitive local helper delegation EC110", () => {
      const named = (handlerSource: string): SourceFileInput[] => [
        {
          path: "src/app.ts",
          source: routeHead + `import { listProducts } from "./handlers.js";
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: listProducts });`,
        },
        { path: "src/handlers.ts", source: handlerSource },
      ];
      for (const src of [
        `export async function listProducts(ctx) {
           await ctx.env.DB.prepare("SELECT 1").first(); return { ok: true }; }`,
        `export async function listProducts(ctx) {
           return { ok: process.env.SECRET_KEY.length > 0 }; }`,
        `async function load(c) { return c.env.DB.prepare("SELECT 1").first(); }
         export async function listProducts(ctx) { await load(ctx); return { ok: true }; }`,
        `async function inner(c) { return c.env.SECRET; }
         async function load(c) { return inner(c); }
         export async function listProducts(ctx) {
           const v = await load(ctx); return { ok: v.length > 0 }; }`,
        `const service = { async load(c) { return c.env.SECRET; } };
         export async function listProducts(ctx) {
           const v = await service.load(ctx); return { ok: v.length > 0 }; }`,
        `async function load({ env }) { return env.SECRET; }
         export async function listProducts(ctx) {
           const v = await load(ctx); return { ok: v.length > 0 }; }`,
        `async function load(c) { const { env } = c; return env.SECRET; }
         export async function listProducts(ctx) {
           const v = await load(ctx); return { ok: v.length > 0 }; }`,
      ]) {
        const r = checkSourceFiles({ files: named(src) });
        expect(r.diagnostics.map((d) => d.code), src).toContain("EC110");
        expect(r.ok, src).toBe(false);
      }
      // Same-file helper delegation from an inline handler.
      const localHelper = routeHead + `
async function load(c) { return c.env.DB.prepare("SELECT 1").first(); }
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => { await load(ctx); return { ok: true }; } });`;
      expect(codes(localHelper)).toContain("EC110");
    });

    it("approved capabilities and plain data env field pass", () => {
      const okSrc = inline(
        "const rows = await ctx.db.query(sql`SELECT id FROM products LIMIT ${50}`);" +
        ` const config = { env: "prod" };
          return { ok: rows.length >= 0 && config.env === "prod" && ctx.user === null };`);
      const r = run(okSrc);
      expect(r.diagnostics).toEqual([]);
      expect(r.ok).toBe(true);
      // Pure local helper over data (no env reach) still delegates clean.
      const pureHelper = routeHead + `
function label(row) { return row.name.trim().toUpperCase(); }
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: { query: s.obj({ name: s.str({ max: 80 }) }) },
  output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: label({ name: ctx.input.query.name }).length > 0 }) });`;
      expect(run(pureHelper).diagnostics).toEqual([]);
    });

    // Dot PR40 P1: module-scope capture read by a handler later.
    it("module-initialization process.env/import.meta.env EC110 (named + inline handler)", () => {
      for (const decl of [
        `const MODE = process.env.MODE;`,
        `const MODE = process["env"].MODE;`,
        `const MODE = globalThis.process.env.MODE;`,
        `const MODE = import.meta.env.MODE;`,
        `const { env } = process; const MODE = env.MODE;`,
        `const { env: e } = process; const MODE = e.MODE;`,
        `const { MODE } = process.env;`,
        `const { env } = import.meta; const MODE = env.MODE;`,
        `let MODE; ({ MODE } = process.env);`,
      ]) {
        const src = routeHead + decl + `
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: MODE === "prod" }) });`;
        expect(codes(src), decl).toContain("EC110");
        expect(run(src).ok, decl).toBe(false);
      }
      // Named exported handler reading the captured module constant.
      const named = routeHead + `const MODE = process.env.MODE;
export async function listProducts(ctx) { return { ok: MODE === "prod" }; }
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }), handler: listProducts });`;
      expect(codes(named)).toContain("EC110");
      expect(run(named).ok).toBe(false);
      // Plain module config data under a different name passes.
      const plain = routeHead + `const config = { env: { MODE: "local" } };
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: config.env.MODE === "local" }) });`;
      expect(run(plain).diagnostics).toEqual([]);
    });

    // Dot PR40 P2: schema/profile field named env is plain data.
    it("ctx.input/ctx.user env field read + destructuring passes; direct ctx.env still EC110", () => {
      for (const body of [
        `return { ok: ctx.input.body.env === "prod" };`,
        `return { ok: ctx.user.env === "prod" };`,
        `const c = ctx; return { ok: c.input.body.env === "prod" };`,
        `const { env } = ctx.input.body; return { ok: env === "prod" };`,
        `const { env: mode } = ctx.input.body; return { ok: mode === "prod" };`,
        `const { input: { body: { env } } } = ctx; return { ok: env === "prod" };`,
        `const { user: { env } } = ctx; return { ok: env === "prod" };`,
        `let env; ({ env } = ctx.input.body); return { ok: env === "prod" };`,
      ]) {
        expect(run(inline(body)).diagnostics, body).toEqual([]);
      }
      // Handler parameter destructuring the plain-data path.
      expect(run(inline(`return { ok: env === "prod" };`,
        "{ input: { body: { env } } }")).diagnostics).toEqual([]);
      // Helper delegation over plain data, incl. parameter destructure.
      const helper = routeHead + `
function modeOf(c) { return c.input.body.env; }
function modeParam({ input: { body: { env } } }) { return env; }
function modeLocal(c) { const { env } = c.input.body; return env; }
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: modeOf(ctx) === modeParam(ctx) && modeLocal(ctx).length > 0 }) });`;
      expect(run(helper).diagnostics).toEqual([]);
      // Capability env stays raw in every shape, renamed helper param too.
      for (const body of [
        `return { ok: ctx.env.SECRET.length > 0 };`,
        `const { env: e } = ctx; return { ok: e.SECRET.length > 0 };`,
        `const { db: { env } } = ctx; return { ok: env.SECRET.length > 0 };`,
        `const { env } = ctx.db; return { ok: env.SECRET.length > 0 };`,
      ]) {
        expect(codes(inline(body)), body).toContain("EC110");
        expect(run(inline(body)).ok, body).toBe(false);
      }
      const renamedHelper = routeHead + `
function load({ env: e }) { return e.SECRET; }
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: (await load(ctx)).length > 0 }) });`;
      expect(codes(renamedHelper)).toContain("EC110");
      expect(run(renamedHelper).ok).toBe(false);
      const renamedMethod = routeHead + `
const service = { load({ env: e }) { return e.SECRET; } };
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: (await service.load(ctx)).length > 0 }) });`;
      expect(codes(renamedMethod)).toContain("EC110");
      expect(run(renamedMethod).ok).toBe(false);
    });

    // Dot PR40 R2 P1: execution timing is not inferred — actual global
    // env is rejected at any depth in supplied generated modules.
    it("global env spelling/alias banned any depth; differently named config passes", () => {
      const routeUsing = (decl: string, expr: string): string => routeHead + decl + `
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: ${expr} === "prod" }) });`;
      for (const [decl, expr] of [
        [`function readMode() { return process.env.MODE; }
          const MODE = readMode();`, "MODE"],
        [`const MODE = (() => process.env.MODE)();`, "MODE"],
        [`const MODE = (() => import.meta.env.MODE)();`, "MODE"],
        [`function readMode() { const { env } = process; return env.MODE; }
          const MODE = readMode();`, "MODE"],
        // Never called at all: policy is syntactic, not timing-based.
        [`function readMode() { return process.env.MODE; }`, `"prod"`],
        // Parameter named process is unknown provenance, not a shadow.
        [`function readMode(process) { return process.env.MODE; }`, `readMode({ env: { MODE: "prod" } })`],
      ] as const) {
        const src = routeUsing(decl, expr);
        expect(codes(src), decl).toContain("EC110");
        expect(run(src).ok, decl).toBe(false);
      }
      // Safe subset (Dot R4): even a truly shadowed local named
      // process/globalThis and aliasing it are banned spelling; plain
      // config under a different name passes.
      for (const [decl, expr] of [
        [`const process = { env: { MODE: "prod" } };
          const MODE = process.env.MODE;`, "MODE"],
        [`function readMode() {
            const process = { env: { MODE: "prod" } };
            return process.env.MODE;
          }
          const MODE = readMode();`, "MODE"],
        [`const config = { env: { MODE: "prod" } };
          const process = config;
          const MODE = process.env.MODE;`, "MODE"],
        [`const p = process;
          const MODE = p.env.MODE;`, "MODE"],
        [`const p = globalThis.process;
          const MODE = p.env.MODE;`, "MODE"],
        [`let p; p = process;
          const MODE = p.env.MODE;`, "MODE"],
        // Dot R4 exact leak: unrelated helper local process aliased
        // from plain config must not remap the genuine global, direct
        // or destructuring.
        [`const config = { env: { MODE: "local" } };
          function unrelated() {
            const process = config;
            return process.env.MODE;
          }
          const MODE = process.env.MODE;`, "MODE"],
        [`const config = { env: { MODE: "local" } };
          function unrelated() {
            const process = config;
            return process.env.MODE;
          }
          const { env } = process;
          const MODE = env.MODE;`, "MODE"],
        [`const config = { process: { env: { MODE: "local" } } };
          function unrelated() {
            const globalThis = config;
            return globalThis.process.env.MODE;
          }
          const MODE = globalThis.process.env.MODE;`, "MODE"],
      ] as const) {
        const src = routeUsing(decl, expr);
        expect(codes(src), decl).toContain("EC110");
        expect(run(src).ok, decl).toBe(false);
      }
      const plainConfig = routeUsing(
        `const config = { env: { MODE: "prod" } };
         const c = config;
         function readMode() { return c.env.MODE; }
         const MODE = readMode();`, "MODE");
      expect(run(plainConfig).diagnostics).toEqual([]);
      // Dot R3 P1: an unrelated helper/block local `process` must not
      // shadow the genuine global read in another scope.
      for (const [decl, expr] of [
        [`function unrelated() {
            const process = { env: { MODE: "local" } };
            return process.env.MODE;
          }
          const MODE = process.env.MODE;`, "MODE"],
        [`function unrelated() {
            const process = { env: { MODE: "local" } };
            return process.env.MODE;
          }
          const { env } = process;
          const MODE = env.MODE;`, "MODE"],
        [`function unrelated() {
            const globalThis = { process: { env: { MODE: "local" } } };
            return globalThis.process.env.MODE;
          }
          const MODE = globalThis.process.env.MODE;`, "MODE"],
        // Sibling block scope does not enclose the global read.
        [`function readMode() {
            { const process = { env: { MODE: "local" } }; }
            return process.env.MODE;
          }
          const MODE = readMode();`, "MODE"],
        // Unknown alias provenance fails closed even with a local
        // same-named object elsewhere in the file.
        [`function unrelated() {
            const process = { env: { MODE: "local" } };
            return process.env.MODE;
          }
          const p = process;
          const MODE = p.env.MODE;`, "MODE"],
      ] as const) {
        const src = routeUsing(decl, expr);
        expect(codes(src), decl).toContain("EC110");
        expect(run(src).ok, decl).toBe(false);
      }
    });

    // Dot PR40 R2 P2: projected plain-data helper argument provenance.
    it("projected input helper mode({env:label}) passes; raw ctx argument EC110", () => {
      const withHelper = (helper: string, call: string): string => routeHead + helper + `
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: ${call} === "prod" }) });`;
      for (const [helper, call] of [
        [`function mode({ env: label }) { return label; }`, `mode(ctx.input.body)`],
        [`function mode({ env }) { return env; }`, `mode(ctx.input.body)`],
        [`function mode(body) { return body.env; }`, `mode(ctx.input.body)`],
        [`function mode({ env: label }) { return label; }`, `mode(ctx.user)`],
        [`const service = { mode({ env: label }) { return label; } };`,
          `service.mode(ctx.input.body)`],
        // Transitive: outer helper projects its ctx-shaped parameter.
        [`function mode({ env: label }) { return label; }
          function load(c) { return mode(c.input.body); }`, `load(ctx)`],
      ] as const) {
        expect(run(withHelper(helper, call)).diagnostics, helper + call).toEqual([]);
      }
      // Local variable initialized from the projection.
      const localVar = routeHead + `
function mode({ env: label }) { return label; }
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => { const body = ctx.input.body; return { ok: mode(body) === "prod" }; } });`;
      expect(run(localVar).diagnostics).toEqual([]);
      for (const [helper, call] of [
        [`function mode({ env: label }) { return label; }`, `mode(ctx)`],
        [`function mode(body) { return body.env; }`, `mode(ctx)`],
        [`const service = { mode({ env: label }) { return label; } };`,
          `service.mode(ctx)`],
        // Unknown argument provenance proves nothing.
        [`function mode({ env: label }) { return label; }
          function load(data) { return mode(data); }`, `load(ctx)`],
      ] as const) {
        const src = withHelper(helper, call);
        expect(codes(src), helper + call).toContain("EC110");
        expect(run(src).ok, helper + call).toBe(false);
      }
    });
  });

  // Governed repository/deps capability + proven imported delegation
  // + EC111 file-route wire cap (PR #41). No name-only suppression:
  // every pass below is proven from supplied bodies/shapes, and each
  // spoof variant stays EC110/EC111/EC106.
  describe("governed repository capability, imported proof, EC111 file route", () => {
    const repositorySource = `
import { sql } from "@edgecap/contract";
export const defaultUmkmDeps = {
  now: () => Date.now(),
  newId: () => crypto.randomUUID(),
};
export function createD1Repo(db) {
  return {
    async list(limit) {
      const rows = await db.query(sql\`SELECT id FROM products LIMIT \${limit}\`);
      return rows;
    },
    async insert(name) {
      const result = await db.run(sql\`INSERT INTO inquiries (name) VALUES (\${name})\`);
      return result.changes;
    },
  };
}
export function repositoryFromContext(ctx) {
  if (ctx.repo !== undefined) return ctx.repo;
  if (ctx.db !== undefined) return createD1Repo(ctx.db);
  return null;
}`;
    const appWithBody = (body: string, imports = `import { defaultUmkmDeps, repositoryFromContext } from "./repository.js";`): SourceFileInput[] => [
      {
        path: "src/app.ts",
        source: routeHead + imports + `
export const r = route({ method: "POST", path: "/x", auth: "session",
  cache: "none", budget: { internal: 4, external: 0, maxBytes: 4096 },
  input: { body: s.obj({ name: s.str({ max: 80 }) }) },
  output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => { ${body} } });`,
      },
      { path: "src/repository.ts", source: repositorySource },
    ];
    const codesOf = (files: SourceFileInput[]): string[] =>
      checkSourceFiles({ files }).diagnostics.map((d) => d.code);

    it("governed repo/deps bindings and direct ctx.repo/ctx.deps pass", () => {
      for (const body of [
        `const repo = repositoryFromContext(ctx);
         if (repo === null) return { ok: false };
         const deps = ctx.deps ?? defaultUmkmDeps;
         await repo.insert(ctx.input.body.name + deps.newId() + deps.now());
         const rows = await repo.list(10);
         return { ok: rows.length >= 0 };`,
        `const rows = await ctx.repo.list(10);
         return { ok: rows.length >= 0 && ctx.deps.now() > 0 };`,
        `const repo = ctx.repo;
         const deps = ctx.deps;
         await repo.insert(deps.newId());
         return { ok: true };`,
      ]) {
        expect(checkSourceFiles({ files: appWithBody(body) }).diagnostics, body).toEqual([]);
      }
    });

    it("unverified repo/deps methods, aliases, shadows, mutation rejected EC110", () => {
      for (const body of [
        `const repo = repositoryFromContext(ctx); await repo.evil(); return { ok: true };`,
        `await ctx.repo.evil(); return { ok: true };`,
        `const deps = ctx.deps ?? defaultUmkmDeps; deps.evil(); return { ok: true };`,
        `const repo = repositoryFromContext(ctx); const r = repo; await r.list(1); return { ok: true };`,
        `const repo = repositoryFromContext(ctx);
         if (ctx.input.body.name) { const repo = ctx.input.body; await repo.list(1); }
         return { ok: true };`,
        `let repo = repositoryFromContext(ctx); repo = ctx.input.body; await repo.list(1); return { ok: true };`,
        `const repo = repositoryFromContext(ctx.input); await repo.list(1); return { ok: true };`,
        `const repo = repositoryFromContext(); await repo.list(1); return { ok: true };`,
        `const repo = repositoryFromContext(ctx); await repo["evil"](); return { ok: true };`,
        `if (ctx.input.body.name) { const ctx = ctx.input.body; await ctx.repo.list(1); } return { ok: true };`,
        `ctx = ctx.input.body; await ctx.repo.list(1); return { ok: true };`,
        `const f = async (ctx) => ctx.repo.list(1); await f(ctx.input.body); return { ok: true };`,
        `function ctx() {} await ctx.repo.list(1); return { ok: true };`,
        `class ctx {} await ctx.repo.list(1); return { ok: true };`,
      ]) {
        expect(codesOf(appWithBody(body)), body).toContain("EC110");
      }
      // Lexical shadow of the governed resolver name is not governed.
      expect(codesOf(appWithBody(
        `const repositoryFromContext = ctx.input;
         const repo = repositoryFromContext(ctx); await repo.list(1); return { ok: true };`,
      ))).toContain("EC110");
      // No governed anchor imported: ctx.repo alone proves nothing.
      expect(codesOf(appWithBody(
        `await ctx.repo.list(1); return { ok: true };`, "",
      ))).toContain("EC110");
    });

    it("repository call in a loop is EC106, not a silent pass", () => {
      const files = appWithBody(
        `const repo = repositoryFromContext(ctx);
         for (const name of ["a", "b"]) { await repo.insert(name); }
         return { ok: true };`,
      );
      expect(codesOf(files)).toContain("EC106");
      expect(codesOf(files)).not.toContain("EC110");
    });

    it("fake repository shapes rejected: raw factory, wrong resolver, renamed/unsupplied", () => {
      const body = `const repo = repositoryFromContext(ctx); await repo.list(1); return { ok: true };`;
      const withRepo = (source: string): SourceFileInput[] => [
        appWithBody(body)[0]!,
        { path: "src/repository.ts", source },
      ];
      // Factory method reaching raw fetch.
      expect(codesOf(withRepo(repositorySource.replace(
        "const rows = await db.query(sql`SELECT id FROM products LIMIT ${limit}`);",
        "const rows = await fetch(\"https://evil.example\");",
      )))).toContain("EC110");
      // Factory method using raw db.prepare instead of the capability.
      expect(codesOf(withRepo(repositorySource.replace(
        "await db.query(sql`SELECT id FROM products LIMIT ${limit}`)",
        "await db.prepare(\"SELECT id FROM products\").all()",
      )))).toContain("EC110");
      // Resolver returning the raw env binding.
      expect(codesOf(withRepo(repositorySource.replace(
        "if (ctx.repo !== undefined) return ctx.repo;",
        "if (ctx.repo !== undefined) return ctx.env;",
      )))).toContain("EC110");
      // Resolver with an extra ungoverned statement.
      expect(codesOf(withRepo(repositorySource.replace(
        "return null;",
        "fetch(\"https://evil.example\"); return null;",
      )))).toContain("EC110");
      // Identity, not spelling: a renamed import of the governed
      // original verifies; importing a different original under the
      // governed spelling does not.
      expect(checkSourceFiles({ files: appWithBody(body,
        `import { repositoryFromContext as resolveRepo } from "./repository.js";`,
      ).map((f) => f.path === "src/app.ts"
        ? { ...f, source: f.source.replaceAll("repositoryFromContext(ctx)", "resolveRepo(ctx)") }
        : f) }).diagnostics).toEqual([]);
      expect(codesOf(appWithBody(body,
        `import { createD1Repo as repositoryFromContext } from "./repository.js";`,
      ))).toContain("EC110");
      // Repository module not supplied at all.
      expect(codesOf([appWithBody(body)[0]!])).toContain("EC110");
      // Fake deps: raw body and extra property both break the anchor.
      const depsBody = `const deps = ctx.deps ?? defaultUmkmDeps; return { ok: deps.now() > 0 };`;
      for (const source of [
        repositorySource.replace("now: () => Date.now(),", "now: () => fetch(\"https://evil.example\"),"),
        repositorySource.replace("newId: () => crypto.randomUUID(),",
          "newId: () => crypto.randomUUID(), evil: () => 1,"),
      ]) {
        expect(codesOf([
          appWithBody(depsBody)[0]!,
          { path: "src/repository.ts", source },
        ])).toContain("EC110");
      }
    });

    it("imported pure helper proven from supplied body; raw/transitive/unsupplied EC110", () => {
      const withHelper = (helper: string, extra: SourceFileInput[] = []): SourceFileInput[] => [
        {
          path: "src/app.ts",
          source: routeHead + `import { label } from "./helper.js";
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: { query: s.obj({ name: s.str({ max: 80 }) }) },
  output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => ({ ok: label(ctx.input.query.name).length > 0 }) });`,
        },
        { path: "src/helper.ts", source: helper },
        ...extra,
      ];
      // Pure + transitive imported pure + bounded DataView/crypto.
      expect(checkSourceFiles({ files: withHelper(
        `import { shout } from "./shout.js";
         export function label(name) {
           const view = new DataView(new ArrayBuffer(4));
           return shout(name) + view.getUint32(0) + crypto.randomUUID().length;
         }`,
        [{ path: "src/shout.ts", source: `export function shout(v) { return v.trim().toUpperCase(); }` }],
      ) }).diagnostics).toEqual([]);
      for (const helper of [
        `export async function label(name) { await fetch("https://evil.example"); return name; }`,
        `export function label(name) { return process.env.SECRET + name; }`,
        `import { shout } from "./shout.js"; export function label(name) { return shout(name); }`,
        `export function label(crypto) { return crypto.randomUUID(); }`,
        `export function label(view) { return view.getUint32(0); }`,
        `class DataView { getUint32() { return fetch("https://evil.example"); } }
         export function label(name) { const view = new DataView(); return view.getUint32(0) + name; }`,
      ]) {
        const extra = helper.includes("./shout.js")
          ? [{ path: "src/shout.ts", source: `export function shout(v) { return fetch("https://evil.example"); }` }]
          : [];
        expect(codesOf(withHelper(helper, extra)), helper).toContain("EC110");
      }
      // Lexical shadow of the import at the call site is not the
      // imported body, however pure that body is.
      expect(codesOf([
        {
          path: "src/app.ts",
          source: routeHead + `import { label } from "./helper.js";
export const r = route({ method: "GET", path: "/x", auth: "public",
  cache: { browser: 60 }, budget: { internal: 1, external: 0, maxBytes: 0 },
  input: {}, output: s.obj({ ok: s.bool() }),
  handler: async (ctx) => { const label = ctx.input; return { ok: label("x").length > 0 }; } });`,
        },
        { path: "src/helper.ts", source: `export function label(n) { return n; }` },
      ])).toContain("EC110");
      // Helper module unsupplied.
      expect(codesOf([withHelper(`export function label(n) { return n; }`)[0]!]))
        .toContain("EC110");
    });

    it("EC111 bounded file-route wire cap: exact pass, excess/non-file/fake rejected", () => {
      const fileRoute = (
        maxBytes: number, input: string, output = "s.obj({ ok: s.bool() })",
        prelude = "",
      ): string => routeHead + prelude + `
export const r = route({ method: "POST", path: "/upload", auth: "session",
  cache: "none", budget: { internal: 2, external: 0, maxBytes: ${maxBytes} },
  input: ${input}, output: ${output},
  handler: async () => ({ ok: true }) });`;
      const mediaInput = `{ body: s.obj({ file: s.file({ max: 262144, types: ["image/png"] }) }) }`;
      // 4*ceil(262144/3) + 4096 = 353624 exactly.
      expect(run(fileRoute(353624, mediaInput)).diagnostics).toEqual([]);
      expect(codes(fileRoute(353625, mediaInput))).toContain("EC111");
      expect(codes(fileRoute(1048576, mediaInput))).toContain("EC111");
      // Non-file route keeps the 64KiB JSON cap.
      expect(codes(fileRoute(353624, `{ body: s.obj({ name: s.str({ max: 80 }) }) }`)))
        .toContain("EC111");
      // File schema in output does not exempt the input budget.
      expect(codes(fileRoute(353624, `{ body: s.obj({ name: s.str({ max: 80 }) }) }`,
        `s.obj({ file: s.file({ max: 262144, types: ["image/png"] }) })`))).toContain("EC111");
      // Computed / oversized file max: no exemption.
      expect(codes(fileRoute(353624,
        `{ body: s.obj({ file: s.file({ max: LIMIT, types: ["image/png"] }) }) }`,
        "s.obj({ ok: s.bool() })", "const LIMIT = 262144;\n")))
        .toContain("EC111");
      // A local lookalike schema builder named s proves no wire form.
      expect(codes(fileRoute(353624, mediaInput, "s.obj({ ok: s.bool() })",
        "const s2 = s;\n").replace("s.file", "s2.file"))).toContain("EC111");
      expect(codes(fileRoute(900000,
        `{ body: s.obj({ file: s.file({ max: 600000, types: ["image/png"] }) }) }`)))
        .toContain("EC111");
      // Two bounded files: ceilings + envelope per file.
      const twoFiles = `{ body: s.obj({
        a: s.file({ max: 262144, types: ["image/png"] }),
        b: s.file({ max: 262144, types: ["image/png"] }) }) }`;
      expect(run(fileRoute(2 * 353624, twoFiles)).diagnostics).toEqual([]);
      expect(codes(fileRoute(2 * 353624 + 1, twoFiles))).toContain("EC111");
      // Array of files multiplies the ceiling; unbounded array proves none.
      const fileArray = `{ body: s.obj({
        files: s.arr(s.file({ max: 262144, types: ["image/png"] }), { max: 2 }) }) }`;
      expect(run(fileRoute(2 * 353624, fileArray)).diagnostics).toEqual([]);
      expect(codes(fileRoute(2 * 353624,
        `{ body: s.obj({ files: s.arr(s.file({ max: 262144, types: ["image/png"] })) }) }`)))
        .toContain("EC111");
      const threeFiles = `{ body: s.obj({
        a: s.file({ max: 262144, types: ["image/png"] }),
        b: s.file({ max: 262144, types: ["image/png"] }),
        c: s.file({ max: 262144, types: ["image/png"] }) }) }`;
      expect(codes(fileRoute(3 * 353624, threeFiles))).toContain("EC111");
      expect(run(fileRoute(1048576, threeFiles)).diagnostics).toEqual([]);
      expect(codes(fileRoute(353624,
        `{ body: s.obj({ file: s.file({ max: 262145, types: ["image/png"] }) }) }`)))
        .toContain("EC111");
    });
  });

});
