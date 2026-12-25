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

  it("P1 named/shorthand/imported handler rejected; raw capability in its body cannot pass", () => {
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

  it("P1 handler delegation: raw-capability local helper and imported helper rejected, pure local helper ok", () => {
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
    expect(checkSourceFiles({ files: imported }).diagnostics.map((d) => d.code)).toContain("EC110");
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
});
