import { createHash } from "node:crypto";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { EmitError, emitWorker, type Manifest, type ManifestRoute, type ManifestSchema } from "../src/index.js";

const obj = (shape: Record<string, ManifestSchema>) => ({ kind: "obj" as const, shape });
const str = { kind: "str" as const, max: 128 };
const optStr = { kind: "opt" as const, inner: str };

function route(partial: Partial<ManifestRoute> & Pick<ManifestRoute, "method" | "path" | "handler">): ManifestRoute {
  return {
    params: partial.path.split("/").filter((s) => s.startsWith(":")).map((s) => s.slice(1)),
    auth: "public",
    cache: "none",
    budget: { internal: 10, external: 0, maxBytes: 1024 },
    input: {},
    output: obj({ ok: str }),
    ...partial,
  };
}

const MANIFEST: Manifest = {
  version: 1,
  routes: [
    route({
      method: "GET", path: "/items", cache: { browser: 60, swr: 30, edgeApi: true },
      input: { query: obj({ q: optStr, page: optStr }) },
      handler: { file: "src/handlers.ts", name: "listItems" },
    }),
    route({
      method: "GET", path: "/items/:id", cache: { browser: 30, edgeApi: true },
      input: { params: obj({ id: str }) },
      handler: { file: "src/handlers.ts", name: "getItem" },
    }),
    route({
      method: "PUT", path: "/items/:id", auth: { role: "owner" },
      input: { params: obj({ id: str }), body: obj({ name: str, ownerId: str }) },
      handler: { file: "src/handlers.ts", name: "updateItem" },
    }),
    route({
      method: "POST", path: "/inquiry", input: { body: obj({ name: str }) },
      handler: { file: "src/handlers.ts", name: "inquiry" },
    }),
    route({ method: "GET", path: "/me", auth: "session", handler: { file: "src/handlers.ts", name: "me" } }),
    route({ method: "GET", path: "/ping", handler: { file: "src/handlers.ts", name: "ping" } }),
    route({ method: "GET", path: "/items/new", handler: { file: "src/handlers.ts", name: "ping" } }),
    route({ method: "GET", path: "/dual", handler: { file: "src/handlers.ts", name: "ping" } }),
    route({ method: "HEAD", path: "/dual", auth: "session", handler: { file: "src/handlers.ts", name: "ping" } }),
    route({ method: "GET", path: "/dualcache", cache: { browser: 60, edgeApi: true }, handler: { file: "src/handlers.ts", name: "ping" } }),
    route({ method: "HEAD", path: "/dualcache", cache: { browser: 60, edgeApi: true }, handler: { file: "src/handlers.ts", name: "headGone" } }),
    route({ method: "GET", path: "/boom", handler: { file: "src/handlers.ts", name: "boom" } }),
    route({ method: "GET", path: "/wait", handler: { file: "src/handlers.ts", name: "waiter" } }),
    route({
      method: "GET", path: "/budget", auth: "session",
      budget: { internal: 1, external: 0, maxBytes: 1024 },
      handler: { file: "src/handlers.ts", name: "budget" },
    }),
    route({
      method: "POST", path: "/bad-sql", auth: "session",
      handler: { file: "src/handlers.ts", name: "badSql" },
    }),
  ],
};

const HANDLERS = `
export function listItems(ctx) {
  globalThis.__listCalls = (globalThis.__listCalls ?? 0) + 1;
  return { items: [], q: ctx.input.query.q ?? null };
}
export function getItem(ctx) { return { id: ctx.input.params.id }; }
export function updateItem(ctx) {
  ctx.assertOwner(ctx.input.body.ownerId);
  return ctx.db.run({
    kind: "sql",
    query: "UPDATE items SET name = ? WHERE id = ? AND owner_id = ?",
    params: [ctx.input.body.name, ctx.input.params.id, ctx.ownerId],
  }).then((r) => ({ changes: r.changes }));
}
export function inquiry(ctx) { return { ok: true, name: ctx.input.body.name }; }
export function me(ctx) { return { id: ctx.user.id, role: ctx.user.role }; }
export function ping() { return { ok: true }; }
export function headGone() {
  return { kind: "problem", status: 404, body: { type: "about:blank", title: "Not Found", status: 404, code: "gone_head" } };
}
export function boom() { throw new Error("secret-db-password-hunter2"); }
export function waiter(ctx) {
  let accepted = 0;
  for (let i = 0; i < 10; i++) if (ctx.waitUntil(Promise.resolve(i))) accepted++;
  return { accepted };
}
export async function budget(ctx) {
  const q = { kind: "sql", query: "SELECT ? AS n", params: [1] };
  await ctx.db.query(q);
  await ctx.db.query(q);
  return { ok: true };
}
export async function badSql(ctx) {
  await ctx.db.query({ kind: "sql", query: "SELECT ? + ?", params: [1] });
  return { ok: true };
}
`;

const VALIDATORS_OK = `
export function validateInput(_key, _input, _meta) {
  return globalThis.__validateOk === false ? { ok: false } : { ok: true };
}
`;

type Worker = { fetch(req: Request, env: unknown, ctx?: unknown): Promise<Response> };

async function materialize(validators: string = VALIDATORS_OK): Promise<Worker> {
  const { code } = emitWorker(MANIFEST);
  const dir = await mkdtemp(join(tmpdir(), "edgecap-emit-"));
  await mkdir(join(dir, ".edge"), { recursive: true });
  await mkdir(join(dir, "src"), { recursive: true });
  await writeFile(join(dir, "package.json"), JSON.stringify({ type: "module" }));
  await writeFile(join(dir, "src/handlers.js"), HANDLERS);
  const transpile = (source: string) => ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  await writeFile(join(dir, ".edge/validators.js"), transpile(validators));
  const js = transpile(code);
  await writeFile(join(dir, ".edge/worker.js"), js);
  const mod = (await import(pathToFileURL(join(dir, ".edge/worker.js")).href)) as { default: Worker };
  return mod.default;
}

const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const OWNER_TOKEN = "owner-token-1234567890";
const VIEWER_TOKEN = "viewer-token-123456789";

function fakeEnv() {
  const statements: Array<{ query: string; params: unknown[] }> = [];
  const assetHeaders: Array<Record<string, string | null>> = [];
  const users = new Map([
    [sha(OWNER_TOKEN), { id: "owner-1", role: "owner" }],
    [sha(VIEWER_TOKEN), { id: "viewer-1", role: "viewer" }],
  ]);
  const env = {
    DB: {
      prepare(query: string) {
        return {
          bind(...params: unknown[]) {
            statements.push({ query, params });
            return {
              all: async () => ({ results: [{ n: 1 }], meta: {} }),
              first: async () => ({ n: 1 }),
              run: async () => ({ meta: { changes: 1 } }),
            };
          },
        };
      },
    },
    EDGECAP_AUTH: { resolve: async (hash: string) => users.get(hash) ?? null },
    ASSETS: {
      fetch: async (req: Request) => {
        assetHeaders.push({ cookie: req.headers.get("cookie"), authorization: req.headers.get("authorization") });
        if (new URL(req.url).pathname === "/style.css") {
          return new Response("body{}", { headers: { "content-type": "text/css" } });
        }
        return new Response("nope", { status: 404 });
      },
    },
  };
  return { env, statements, assetHeaders };
}

const req = (path: string, init: RequestInit = {}) => new Request(`https://shop.example${path}`, init);
const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
const jsonInit = (body: string, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json", ...headers },
  body,
});

describe("emitWorker determinism and fail-closed validation", () => {
  it("shuffled routes produce byte-identical code and sha", () => {
    const shuffled: Manifest = { version: 1, routes: [...MANIFEST.routes].reverse() };
    const a = emitWorker(MANIFEST);
    const b = emitWorker(shuffled);
    expect(b.code).toBe(a.code);
    expect(b.sha256).toBe(a.sha256);
    expect(a.routeCount).toBe(MANIFEST.routes.length);
    expect(a.code).toContain("// GET /items\n");
    const imports = a.code.split("\n").filter((line) => line.startsWith("import "));
    expect(imports.every((line) => !line.includes("@edgecap"))).toBe(true);
    expect(imports.some((line) => line.includes('"./validators.js"'))).toBe(true);
  });

  it("rejects inline handlers, forged auth+cache, escaping handler paths, duplicates", () => {
    const inline: Manifest = { version: 1, routes: [route({ method: "GET", path: "/x", handler: { file: "src/a.ts", name: null } })] };
    expect(() => emitWorker(inline)).toThrow(EmitError);
    const forged: Manifest = {
      version: 1,
      routes: [route({
        method: "GET", path: "/x", auth: "session", cache: { browser: 60 },
        handler: { file: "src/a.ts", name: "x" },
      })],
    };
    expect(() => emitWorker(forged)).toThrow(/EC101/);
    const escaping: Manifest = {
      version: 1,
      routes: [route({ method: "GET", path: "/x", handler: { file: "../secret.ts", name: "x" } })],
    };
    expect(() => emitWorker(escaping)).toThrow(EmitError);
    const injected: Manifest = {
      version: 1,
      routes: [route({ method: "GET", path: "/x", handler: { file: "src/a.ts\nexport const pwned = 1;//", name: "x" } })],
    };
    expect(() => emitWorker(injected)).toThrow(EmitError);
    const literal: Manifest = {
      version: 1,
      routes: [route({ method: "GET", path: "/__AUTH__", handler: { file: "src/__DB__.ts", name: "x" } })],
    };
    const literalCode = emitWorker(literal).code;
    expect(literalCode).toContain('"/__AUTH__"');
    expect(literalCode).toContain('"../src/__DB__.js"');
    expect(literalCode).toContain("EDGECAP_AUTH?: __edgecap_worker_AuthBinding");
    const dup: Manifest = {
      version: 1,
      routes: [
        route({ method: "GET", path: "/x/:id", handler: { file: "src/a.ts", name: "x" } }),
        route({ method: "GET", path: "/x/:name", handler: { file: "src/a.ts", name: "y" } }),
      ],
    };
    expect(() => emitWorker(dup)).toThrow(EmitError);
  });
});

describe("generated worker dispatch", () => {
  it("404/405/OPTIONS/HEAD with problem+json, no-store, security headers", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    const missing = await worker.fetch(req("/nope"), env);
    expect(missing.status).toBe(404);
    expect(missing.headers.get("content-type")).toBe("application/problem+json");
    expect(missing.headers.get("cache-control")).toBe("no-store");
    expect(missing.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await missing.json()).toMatchObject({ status: 404, code: "not_found" });

    const wrong = await worker.fetch(req("/items", { method: "DELETE" }), env);
    expect(wrong.status).toBe(405);
    expect(wrong.headers.get("allow")).toContain("GET");
    expect(wrong.headers.get("allow")).toContain("OPTIONS");

    const options = await worker.fetch(req("/items", { method: "OPTIONS" }), env);
    expect(options.status).toBe(204);
    expect(options.headers.get("allow")).toContain("GET");

    const head = await worker.fetch(req("/ping", { method: "HEAD" }), env);
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    // Explicit HEAD route keeps its own auth policy over public GET.
    expect((await worker.fetch(req("/dual"), env)).status).toBe(200);
    expect((await worker.fetch(req("/dual", { method: "HEAD" }), env)).status).toBe(401);
    const dualHead = await worker.fetch(
      req("/dual", { method: "HEAD", headers: bearer(OWNER_TOKEN) }), env);
    expect(dualHead.status).toBe(200);
    expect(dualHead.headers.get("cache-control")).toBe("no-store");
  });

  it("rejects encoded slash/backslash/NUL and double slash in path", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    for (const path of ["/items%2f..%2fme", "/items%5cme", "/items%00", "//items", "/items/%zz"]) {
      const res = await worker.fetch(req(path), env);
      expect(res.status, path).toBe(400);
    }
    const ok = await worker.fetch(req("/items/a%20b"), env);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ id: "a b" });
  });

  it("static assets fallthrough strips credentials; asset 404 is problem json", async () => {
    const worker = await materialize();
    const { env, assetHeaders } = fakeEnv();
    const css = await worker.fetch(req("/style.css", { headers: { cookie: "edgecap_session=x", ...bearer(OWNER_TOKEN) } }), env);
    expect(css.status).toBe(200);
    expect(css.headers.get("x-frame-options")).toBe("DENY");
    expect(assetHeaders[0]).toEqual({ cookie: null, authorization: null });
    const missing = await worker.fetch(req("/missing.css"), env);
    expect(missing.status).toBe(404);
    expect(missing.headers.get("content-type")).toBe("application/problem+json");
  });

  it("handler throw is generic 500 without secret leak; waitUntil bounded at 8", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    const boom = await worker.fetch(req("/boom"), env);
    expect(boom.status).toBe(500);
    expect(await boom.text()).not.toContain("hunter2");
    const waited: Promise<unknown>[] = [];
    const wait = await worker.fetch(req("/wait"), env, { waitUntil: (p: Promise<unknown>) => waited.push(p) });
    expect(await wait.json()).toEqual({ accepted: 8 });
    expect(waited.length).toBe(8);
  });
});

describe("generated worker auth, CSRF, body", () => {
  it("auth before body: unauthenticated oversized stream is never read", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    let pulls = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        controller.enqueue(new TextEncoder().encode("x".repeat(4096)));
      },
    });
    const request = new Request("https://shop.example/items/1", {
      method: "PUT",
      headers: { "content-type": "application/json" },
      body: stream,
      // @ts-expect-error Node fetch requires duplex for stream bodies
      duplex: "half",
    });
    // The stream's initial pull (high-water mark) happens at
    // construction; auth must not pull any further chunks.
    await new Promise((resolve) => setTimeout(resolve, 10));
    const baseline = pulls;
    const res = await worker.fetch(request, env);
    expect(res.status).toBe(401);
    expect(pulls).toBe(baseline);
  });

  it("role gate, owner scope, bound params, CSRF origin rules", async () => {
    const worker = await materialize();
    const { env, statements } = fakeEnv();
    const body = JSON.stringify({ name: "Kopi", ownerId: "owner-1" });
    const put = (headers: Record<string, string>, payload = body) =>
      worker.fetch(req("/items/7", { method: "PUT", headers: { "content-type": "application/json", ...headers }, body: payload }), env);

    expect((await put(bearer(VIEWER_TOKEN))).status).toBe(403);
    const cookie = { cookie: `edgecap_session=${OWNER_TOKEN}` };
    expect((await put({ ...cookie, origin: "https://evil.example" })).status).toBe(403);
    expect((await put(cookie)).status).toBe(403);
    const ok = await put({ ...cookie, origin: "https://shop.example" });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("cache-control")).toBe("no-store");
    expect(await ok.json()).toEqual({ changes: 1 });
    expect(statements.at(-1)).toEqual({
      query: "UPDATE items SET name = ? WHERE id = ? AND owner_id = ?",
      params: ["Kopi", "7", "owner-1"],
    });
    const notOwner = await put(bearer(OWNER_TOKEN), JSON.stringify({ name: "X", ownerId: "someone-else" }));
    expect(notOwner.status).toBe(403);
  });

  it("missing auth binding fails closed 503; session route resolves user", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    const me = await worker.fetch(req("/me", { headers: bearer(OWNER_TOKEN) }), env);
    expect(await me.json()).toEqual({ id: "owner-1", role: "owner" });
    const noBinding = await worker.fetch(req("/me", { headers: bearer(OWNER_TOKEN) }), {});
    expect(noBinding.status).toBe(503);
    expect((await worker.fetch(req("/me"), env)).status).toBe(401);
  });

  it("body cap, duplicate keys, content type, unknown/duplicate query", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    expect((await worker.fetch(req("/inquiry", jsonInit(JSON.stringify({ name: "x".repeat(2000) }))), env)).status).toBe(413);
    expect((await worker.fetch(req("/inquiry", jsonInit('{"name":"a","name":"b"}')), env)).status).toBe(400);
    expect((await worker.fetch(req("/inquiry", jsonInit('{"name":"a","\\u006eame":"b"}')), env)).status).toBe(400);
    expect((await worker.fetch(req("/inquiry", { method: "POST", headers: { "content-type": "text/plain" }, body: "hi" }), env)).status).toBe(415);
    expect((await worker.fetch(req("/inquiry", jsonInit('{"name":"a"}')) , env)).status).toBe(200);
    expect((await worker.fetch(req("/items?bogus=1"), env)).status).toBe(400);
    expect((await worker.fetch(req("/items?q=a&q=b"), env)).status).toBe(400);
  });

  it("db budget and placeholder mismatch fail closed", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    const budget = await worker.fetch(req("/budget", { headers: bearer(OWNER_TOKEN) }), env);
    expect(budget.status).toBe(503);
    expect(await budget.json()).toMatchObject({ code: "budget_exceeded" });
    const bad = await worker.fetch(req("/bad-sql", { method: "POST", headers: bearer(OWNER_TOKEN) }), env);
    expect(bad.status).toBe(500);
  });
});

describe("generated worker cache and validators", () => {
  it("public cache headers, cookie bypass, canonical edge cache key", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    const store = new Map<string, Response>();
    (globalThis as Record<string, unknown>)["caches"] = {
      default: {
        match: async (key: Request) => store.get(key.url)?.clone(),
        put: async (key: Request, res: Response) => { store.set(key.url, res); },
      },
    };
    (globalThis as Record<string, unknown>)["__listCalls"] = 0;
    try {
      const first = await worker.fetch(req("/items?page=2&q=kopi"), env);
      expect(first.headers.get("cache-control")).toBe("public, max-age=60, s-maxage=60, stale-while-revalidate=30");
      const second = await worker.fetch(req("/items?q=kopi&page=2"), env);
      expect(second.status).toBe(200);
      expect((globalThis as Record<string, unknown>)["__listCalls"]).toBe(1);
      const withCookie = await worker.fetch(req("/items?q=kopi&page=2", { headers: { cookie: "edgecap_session=x" } }), env);
      expect(withCookie.headers.get("cache-control")).toBe("private, no-store");
      expect((globalThis as Record<string, unknown>)["__listCalls"]).toBe(2);
      // Param routes cache per actual path, never per template.
      expect(await (await worker.fetch(req("/items/1"), env)).json()).toEqual({ id: "1" });
      expect(await (await worker.fetch(req("/items/2"), env)).json()).toEqual({ id: "2" });
      // Explicit HEAD never answered from warmed GET cache entry.
      expect((await worker.fetch(req("/dualcache"), env)).status).toBe(200);
      const explicitHead = await worker.fetch(req("/dualcache", { method: "HEAD" }), env);
      expect(explicitHead.status).toBe(404);
      expect(explicitHead.headers.get("cache-control")).toBe("no-store");
      // Static segment beats param segment.
      expect(await (await worker.fetch(req("/items/new"), env)).json()).toEqual({ ok: true });
    } finally {
      delete (globalThis as Record<string, unknown>)["caches"];
    }
  });

  it("validator rejection is 422; compiled validators accept valid and reject invalid input", async () => {
    const worker = await materialize();
    const { env } = fakeEnv();
    (globalThis as Record<string, unknown>)["__validateOk"] = false;
    try {
      expect((await worker.fetch(req("/ping"), env)).status).toBe(422);
    } finally {
      delete (globalThis as Record<string, unknown>)["__validateOk"];
    }
    const realWorker = await materialize(emitWorker(MANIFEST).validators);
    expect((await realWorker.fetch(req("/ping"), env)).status).toBe(200);
    expect((await realWorker.fetch(req("/items?q=kopi"), env)).status).toBe(200);
    const invalid = await realWorker.fetch(
      req("/inquiry", jsonInit(JSON.stringify({ name: 42, extra: true }))), env);
    expect(invalid.status).toBe(422);
    const problemBody = await invalid.json() as { diagnostics: Array<{ code: string; path: string }> };
    expect(problemBody.diagnostics.map((d) => d.code)).toContain("EC_VAL_TYPE");
    expect(problemBody.diagnostics.map((d) => d.code)).toContain("EC_VAL_UNKNOWN_KEY");
  });
});

describe("generated worker + validators single-file concatenation", () => {
  it("concatenated/transpiled bundle runs: no ROUTES (or other) redeclaration", async () => {
    const emitted = emitWorker(MANIFEST);
    // Regression: worker and validators both declared top-level
    // `const ROUTES`, so the e2e/CLI single-file assembly died in
    // Miniflare with "Identifier 'ROUTES' has already been declared".
    // Internal generated identifiers are __edgecap_-prefixed now.
    expect(emitted.code).toContain("const __edgecap_worker_ROUTES");
    expect(emitted.validators).toContain("const __edgecap_validators_ROUTES");
    expect(emitted.code).not.toMatch(/^const ROUTES/m);
    expect(emitted.validators).not.toMatch(/^const ROUTES/m);

    const transpile = (source: string) => ts.transpileModule(source, {
      compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
    }).outputText;
    const inlineModule = (source: string) => transpile(source)
      .replace(/^import[\s\S]*?;\s*$/gm, "")
      .replace(/^export\s+(?=(?:async\s+)?function|const|let|class)/gm, "")
      .replace(/^export\s*\{[^}]*\};?\s*$/gm, "");
    const handlerImports = [
      ...emitted.code.matchAll(/import \{ (\w+) as (h\d+) \} from "\.\.\/src\/handlers\.js";/g),
    ].map((m) => ({ name: m[1]!, alias: m[2]! }));
    expect(handlerImports.length).toBeGreaterThan(0);
    // User handlers may declare their own ROUTES/TITLES/fail: the
    // namespace-wrapped handler module must not collide either.
    const handlerModule = [
      `const { ${handlerImports.map((h) => `${h.name}: ${h.alias}`).join(", ")} } = (() => {`,
      'const ROUTES = "user-routes"; const TITLES = {}; function fail() { return ROUTES; }',
      inlineModule(HANDLERS),
      `return { ${handlerImports.map((h) => h.name).join(", ")} };`,
      "})();",
    ].join("\n");
    const script = [
      handlerModule,
      inlineModule(emitted.validators),
      transpile(emitted.code).replace(/^import[\s\S]*?;\s*$/gm, ""),
    ].join("\n");
    expect(script).not.toMatch(/^import\s/m);

    const dir = await mkdtemp(join(tmpdir(), "edgecap-concat-"));
    await writeFile(join(dir, "package.json"), JSON.stringify({ type: "module" }));
    await writeFile(join(dir, "bundle.js"), script);
    const mod = (await import(pathToFileURL(join(dir, "bundle.js")).href)) as { default: Worker };
    const { env } = fakeEnv();
    expect((await mod.default.fetch(req("/ping"), env)).status).toBe(200);
    expect((await mod.default.fetch(req("/items?q=kopi"), env)).status).toBe(200);
    const invalid = await mod.default.fetch(
      req("/inquiry", jsonInit(JSON.stringify({ name: 42 }))), env);
    expect(invalid.status).toBe(422);
    expect(invalid.headers.get("content-type")).toContain("application/problem+json");
  });
});
