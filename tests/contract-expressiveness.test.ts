/**
 * Contract expressiveness: declared success status (201/202/204),
 * errorShape "error" vs RFC 9457 problem, csrf policy knob, and the
 * expanded fail() status set (413/415 + audited standard 4xx/5xx).
 * Defaults must stay the historical behavior: 200, problem+json,
 * strict CSRF, and a default manifest carries none of the new fields.
 * Local only: generated Worker/client run in-process, no Cloudflare.
 */
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { checkSourceFiles, RULES } from "../packages/checker/src/index.js";
import { checkApp } from "../packages/cli/src/index.js";
import {
  emitClient,
  emitValidators,
  emitWorker,
  EmitError,
  extractManifest,
  ValidatorsError,
  type Manifest,
  type ManifestRoute,
  type ManifestSchema,
} from "../packages/compiler/src/index.js";
import { defineApp, fail, route, s } from "../packages/contract/src/index.js";
import { createUmkmApp, umkmApp } from "../packages/template-umkm/src/index.js";
import type { UmkmRepository } from "../packages/template-umkm/src/index.js";

// Only the CLI's static checkApp is used here; don't load its dev runtime.
vi.mock("../packages/dev/src/index.js", () => ({}));

const obj = (shape: Record<string, ManifestSchema>) => ({ kind: "obj" as const, shape });
const str = { kind: "str" as const, max: 128 };

function mroute(
  partial: Partial<ManifestRoute> & Pick<ManifestRoute, "method" | "path" | "handler">,
): ManifestRoute {
  return {
    params: partial.path.split("/").filter((x) => x.startsWith(":")).map((x) => x.slice(1)),
    auth: "public",
    cache: "none",
    budget: { internal: 10, external: 0, maxBytes: 4096 },
    input: {},
    output: obj({ ok: { kind: "bool" } }),
    ...partial,
  };
}

const DATE_HANDLER = `export function returnDate() { return new Date(0); }`;
const HANDLERS = `
${DATE_HANDLER}
export function createItem(ctx) {
  if (ctx.input.body.name === "too-big") {
    return { kind: "problem", status: 413, body: { code: "media_too_large", detail: "over the cap" } };
  }
  if (ctx.input.body.name === "bad-type") {
    return { kind: "problem", status: 415, body: { code: "media_unsupported" } };
  }
  if (ctx.input.body.name === "boom") throw new Error("secret-db-password-hunter2");
  if (ctx.input.body.name === "method") {
    return { kind: "problem", status: 405, body: { code: "method_not_allowed" } };
  }
  if (ctx.input.body.name === "hyphen-code") {
    return { kind: "problem", status: 415, body: { code: "unsupported-media-type" } };
  }
  if (ctx.input.body.name === "numeric-code") {
    return { kind: "problem", status: 415, body: { code: 123 } };
  }
  return { id: "1", name: ctx.input.body.name };
}
export function deleteItem(ctx) {
  if (ctx.input.params.id === "body") return { ok: true };
  if (ctx.input.params.id === "empty") {
    const empty = {};
    return { ...empty };
  }
  if (ctx.input.params.id === "missing") {
    return { kind: "problem", status: 404, body: { code: "item_not_found" } };
  }
  return undefined;
}
export function counted204() {
  globalThis.__edgecap204Calls = (globalThis.__edgecap204Calls ?? 0) + 1;
  return undefined;
}
export function queueJob() { return { queued: true }; }
export function plain() { return { ok: true }; }
export function refuseMethod() { return { kind: "problem", status: 405, body: { code: "method_not_allowed" } }; }
export function mutate() { return { ok: true }; }
export function errRoute(ctx) {
  if (ctx.input.body?.name === "boom") throw new Error("secret-db-password-hunter2");
  if (ctx.input.body?.name === "invalid") {
    return { kind: "problem", status: 422, body: { code: "invalid_item", detail: "name rejected" } };
  }
  return { ok: true };
}
`;

const MANIFEST: Manifest = {
  version: 1,
  routes: [
    mroute({
      method: "POST", path: "/items", status: 201,
      input: { body: obj({ name: str }) },
      output: obj({ id: str, name: str }),
      handler: { file: "src/handlers.ts", name: "createItem" },
    }),
    mroute({ method: "GET", path: "/items", handler: { file: "src/handlers.ts", name: "plain" } }),
    mroute({
      method: "DELETE", path: "/items/:id", auth: "session", status: 204,
      input: { params: obj({ id: str }) },
      output: obj({}),
      handler: { file: "src/handlers.ts", name: "deleteItem" },
    }),
    mroute({
      method: "POST", path: "/jobs", status: 202,
      handler: { file: "src/handlers.ts", name: "queueJob" },
    }),
    mroute({ method: "GET", path: "/plain", handler: { file: "src/handlers.ts", name: "plain" } }),
    mroute({
      method: "POST", path: "/strict", auth: "session",
      handler: { file: "src/handlers.ts", name: "mutate" },
    }),
    mroute({
      method: "POST", path: "/relaxed", auth: "session", csrf: "same-origin-or-absent",
      handler: { file: "src/handlers.ts", name: "mutate" },
    }),
    mroute({
      method: "POST", path: "/err", errorShape: "error",
      input: { body: obj({ name: str }) },
      handler: { file: "src/handlers.ts", name: "errRoute" },
    }),
    mroute({
      method: "POST", path: "/err-csrf", auth: "session", errorShape: "error",
      handler: { file: "src/handlers.ts", name: "mutate" },
    }),
    mroute({
      method: "GET", path: "/err-auth", auth: "session", errorShape: "error",
      handler: { file: "src/handlers.ts", name: "plain" },
    }),
  ],
};

type Worker = { fetch(req: Request, env: unknown, ctx?: unknown): Promise<Response> };

const transpile = (source: string) =>
  ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;

async function materialize(manifest: Manifest): Promise<Worker> {
  const emitted = emitWorker(manifest);
  const dir = await mkdtemp(join(tmpdir(), "edgecap-expressiveness-"));
  await mkdir(join(dir, ".edge"), { recursive: true });
  await mkdir(join(dir, "src"), { recursive: true });
  await writeFile(join(dir, "package.json"), JSON.stringify({ type: "module" }));
  await writeFile(join(dir, "src/handlers.js"), HANDLERS);
  await writeFile(join(dir, ".edge/validators.js"), transpile(emitted.validators));
  await writeFile(join(dir, ".edge/worker.js"), transpile(emitted.code));
  const mod = (await import(pathToFileURL(join(dir, ".edge/worker.js")).href)) as {
    default: Worker;
  };
  return mod.default;
}

const COOKIE_VALUE = "test-session-value-0001";
const sha = (text: string) => createHash("sha256").update(text).digest("hex");
const env = {
  EDGECAP_AUTH: {
    resolve: async (hash: string) =>
      hash === sha(COOKIE_VALUE) ? { id: "owner-1", role: "owner" } : null,
  },
};
const req = (path: string, init: RequestInit = {}) =>
  new Request(`https://shop.example${path}`, init);
const jsonPost = (body: unknown, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/json", ...headers },
  body: JSON.stringify(body),
});
const cookie = { cookie: `edgecap_session=${COOKIE_VALUE}` };

describe("contract runtime: status / errorShape / csrf / fail", () => {
  const budget = { internal: 1, external: 0, maxBytes: 1024 } as const;
  const base = {
    method: "POST", path: "/x", auth: "public", cache: "none", budget,
    input: {}, output: s.obj({ ok: s.bool() }), handler: () => ({ ok: true }),
  } as const;

  it("defaults are absent fields, declared fields are carried frozen", () => {
    const plain = route({ ...base });
    expect(plain).not.toHaveProperty("status");
    expect(plain).not.toHaveProperty("errorShape");
    expect(plain).not.toHaveProperty("csrf");
    const created = route({ ...base, status: 201, errorShape: "error", csrf: "same-origin-or-absent" });
    expect(created.status).toBe(201);
    expect(created.errorShape).toBe("error");
    expect(created.csrf).toBe("same-origin-or-absent");
    const app = defineApp({ routes: [created], errorShape: "error", csrf: "same-origin-or-absent" });
    expect(app.errorShape).toBe("error");
    expect(app.csrf).toBe("same-origin-or-absent");
    expect(defineApp({ routes: [plain] })).not.toHaveProperty("errorShape");
  });

  it("rejects invalid status, 204 with body schema, bad shape/policy (casts included)", () => {
    // @ts-expect-error 301 redirect is not an expressible success status.
    expect(() => route({ ...base, status: 301 })).toThrow(RangeError);
    expect(() =>
      route({
        ...base, method: "DELETE", status: 204,
        output: s.obj({ ok: s.bool() }), handler: () => undefined,
      }),
    ).toThrow(TypeError);
    expect(
      route({ ...base, method: "DELETE", status: 204, output: s.obj({}), handler: () => undefined }).status,
    ).toBe(204);
    // @ts-expect-error unknown error shape.
    expect(() => route({ ...base, errorShape: "envelope" })).toThrow(TypeError);
    // @ts-expect-error unknown csrf policy.
    expect(() => route({ ...base, csrf: "off" })).toThrow(TypeError);
    // @ts-expect-error unknown app error shape.
    expect(() => defineApp({ routes: [route({ ...base })], errorShape: "envelope" })).toThrow(TypeError);
    // @ts-expect-error unknown app csrf policy.
    expect(() => defineApp({ routes: [route({ ...base })], csrf: "off" })).toThrow(TypeError);
  });

  it("fail() carries 413/415 and the audited standard set, nothing else", () => {
    expect(fail(413, "media_too_large").body.title).toBe("Content Too Large");
    expect(fail(415, "media_unsupported").body.title).toBe("Unsupported Media Type");
    for (const status of [405, 406, 408, 410, 412, 428, 431, 502, 504] as const) {
      expect(fail(status, "some_code").status).toBe(status);
      expect(fail(status, "some_code").body.title.length).toBeGreaterThan(0);
    }
    // Code format is one contract across construction/checker/Worker:
    // [A-Za-z0-9_-]{1,64} (hyphen/uppercase codes are wire-valid).
    expect(fail(415, "unsupported-media-type").body.code).toBe("unsupported-media-type");
    expect(fail(415, "Unsupported_Media").body.code).toBe("Unsupported_Media");
    for (const bad of ["", "has space", "slash/code", "dot.code", "x".repeat(65)]) {
      expect(() => fail(415, bad), bad).toThrow(RangeError);
    }
    // @ts-expect-error teapot stays inexpressible.
    expect(() => fail(418, "teapot")).toThrow(RangeError);
    // @ts-expect-error redirect is not a failure status.
    expect(() => fail(302, "elsewhere")).toThrow(RangeError);
  });

  it("fail() rejects status and code values that only pass by coercion", () => {
    // Model a JavaScript or otherwise untyped caller.
    const untyped = fail as (status: unknown, code: unknown) => unknown;
    expect(() => untyped(415, 123)).toThrow(TypeError);
    expect(() => untyped(415, new String("valid_code"))).toThrow(TypeError);
    expect(() => untyped("415", "valid_code")).toThrow(TypeError);
    expect(() => untyped(new Number(415), "valid_code")).toThrow(TypeError);
  });
});

describe("extractor: expressiveness fields + back-compat manifest bytes", () => {
  const header = `import { defineApp, route, s } from "@edgecap/contract";\n`;
  const handler = `export function handler() { return { ok: true }; }\n`;
  const routeSrc = (extra: string, output = "s.obj({ ok: s.bool() })") =>
    `route({ method: "POST", path: "/items", auth: "public", cache: "none",
       budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
       output: ${output}, ${extra} handler })`;
  const extract = (body: string) =>
    extractManifest({ entry: "src/app.ts", files: { "src/app.ts": header + handler + body } });

  it("default app manifest carries none of the new fields", () => {
    const result = extract(`export default defineApp({ routes: [${routeSrc("")}] });`);
    expect(result.ok).toBe(true);
    expect(result.manifest).not.toHaveProperty("errorShape");
    expect(result.manifest!.routes[0]).not.toHaveProperty("status");
    expect(result.manifest!.routes[0]).not.toHaveProperty("errorShape");
    expect(result.manifest!.routes[0]).not.toHaveProperty("csrf");
    expect(result.manifestJson).not.toContain("errorShape");
    expect(result.manifestJson).not.toContain("csrf");
    expect(result.manifestJson).not.toContain('"status"');
  });

  it("app defaults resolve into routes; route overrides win", () => {
    const result = extract(`
      export default defineApp({
        errorShape: "error", csrf: "same-origin-or-absent",
        routes: [
          ${routeSrc("status: 201,")},
          route({ method: "DELETE", path: "/items/:id", auth: "session", cache: "none",
            budget: { internal: 1, external: 0, maxBytes: 1024 },
            input: { params: s.obj({ id: s.str({ max: 64 }) }) },
            output: s.obj({}), status: 204, errorShape: "problem", csrf: "strict",
            handler }),
        ],
      });`);
    expect(result.diagnostics).toEqual([]);
    expect(result.manifest!.errorShape).toBe("error");
    const created = result.manifest!.routes.find((r) => r.method === "POST")!;
    const deleted = result.manifest!.routes.find((r) => r.method === "DELETE")!;
    expect(deleted).toMatchObject({ status: 204, errorShape: "problem", csrf: "strict" });
    expect(created!.status).toBe(201);
    // Inherited app shape/policy: shape omitted (app-level carries it),
    // relaxed csrf materialized on the route.
    expect(created).not.toHaveProperty("errorShape");
    expect(created!.csrf).toBe("same-origin-or-absent");
  });

  it("rejects invalid status / 204 body / shape / policy / unknown fields", () => {
    const cases: [string, string][] = [
      [`export default defineApp({ routes: [${routeSrc("status: 301,")}] });`, "EC007"],
      [`export default defineApp({ routes: [${routeSrc("status: 204,")}] });`, "EC007"],
      [`export default defineApp({ routes: [${routeSrc('errorShape: "envelope",')}] });`, "EC007"],
      [`export default defineApp({ routes: [${routeSrc('csrf: "off",')}] });`, "EC007"],
      [`export default defineApp({ routes: [${routeSrc("stats: 201,")}] });`, "EC007"],
      [`export default defineApp({ errorShape: "envelope", routes: [${routeSrc("")}] });`, "EC007"],
      [`export default defineApp({ csrf: "off", routes: [${routeSrc("")}] });`, "EC007"],
      [`export default defineApp({ routes: [${routeSrc("")}], tenant: "x" });`, "EC003"],
    ];
    for (const [body, code] of cases) {
      const result = extract(body);
      expect(result.ok).toBe(false);
      expect(result.diagnostics.map((d) => d.code)).toContain(code);
    }
  });

  it("shuffled routes with new fields: byte-identical manifest and emission", () => {
    const a = extract(`
      export default defineApp({ errorShape: "error", routes: [
        ${routeSrc("status: 201,")},
        route({ method: "GET", path: "/plain", auth: "public", cache: "none",
          budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
          output: s.obj({ ok: s.bool() }), handler }),
      ] });`);
    const b = extract(`
      export default defineApp({ routes: [
        route({ handler, output: s.obj({ ok: s.bool() }), input: {},
          budget: { maxBytes: 1024, external: 0, internal: 1 }, cache: "none",
          auth: "public", path: "/plain", method: "GET" }),
        ${routeSrc("status: 201,")},
      ], errorShape: "error" });`);
    expect(a.ok && b.ok).toBe(true);
    expect(b.manifestJson).toBe(a.manifestJson);
    expect(b.sha256).toBe(a.sha256);
    const shuffled: Manifest = { ...MANIFEST, routes: [...MANIFEST.routes].reverse() };
    const first = emitWorker(MANIFEST);
    const second = emitWorker(shuffled);
    expect(second.code).toBe(first.code);
    expect(second.client).toBe(first.client);
    expect(second.validators).toBe(first.validators);
    expect(second.sha256).toBe(first.sha256);
  });

  it("forged manifest fields fail closed in emitter and client", () => {
    const forged = (patch: Partial<ManifestRoute>): Manifest => ({
      version: 1,
      routes: [mroute({ method: "GET", path: "/x", handler: { file: "src/h.ts", name: "h" }, ...patch })],
    });
    expect(() => emitWorker(forged({ status: 301 as never }))).toThrow(/status/);
    expect(() => emitWorker(forged({ status: 204 }))).toThrow(/204/);
    expect(() => emitWorker(forged({ errorShape: "envelope" as never }))).toThrow(/errorShape/);
    expect(() => emitWorker(forged({ csrf: "off" as never }))).toThrow(/csrf/);
    expect(() => emitClient(forged({ status: 418 as never }))).toThrow(/status/);
    expect(() =>
      emitWorker({ version: 1, errorShape: "envelope" as never, routes: MANIFEST.routes }),
    ).toThrow(/errorShape/);
    // Explicit null is forged, not "use the default": only an absent
    // field defaults, in emitter and client alike.
    expect(() => emitWorker(forged({ status: null as never }))).toThrow(/status/);
    expect(() => emitWorker(forged({ errorShape: null as never }))).toThrow(/errorShape/);
    expect(() => emitWorker(forged({ csrf: null as never }))).toThrow(/csrf/);
    expect(() => emitClient(forged({ status: null as never }))).toThrow(/status/);
    expect(() => emitClient(forged({ errorShape: null as never }))).toThrow(/errorShape/);
    expect(() => emitClient(forged({ csrf: null as never }))).toThrow(/csrf/);
    expect(() =>
      emitWorker({ version: 1, errorShape: null as never, routes: MANIFEST.routes }),
    ).toThrow(/errorShape/);
    // Missing required input/output (e.g. a JSON manifest with the
    // field omitted) is a structured issue in every emitter, never a
    // raw TypeError from dereferencing the absent field.
    for (const field of ["output", "input"] as const) {
      const manifest = JSON.parse(JSON.stringify(
        forged({ method: "POST", status: 201 }))) as Manifest;
      delete (manifest.routes[0] as Partial<ManifestRoute>)[field];
      for (const [emit, ErrorType] of [[emitWorker, EmitError],
        [emitValidators, ValidatorsError], [emitClient, ValidatorsError]] as const) {
        expect(() => emit(manifest)).toThrow(ErrorType);
        expect(() => emit(manifest)).toThrow(new RegExp(`${field} is required`));
      }
    }
  });
});

it.each([null, undefined, [], "", 0, new Date(0), { ok: { kind: "bool" } }].map((shape) => [shape]))(
  "all emitters diagnose malformed or nonempty 204 output shape %j",
  (shape) => {
    const manifest: Manifest = { version: 1, routes: [mroute({
      method: "DELETE", path: "/x", status: 204,
      handler: { file: "src/h.ts", name: "h" },
      output: { kind: "obj", shape } as ManifestSchema,
    })] };
    for (const [emit, ErrorType] of [[emitWorker, EmitError],
      [emitValidators, ValidatorsError], [emitClient, ValidatorsError]] as const) {
      const attempt = () => emit(manifest);
      expect(attempt).toThrow(ErrorType);
      expect(attempt).toThrow(expect.objectContaining({
        issues: expect.arrayContaining(["DELETE /x: status 204 requires output s.obj({}) (no body)"]),
      }));
    }
  },
);

describe("generated Worker: status, error shape, CSRF matrix, fail 413/415", () => {
  it("201/202/204/default-200 success; 204 has no body and enforces empty result", async () => {
    const worker = await materialize(MANIFEST);
    const created = await worker.fetch(req("/items", jsonPost({ name: "kopi" })), env);
    expect(created.status).toBe(201);
    await expect(created.json()).resolves.toEqual({ id: "1", name: "kopi" });

    const queued = await worker.fetch(req("/jobs", { method: "POST" }), env);
    expect(queued.status).toBe(202);
    await expect(queued.json()).resolves.toEqual({ queued: true });

    const plain = await worker.fetch(req("/plain"), env);
    expect(plain.status).toBe(200);

    const bearer = { authorization: `Bearer ${COOKIE_VALUE}` };
    const deleted = await worker.fetch(
      req("/items/9", { method: "DELETE", headers: bearer }), env);
    expect(deleted.status).toBe(204);
    expect(await deleted.text()).toBe("");
    expect(deleted.headers.get("content-type")).toBeNull();
    const emptyObj = await worker.fetch(
      req("/items/empty", { method: "DELETE", headers: bearer }), env);
    expect(emptyObj.status).toBe(204);
    expect(await emptyObj.text()).toBe("");
    // Handler returning a body on a 204 route is a server bug: 500, no leak.
    const bodyOn204 = await worker.fetch(
      req("/items/body", { method: "DELETE", headers: bearer }), env);
    expect(bodyOn204.status).toBe(500);
    expect(await bodyOn204.text()).not.toContain("ok");
    const missing = await worker.fetch(
      req("/items/missing", { method: "DELETE", headers: bearer }), env);
    expect(missing.status).toBe(404);
  });

  it("rejects a Date result on a 204 route instead of silently dropping it", async () => {
    const checked = checkApp({ dir: ".", entry: "src/app.ts", files: {
      "src/app.ts": `
        import { defineApp, route, s } from "@edgecap/contract";
        import { returnDate } from "./handlers.js";
        export default defineApp({ routes: [route({
          method: "DELETE", path: "/date", auth: "public", cache: "none",
          budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
          output: s.obj({}), status: 204, handler: returnDate,
        })] });`,
      "src/handlers.ts": DATE_HANDLER,
    } });
    expect(checked.diagnostics).toEqual([]);
    expect(checked.ok).toBe(true);
    const worker = await materialize(checked.manifest!);
    const result = await worker.fetch(req("/date", { method: "DELETE" }), env);
    expect(result.status).toBe(500);
    await expect(result.json()).resolves.toMatchObject({ code: "internal_error" });
  });

  it("default envelope stays RFC 9457 problem+json incl. fail 413/415 and 500 no-leak", async () => {
    const worker = await materialize(MANIFEST);
    const tooBig = await worker.fetch(req("/items", jsonPost({ name: "too-big" })), env);
    expect(tooBig.status).toBe(413);
    expect(tooBig.headers.get("content-type")).toContain("application/problem+json");
    await expect(tooBig.json()).resolves.toMatchObject({
      type: "about:blank", title: "Content Too Large", status: 413,
      code: "media_too_large", detail: "over the cap",
    });
    const badType = await worker.fetch(req("/items", jsonPost({ name: "bad-type" })), env);
    expect(badType.status).toBe(415);
    await expect(badType.json()).resolves.toMatchObject({
      title: "Unsupported Media Type", code: "media_unsupported",
    });
    const invalid = await worker.fetch(req("/items", jsonPost({ name: 42 })), env);
    expect(invalid.status).toBe(422);
    const invalidBody = (await invalid.json()) as Record<string, unknown>;
    expect(invalidBody).toMatchObject({ code: "validation_failed", status: 422 });
    expect(Array.isArray(invalidBody["diagnostics"])).toBe(true);
    // Hyphenated fail code is wire-valid, never collapsed to 500.
    const hyphenCode = await worker.fetch(req("/items", jsonPost({ name: "hyphen-code" })), env);
    expect(hyphenCode.status).toBe(415);
    await expect(hyphenCode.json()).resolves.toMatchObject({ code: "unsupported-media-type" });
    const numericCode = await worker.fetch(req("/items", jsonPost({ name: "numeric-code" })), env);
    expect(numericCode.status).toBe(500);
    await expect(numericCode.json()).resolves.toMatchObject({ code: "internal_error" });
    const method = await worker.fetch(req("/items", jsonPost({ name: "method" })), env);
    expect(method.status).toBe(405);
    // Keep the sibling GET and its implicit HEAD, not the refused POST.
    expect(method.headers.get("allow")).toBe("GET, HEAD, OPTIONS");
    const boom = await worker.fetch(req("/items", jsonPost({ name: "boom" })), env);
    expect(boom.status).toBe(500);
    expect(await boom.text()).not.toContain("hunter2");
    const notFound = await worker.fetch(req("/nope"), env);
    expect(notFound.status).toBe(404);
    expect(notFound.headers.get("content-type")).toContain("application/problem+json");
  });

  it("handler 405 Allow covers overlapping static/param routes matching the path", async () => {
    // POST /items/new (static) overlaps GET+DELETE /items/:id (param):
    // a handler-decided 405 keeps the overlapping siblings but not POST.
    const manifest: Manifest = {
      version: 1,
      routes: [
        mroute({
          method: "POST", path: "/items/new",
          input: { body: obj({ name: str }) },
          output: obj({ id: str, name: str }),
          handler: { file: "src/handlers.ts", name: "createItem" },
        }),
        mroute({
          method: "GET", path: "/items/:id",
          input: { params: obj({ id: str }) },
          handler: { file: "src/handlers.ts", name: "plain" },
        }),
        mroute({
          method: "DELETE", path: "/items/:id", status: 204,
          input: { params: obj({ id: str }) },
          output: obj({}),
          handler: { file: "src/handlers.ts", name: "deleteItem" },
        }),
      ],
    };
    const worker = await materialize(manifest);
    const method = await worker.fetch(req("/items/new", jsonPost({ name: "method" })), env);
    expect(method.status).toBe(405);
    expect(method.headers.get("allow")).toBe("DELETE, GET, HEAD, OPTIONS");
    // A dispatcher rejection or OPTIONS still advertises declared POST.
    const wrongMethod = await worker.fetch(
      req("/items/new", { method: "PUT" }), env);
    expect(wrongMethod.status).toBe(405);
    expect(wrongMethod.headers.get("allow")).toBe("DELETE, GET, HEAD, OPTIONS, POST");
    const options = await worker.fetch(req("/items/new", { method: "OPTIONS" }), env);
    expect(options.status).toBe(204);
    expect(options.headers.get("allow")).toBe(wrongMethod.headers.get("allow"));
  });

  it("handler 405 omits both GET and its fallback HEAD, but keeps independent routes", async () => {
    const routeFor = (path: string, method: "GET" | "HEAD", name: string) =>
      mroute({ method, path, handler: { file: "src/handlers.ts", name } });
    const worker = await materialize({
      version: 1,
      routes: [
        routeFor("/fallback", "GET", "refuseMethod"),
        routeFor("/explicit-head", "GET", "refuseMethod"),
        routeFor("/explicit-head", "HEAD", "plain"),
        routeFor("/explicit-get", "GET", "plain"),
        routeFor("/explicit-get", "HEAD", "refuseMethod"),
      ],
    });
    for (const [path, method, allow] of [
      ["/fallback", "GET", "OPTIONS"],
      ["/fallback", "HEAD", "OPTIONS"],
      ["/explicit-head", "GET", "HEAD, OPTIONS"],
      ["/explicit-get", "HEAD", "GET, OPTIONS"],
    ] as const) {
      const refused = await worker.fetch(req(path, { method }), env);
      expect(refused.status).toBe(405);
      expect(refused.headers.get("allow")).toBe(allow);
    }
    expect((await worker.fetch(req("/explicit-head", { method: "HEAD" }), env)).status).toBe(200);
    expect((await worker.fetch(req("/explicit-get"), env)).status).toBe(200);
  });

  it("errorShape error: handler fail, validation, auth, CSRF, 500 all use {error}", async () => {
    const worker = await materialize(MANIFEST);
    const failRes = await worker.fetch(req("/err", jsonPost({ name: "invalid" })), env);
    expect(failRes.status).toBe(422);
    expect(failRes.headers.get("content-type")).toContain("application/json");
    expect(failRes.headers.get("content-type")).not.toContain("problem");
    const failBody = (await failRes.json()) as Record<string, unknown>;
    expect(failBody).toEqual({ error: "invalid_item", detail: "name rejected" });

    const invalid = await worker.fetch(req("/err", jsonPost({ name: 42 })), env);
    expect(invalid.status).toBe(422);
    const invalidBody = (await invalid.json()) as Record<string, unknown>;
    expect(invalidBody["error"]).toBe("validation_failed");
    expect(Array.isArray(invalidBody["diagnostics"])).toBe(true);
    expect(invalidBody).not.toHaveProperty("code");
    expect(invalidBody).not.toHaveProperty("title");

    const unauth = await worker.fetch(req("/err-auth"), env);
    expect(unauth.status).toBe(401);
    await expect(unauth.json()).resolves.toEqual({ error: "unauthorized" });

    const csrf = await worker.fetch(
      req("/err-csrf", { method: "POST", headers: cookie }), env);
    expect(csrf.status).toBe(403);
    await expect(csrf.json()).resolves.toEqual({ error: "csrf_rejected" });

    const boom = await worker.fetch(req("/err", jsonPost({ name: "boom" })), env);
    expect(boom.status).toBe(500);
    const boomText = await boom.text();
    expect(boomText).not.toContain("hunter2");
    expect(JSON.parse(boomText)).toEqual({ error: "internal_error" });
  });

  it("app-level errorShape governs 404/405; route problem override wins", async () => {
    const manifest: Manifest = {
      version: 1,
      errorShape: "error",
      routes: [
        mroute({
          method: "POST", path: "/inherit", input: { body: obj({ name: str }) },
          handler: { file: "src/handlers.ts", name: "errRoute" },
        }),
        mroute({
          method: "POST", path: "/override", errorShape: "problem",
          input: { body: obj({ name: str }) },
          handler: { file: "src/handlers.ts", name: "errRoute" },
        }),
      ],
    };
    const worker = await materialize(manifest);
    const inherit = await worker.fetch(req("/inherit", jsonPost({ name: "invalid" })), env);
    await expect(inherit.json()).resolves.toMatchObject({ error: "invalid_item" });
    const override = await worker.fetch(req("/override", jsonPost({ name: "invalid" })), env);
    expect(override.headers.get("content-type")).toContain("application/problem+json");
    await expect(override.json()).resolves.toMatchObject({ code: "invalid_item" });
    const notFound = await worker.fetch(req("/missing"), env);
    expect(notFound.status).toBe(404);
    await expect(notFound.json()).resolves.toEqual({ error: "not_found" });
    const wrongMethod = await worker.fetch(req("/inherit"), env);
    expect(wrongMethod.status).toBe(405);
    expect(wrongMethod.headers.get("allow")).toContain("POST");
    await expect(wrongMethod.json()).resolves.toEqual({ error: "method_not_allowed" });
  });

  it("CSRF strict vs same-origin-or-absent matrix (cookie mutations)", async () => {
    const worker = await materialize(MANIFEST);
    const cases: [string, Record<string, string>, number, number][] = [
      // label, extra headers, strict status, relaxed status
      ["origin same", { origin: "https://shop.example" }, 200, 200],
      ["origin cross", { origin: "https://evil.example" }, 403, 403],
      ["both absent", {}, 403, 200],
      ["site same-origin", { "sec-fetch-site": "same-origin" }, 200, 200],
      ["site same-site", { "sec-fetch-site": "same-site" }, 200, 403],
      ["site none", { "sec-fetch-site": "none" }, 200, 200],
      ["site cross-site", { "sec-fetch-site": "cross-site" }, 403, 403],
      ["site garbage", { "sec-fetch-site": "banana" }, 403, 403],
      ["origin same + site cross-site",
        { origin: "https://shop.example", "sec-fetch-site": "cross-site" }, 200, 403],
      ["origin cross + site same-origin",
        { origin: "https://evil.example", "sec-fetch-site": "same-origin" }, 403, 403],
    ];
    for (const [label, extra, strictStatus, relaxedStatus] of cases) {
      const headers = { ...cookie, ...extra };
      const strict = await worker.fetch(req("/strict", { method: "POST", headers }), env);
      expect(strict.status, `strict ${label}`).toBe(strictStatus);
      const relaxed = await worker.fetch(req("/relaxed", { method: "POST", headers }), env);
      expect(relaxed.status, `relaxed ${label}`).toBe(relaxedStatus);
    }
    // Bearer auth is not ambient: no CSRF check in either policy.
    const bearer = { authorization: `Bearer ${COOKIE_VALUE}` };
    expect((await worker.fetch(req("/strict", { method: "POST", headers: bearer }), env)).status)
      .toBe(200);
    expect((await worker.fetch(req("/relaxed", { method: "POST", headers: bearer }), env)).status)
      .toBe(200);
  });
});

describe("generated client: typed success + both error envelopes", () => {
  it("204 resolves undefined, 201 resolves body, errors parse problem and error shapes", async () => {
    const { code } = emitClient(MANIFEST);
    expect(code).toContain("deleteItemsById");
    expect(code).toMatch(/deleteItemsById\(input: \{ params: \{ id: string \} \}\): Promise<undefined>/);
    expect(code).toContain("// POST /items -> 201");
    const dir = await mkdtemp(join(tmpdir(), "edgecap-client-"));
    await writeFile(join(dir, "package.json"), JSON.stringify({ type: "module" }));
    await writeFile(join(dir, "client.js"), transpile(code));
    const mod = (await import(pathToFileURL(join(dir, "client.js")).href)) as {
      createClient(options: Record<string, unknown>): Record<
        string, (input: unknown) => Promise<unknown>>;
      EdgecapProblemError: new (...args: unknown[]) => Error & {
        status: number; code: string; detail?: string;
        diagnostics: unknown[];
      };
    };
    const responses = [
      new Response(JSON.stringify({ id: "1", name: "kopi" }), { status: 201 }),
      new Response(null, { status: 204 }),
      // Stray body on a 204 is never typed data (Response ctor
      // refuses a 204 body, so fake the wire object directly).
      {
        status: 204, ok: true,
        text: async () => JSON.stringify({ ok: true }),
      } as Response,
      new Response(JSON.stringify({
        type: "about:blank", title: "Content Too Large", status: 413,
        code: "media_too_large", detail: "over the cap",
      }), { status: 413, headers: { "content-type": "application/problem+json" } }),
      new Response(JSON.stringify({
        error: "validation_failed",
        diagnostics: [{
          code: "EC_VAL_TYPE", route: "POST /err", path: "body.name",
          reason: "expected string", suggestedFix: "send a string",
        }],
      }), { status: 422, headers: { "content-type": "application/json" } }),
    ];
    const client = mod.createClient({
      baseUrl: "https://shop.example",
      fetch: async () => responses.shift()!,
    });
    await expect(client["postItems"]!({ body: { name: "kopi" } }))
      .resolves.toEqual({ id: "1", name: "kopi" });
    await expect(client["deleteItemsById"]!({ params: { id: "9" } }))
      .resolves.toBeUndefined();
    await expect(client["deleteItemsById"]!({ params: { id: "9" } }))
      .resolves.toBeUndefined();
    const problemError = await client["postItems"]!({ body: { name: "x" } })
      .catch((e: unknown) => e) as InstanceType<typeof mod.EdgecapProblemError>;
    expect(problemError).toBeInstanceOf(mod.EdgecapProblemError);
    expect(problemError.status).toBe(413);
    expect(problemError.code).toBe("media_too_large");
    expect(problemError.detail).toBe("over the cap");
    const compactError = await client["postErr"]!({ body: { name: "x" } })
      .catch((e: unknown) => e) as InstanceType<typeof mod.EdgecapProblemError>;
    expect(compactError.status).toBe(422);
    expect(compactError.code).toBe("validation_failed");
    expect(compactError.diagnostics).toHaveLength(1);
  });

  it("success status mismatch rejects instead of resolving wrong-typed data", async () => {
    const { code } = emitClient(MANIFEST);
    // CallSpec carries the declared status per route.
    expect(code).toContain("expectedStatus: 204");
    expect(code).toContain("expectedStatus: 201");
    expect(code).toContain("expectedStatus: 200");
    const dir = await mkdtemp(join(tmpdir(), "edgecap-client-status-"));
    await writeFile(join(dir, "package.json"), JSON.stringify({ type: "module" }));
    await writeFile(join(dir, "client.js"), transpile(code));
    const mod = (await import(pathToFileURL(join(dir, "client.js")).href)) as {
      createClient(options: Record<string, unknown>): Record<
        string, (input: unknown) => Promise<unknown>>;
      EdgecapProblemError: new (...args: unknown[]) => Error & {
        status: number; code: string;
      };
    };
    const responses = [
      // Old server: declared 204, wire 200 { ok: true } — never typed undefined data.
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
      // Declared 200 { ok }, wire 204 — never silently undefined.
      new Response(null, { status: 204 }),
      // Declared 201, wire 200 with the body shape — still a mismatch.
      new Response(JSON.stringify({ id: "1", name: "kopi" }), { status: 200 }),
    ];
    const client = mod.createClient({
      baseUrl: "https://shop.example",
      fetch: async () => responses.shift()!,
    });
    const cases: [string, unknown, number][] = [
      ["deleteItemsById", { params: { id: "9" } }, 200],
      ["getPlain", {}, 204],
      ["postItems", { body: { name: "kopi" } }, 200],
    ];
    for (const [name, input, status] of cases) {
      const error = await client[name]!(input).catch((e: unknown) => e) as
        InstanceType<typeof mod.EdgecapProblemError>;
      expect(error, name).toBeInstanceOf(mod.EdgecapProblemError);
      expect(error.status, name).toBe(status);
      expect(error.code, name).toBe("unexpected_status");
    }
  });
});

describe("checker: EC115 invalid combos, EC206 relaxed CSRF warning", () => {
  const check = (source: string) =>
    checkSourceFiles({ files: [{ path: "src/app.ts", source }] });
  const routeSrc = (
    extra: string, output = "s.obj({ ok: s.bool() })",
    handler = "() => ({ ok: true })",
  ) => `
    import { defineApp, route, s } from "@edgecap/contract";
    export const app = defineApp({ routes: [
      route({ method: "POST", path: "/items", auth: "public", cache: "none",
        budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
        output: ${output}, ${extra} handler: ${handler} }),
    ] });`;

  it("valid 201/204/error-shape declarations are clean; relaxed csrf warns once", () => {
    expect(check(routeSrc("status: 201,")).diagnostics).toEqual([]);
    expect(check(routeSrc("status: 204,", "s.obj({})", "() => undefined")).diagnostics).toEqual([]);
    expect(check(routeSrc("status: 204,", "s.obj({})", "() => ({})")).diagnostics).toEqual([]);
    // Inline 204 handler returning a body object: Worker would 500 it.
    const bodyOn204 = check(routeSrc("status: 204,", "s.obj({})"));
    expect(bodyOn204.diagnostics.map((d) => d.code)).toContain("EC115");
    expect(check(routeSrc('errorShape: "error",')).diagnostics).toEqual([]);
    expect(check(routeSrc('csrf: "strict",')).diagnostics).toEqual([]);
    const relaxed = check(routeSrc('csrf: "same-origin-or-absent",'));
    expect(relaxed.ok).toBe(true);
    expect(relaxed.diagnostics).toHaveLength(1);
    expect(relaxed.diagnostics[0]).toMatchObject({ code: "EC206", severity: "warning" });
    expect(relaxed.diagnostics[0]!.fix).toContain("Suggested fix");
    expect(relaxed.diagnostics[0]!.fix).toContain("strict");
    expect(RULES.find((r) => r.code === "EC206")?.severity).toBe("warning");
    expect(RULES.find((r) => r.code === "EC115")?.severity).toBe("error");
  });

  it.each([
    ["parenthesized", "(s.obj(({})))", "", true],
    ["asserted", "(s.obj({} as const) as ReturnType<typeof s.obj<{}>>)", "", true],
    ["local aliases", "empty", "const shape = {} as const; const schema = s.obj(shape); const empty = schema;", true],
    ["imported alias", "empty", 'import { empty } from "./empty.js";', true],
    ["nonempty alias", "nonempty", "const nonempty = s.obj({ ok: s.bool() });", false],
    ["non-contract builder", "other.obj({})", "const other = { obj: () => s.obj({ ok: s.bool() }) };", false],
  ])("agrees with extraction for a 204 output using %s", (_label, output, declarations, valid) => {
    const source = routeSrc("status: 204,", output, "handler").replace(
      "export const app =", `${declarations}\nexport function handler() { return undefined; }\nexport default`);
    const files = {
      "src/app.ts": source,
      "src/empty.ts": 'import * as ec from "@edgecap/contract"; export const empty = ec.s.obj({});',
    };
    const extracted = extractManifest({ entry: "src/app.ts", files });
    const checked = checkSourceFiles({
      files: Object.entries(files).map(([path, source]) => ({ path, source })),
    });
    if (!valid) {
      expect(extracted.ok).toBe(false);
      expect(checked.diagnostics.map((d) => d.code)).toEqual(["EC115"]);
    } else {
      expect(extracted.ok).toBe(true);
      expect(extracted.manifest!.routes[0]).toMatchObject({ status: 204, output: obj({}) });
      expect(checked.diagnostics).toEqual([]);
    }
  });

  it.each([
    ["the same bindings", true],
    ["distinct const aliases", false],
  ] as const)("checks a 204 schema and app config through star paths to %s", (_label, valid) => {
    const diamond = (name: string) => ({
      [`src/${name}-barrel.ts`]: `export * from "./${name}-left.js"; export * from "./${name}-right.js";`,
      [`src/${name}-left.ts`]: `export { ${name} } from "./${name}.js";`,
      [`src/${name}-right.ts`]: valid
        ? `import { ${name} as value } from "./${name}.js"; export { value as ${name} };`
        : `import { ${name} as value } from "./${name}.js"; export const ${name} = value;`,
    });
    const entry = "src/app.ts";
    const files = {
      [entry]: `
        import { defineApp } from "@edgecap/contract";
        import { config } from "./config-barrel.js";
        export default defineApp(config);`,
      ...diamond("config"),
      ...diamond("empty"),
      "src/empty.ts": 'import { s } from "@edgecap/contract"; export const empty = s.obj({});',
      "src/config.ts": `
        import { route } from "@edgecap/contract";
        import { empty } from "./empty-barrel.js";
        import { handler } from "./handlers.js";
        const r = route({ method: "DELETE", path: "/items", auth: "public", cache: "none",
          budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
          output: empty, status: 204, handler });
        export const config = { routes: [r] } as const;`,
      "src/handlers.ts": "export function handler() { return undefined; }",
    };
    const extracted = extractManifest({ entry, files });
    expect(extracted.ok).toBe(valid);
    if (valid) {
      expect(extracted.manifest!.routes[0]).toMatchObject({ status: 204, output: obj({}) });
    } else {
      expect(extracted.manifest).toBeUndefined();
      expect(extracted.diagnostics).toEqual([expect.objectContaining({ code: "EC009", message: expect.stringMatching(/ambiguous/) })]);
    }
    const checked = checkApp({ dir: ".", entry, files });
    expect(checked.diagnostics.map((d) => d.code).sort()).toEqual(valid ? [] : ["EC009", "EC110", "EC115"]);
    expect(checked.ok).toBe(valid);
  });

  it.each([
    ["disjoint stars (wanted binding first)", `export * from "./strict.js"; export * from "./other.js";`, false],
    ["disjoint stars (wanted binding last)", `export * from "./other.js"; export * from "./strict.js";`, false],
    ["explicit override", `export { config } from "./strict.js"; export * from "./strict.js"; export * from "./relaxed.js";`, false],
    ["type-only star", `export * from "./strict.js"; export type * from "./relaxed.js";`, false],
    ["namespace re-export is not a star", `export * from "./strict.js"; export * as other from "./relaxed.js";`, false],
    ["cycle with a disjoint binding", `export * from "./strict.js"; export * from "./cycle.js";`, false],
    ["two competing policies", `export * from "./strict.js"; export * from "./relaxed.js";`, true],
    ["two competing policies (reversed)", `export * from "./relaxed.js"; export * from "./strict.js";`, true],
    ["nested ambiguity", `export * from "./conflict.js"; export * from "./strict.js";`, true],
  ] as const)("checker and public extractor agree on %s", (_label, barrel, ambiguous) => {
    const entry = "src/app.ts";
    const files = {
      [entry]: `import { defineApp } from "@edgecap/contract";
        import * as barrel from "./barrel.js";
        export default defineApp((barrel)["config"]);`,
      "src/barrel.ts": barrel,
      "src/strict.ts": `import { r } from "./route.js";
        export const config = { routes: [r], csrf: "strict", errorShape: "problem" };`,
      "src/relaxed.ts": `import { r } from "./route.js";
        export const config = { routes: [r], csrf: "same-origin-or-absent", errorShape: "error" };`,
      "src/cycle.ts": `export * from "./barrel.js"; export * from "./other.js";`,
      "src/other.ts": `export const other = 1; export default { routes: [] };`,
      "src/conflict.ts": `export * from "./strict.js"; export * from "./relaxed.js";`,
      "src/route.ts": routeSrc("status: 204,", "s.obj({})", "handler")
        .replace("export const app = defineApp({ routes: [", "export function handler() {}\nexport const r =")
        .replace("] });", ";"),
    };
    const extracted = extractManifest({ entry, files });
    expect(extracted.ok).toBe(!ambiguous);
    const checked = checkApp({ dir: ".", entry, files });
    expect(checked.ok).toBe(!ambiguous);
    if (ambiguous) {
      expect(extracted.manifest).toBeUndefined();
      expect(extracted.diagnostics).toEqual([expect.objectContaining({
        code: "EC009", file: entry, line: 3, message: expect.stringMatching(/config.*ambiguous/),
      })]);
      expect(checked.diagnostics.map((d) => d.code).sort()).toEqual(["EC009", "EC110"]);
    } else {
      expect(checked.diagnostics).toEqual([]);
      expect(extracted.manifest).not.toHaveProperty("errorShape");
      expect(extracted.manifest!.routes[0]).not.toHaveProperty("csrf");
      expect(extracted.manifest!.routes[0]?.status).toBe(204);
    }
  });

  it.each([
    ["disjoint handler barrel", `export const other = 1;`, true],
    ["ambiguous handler barrel with non-function export", `export const handler = 1;`, false],
  ] as const)("resolves %s before filtering for functions", (_label, second, valid) => {
    const entry = "src/app.ts";
    const files = {
      [entry]: routeSrc("status: 204,", "s.obj({})", `(barrel)["handler"]`).replace(
        "export const app =", `import * as barrel from "./barrel.js";\nexport default`),
      "src/barrel.ts": `export * from "./handlers.js"; export * from "./other.js";`,
      "src/handlers.ts": `export function handler() { return undefined; }`,
      "src/other.ts": second,
    };
    const extracted = extractManifest({ entry, files });
    const checked = checkSourceFiles({ files: Object.entries(files).map(([path, source]) => ({ path, source })) });
    expect(extracted.ok).toBe(valid);
    expect(checked.ok).toBe(valid);
    if (valid) {
      expect(extracted.manifest!.routes[0]?.handler).toEqual({ file: "src/barrel.ts", name: "handler" });
      expect(checked.diagnostics).toEqual([]);
    } else {
      expect(extracted.manifest).toBeUndefined();
      expect(extracted.diagnostics).toEqual([expect.objectContaining({ code: "EC009", message: expect.stringMatching(/handler.*ambiguous/) })]);
      expect(checked.diagnostics.map((d) => d.code)).toEqual(["EC110"]);
    }
  });

  it.each([
    ["disjoint handler", "handler", true],
    ["fail collision with contract star", "fail", false],
  ] as const)("checker and extractor agree on contract-star barrel: %s", (_label, name, valid) => {
    const entry = "src/app.ts";
    const files = {
      [entry]: routeSrc("status: 204,", "s.obj({})", `(barrel)["${name}"]`).replace(
        "export const app =", `import * as barrel from "./barrel.js";\nexport default`),
      "src/barrel.ts": `export * from "@edgecap/contract"; export * from "./handlers.js";`,
      "src/handlers.ts": `export function ${name}() { return undefined; }`,
    };
    const extracted = extractManifest({ entry, files });
    const checked = checkSourceFiles({ files: Object.entries(files).map(([path, source]) => ({ path, source })) });
    expect(extracted.ok).toBe(valid);
    expect(checked.ok).toBe(valid);
    if (!valid) {
      expect(extracted.diagnostics).toEqual([expect.objectContaining({
        code: "EC009", message: expect.stringMatching(/fail.*ambiguous/),
      })]);
      expect(checked.diagnostics.map((d) => d.code)).toContain("EC110");
    }
  });

  it("does not forward default from a star export", () => {
    const entry = "src/app.ts";
    const files = {
      [entry]: `import { defineApp } from "@edgecap/contract";
        import config from "./barrel.js";
        export default defineApp(config);`,
      "src/barrel.ts": `export * from "./config.js";`,
      "src/config.ts": `export default { routes: [] };`,
    };
    const extracted = extractManifest({ entry, files });
    expect(extracted.diagnostics).toEqual([expect.objectContaining({
      code: "EC009", message: '"default" is not exported by src/barrel.ts',
    })]);
    expect(extracted.manifest).toBeUndefined();
  });

  it.each([
    ["handler-local binding", "let empty = 0; empty += 1;", true],
    ["shared case-block binding", "switch (0) { case 0: let empty = 0; case 1: empty += 1; }", true],
    ["var binding hoisted from a sibling block", "{ var { empty } = { empty: 0 }; } { (empty)++; }", true],
    ["var binding hoisted from a loop", "for (var empty of []) {} (empty) = 1;", true],
    ["switch discriminant outside case scope", "switch ((empty = 0)) { case 0: let empty = 1; }", false],
    ["let in a sibling block", "{ let empty = 0; } (empty)++;", false],
    ["var in a nested function", "function other() { var empty = 0; } (empty)++;", false],
    ["outer binding", "[empty] = [];", false],
    ["outer binding in a computed method name", "const obj = { [(empty = 0, 'method')](empty) {} };", false],
    ["outer binding in a default parameter despite a body var", "function other(arg = (empty = 0)) { var empty = 1; }", false],
  ] as const)("checks a 204 schema with an assignment to the %s", (_label, assignment, valid) => {
    const entry = "src/app.ts";
    const source = routeSrc("status: 204,", "empty", "handler").replace(
      "export const app =", `const empty = s.obj({});\nfunction handler() {
        ${assignment} return undefined;
      }\nexport default`);
    const checked = checkApp({ dir: ".", entry, files: { [entry]: source } });
    expect(checked.diagnostics.map((d) => d.code)).toEqual(valid ? [] : ["EC115"]);
    expect(checked.ok).toBe(valid);
  });

  it.each([
    ["() => ({ ...{} })", true],
    ["() => { const empty = {}; return { ...empty }; }", true],
    ["() => ({ ...{ ...({} as const) }, ...null, ...'' })", true],
    ["() => ({ ...{ ok: true } })", false],
    ["() => ({ ...{}, ok: true })", false],
    ["() => ({ ...[1] })", false],
    ["() => ({ ...'x' })", false],
  ] as const)("checks 204 handler body keys in %s", (handler, valid) => {
    const result = check(routeSrc("status: 204,", "s.obj({})", `(${handler})`));
    expect(result.diagnostics.map((d) => d.code)).toEqual(valid ? [] : ["EC115"]);
  });

  it.each([
    ["() => ({ __proto__: null })", true],
    ["() => ({ '__proto__': null })", true],
    ["() => ({ __proto__: 1 })", true],
    ["() => ({ __proto__: { ok: true } })", false],
    ["() => ({ __proto__: null, ok: true })", false],
    ["() => ({ ['__proto__']: null })", false],
  ] as const)("checks 204 __proto__ return %s", (handler, valid) => {
    const result = check(routeSrc("status: 204,", "s.obj({})", `(${handler})`));
    expect(result.diagnostics.map((d) => d.code)).toEqual(valid ? [] : ["EC115"]);
  });

  it("extractor ignores a shadowed defineApp helper in a handler", () => {
    const entry = "src/app.ts";
    const source = `
      import { defineApp, route, s } from "@edgecap/contract";
      export function handler() {
        const defineApp = (n) => n + 1;
        return { ok: (defineApp)(1) === 2 };
      }
      export function byParam(defineApp) { return (defineApp)(1); }
      export function byBlock() { { const defineApp = (n) => n; return (defineApp)(1); } }
      export default defineApp({ routes: [
        route({ method: "POST", path: "/x", auth: "public", cache: "none",
          budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
          output: s.obj({ ok: s.bool() }), handler }),
      ] });`;
    const files = { [entry]: source };
    expect(checkApp({ dir: ".", entry, files }).diagnostics).toEqual([]);
    const extracted = extractManifest({ entry, files });
    expect(extracted.diagnostics).toEqual([]);
    expect(extracted.manifest!.routes).toHaveLength(1);
    // An unshadowed second registration still fails closed.
    const twice = extractManifest({
      entry,
      files: { [entry]: `${source}\nexport const other = defineApp({ routes: [] });` },
    });
    expect(twice.ok).toBe(false);
    expect(twice.diagnostics.map((d) => d.code)).toContain("EC003");
  });

  it("extractor scope: static-block/class/for shadows ignored, heritage/iterable counted", () => {
    const entry = "src/app.ts";
    const head = `
      import { defineApp, route, s } from "@edgecap/contract";
      export function handler() {
        class C { static { const defineApp = (n) => n + 1; defineApp(1); } }
        const D = class defineApp { m() { return defineApp; } };
        for (const defineApp of [(n) => n]) defineApp(1);
        try { throw 0; } catch (defineApp) { void defineApp; }
        return { ok: true, c: typeof C, d: typeof D };
      }
      export default defineApp({ routes: [
        route({ method: "POST", path: "/x", auth: "public", cache: "none",
          budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
          output: s.obj({ ok: s.bool() }), handler }),
      ] });`;
    const extracted = extractManifest({ entry, files: { [entry]: head } });
    expect(extracted.diagnostics).toEqual([]);
    expect(extracted.manifest!.routes).toHaveLength(1);
    // Heritage and for-of iterable evaluate outside the shadowing
    // binding, so a defineApp call there is a second registration.
    for (const extra of [
      `export function h2() { class defineApp extends defineApp({ routes: [] }) {} return defineApp; }`,
      `export function h3() { for (const defineApp of defineApp({ routes: [] })) void defineApp; }`,
      `export function h4() { const C = class defineApp { [defineApp({ routes: [] })]() {} }; return C; }`,
    ]) {
      const twice = extractManifest({ entry, files: { [entry]: `${head}\n${extra}` } });
      expect(twice.ok).toBe(false);
      expect(twice.diagnostics.map((d) => d.message).join(" "))
        .toContain("exactly one defineApp(...) call, found 2");
    }
  });

  it("checks wrapped route, defineApp and schema callees in the same static subset", () => {
    const entry = "src/app.ts";
    const source = `import * as ec from "@edgecap/contract";
      export const handler = (() => ({ ...{} }));
      export default ((ec)["defineApp"])({ routes: [((ec).route)({
        method: "POST", path: "/items", auth: "public", cache: "none",
        budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
        output: (((ec)["s"])["obj"])({}), status: 204, handler: (handler),
      })] });`;
    const files = { [entry]: source };
    expect(checkApp({ dir: ".", entry, files }).diagnostics).toEqual([]);
    const extracted = extractManifest({ entry, files });
    expect(extracted.diagnostics).toEqual([]);
    expect(extracted.manifest!.routes[0]).toMatchObject({ status: 204, output: obj({}), handler: { name: "handler" } });
    expect(check(source.replace("status: 204", "status: 301")).diagnostics.map((d) => d.code)).toEqual(["EC115"]);
    expect(check(source.replace("routes: [", 'csrf: "invalid", routes: [')).diagnostics.map((d) => d.code)).toEqual(["EC115"]);
  });

  it("app-level relaxed csrf warns; invalid values and 204 body are EC115", () => {
    const appRelaxed = check(`
      import { defineApp, route, s } from "@edgecap/contract";
      export const app = defineApp({ csrf: "same-origin-or-absent", routes: [
        route({ method: "POST", path: "/items", auth: "session", cache: "none",
          budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
          output: s.obj({ ok: s.bool() }), handler: () => ({ ok: true }) }),
      ] });`);
    expect(appRelaxed.diagnostics.map((d) => d.code)).toEqual(["EC206"]);

    for (const source of [
      routeSrc("status: 301,"),
      routeSrc("status: 204,"),
      routeSrc('errorShape: "envelope",'),
      routeSrc('csrf: "off",'),
      routeSrc("stats: 201,"),
    ]) {
      const result = check(source);
      expect(result.ok).toBe(false);
      expect(result.diagnostics.map((d) => d.code)).toContain("EC115");
    }
    const nonLiteral = check(routeSrc("status: SOME_STATUS,"));
    expect(nonLiteral.diagnostics.map((d) => d.code)).toContain("EC110");
  });

  it("defineApp checks bind to the contract import, not the name", () => {
    const codes = (source: string) => check(source).diagnostics.map((d) => d.code);
    // Unrelated local defineApp: unknown fields / relaxed csrf are its
    // own business, never EC115/EC206.
    expect(codes(`
      function defineApp(config) { return config; }
      export const app = defineApp({ routes: [], tenant: "x", csrf: "same-origin-or-absent" });
    `)).not.toContain("EC115");
    expect(codes(`
      const tools = { defineApp(config) { return config; } };
      export const app = tools.defineApp({ routes: [], tenant: "x" });
    `)).not.toContain("EC115");
    // defineApp imported from a non-contract module is not the contract's.
    expect(codes(`
      import { defineApp } from "./helpers.js";
      export const app = defineApp({ routes: [], tenant: "x" });
    `)).not.toContain("EC115");
    // A parameter shadowing the contract import is not the contract's.
    expect(codes(`
      import { defineApp } from "@edgecap/contract";
      export function make(defineApp) { return defineApp({ routes: [], tenant: "x" }); }
    `)).not.toContain("EC115");
    // Contract bindings still check: plain, aliased, namespace, and the
    // repo-relative contract source form the template imports.
    for (const source of [
      `import { defineApp } from "@edgecap/contract";
       export const app = defineApp({ routes: [], tenant: "x" });`,
      `import { defineApp as makeApp } from "@edgecap/contract";
       export const app = makeApp({ routes: [], tenant: "x" });`,
      `import * as ec from "@edgecap/contract";
       export const app = ec.defineApp({ routes: [], tenant: "x" });`,
      `import { defineApp } from "../../contract/src/index.js";
       export const app = defineApp({ routes: [], tenant: "x" });`,
    ]) {
      expect(codes(source)).toContain("EC115");
    }
    // Namespace receiver shadowed by a parameter: not the contract's.
    expect(codes(`
      import * as ec from "@edgecap/contract";
      export function make(ec) { return ec.defineApp({ routes: [], tenant: "x" }); }
    `)).not.toContain("EC115");
  });

  it("defineApp named const config and as-const config check like inline", () => {
    const head = `
      import { defineApp, route, s } from "@edgecap/contract";
      const r = route({ method: "POST", path: "/items", auth: "public", cache: "none",
        budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
        output: s.obj({ ok: s.bool() }), handler: () => ({ ok: true }) });
    `;
    // Extractor-supported forms must not EC110 in the checker.
    expect(check(`${head}
      const config = { routes: [r] };
      export const app = defineApp(config);
    `).diagnostics).toEqual([]);
    expect(check(`${head}
      export const app = defineApp({ routes: [r] } as const);
    `).diagnostics).toEqual([]);
    // Policy inside those forms is still checked.
    expect(check(`${head}
      const config = { routes: [r], tenant: "x" };
      export const app = defineApp(config);
    `).diagnostics.map((d) => d.code)).toContain("EC115");
    expect(check(`${head}
      export const app = defineApp({ routes: [r], csrf: "off" } as const);
    `).diagnostics.map((d) => d.code)).toContain("EC115");
    // Mutable / shadowed config stays unproven EC110.
    expect(check(`${head}
      let config = { routes: [r] };
      export const app = defineApp(config);
    `).diagnostics.map((d) => d.code)).toContain("EC110");
    expect(check(`${head}
      const config = { routes: [r] };
      export function make(config) { return defineApp(config); }
    `).diagnostics.map((d) => d.code)).toContain("EC110");
  });

  it("contract fail() code literal format is EC115 when invalid", () => {
    const codes = (source: string) => check(source).diagnostics.map((d) => d.code);
    expect(codes(`
      import { fail } from "@edgecap/contract";
      export const handler = () => fail(415, "unsupported-media-type");
    `)).not.toContain("EC115");
    expect(codes(`
      import { fail } from "@edgecap/contract";
      export const handler = () => fail(415, "has space");
    `)).toContain("EC115");
    expect(codes(`
      import * as ec from "@edgecap/contract";
      export const handler = () => ec.fail(418, "teapot");
    `)).toContain("EC115");
    // Unrelated local fail is not the contract's.
    expect(codes(`
      function fail(status, code) { return { status, code }; }
      export const handler = () => fail(415, "has space");
    `)).not.toContain("EC115");
    // Template-literal and as-const spellings are still literals.
    expect(codes(
      "import { fail } from \"@edgecap/contract\";\n" +
      "export const handler = () => fail(415, `has space`);",
    )).toContain("EC115");
    expect(codes(`
      import { fail } from "@edgecap/contract";
      export const handler = () => fail(415, "has space" as const);
    `)).toContain("EC115");
  });

  it.each([
    [`return (fail)(415, "bad code");`, false],
    [`return ((ec)[("fail")])(415, "bad code");`, false],
    [`return (fail as typeof fail)(415, "bad code");`, false],
    [`return (fail)(-415, "good-code");`, false],
    [`return (fail)(415, "good-code");`, true],
    [`switch (0) { case 0: const fail = () => undefined; return (fail)(415, "bad code"); }`, true],
    [`{ var fail = () => undefined; } return (fail)(415, "bad code");`, true],
  ] as const)("checks fail call identity through wrappers and local scopes: %s", (body, valid) => {
    const entry = "src/app.ts";
    const source = routeSrc("status: 204,", "s.obj({})", "handler").replace("export const app =", `
      import { fail } from "@edgecap/contract";
      import * as ec from "@edgecap/contract";
      export function handler() { ${body} }
      export default`);
    const result = checkApp({ dir: ".", entry, files: { [entry]: source } });
    expect(result.diagnostics.map((d) => d.code)).toEqual(valid ? [] : ["EC115"]);
    expect(result.ok).toBe(valid);
  });

  it("defineApp imported const config resolves across supplied files", () => {
    const routeDecl = `
      import { route, s } from "@edgecap/contract";
      export const r = route({ method: "POST", path: "/items", auth: "public", cache: "none",
        budget: { internal: 1, external: 0, maxBytes: 1024 }, input: {},
        output: s.obj({ ok: s.bool() }), handler: () => ({ ok: true }) });
    `;
    const checkFiles = (files: { path: string; source: string }[]) =>
      checkSourceFiles({ files });
    const app = (extra: string) => `
      import { defineApp } from "@edgecap/contract";
      import { config } from "./config.js";
      export const app = defineApp(config); ${extra}`;
    // Imported export const config (as const) checks like inline.
    expect(checkFiles([
      { path: "src/app.ts", source: app("") },
      { path: "src/config.ts", source: `${routeDecl}
        export const config = { routes: [r] } as const;` },
    ]).diagnostics).toEqual([]);
    // Policy inside the imported config is still checked.
    expect(checkFiles([
      { path: "src/app.ts", source: app("") },
      { path: "src/config.ts", source: `${routeDecl}
        export const config = { routes: [r], tenant: "x" };` },
    ]).diagnostics.map((d) => d.code)).toContain("EC115");
    // Barrel re-export chain resolves too.
    expect(checkFiles([
      { path: "src/app.ts", source: app("") },
      { path: "src/config.ts", source: `export { config } from "./real.js";` },
      { path: "src/real.ts", source: `${routeDecl}
        export const config = { routes: [r] };` },
    ]).diagnostics).toEqual([]);
    // Unsupplied imported config stays unproven EC110.
    expect(checkFiles([
      { path: "src/app.ts", source: app("") },
    ]).diagnostics.map((d) => d.code)).toContain("EC110");
    // Policy diagnostics point at the file declaring the config.
    const relaxed = checkFiles([
      { path: "src/app.ts", source: app("") },
      { path: "src/config.ts", source: `${routeDecl}
        export const config = { routes: [r], csrf: "same-origin-or-absent" };` },
    ]);
    expect(relaxed.diagnostics).toHaveLength(1);
    expect(relaxed.diagnostics[0]).toMatchObject({ code: "EC206", file: "src/config.ts" });
    expect(relaxed.diagnostics[0]!.path).toMatch(/^src\/config\.ts:/);
  });
});

describe("template-umkm: declared statuses + honest media fail", () => {
  it("inquiry/media 201, delete 204, others default 200", () => {
    const byRoute = new Map(
      umkmApp.routes.map((r) => [`${r.method} ${r.path}`, r.status ?? 200]),
    );
    expect(byRoute.get("POST /api/inquiries")).toBe(201);
    expect(byRoute.get("POST /api/admin/media")).toBe(201);
    expect(byRoute.get("DELETE /api/admin/products/:id")).toBe(204);
    expect(byRoute.get("GET /api/products")).toBe(200);
    expect(byRoute.get("PUT /api/admin/products/:id")).toBe(200);
    const del = umkmApp.routes.find((r) => r.method === "DELETE")!;
    expect(del.output.kind).toBe("obj");
    expect(Object.keys(del.output.shape ?? {})).toEqual([]);
  });

  it("delete handler returns undefined; media handler fails 413/415 directly", async () => {
    const repo = {
      deleteOwnerProduct: async () => 1,
      putMedia: async (input: { id: string }) => input.id,
    } as unknown as UmkmRepository;
    const app = createUmkmApp(repo, { now: () => 0, newId: () => "m1" });
    const handler = (method: string, path: string) =>
      app.routes.find((r) => r.method === method && r.path === path)?.handler as (
        ctx: unknown,
      ) => Promise<unknown>;
    await expect(handler("DELETE", "/api/admin/products/:id")({
      user: { id: "owner-1", role: "owner" },
      input: { params: { id: "p1" }, query: {}, body: undefined },
    })).resolves.toBeUndefined();

    const upload = handler("POST", "/api/admin/media");
    const ctxFor = (bytes: Uint8Array, type: string) => ({
      user: { id: "owner-1", role: "owner" },
      input: {
        params: {}, query: {},
        body: { file: { name: "x.png", type, size: bytes.length, bytes } },
      },
    });
    // Oversize decoded bytes: true 413, not collapsed to 422.
    await expect(upload(ctxFor(new Uint8Array(262_145), "image/png")))
      .resolves.toMatchObject({ status: 413, body: { code: "media_too_large" } });
    // PNG magic but truncated header: true 415.
    const truncatedPng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
    await expect(upload(ctxFor(truncatedPng, "image/png")))
      .resolves.toMatchObject({ status: 415 });
  });
});

describe("generated Worker: file validation wire status + warm-cache status", () => {
  const b64 = (bytes: number[]) => Buffer.from(bytes).toString("base64");
  const PNG_HEAD = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const PNG_TAIL = [0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
  const uploadManifest: Manifest = {
    version: 1,
    routes: [
      mroute({
        method: "POST", path: "/upload", auth: "session", status: 201,
        budget: { internal: 10, external: 0, maxBytes: 4096 },
        input: {
          body: obj({
            file: { kind: "file", max: 20, types: ["image/png"] } as ManifestSchema,
          }),
        },
        handler: { file: "src/handlers.ts", name: "mutate" },
      }),
      mroute({
        method: "POST", path: "/upload-many", auth: "session", status: 201,
        budget: { internal: 10, external: 0, maxBytes: 16384 },
        input: {
          body: obj({
            files: {
              kind: "arr", max: 30,
              item: { kind: "file", max: 20, types: ["image/png"] },
            } as ManifestSchema,
          }),
        },
        handler: { file: "src/handlers.ts", name: "mutate" },
      }),
    ],
  };
  const upload = (worker: Worker, file: unknown, headers: Record<string, string> = {}) =>
    worker.fetch(req("/upload", jsonPost({ file }, { ...cookie, origin: "https://shop.example", ...headers })), env);

  it("decoded oversize 413, bad type/magic 415, zero/malformed 422, auth before body", async () => {
    const worker = await materialize(uploadManifest);
    const exact = [...PNG_HEAD, ...PNG_TAIL]; // 20 bytes = max, valid magic
    expect(exact.length).toBe(20);
    const ok = await upload(worker, { name: "a.png", type: "image/png", data: b64(exact) });
    expect(ok.status).toBe(201);

    // One decoded byte over the cap, wire form well inside budget.
    const over = await upload(worker, {
      name: "a.png", type: "image/png", data: b64([...PNG_HEAD, 0, ...PNG_TAIL]),
    });
    expect(over.status).toBe(413);
    const overBody = (await over.json()) as { code: string; diagnostics: Array<{ code: string }> };
    expect(overBody.code).toBe("payload_too_large");
    expect(overBody.diagnostics.map((d) => d.code)).toContain("EC_VAL_FILE_TOO_LARGE");

    const magic = await upload(worker, {
      name: "a.png", type: "image/png", data: b64([0xff, 0xd8, 0xff, 0xe0, 0, 0, 0xff, 0xd9]),
    });
    expect(magic.status).toBe(415);
    const magicBody = (await magic.json()) as { code: string; diagnostics: Array<{ code: string }> };
    expect(magicBody.code).toBe("unsupported_media_type");
    expect(magicBody.diagnostics.map((d) => d.code)).toContain("EC_VAL_FILE_MAGIC");

    const type = await upload(worker, { name: "a.gif", type: "image/gif", data: b64(exact) });
    expect(type.status).toBe(415);
    const typeBody = (await type.json()) as { diagnostics: Array<{ code: string }> };
    expect(typeBody.diagnostics.map((d) => d.code)).toContain("EC_VAL_FILE_TYPE");

    const zero = await upload(worker, { name: "a.png", type: "image/png", data: "" });
    expect(zero.status).toBe(422);
    const malformed = await upload(worker, { name: "a.png", type: "image/png", data: "!!!" });
    expect(malformed.status).toBe(422);

    // Auth runs before the body: unauthenticated oversize is 401,
    // never 413, and the handler is not reached.
    const unauth = await worker.fetch(
      req("/upload", jsonPost({ file: { name: "a.png", type: "image/png", data: b64([...PNG_HEAD, 0, ...PNG_TAIL]) } })),
      env,
    );
    expect(unauth.status).toBe(401);

    // Diagnostic truncation must not change the wire status: 25
    // unknown sibling fields cannot push the file diagnostic out.
    const unknowns = Object.fromEntries(
      Array.from({ length: 25 }, (_, i) => [`unknown${i}`, i]));
    const crowded = (file: unknown) => worker.fetch(
      req("/upload", jsonPost({ file, ...unknowns },
        { ...cookie, origin: "https://shop.example" })), env);
    const crowdedOver = await crowded({
      name: "a.gif", type: "image/gif", data: b64([...PNG_HEAD, 0, ...PNG_TAIL]),
    });
    expect(crowdedOver.status).toBe(413);
    const crowdedOverBody = (await crowdedOver.json()) as {
      diagnostics: Array<{ code: string }>;
    };
    expect(crowdedOverBody.diagnostics.length).toBeLessThanOrEqual(20);
    expect(crowdedOverBody.diagnostics.map((d) => d.code))
      .toContain("EC_VAL_FILE_TOO_LARGE");
    const crowdedType = await crowded({
      name: "a.gif", type: "image/gif", data: b64(exact),
    });
    expect(crowdedType.status).toBe(415);
    const crowdedTypeBody = (await crowdedType.json()) as {
      diagnostics: Array<{ code: string }>;
    };
    expect(crowdedTypeBody.diagnostics.map((d) => d.code))
      .toContain("EC_VAL_FILE_TYPE");

    // Multiple file errors: the status-determining diagnostic wins
    // retention even when 20 lower-status file errors precede it.
    const uploadMany = (files: unknown[]) => worker.fetch(
      req("/upload-many", jsonPost({ files },
        { ...cookie, origin: "https://shop.example" })), env);
    const gif = { name: "a.gif", type: "image/gif", data: b64(exact) };
    const oversized = {
      name: "a.png", type: "image/png", data: b64([...PNG_HEAD, 0, ...PNG_TAIL]),
    };
    const manyTypeThenOver = await uploadMany(
      [...Array.from({ length: 20 }, () => gif), oversized]);
    expect(manyTypeThenOver.status).toBe(413);
    const manyBody = (await manyTypeThenOver.json()) as {
      diagnostics: Array<{ code: string }>;
    };
    expect(manyBody.diagnostics.map((d) => d.code))
      .toContain("EC_VAL_FILE_TOO_LARGE");
    const empty = { name: "a.png", type: "image/png", data: "" };
    const manyEmptyThenType = await uploadMany(
      [...Array.from({ length: 20 }, () => empty), gif]);
    expect(manyEmptyThenType.status).toBe(415);
    const manyEmptyBody = (await manyEmptyThenType.json()) as {
      diagnostics: Array<{ code: string }>;
    };
    expect(manyEmptyBody.diagnostics.map((d) => d.code))
      .toContain("EC_VAL_FILE_TYPE");
  });

  it.each([
    ["missing", {}],
    ["non-string", { type: 42 }],
  ])("keeps a %s file MIME field a 422 validation error", async (_label, metadata) => {
    const worker = await materialize(uploadManifest);
    const result = await upload(worker, { name: "a.png", data: b64([...PNG_HEAD, ...PNG_TAIL]), ...metadata });
    expect(result.status).toBe(422);
    await expect(result.json()).resolves.toMatchObject({
      code: "validation_failed",
      diagnostics: [expect.objectContaining({ code: "EC_VAL_TYPE", path: "body.file.type" })],
    });
  });

  it.each([
    ["magic mismatch with an unknown key", { extra: true }, b64([0xff, 0xd8, 0xff, 0xd9]), 415, "EC_VAL_FILE_MAGIC"],
    ["magic mismatch with an invalid name", { name: "../a.png" }, b64([0xff, 0xd8, 0xff, 0xd9]), 415, "EC_VAL_FILE_MAGIC"],
    ["valid image with an unknown key", { extra: true }, b64([...PNG_HEAD, ...PNG_TAIL]), 422, "EC_VAL_UNKNOWN_KEY"],
    ["over-length malformed alphabet", {}, "!".repeat(32), 422, "EC_VAL_FORMAT"],
    ["over-length noncanonical pad bits", {}, "A".repeat(29) + "B==", 422, "EC_VAL_FORMAT"],
    ["over-length canonical base64", {}, b64([...PNG_HEAD, 0, 0, ...PNG_TAIL]), 413, "EC_VAL_FILE_TOO_LARGE"],
  ])("classifies %s by the real validation failure", async (_label, metadata, data, status, code) => {
    const worker = await materialize(uploadManifest);
    const result = await upload(worker, { name: "a.png", type: "image/png", data, ...metadata });
    expect(result.status).toBe(status);
    const body = (await result.json()) as { diagnostics: Array<{ code: string }> };
    expect(body.diagnostics.map((d) => d.code)).toContain(code);
  });

  it("warm previous-generation edge cache cannot override declared status (GET+HEAD)", async () => {
    const store = new Map<string, Response>();
    (globalThis as Record<string, unknown>)["caches"] = {
      default: {
        match: async (key: Request) => store.get(key.url)?.clone(),
        put: async (key: Request, res: Response) => { store.set(key.url, res); },
      },
    };
    try {
      const cache = { browser: 60, edgeApi: true } as const;
      const v1: Manifest = {
        version: 1,
        routes: [mroute({
          method: "GET", path: "/thing", cache,
          handler: { file: "src/handlers.ts", name: "plain" },
        })],
      };
      const w1 = await materialize(v1);
      const warm = await w1.fetch(req("/thing"), env);
      expect(warm.status).toBe(200);
      await expect(warm.json()).resolves.toEqual({ ok: true });
      expect(store.size).toBe(1);

      // Next deployment declares 204 for the same URL: the warm 200
      // body must not answer GET or HEAD-fallback.
      const v2: Manifest = {
        version: 1,
        routes: [mroute({
          method: "GET", path: "/thing", cache, status: 204, output: obj({}),
          handler: { file: "src/handlers.ts", name: "counted204" },
        })],
      };
      // counted204 returns undefined: a valid 204. The 204 response
      // itself is edge-cached: repeat GET/HEAD serve the warm entry
      // without re-running the handler.
      (globalThis as Record<string, unknown>)["__edgecap204Calls"] = 0;
      const w2 = await materialize(v2);
      const get204 = await w2.fetch(req("/thing"), env);
      expect(get204.status).toBe(204);
      expect(await get204.text()).toBe("");
      expect([...store.values()][0]?.status).toBe(204);
      const get204Again = await w2.fetch(req("/thing"), env);
      expect(get204Again.status).toBe(204);
      const head204 = await w2.fetch(req("/thing", { method: "HEAD" }), env);
      expect(head204.status).toBe(204);
      expect(await head204.text()).toBe("");
      expect((globalThis as Record<string, unknown>)["__edgecap204Calls"]).toBe(1);

      // And 201: warm 200 entry is a miss, handler status wins, and
      // the stored entry is overwritten with the declared status.
      const v3: Manifest = {
        version: 1,
        routes: [mroute({
          method: "GET", path: "/thing", cache, status: 201,
          handler: { file: "src/handlers.ts", name: "plain" },
        })],
      };
      const w3 = await materialize(v3);
      const get201 = await w3.fetch(req("/thing"), env);
      expect(get201.status).toBe(201);
      await expect(get201.json()).resolves.toEqual({ ok: true });
      expect([...store.values()][0]?.status).toBe(201);
      const head201 = await w3.fetch(req("/thing", { method: "HEAD" }), env);
      expect(head201.status).toBe(201);
      expect(await head201.text()).toBe("");
    } finally {
      delete (globalThis as Record<string, unknown>)["caches"];
    }
  });
});
