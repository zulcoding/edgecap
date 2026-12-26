import { createHash } from "node:crypto";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
  emitClient, emitValidators, emitWorker, ValidatorsError,
  type Manifest, type ManifestRoute, type ManifestSchema,
} from "../src/index.js";

const str = (max = 64, min?: number): ManifestSchema =>
  ({ kind: "str", max, ...(min === undefined ? {} : { min }) });
const obj = (shape: Record<string, ManifestSchema>): ManifestSchema => ({ kind: "obj", shape });
const opt = (inner: ManifestSchema): ManifestSchema => ({ kind: "opt", inner });

function route(
  partial: Partial<ManifestRoute> & Pick<ManifestRoute, "method" | "path" | "handler">,
): ManifestRoute {
  return {
    params: partial.path.split("/").filter((s) => s.startsWith(":")).map((s) => s.slice(1)),
    auth: "public",
    cache: "none",
    budget: { internal: 10, external: 0, maxBytes: 65536 },
    input: {},
    output: obj({ ok: { kind: "bool" } }),
    ...partial,
  };
}

const BODY = obj({
  name: str(32, 1),
  price: { kind: "int", min: 0, max: 1000000 },
  ratio: opt({ kind: "num", min: 0, max: 1 }),
  active: { kind: "bool" },
  status: { kind: "enum", values: ["draft", "live"] },
  tags: { kind: "arr", max: 3, item: str(16) },
  nested: obj({ note: opt(str(100)) }),
  photo: opt({ kind: "file", max: 262144, types: ["image/jpeg", "image/png", "image/webp"] }),
});

const MANIFEST: Manifest = {
  version: 1,
  routes: [
    route({
      method: "GET", path: "/items/:id",
      input: {
        params: obj({ id: { kind: "int", min: 1 } }),
        query: obj({
          q: opt(str(32)), page: opt({ kind: "int", min: 1, max: 100 }),
          verbose: opt({ kind: "bool" }), sort: opt({ kind: "enum", values: ["new", "old"] }),
        }),
      },
      output: obj({ id: { kind: "int" } }),
      handler: { file: "src/handlers.ts", name: "getItem" },
    }),
    route({
      method: "POST", path: "/items",
      budget: { internal: 10, external: 0, maxBytes: 1048576 },
      input: { body: BODY },
      output: obj({ id: { kind: "int" }, name: str(32) }),
      handler: { file: "src/handlers.ts", name: "createItem" },
    }),
    route({
      method: "POST", path: "/echo",
      input: { body: obj({ text: str(70000) }) },
      handler: { file: "src/handlers.ts", name: "echo" },
    }),
  ],
};

const HANDLERS = `
export function getItem(ctx) { return { id: ctx.input.params.id, page: ctx.input.query.page ?? null, verbose: ctx.input.query.verbose ?? null }; }
export function createItem(ctx) {
  const b = ctx.input.body;
  return { id: 7, name: b.name, price: b.price, ratio: b.ratio ?? null, tags: b.tags,
           photo: b.photo ? { type: b.photo.type, size: b.photo.size, head: [...b.photo.bytes.slice(0, 3)] } : null };
}
export function echo(ctx) { return { ok: true, len: ctx.input.body.text.length }; }
`;

type Worker = { fetch(req: Request, env: unknown, ctx?: unknown): Promise<Response> };
interface Diag { code: string; route: string; path: string; reason: string; suggestedFix: string }
type ValidateFn = (key: string, input: unknown, meta: unknown) =>
  { ok: boolean; value?: { params: Record<string, unknown>; query: Record<string, unknown>; body: never }; diagnostics?: Diag[] };

async function materialize(
  manifest: Manifest = MANIFEST, handlers: string = HANDLERS,
): Promise<{ worker: Worker; validateInput: ValidateFn; clientMod: Record<string, never> }> {
  const emitted = emitWorker(manifest);
  const dir = await mkdtemp(join(tmpdir(), "edgecap-validators-"));
  await mkdir(join(dir, ".edge"), { recursive: true });
  await mkdir(join(dir, "src"), { recursive: true });
  await writeFile(join(dir, "package.json"), JSON.stringify({ type: "module" }));
  await writeFile(join(dir, "src/handlers.js"), handlers);
  const transpile = (code: string) => ts.transpileModule(code, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  await writeFile(join(dir, ".edge/validators.js"), transpile(emitted.validators));
  await writeFile(join(dir, ".edge/worker.js"), transpile(emitted.code));
  await writeFile(join(dir, ".edge/client.js"), transpile(emitted.client));
  const worker = (await import(pathToFileURL(join(dir, ".edge/worker.js")).href) as { default: Worker }).default;
  const validators = await import(pathToFileURL(join(dir, ".edge/validators.js")).href) as { validateInput: ValidateFn };
  const clientMod = await import(pathToFileURL(join(dir, ".edge/client.js")).href) as Record<string, never>;
  return { worker, validateInput: validators.validateInput, clientMod };
}

const META = {
  item: { hasParams: true, hasQuery: true, hasBody: false },
  create: { hasParams: false, hasQuery: false, hasBody: true },
};
const validBody = () => ({
  name: "Kopi", price: 15000, active: true, status: "live",
  tags: ["a", "b"], nested: {},
});
const jpeg = () => new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0xff, 0xd9]);
const png = () => new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x00,
  0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
]);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

describe("emitValidators determinism and fail-closed schemas", () => {
  it("shuffled routes produce byte-identical validators and client", () => {
    const shuffled: Manifest = { version: 1, routes: [...MANIFEST.routes].reverse() };
    expect(emitValidators(shuffled).code).toBe(emitValidators(MANIFEST).code);
    expect(emitValidators(shuffled).sha256).toBe(emitValidators(MANIFEST).sha256);
    expect(emitClient(shuffled).code).toBe(emitClient(MANIFEST).code);
    expect(emitWorker(shuffled).validators).toBe(emitWorker(MANIFEST).validators);
    expect(emitWorker(shuffled).client).toBe(emitWorker(MANIFEST).client);
    expect(createHash("sha256").update(emitValidators(MANIFEST).code).digest("hex"))
      .toBe(emitValidators(MANIFEST).sha256);
  });

  it("forged schemas are emit errors, never silently compiled", () => {
    const forged = (body: ManifestSchema): Manifest => ({
      version: 1,
      routes: [route({ method: "POST", path: "/x", input: { body }, handler: { file: "src/h.ts", name: "x" } })],
    });
    expect(() => emitValidators(forged({ kind: "str" }))).toThrow(ValidatorsError);
    expect(() => emitValidators(forged(obj({ ["__proto__"]: str() })))).toThrow(/unsafe shape key/);
    expect(() => emitValidators(forged({ kind: "file", max: 999999, types: ["image/png"] }))).toThrow(/s\.file max/);
    expect(() => emitValidators(forged({ kind: "file", max: 10, types: ["image/svg+xml"] }))).toThrow(/MIME/);
    expect(() => emitValidators(forged({ kind: "enum", values: ["a", "a"] }))).toThrow(/unique/);
    expect(() => emitClient(forged({ kind: "arr", max: 1 }))).toThrow(ValidatorsError);
    const queryArr: Manifest = {
      version: 1,
      routes: [route({
        method: "GET", path: "/x",
        input: { query: obj({ tag: { kind: "arr", max: 3, item: str() } }) },
        handler: { file: "src/h.ts", name: "x" },
      })],
    };
    expect(() => emitValidators(queryArr)).toThrow(/params\/query string/);
  });
});

describe("compiled validators", () => {
  it("coerces params/query strictly and rejects malformed spellings", async () => {
    const { validateInput } = await materialize();
    const ok = validateInput("GET /items/:id",
      { params: { id: "42" }, query: { page: "2", verbose: "true", sort: "new" } }, META.item);
    expect(ok.ok).toBe(true);
    expect(ok.value?.params).toEqual({ id: 42 });
    expect(ok.value?.query).toEqual({ page: 2, verbose: true, sort: "new" });

    for (const [input, code, path] of [
      [{ params: { id: "4.5" }, query: {} }, "EC_VAL_FORMAT", "params.id"],
      [{ params: { id: "0" }, query: {} }, "EC_VAL_TOO_SMALL", "params.id"],
      [{ params: { id: "99999999999999999999" }, query: {} }, "EC_VAL_RANGE", "params.id"],
      [{ params: { id: "1" }, query: { page: "1e2" } }, "EC_VAL_FORMAT", "query.page"],
      [{ params: { id: "1" }, query: { verbose: "yes" } }, "EC_VAL_FORMAT", "query.verbose"],
      [{ params: { id: "1" }, query: { sort: "random" } }, "EC_VAL_ENUM", "query.sort"],
      [{ params: { id: "1" }, query: { nope: "x" } }, "EC_VAL_UNKNOWN_KEY", "query.nope"],
      [{ params: {}, query: {} }, "EC_VAL_REQUIRED", "params.id"],
    ] as const) {
      const verdict = validateInput("GET /items/:id", input, META.item);
      expect(verdict.ok).toBe(false);
      const diag = verdict.diagnostics?.find((d) => d.path === path);
      expect(diag?.code).toBe(code);
      expect(diag?.route).toBe("GET /items/:id");
      expect(diag?.reason.length).toBeGreaterThan(0);
      expect(diag?.suggestedFix.length).toBeGreaterThan(0);
    }
  });

  it("validates every body type, unknown keys, bounds, and collects diagnostics", async () => {
    const { validateInput } = await materialize();
    const ok = validateInput("POST /items", { body: { ...validBody(), ratio: null } }, META.create);
    expect(ok.ok).toBe(true);
    expect((ok.value?.body as unknown as Record<string, unknown>)["ratio"]).toBeUndefined();

    const cases: Array<[Record<string, unknown>, string, string]> = [
      [{ ...validBody(), name: "" }, "EC_VAL_TOO_SMALL", "body.name"],
      [{ ...validBody(), name: "x".repeat(33) }, "EC_VAL_TOO_LARGE", "body.name"],
      [{ ...validBody(), name: 42 }, "EC_VAL_TYPE", "body.name"],
      [{ ...validBody(), price: -1 }, "EC_VAL_TOO_SMALL", "body.price"],
      [{ ...validBody(), price: 1.5 }, "EC_VAL_TYPE", "body.price"],
      [{ ...validBody(), price: "15000" }, "EC_VAL_TYPE", "body.price"],
      [{ ...validBody(), ratio: Number.NaN }, "EC_VAL_RANGE", "body.ratio"],
      [{ ...validBody(), ratio: Number.POSITIVE_INFINITY }, "EC_VAL_RANGE", "body.ratio"],
      [{ ...validBody(), ratio: 2 }, "EC_VAL_TOO_LARGE", "body.ratio"],
      [{ ...validBody(), active: "true" }, "EC_VAL_TYPE", "body.active"],
      [{ ...validBody(), status: "archived" }, "EC_VAL_ENUM", "body.status"],
      [{ ...validBody(), tags: ["a", "b", "c", "d"] }, "EC_VAL_TOO_LARGE", "body.tags"],
      [{ ...validBody(), tags: ["ok", 7] }, "EC_VAL_TYPE", "body.tags[1]"],
      [{ ...validBody(), nested: { note: "x", evil: 1 } }, "EC_VAL_UNKNOWN_KEY", "body.nested.evil"],
      [{ ...validBody(), extra: true }, "EC_VAL_UNKNOWN_KEY", "body.extra"],
    ];
    for (const [body, code, path] of cases) {
      const verdict = validateInput("POST /items", { body }, META.create);
      expect(verdict.ok, JSON.stringify(body)).toBe(false);
      expect(verdict.diagnostics?.some((d) => d.code === code && d.path === path),
        `${code} at ${path}`).toBe(true);
    }
    const missing = { ...validBody() } as Record<string, unknown>;
    delete missing["price"];
    const verdict = validateInput("POST /items", { body: missing }, META.create);
    expect(verdict.diagnostics?.[0]).toMatchObject({ code: "EC_VAL_REQUIRED", path: "body.price" });
    // Multiple independent failures are reported together for repair.
    const multi = validateInput("POST /items",
      { body: { ...validBody(), price: -1, status: "x", extra: 1 } }, META.create);
    expect(multi.diagnostics?.length).toBeGreaterThanOrEqual(3);
    // A JSON-parsed __proto__ key is an unknown key, never pollution.
    const protoBody = JSON.parse(
      '{"__proto__":{"polluted":true},' + JSON.stringify(validBody()).slice(1)) as Record<string, unknown>;
    const protoVerdict = validateInput("POST /items", { body: protoBody }, META.create);
    expect(protoVerdict.ok).toBe(false);
    expect(protoVerdict.diagnostics?.some((d) => d.code === "EC_VAL_UNKNOWN_KEY")).toBe(true);
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    // Unknown route and meta mismatch fail closed.
    expect(validateInput("DELETE /nope", {}, META.create).diagnostics?.[0]?.code)
      .toBe("EC_VAL_UNKNOWN_ROUTE");
    expect(validateInput("POST /items", { body: validBody() },
      { hasParams: false, hasQuery: false, hasBody: false }).diagnostics?.[0]?.code)
      .toBe("EC_VAL_META_MISMATCH");
  });

  it("validates file wire form: size cap, canonical base64, magic bytes", async () => {
    const { validateInput } = await materialize();
    const withPhoto = (photo: unknown) => validateInput("POST /items",
      { body: { ...validBody(), photo } }, META.create);

    const ok = withPhoto({ name: "a.jpg", type: "image/jpeg", data: b64(jpeg()) });
    expect(ok.ok).toBe(true);
    const photo = (ok.value?.body as unknown as Record<string, { size: number; bytes: Uint8Array }>)["photo"];
    expect(photo?.size).toBe(jpeg().length);
    expect([...(photo?.bytes ?? [])]).toEqual([...jpeg()]);
    expect(withPhoto({ name: "a.png", type: "image/png", data: b64(png()) }).ok).toBe(true);
    // Near-boundary: exactly 262144 decoded bytes accepted (CPU
    // regression guard: canonical check must stay O(1) tail, no
    // whole-payload re-encode -- live spike 2026-12-26).
    const maxJpeg = new Uint8Array(262144);
    maxJpeg.set([0xff, 0xd8, 0xff]);
    maxJpeg[262142] = 0xff; maxJpeg[262143] = 0xd9;
    const maxVerdict = withPhoto({ name: "big.jpg", type: "image/jpeg", data: b64(maxJpeg) });
    expect(maxVerdict.ok).toBe(true);
    // Non-canonical padding bits rejected without re-encoding.
    // Fixtures carry VALID JPEG magic (head ffd8ff, tail ffd9) so
    // a magic reject cannot mask decode acceptance (Dot PR43 P3):
    // len5 -> pad1, len7 -> pad2; mutating only the unused tail
    // bits decodes to the identical valid-magic bytes, so the
    // sole possible rejection is EC_VAL_FORMAT.
    const padCases: Array<[Uint8Array, string]> = [
      [new Uint8Array([0xff, 0xd8, 0xff, 0xff, 0xd9]), "/9j//9l="],
      [new Uint8Array([0xff, 0xd8, 0xff, 0x00, 0x00, 0xff, 0xd9]), "/9j/AAD/2R=="],
    ];
    const runPadCases = () => {
      for (const [bytes, nonCanonical] of padCases) {
        const canonical = b64(bytes);
        expect(withPhoto({ name: "a.jpg", type: "image/jpeg", data: canonical }).ok).toBe(true);
        const verdict = withPhoto({ name: "a.jpg", type: "image/jpeg", data: nonCanonical });
        expect(verdict.ok).toBe(false);
        expect(verdict.diagnostics?.map((d) => d.code)).toEqual(["EC_VAL_FORMAT"]);
      }
    };
    // Forced fallback path (atob loop): Node has no fromBase64;
    // delete defensively so this leg can never silently go native.
    const uint8 = Uint8Array as unknown as Record<string, unknown>;
    const savedFromBase64 = uint8["fromBase64"];
    delete uint8["fromBase64"];
    try {
      runPadCases();
      // Native branch: strict fromBase64 stub (workerd semantics
      // verified separately in Miniflare: strict rejects unused
      // tail bits, forgives whitespace the regex already caught).
      let nativeCalls = 0;
      uint8["fromBase64"] = (data: string) => {
        nativeCalls++;
        const pad = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
        if (pad > 0) {
          const alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
          const last = alphabet.indexOf(data[data.length - pad - 1] as string);
          if ((last & (pad === 1 ? 0b11 : 0b1111)) !== 0) throw new SyntaxError("non-canonical");
        }
        return new Uint8Array(Buffer.from(data, "base64"));
      };
      runPadCases();
      expect(nativeCalls).toBeGreaterThan(0);
    } finally {
      if (savedFromBase64 === undefined) delete uint8["fromBase64"];
      else uint8["fromBase64"] = savedFromBase64;
    }

    const cases: Array<[unknown, string]> = [
      [{ name: "a.jpg", type: "image/jpeg", data: b64(png()) }, "EC_VAL_FILE_MAGIC"],
      [{ name: "a.jpg", type: "image/gif", data: b64(jpeg()) }, "EC_VAL_FILE_TYPE"],
      [{ name: "../a.jpg", type: "image/jpeg", data: b64(jpeg()) }, "EC_VAL_FILE_NAME"],
      [{ name: "a.jpg", type: "image/jpeg", data: "not!base64" }, "EC_VAL_FORMAT"],
      [{ name: "a.jpg", type: "image/jpeg", data: b64(jpeg()).replace(/=$/, "") }, "EC_VAL_FORMAT"],
      [{ name: "a.jpg", type: "image/jpeg", data: b64(new Uint8Array(262145)) }, "EC_VAL_FILE_TOO_LARGE"],
      [{ name: "a.jpg", type: "image/jpeg", data: b64(jpeg()), extra: 1 }, "EC_VAL_UNKNOWN_KEY"],
      // Polyglot: valid JPEG head, trailing payload after EOI.
      [{ name: "a.jpg", type: "image/jpeg", data: b64(new Uint8Array([...jpeg(), 0x3c, 0x73])) },
        "EC_VAL_FILE_MAGIC"],
    ];
    for (const [photoInput, code] of cases) {
      const verdict = withPhoto(photoInput);
      expect(verdict.ok, code).toBe(false);
      expect(verdict.diagnostics?.some((d) => d.code === code), code).toBe(true);
    }
  });
});

describe("worker e2e with compiled validators and streaming cap", () => {
  const req = (path: string, init: RequestInit = {}) =>
    new Request(`https://shop.example${path}`, init);
  const json = (body: string): RequestInit => ({
    method: "POST", headers: { "content-type": "application/json" }, body,
  });

  it("valid input reaches handler coerced; invalid gets 422 diagnostics", async () => {
    const { worker } = await materialize();
    const item = await worker.fetch(req("/items/42?page=2&verbose=true"), {});
    expect(item.status).toBe(200);
    expect(await item.json()).toEqual({ id: 42, page: 2, verbose: true });

    const created = await worker.fetch(req("/items", json(JSON.stringify({
      ...validBody(), photo: { name: "a.jpg", type: "image/jpeg", data: b64(jpeg()) },
    }))), {});
    expect(created.status).toBe(200);
    expect(await created.json()).toMatchObject({
      id: 7, photo: { type: "image/jpeg", size: jpeg().length, head: [0xff, 0xd8, 0xff] },
    });

    const invalid = await worker.fetch(req("/items", json(JSON.stringify({
      ...validBody(), price: -5,
    }))), {});
    expect(invalid.status).toBe(422);
    const problem = await invalid.json() as { code: string; diagnostics: Diag[] };
    expect(problem.code).toBe("validation_failed");
    expect(problem.diagnostics[0]).toMatchObject({
      code: "EC_VAL_TOO_SMALL", route: "POST /items", path: "body.price",
    });
    expect(problem.diagnostics[0]?.suggestedFix).toContain(">= 0");
  });

  it("duplicate and unicode-escaped duplicate JSON keys reject before validation", async () => {
    const { worker } = await materialize();
    for (const body of [
      `{"text":"a","text":"b"}`,
      `{"text":"a","\\u0074ext":"b"}`,
      `{"text":${JSON.stringify("x".repeat(10))},"nested":{"a":1,"a":2}}`,
    ]) {
      const res = await worker.fetch(req("/echo", json(body)), {});
      expect(res.status).toBe(400);
    }
    // Excessive nesting rejects too.
    const deep = `{"text":${"[".repeat(40)}1${"]".repeat(40)}}`;
    expect((await worker.fetch(req("/echo", json(deep)), {})).status).toBe(400);
  });

  it("streaming cap aborts chunked oversize early without pulling the rest", async () => {
    const { worker } = await materialize();
    let pulls = 0;
    const chunk = new TextEncoder().encode("x".repeat(16384));
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        if (pulls > 20) controller.close();
        else controller.enqueue(chunk);
      },
    });
    const request = new Request("https://shop.example/echo", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: stream,
      // Node fetch requires duplex for stream bodies.
      duplex: "half",
    } as RequestInit);
    const res = await worker.fetch(request, {});
    expect(res.status).toBe(413);
    // 64KiB JSON cap: abort after crossing it, far before 20 chunks.
    expect(pulls).toBeLessThanOrEqual(7);
  });

  it("JSON over 64KiB rejects even when route budget is larger (no file field)", async () => {
    const { worker } = await materialize();
    const big = JSON.stringify({ text: "x".repeat(66000) });
    const res = await worker.fetch(req("/echo", json(big)), {});
    expect(res.status).toBe(413);
    const fits = JSON.stringify({ text: "x".repeat(65000) });
    expect((await worker.fetch(req("/echo", json(fits)), {})).status).toBe(200);
  });
});

describe("generated client", () => {
  it("round-trips through the generated worker with typed problem errors", async () => {
    const { worker, clientMod } = await materialize();
    const createClient = clientMod["createClient"] as (options: unknown) => Record<
      string, (input: unknown) => Promise<unknown>>;
    const EdgecapProblemError = clientMod["EdgecapProblemError"] as new (
      status: number, code: string, diagnostics?: Diag[]) => Error & {
        status: number; code: string; diagnostics: Diag[];
      };
    const client = createClient({
      baseUrl: "https://shop.example/",
      fetch: (url: string, init: RequestInit) => worker.fetch(new Request(url, init), {}),
    });
    expect(Object.keys(client).sort()).toEqual(["getItemsById", "postEcho", "postItems"]);
    await expect(client["getItemsById"]?.({
      params: { id: 42 }, query: { page: 2, verbose: true },
    })).resolves.toEqual({ id: 42, page: 2, verbose: true });
    await expect(client["postItems"]?.({
      body: { ...validBody(), photo: { name: "a.jpg", type: "image/jpeg", size: jpeg().length, bytes: jpeg() } },
    })).resolves.toMatchObject({ id: 7, photo: { type: "image/jpeg", size: jpeg().length } });

    const failure = await client["postItems"]?.({
      body: { ...validBody(), price: -1 },
    }).catch((error: unknown) => error) as InstanceType<typeof EdgecapProblemError>;
    expect(failure).toBeInstanceOf(EdgecapProblemError);
    expect(failure.status).toBe(422);
    expect(failure.code).toBe("validation_failed");
    expect(failure.diagnostics[0]).toMatchObject({ code: "EC_VAL_TOO_SMALL", path: "body.price" });
  });

  it("method names are globally allocated across base/suffix collisions", async () => {
    const collision: Manifest = {
      version: 1,
      routes: ["/foo-bar", "/foo-bar2", "/foo/bar"].map((path, i) => route({
        method: "GET", path,
        output: obj({ route: str(16) }),
        handler: { file: "src/handlers.ts", name: `h${i}` },
      })),
    };
    const { methods } = emitClient(collision);
    expect(new Set(methods).size).toBe(3);
    expect(methods).toEqual(["getFooBar", "getFooBar2", "getFooBar3"]);
    const handlers = [0, 1, 2].map((i) =>
      `export function h${i}() { return { route: "h${i}" }; }`).join("\n");
    const { worker, clientMod } = await materialize(collision, handlers);
    const createClient = clientMod["createClient"] as (options: unknown) => Record<
      string, (input: unknown) => Promise<unknown>>;
    const client = createClient({
      baseUrl: "https://shop.example",
      fetch: (url: string, init: RequestInit) => worker.fetch(new Request(url, init), {}),
    });
    // Sorted route order: /foo-bar, /foo-bar2, /foo/bar.
    await expect(client["getFooBar"]?.({})).resolves.toEqual({ route: "h0" });
    await expect(client["getFooBar2"]?.({})).resolves.toEqual({ route: "h1" });
    await expect(client["getFooBar3"]?.({})).resolves.toEqual({ route: "h2" });
    // The collision manifest's generated worker+client also typecheck
    // strict (a duplicate method declaration would fail here).
    const emitted = emitWorker(collision);
    const dir = await mkdtemp(join(tmpdir(), "edgecap-collision-tsc-"));
    await mkdir(join(dir, "src"), { recursive: true });
    await writeFile(join(dir, "src/handlers.ts"),
      [0, 1, 2].map((i) => `export function h${i}(ctx: any) { return ctx; }`).join("\n"));
    await writeFile(join(dir, "validators.ts"), emitted.validators);
    await writeFile(join(dir, "client.ts"), emitted.client);
    await writeFile(join(dir, "worker.ts"),
      emitted.code.replaceAll("../src/handlers.js", "./src/handlers.js"));
    const program = ts.createProgram(
      [join(dir, "worker.ts"), join(dir, "client.ts")],
      {
        strict: true, noUncheckedIndexedAccess: true, exactOptionalPropertyTypes: true,
        target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext, skipLibCheck: true,
        types: [],
      });
    const diagnostics = ts.getPreEmitDiagnostics(program)
      .filter((d) => d.file?.fileName.startsWith(dir))
      .map((d) => ts.flattenDiagnosticMessageText(d.messageText, " "));
    expect(diagnostics).toEqual([]);
  });

  it("optional root body undefined round-trips client to worker as null", async () => {
    const optional: Manifest = {
      version: 1,
      routes: [route({
        method: "POST", path: "/note",
        input: { body: opt(str(32)) },
        output: obj({ note: opt(str(32)) }),
        handler: { file: "src/handlers.ts", name: "note" },
      })],
    };
    const handlers =
      "export function note(ctx) { return { note: ctx.input.body ?? null }; }";
    const { worker, clientMod } = await materialize(optional, handlers);
    const createClient = clientMod["createClient"] as (options: unknown) => Record<
      string, (input: unknown) => Promise<unknown>>;
    const client = createClient({
      baseUrl: "https://shop.example",
      fetch: (url: string, init: RequestInit) => worker.fetch(new Request(url, init), {}),
    });
    await expect(client["postNote"]?.({ body: undefined })).resolves.toEqual({ note: null });
    await expect(client["postNote"]?.({ body: "hello" })).resolves.toEqual({ note: "hello" });
    // A genuinely missing body still rejects at dispatch, before validation.
    const missing = await worker.fetch(new Request("https://shop.example/note", {
      method: "POST", headers: { "content-type": "application/json" },
    }), {});
    expect(missing.status).toBe(400);
  });

  it("client source is strict-typed and dependency-free", () => {
    const { code, methods } = emitClient(MANIFEST);
    expect(methods).toEqual(["postEcho", "postItems", "getItemsById"]);
    expect(code).not.toMatch(/^import /m);
    expect(code).toContain("status: \"draft\" | \"live\"");
    expect(code).toContain("bytes: Uint8Array");
    expect(code).toContain("Promise<{ id: number; name: string }>");
    // Generated sources parse cleanly as TypeScript.
    for (const source of [code, emitValidators(MANIFEST).code]) {
      const file = ts.createSourceFile("gen.ts", source, ts.ScriptTarget.ES2022, true);
      expect((file as unknown as { parseDiagnostics: unknown[] }).parseDiagnostics).toEqual([]);
    }
  });

  it("generated worker, validators, and client typecheck strict", async () => {
    const emitted = emitWorker(MANIFEST);
    const dir = await mkdtemp(join(tmpdir(), "edgecap-gen-tsc-"));
    await mkdir(join(dir, "src"), { recursive: true });
    await writeFile(join(dir, "src/handlers.ts"),
      "export function getItem(ctx: any) { return ctx; }\n" +
      "export function createItem(ctx: any) { return ctx; }\n" +
      "export function echo(ctx: any) { return ctx; }\n");
    await writeFile(join(dir, "validators.ts"), emitted.validators);
    await writeFile(join(dir, "client.ts"), emitted.client);
    await writeFile(join(dir, "worker.ts"),
      emitted.code.replaceAll("../src/handlers.js", "./src/handlers.js"));
    const program = ts.createProgram(
      [join(dir, "worker.ts"), join(dir, "client.ts")],
      {
        strict: true, noUncheckedIndexedAccess: true, exactOptionalPropertyTypes: true,
        target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext, skipLibCheck: true,
        types: [],
      });
    const diagnostics = ts.getPreEmitDiagnostics(program)
      .filter((d) => d.file?.fileName.startsWith(dir))
      .map((d) => ts.flattenDiagnosticMessageText(d.messageText, " "));
    expect(diagnostics).toEqual([]);
  });
});
