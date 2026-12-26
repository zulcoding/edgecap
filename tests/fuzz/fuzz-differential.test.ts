/**
 * Security fuzz / differential suite (issue #11) — local only, no
 * live Cloudflare, no network, no timing assertions.
 *
 * Seeded deterministic corpus, >=15,000 cases across six families,
 * each checked against an independent oracle or a fail-closed
 * expectation derived from the spec (not from the implementation):
 *
 *   router     4,000  generated-worker dispatch vs routing oracle
 *   validator  4,000  compiled validators vs schema oracle
 *   extractor  1,500  manifest determinism under shuffled input
 *   checker    2,500  safe-mode mutation fuzz (EC110 / EC101)
 *   emitter    1,500  malformed URL/JSON body handling
 *   export     1,500  zip-slip / SQL-injection / secret-leak mutations
 *
 * Known checker gaps found by this corpus are asserted explicitly
 * (GAP_NO_EC110: ctx.env.* and process.env.<NAME> in handlers are
 * not flagged EC110 today) so a checker fix flips them loudly.
 *
 * Seed: EDGECAP_FUZZ_SEED env, default fixed; printed with the case
 * counts. A failure writes a JSON repro artifact (seed, family, case
 * index, minimized input fields, expected vs actual) to
 * EDGECAP_FUZZ_ARTIFACT or <tmpdir>/edgecap-fuzz-failure.json and
 * fails with that path in the message. Re-running with the same seed
 * reproduces the exact corpus.
 */
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
import { afterAll, describe, expect, it } from "vitest";
import { checkSourceFiles } from "../../packages/checker/src/index.js";
import {
  emitValidators,
  emitWorker,
  extractManifest,
  type Manifest,
  type ManifestRoute,
  type ManifestSchema,
} from "../../packages/compiler/src/index.js";
import {
  crc32,
  exportDatabaseSql,
  importDatabaseSql,
  readZip,
  type SqlRow,
} from "../../packages/export/src/index.js";

// ---------------------------------------------------------------- PRNG
const SEED = Number(process.env["EDGECAP_FUZZ_SEED"] ?? "20261226") >>> 0;

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

class Rng {
  constructor(private next: () => number) {}
  float(): number {
    return this.next();
  }
  int(lo: number, hi: number): number {
    return lo + Math.floor(this.next() * (hi - lo + 1));
  }
  pick<T>(items: readonly T[]): T {
    return items[Math.floor(this.next() * items.length)] as T;
  }
  chance(p: number): boolean {
    return this.next() < p;
  }
  shuffle<T>(items: readonly T[]): T[] {
    const out = [...items];
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(this.next() * (i + 1));
      [out[i], out[j]] = [out[j] as T, out[i] as T];
    }
    return out;
  }
  word(len: number): string {
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-";
    let s = "";
    for (let i = 0; i < len; i++) s += alphabet[this.int(0, alphabet.length - 1)];
    return s;
  }
}

const rng = new Rng(mulberry32(SEED));
const counts: Record<string, number> = {};
const startedAt = performance.now();

afterAll(() => {
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  console.info(
    `[fuzz] seed=${SEED} cases=${total} ` +
      Object.entries(counts)
        .map(([k, v]) => `${k}=${v}`)
        .join(" ") +
      ` runtimeMs=${Math.round(performance.now() - startedAt)}`,
  );
});

// ------------------------------------------------------- failure artifact
/** Typed encoding so repro artifacts preserve undefined/NaN/-0/bigint
 *  instead of JSON round-trip collapsing them to null/absent. */
function encodeForArtifact(value: unknown): unknown {
  if (value === undefined) return { $type: "undefined" };
  if (typeof value === "number" && !Number.isFinite(value)) {
    return { $type: "number", value: String(value) };
  }
  if (typeof value === "number" && Object.is(value, -0)) {
    return { $type: "number", value: "-0" };
  }
  if (typeof value === "bigint") return { $type: "bigint", value: String(value) };
  if (Array.isArray(value)) return value.map(encodeForArtifact);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([k, v]) => [
        k,
        encodeForArtifact(v),
      ]),
    );
  }
  return value;
}

function failCase(
  family: string,
  index: number,
  input: unknown,
  expected: unknown,
  actual: unknown,
): never {
  const artifactPath =
    process.env["EDGECAP_FUZZ_ARTIFACT"] ??
    join(tmpdir(), "edgecap-fuzz-failure.json");
  const repro = {
    seed: SEED,
    family,
    index,
    input: encodeForArtifact(input),
    expected: encodeForArtifact(expected),
    actual: encodeForArtifact(actual),
  };
  try {
    writeFileSync(artifactPath, JSON.stringify(repro, null, 2) + "\n");
  } catch {
    // Artifact is best-effort; the assertion message carries the case.
  }
  throw new Error(
    `fuzz mismatch family=${family} index=${index} seed=${SEED} ` +
      `artifact=${artifactPath} input=${JSON.stringify(encodeForArtifact(input))} ` +
      `expected=${JSON.stringify(encodeForArtifact(expected))} ` +
      `actual=${JSON.stringify(encodeForArtifact(actual))}`,
  );
}

function check(
  cond: boolean,
  family: string,
  index: number,
  input: unknown,
  expected: unknown,
  actual: unknown,
): void {
  if (!cond) failCase(family, index, input, expected, actual);
}

/** Key-order-insensitive canonical form for value comparison. */
function canon(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(canon).join(",") + "]";
  if (typeof value === "object" && value !== null) {
    return (
      "{" +
      Object.entries(value as Record<string, unknown>)
        .sort(([a], [b]) => (a < b ? -1 : 1))
        .map(([k, v]) => JSON.stringify(k) + ":" + canon(v))
        .join(",") +
      "}"
    );
  }
  return JSON.stringify(value) ?? "undefined";
}

// -------------------------------------------------- generated-code loading
function transpile(source: string): string {
  return ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
}

function stripModule(source: string): string {
  return transpile(source)
    .replace(/^import[\s\S]*?;\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?function|const|let|class)/gm, "")
    .replace(/^export\s*\{[^}]*\};?\s*$/gm, "");
}

type WorkerFetch = (
  request: Request,
  env: Record<string, unknown>,
) => Promise<Response>;

/** Assemble emitted worker + validators + stub handlers in one scope.
 *  Stubs are bound by MANIFEST handler identity: the import alias in
 *  emitted code is parsed separately and each stub reports the
 *  manifest handler name it was imported as. The oracle expects the
 *  handler name from the manifest route definition, never from the
 *  emitted route table, so a swapped alias in the table dispatches
 *  the wrong identity and fails (mutation-tested below). */
function materializeWorker(
  manifest: Manifest,
  mutateCode?: (code: string) => string,
): WorkerFetch {
  const emitted = emitWorker(manifest);
  const code = mutateCode ? mutateCode(emitted.code) : emitted.code;
  const aliasName = new Map<string, string>();
  for (const m of code.matchAll(
    /import \{ (\w+) as (h\d+) \} from "[^"]+";/g,
  )) {
    aliasName.set(m[2] as string, m[1] as string);
  }
  for (const m of code.matchAll(/import (h\d+) from "[^"]+";/g)) {
    aliasName.set(m[1] as string, "default");
  }
  const manifestNames = new Set(
    manifest.routes.map((r) => r.handler.name ?? "default"),
  );
  const importedNames = new Set(aliasName.values());
  if (
    manifestNames.size !== importedNames.size ||
    [...manifestNames].some((n) => !importedNames.has(n))
  ) {
    throw new Error(
      `emitted handler imports ${JSON.stringify([...importedNames])} ` +
        `!= manifest handler names ${JSON.stringify([...manifestNames])}`,
    );
  }
  const handlers = [...aliasName.entries()]
    .map(
      ([alias, name]) =>
        `const ${alias} = async (ctx) => ({ handler: ${JSON.stringify(name)}, ` +
        `params: ctx.input.params, query: ctx.input.query, body: ctx.input.body ?? null });`,
    )
    .join("\n");
  const workerBody = stripModule(code).replace(
    /export\s+default\s*\{/,
    "const __worker = {",
  );
  // Validators and worker both declare ROUTES/TITLES-style names;
  // scope validators in an IIFE exposing only validateInput.
  const validatorsScoped =
    `const validateInput = (() => {\n${stripModule(emitted.validators)}\n` +
    `return validateInput;\n})();`;
  const factory = new Function(
    `${validatorsScoped}\n${handlers}\n${workerBody}\nreturn __worker;`,
  ) as () => { fetch: WorkerFetch };
  return factory().fetch;
}

const route = (
  partial: Partial<ManifestRoute> &
    Pick<ManifestRoute, "method" | "path" | "handler">,
): ManifestRoute => ({
  params: [],
  auth: "public",
  cache: "none",
  budget: { internal: 10, external: 0, maxBytes: 16384 },
  input: {},
  output: { kind: "obj", shape: { ok: { kind: "bool" } } },
  ...partial,
});

const fuzzManifest: Manifest = {
  version: 1,
  routes: [
    route({
      method: "GET",
      path: "/api/products",
      cache: { browser: 60 },
      input: {
        query: {
          kind: "obj",
          shape: {
            q: { kind: "opt", inner: { kind: "str", max: 80 } },
            limit: { kind: "opt", inner: { kind: "int", min: 0, max: 50 } },
          },
        },
      },
      handler: { file: "src/handlers.ts", name: "listProducts" },
    }),
    route({
      method: "GET",
      path: "/api/products/featured",
      handler: { file: "src/handlers.ts", name: "featured" },
    }),
    route({
      method: "GET",
      path: "/api/products/:slug",
      params: ["slug"],
      input: {
        params: {
          kind: "obj",
          shape: { slug: { kind: "str", min: 1, max: 120 } },
        },
      },
      handler: { file: "src/handlers.ts", name: "getProduct" },
    }),
    route({
      method: "GET",
      path: "/api/search/:q",
      params: ["q"],
      input: {
        params: { kind: "obj", shape: { q: { kind: "str", min: 1, max: 80 } } },
      },
      handler: { file: "src/handlers.ts", name: "search" },
    }),
    route({
      method: "POST",
      path: "/api/inquiries",
      input: {
        body: {
          kind: "obj",
          shape: {
            name: { kind: "str", min: 1, max: 80 },
            message: { kind: "str", min: 1, max: 1000 },
          },
        },
      },
      handler: { file: "src/handlers.ts", name: "createInquiry" },
    }),
    route({
      method: "PUT",
      path: "/api/admin/products/:id",
      params: ["id"],
      auth: { role: "owner" },
      input: {
        params: { kind: "obj", shape: { id: { kind: "str", min: 1, max: 64 } } },
        body: {
          kind: "obj",
          shape: { name: { kind: "str", min: 1, max: 160 } },
        },
      },
      handler: { file: "src/handlers.ts", name: "updateProduct" },
    }),
    route({
      method: "GET",
      path: "/api/ping",
      handler: { file: "src/handlers.ts", name: "pingGet" },
    }),
    route({
      method: "HEAD",
      path: "/api/ping",
      handler: { file: "src/handlers.ts", name: "pingHead" },
    }),
  ],
};

// ============================================================ router oracle
interface OracleResult {
  status: number;
  handler?: string;
  params?: Record<string, string>;
  query?: Record<string, unknown>;
  allow?: string[];
}

/** Independent routing oracle, written from the dispatch spec. */
function routerOracle(method: string, rawUrl: string): OracleResult {
  const href = new URL(rawUrl).href;
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]+([^?#]*)/i.exec(href);
  const raw = !m || m[1] === "" ? "/" : (m[1] as string);
  const rejected =
    raw.includes("\\") ||
    raw.includes("//") ||
    /%2f|%5c|%00|%2e/i.test(raw) ||
    /%(?![0-9a-f]{2})/i.test(raw) ||
    raw
      .split("/")
      .some(
        (seg) =>
          seg === "." ||
          seg === ".." ||
          [...seg].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f),
      );
  if (rejected) return { status: 400 };
  const segments = raw === "/" ? [] : raw.slice(1).split("/");

  const matches: Array<{ r: ManifestRoute; params: Record<string, string> }> = [];
  for (const r of fuzzManifest.routes) {
    const want = r.path.slice(1).split("/");
    if (want.length !== segments.length) continue;
    const params: Record<string, string> = {};
    let ok = true;
    for (let i = 0; i < want.length; i++) {
      const w = want[i] as string;
      const got = segments[i] as string;
      if (w.startsWith(":")) {
        let decoded: string;
        try {
          decoded = decodeURIComponent(got);
        } catch {
          ok = false;
          break;
        }
        if (
          decoded.length === 0 ||
          decoded.length > 512 ||
          decoded.includes("/") ||
          decoded.includes("\\")
        ) {
          ok = false;
          break;
        }
        params[w.slice(1)] = decoded;
      } else if (w !== got) {
        ok = false;
        break;
      }
    }
    if (ok) matches.push({ r, params });
  }
  const specificity = (r: ManifestRoute) =>
    r.path
      .slice(1)
      .split("/")
      .filter((s) => !s.startsWith(":")).length;
  matches.sort((a, b) => specificity(b.r) - specificity(a.r));
  if (matches.length === 0) return { status: 404 };

  const allowSet = new Set(matches.map((x) => x.r.method));
  if (allowSet.has("GET")) allowSet.add("HEAD");
  allowSet.add("OPTIONS");
  const allow = [...allowSet].sort();
  if (method === "OPTIONS") return { status: 204, allow };
  const match =
    matches.find((x) => x.r.method === method) ??
    (method === "HEAD" ? matches.find((x) => x.r.method === "GET") : undefined);
  if (!match) return { status: 405, allow };
  const r = match.r;
  if (r.auth !== "public") return { status: 401 }; // corpus sends no token

  const queryKeys =
    r.input.query?.kind === "obj" ? Object.keys(r.input.query.shape ?? {}) : [];
  const query: Record<string, unknown> = {};
  for (const [key, value] of new URL(href).searchParams) {
    if (!queryKeys.includes(key)) return { status: 400 };
    if (key in query) return { status: 400 };
    if (value.length > 2048) return { status: 400 };
    query[key] = value;
  }
  // Validator semantics for this manifest's params/query schemas.
  const paramMax: Record<string, number> = { slug: 120, q: 80, id: 64 };
  for (const [key, value] of Object.entries(match.params)) {
    const max = paramMax[key];
    if (max !== undefined && [...value].length > max) return { status: 422 };
  }
  if (typeof query["q"] === "string" && [...(query["q"] as string)].length > 80) {
    return { status: 422 };
  }
  if (typeof query["limit"] === "string") {
    const v = query["limit"] as string;
    if (!/^-?(0|[1-9][0-9]*)$/.test(v)) return { status: 422 };
    const n = Number(v);
    if (n < 0 || n > 50) return { status: 422 };
    query["limit"] = n;
  }
  return {
    status: 200,
    handler: r.handler.name ?? "default",
    params: match.params,
    query,
  };
}

describe("fuzz differential (issue #11)", { timeout: 60_000 }, () => {
  it("router dispatch vs oracle (4000 cases)", async () => {
    const fetchWorker = materializeWorker(fuzzManifest);
    const methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    const bases = [
      "/api/products",
      "/api/products/featured",
      "/api/products/kopi-arabika",
      "/api/search/teh",
      "/api/inquiries",
      "/api/admin/products/p-1",
      "/api/ping",
      "/api/unknown",
      "/",
      "/api",
    ];
    const segMutations = [
      "featured", "FEATURED", "kopi%20arabika", "a%2Fb", "a%2fb", "a%5Cb",
      "%2e%2e", "..", ".", "%zz", "%", "%41pi", "x".repeat(130),
      "caf%C3%A9", "%E2%9C%93", "a+b", "a%252Fb", "", "products",
      "a%00b", "a%2Eb", "..%2f", "%c0%af", "teh%2fmelati",
    ];
    const queryMutations = [
      "", "?q=kopi", "?limit=10", "?limit=0", "?limit=50", "?limit=51",
      "?limit=-1", "?limit=abc", "?limit=01", "?limit=1.5", "?x=1",
      "?q=a&q=b", "?q=" + "y".repeat(90), "?limit=10&q=teh",
      "?q=%20", "?LIMIT=10", "?limit=", "?q",
    ];
    const N = 4000;
    for (let i = 0; i < N; i++) {
      const method = rng.pick(methods);
      let path = rng.pick(bases);
      const roll = rng.float();
      if (roll < 0.35) {
        const segs = path.split("/");
        segs[rng.int(1, Math.max(1, segs.length - 1))] = rng.pick(segMutations);
        path = segs.join("/");
      } else if (roll < 0.45) {
        path = path + rng.pick(["/", "//", "/extra", "\\", "/..", "/."]);
      } else if (roll < 0.52) {
        path = "/" + rng.word(rng.int(1, 8)) + path;
      }
      const url = "https://fuzz.example" + path + rng.pick(queryMutations);
      const expected = routerOracle(method, url);
      const init: RequestInit = { method };
      if (method === "POST" || method === "PUT" || method === "PATCH") {
        init.headers = { "content-type": "application/json" };
        init.body = JSON.stringify({ name: "Budi", message: "halo" });
      }
      const res = await fetchWorker(new Request(url, init), {});
      const text = await res.text();
      let actual: OracleResult = { status: res.status };
      if (res.status === 200 && method !== "HEAD") {
        const parsed = JSON.parse(text) as {
          handler: string;
          params: Record<string, string>;
          query: Record<string, unknown>;
        };
        actual = {
          status: 200,
          handler: parsed.handler,
          params: parsed.params,
          query: parsed.query,
        };
      }
      if (res.status === 405 || res.status === 204) {
        actual.allow = (res.headers.get("allow") ?? "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
          .sort();
      }
      const input = { method, url };
      check(res.status === expected.status, "router", i, input, expected, actual);
      if (expected.status === 200 && method !== "HEAD") {
        check(
          actual.handler === expected.handler &&
            canon(actual.params) === canon(expected.params) &&
            canon(actual.query) === canon(expected.query),
          "router",
          i,
          input,
          expected,
          actual,
        );
      }
      if (expected.allow) {
        check(
          JSON.stringify(actual.allow) === JSON.stringify(expected.allow),
          "router",
          i,
          input,
          expected,
          actual,
        );
      }
    }
    counts["router"] = N;
  });

  // ---------------------------------------------------------- validator
  it("compiled validators vs schema oracle (4000 cases)", () => {
    const genSchema = (depth: number): ManifestSchema => {
      const kinds =
        depth >= 3
          ? (["str", "int", "num", "bool", "enum"] as const)
          : (["str", "int", "num", "bool", "enum", "arr", "obj", "opt"] as const);
      const kind = rng.pick(kinds);
      switch (kind) {
        case "str": {
          const max = rng.int(1, 24);
          return { kind, max, ...(rng.chance(0.5) ? { min: rng.int(0, max) } : {}) };
        }
        case "int": {
          const min = rng.int(-100, 0);
          return { kind, min, max: min + rng.int(0, 200) };
        }
        case "num": {
          const min = rng.int(-50, 0) / 2;
          return { kind, min, max: min + rng.int(1, 100) / 2 };
        }
        case "bool":
          return { kind };
        case "enum":
          return {
            kind,
            values: rng.shuffle(["draft", "published", "archived", "x", "y"]).slice(0, rng.int(1, 4)),
          };
        case "arr": {
          const max = rng.int(0, 6);
          return {
            kind,
            max,
            ...(rng.chance(0.4) ? { min: rng.int(0, max) } : {}),
            item: genSchema(depth + 1),
          };
        }
        case "obj": {
          const shape: Record<string, ManifestSchema> = {};
          const fields = rng.shuffle(["a", "b", "c", "name", "qty", "note"]);
          for (const f of fields.slice(0, rng.int(1, 4))) {
            shape[f] = genSchema(depth + 1);
          }
          return { kind, shape };
        }
        case "opt": {
          let inner = genSchema(depth + 1);
          while (inner.kind === "opt") inner = genSchema(depth + 1);
          return { kind, inner };
        }
      }
    };

    const validValue = (schema: ManifestSchema): unknown => {
      switch (schema.kind) {
        case "str": {
          const min = schema.min ?? 0;
          const max = schema.max ?? min;
          return rng.word(rng.int(min, Math.min(max, min + 8)));
        }
        case "int":
          return rng.int(schema.min ?? -10, schema.max ?? 10);
        case "num":
          return (rng.int(
            Math.ceil((schema.min ?? -5) * 2),
            Math.floor((schema.max ?? 5) * 2),
          ) / 2);
        case "bool":
          return rng.chance(0.5);
        case "enum":
          return rng.pick(schema.values as string[]);
        case "arr": {
          const min = schema.min ?? 0;
          const n = rng.int(min, Math.min(schema.max ?? min, min + 3));
          return Array.from({ length: n }, () =>
            validValue(schema.item as ManifestSchema),
          );
        }
        case "obj": {
          const out: Record<string, unknown> = {};
          for (const [k, f] of Object.entries(schema.shape ?? {})) {
            if (f.kind === "opt" && rng.chance(0.4)) continue;
            out[k] = validValue(f);
          }
          return out;
        }
        case "opt":
          return rng.chance(0.3)
            ? null
            : validValue(schema.inner as ManifestSchema);
        default:
          return null;
      }
    };

    const mutate = (value: unknown): unknown => {
      const roll = rng.float();
      if (roll < 0.12) return rng.pick([null, 42, "text", true, [], {}, 1.5, -7]);
      if (Array.isArray(value)) {
        const copy = [...value];
        if (roll < 0.4) copy.push(mutate(copy[0] ?? null));
        else if (roll < 0.6 && copy.length) copy[rng.int(0, copy.length - 1)] = mutate(copy[0]);
        else if (roll < 0.8) copy.length = 0;
        else copy.push(...Array.from({ length: 8 }, () => copy[0]));
        return copy;
      }
      if (typeof value === "object" && value !== null) {
        const copy: Record<string, unknown> = { ...(value as Record<string, unknown>) };
        const keys = Object.keys(copy);
        if (roll < 0.35 && keys.length) delete copy[rng.pick(keys)];
        else if (roll < 0.55) copy["unknown_" + rng.word(3)] = 1;
        else if (roll < 0.8 && keys.length) {
          const k = rng.pick(keys);
          copy[k] = mutate(copy[k]);
        } else if (keys.length) {
          const k = rng.pick(keys);
          copy[k] = rng.pick([null, undefined, "x".repeat(40), -9999, 9999.5]);
        }
        return copy;
      }
      if (typeof value === "string") {
        return rng.pick([value + "x".repeat(30), "", 123, null, value.toUpperCase()]);
      }
      if (typeof value === "number") {
        return rng.pick([value + 10000, value - 10000, value + 0.5, "42", null, NaN]);
      }
      return rng.pick([null, "true", 0, 1]);
    };

    // Independent schema oracle (spec semantics).
    const oracle = (
      schema: ManifestSchema,
      value: unknown,
    ): { ok: boolean; value?: unknown } => {
      switch (schema.kind) {
        case "str": {
          if (typeof value !== "string") return { ok: false };
          const n = [...value].length;
          if (schema.min !== undefined && n < schema.min) return { ok: false };
          if (schema.max !== undefined && n > schema.max) return { ok: false };
          return { ok: true, value };
        }
        case "int": {
          if (typeof value !== "number" || !Number.isSafeInteger(value)) return { ok: false };
          if (schema.min !== undefined && value < schema.min) return { ok: false };
          if (schema.max !== undefined && value > schema.max) return { ok: false };
          return { ok: true, value };
        }
        case "num": {
          if (typeof value !== "number" || !Number.isFinite(value)) return { ok: false };
          if (schema.min !== undefined && value < schema.min) return { ok: false };
          if (schema.max !== undefined && value > schema.max) return { ok: false };
          return { ok: true, value };
        }
        case "bool":
          return typeof value === "boolean" ? { ok: true, value } : { ok: false };
        case "enum":
          return typeof value === "string" && (schema.values ?? []).includes(value)
            ? { ok: true, value }
            : { ok: false };
        case "arr": {
          if (!Array.isArray(value)) return { ok: false };
          if (schema.min !== undefined && value.length < schema.min) return { ok: false };
          if (schema.max !== undefined && value.length > schema.max) return { ok: false };
          const out: unknown[] = [];
          for (const item of value) {
            const r = oracle(schema.item as ManifestSchema, item);
            if (!r.ok) return { ok: false };
            out.push(r.value);
          }
          return { ok: true, value: out };
        }
        case "obj": {
          if (typeof value !== "object" || value === null || Array.isArray(value)) {
            return { ok: false };
          }
          const proto = Object.getPrototypeOf(value) as unknown;
          if (proto !== Object.prototype && proto !== null) return { ok: false };
          const shape = schema.shape ?? {};
          const record = value as Record<string, unknown>;
          for (const key of Object.keys(record)) {
            if (!(key in shape)) return { ok: false };
          }
          const out: Record<string, unknown> = {};
          for (const [key, field] of Object.entries(shape)) {
            const present =
              Object.prototype.hasOwnProperty.call(record, key) &&
              record[key] !== undefined;
            if (field.kind === "opt") {
              if (!present || record[key] === null) continue;
              const r = oracle(field, record[key]);
              if (!r.ok) return { ok: false };
              if (r.value !== undefined) out[key] = r.value;
            } else {
              if (!present) return { ok: false };
              const r = oracle(field, record[key]);
              if (!r.ok) return { ok: false };
              out[key] = r.value;
            }
          }
          return { ok: true, value: out };
        }
        case "opt": {
          if (value === undefined || value === null) return { ok: true, value: undefined };
          return oracle(schema.inner as ManifestSchema, value);
        }
        default:
          return { ok: false };
      }
    };

    const SCHEMAS = 80;
    const PER_SCHEMA = 50;
    const schemas: ManifestSchema[] = Array.from({ length: SCHEMAS }, () => {
      const s = genSchema(0);
      return s.kind === "obj" ? s : { kind: "obj", shape: { v: s } };
    });
    const manifest: Manifest = {
      version: 1,
      routes: schemas.map((schema, i) =>
        route({
          method: "POST",
          path: `/fuzz/${i}`,
          input: { body: schema },
          handler: { file: "src/handlers.ts", name: `h${i}` },
        }),
      ),
    };
    const emitted = emitValidators(manifest);
    const validateInput = new Function(
      `${stripModule(emitted.code)}\nreturn validateInput;`,
    )() as (
      key: string,
      input: { body?: unknown },
      meta: { hasParams: boolean; hasQuery: boolean; hasBody: boolean },
    ) => { ok: boolean; value?: { body: unknown } };

    let index = 0;
    for (let s = 0; s < SCHEMAS; s++) {
      const schema = schemas[s] as ManifestSchema;
      for (let k = 0; k < PER_SCHEMA; k++, index++) {
        const base = validValue(schema);
        const value = rng.chance(0.55) ? mutate(base) : base;
        const expected = oracle(schema, value);
        const actual = validateInput(
          `POST /fuzz/${s}`,
          { body: value },
          { hasParams: false, hasQuery: false, hasBody: true },
        );
        const input = { schema, value };
        check(actual.ok === expected.ok, "validator", index, input, expected.ok, actual.ok);
        if (expected.ok && actual.ok) {
          check(
            canon(actual.value?.body) === canon(expected.value),
            "validator",
            index,
            input,
            expected.value,
            actual.value?.body,
          );
        }
      }
    }
    counts["validator"] = SCHEMAS * PER_SCHEMA;
  });

  // ---------------------------------------------------------- extractor
  it("extractor manifest determinism under shuffle (1500 cases)", () => {
    const N = 1500;
    for (let i = 0; i < N; i++) {
      const routeCount = rng.int(2, 6);
      const defs = Array.from({ length: routeCount }, (_, j) => {
        const method = rng.pick(["GET", "POST", "PUT", "DELETE"]);
        const withParam = rng.chance(0.5);
        const path = `/api/r${j}${withParam ? "/:id" : ""}`;
        const auth = rng.pick(['"public"', '"session"', '{ role: "owner" }']);
        const cache = auth === '"public"' && method === "GET" && rng.chance(0.5)
          ? "{ browser: 60 }"
          : '"none"';
        const params = withParam
          ? "input: { params: s.obj({ id: s.str({ max: 64, min: 1 }) }) },"
          : "input: {},";
        return {
          name: `handler${j}`,
          src:
            `route({ method: "${method}", path: "${path}", auth: ${auth}, ` +
            `cache: ${cache}, budget: { internal: 2, external: 0, maxBytes: 4096 }, ` +
            `${params} output: s.obj({ ok: s.bool() }), handler: handler${j} })`,
        };
      });
      const build = (): Record<string, string> => {
        const app =
          `import { defineApp, route, s } from "@edgecap/contract";\n` +
          `import { ${defs.map((d) => d.name).join(", ")} } from "./handlers.js";\n` +
          (rng.chance(0.5) ? `// shuffled comment ${rng.word(6)}\n` : "") +
          `export default defineApp({ routes: [\n` +
          rng.shuffle(defs).map((d) => "  " + d.src).join(",\n") +
          `\n] });\n`;
        const handlers = rng
          .shuffle(defs)
          .map((d) => `export async function ${d.name}(ctx) { return { ok: true }; }`)
          .join("\n");
        const entries: Array<[string, string]> = [
          ["src/app.ts", app],
          ["src/handlers.ts", handlers],
        ];
        return Object.fromEntries(rng.shuffle(entries));
      };
      const a = extractManifest({ entry: "src/app.ts", files: build() });
      const b = extractManifest({ entry: "src/app.ts", files: build() });
      const input = { routeCount, defs: defs.map((d) => d.src) };
      check(a.ok && b.ok, "extractor", i, input, "both ok", {
        a: a.diagnostics,
        b: b.diagnostics,
      });
      check(
        a.manifestJson === b.manifestJson && a.sha256 === b.sha256,
        "extractor",
        i,
        input,
        a.sha256,
        b.sha256,
      );
      check(
        a.manifest?.routes.length === routeCount,
        "extractor",
        i,
        input,
        routeCount,
        a.manifest?.routes.length,
      );
    }
    counts["extractor"] = N;
  });

  // ------------------------------------------------------------ checker
  it("checker safe-mode mutation fuzz EC110/EC101 (2500 cases)", () => {
    const N = 2500;
    const wrap = (
      pre: string,
      body: string,
      auth = '"public"',
      cache = '"none"',
      method = "GET",
    ): string =>
      `import { route, s } from "@edgecap/contract";\n${pre}\n` +
      `export const r = route({ method: "${method}", path: "/x", auth: ${auth}, ` +
      `cache: ${cache}, budget: { internal: 1, external: 0, maxBytes: 0 }, ` +
      `input: {}, output: s.obj({ ok: s.bool() }), ` +
      `handler: async (ctx) => { ${body} } });`;

    for (let i = 0; i < N; i++) {
      const id = rng.word(rng.int(3, 8)).replace(/-/g, "_");
      const host = `https://${rng.word(6)}.example/${rng.word(4)}`;
      const family = rng.int(0, 21);
      let source: string;
      let files: Array<{ path: string; source: string }> | undefined;
      let expected = "EC110";
      switch (family) {
        case 0:
          source = wrap("", `await fetch("${host}"); return { ok: true };`);
          break;
        case 1:
          // KNOWN GAP (found by this suite, 2026-12-26): checker
          // safe mode does not flag ctx.env.* capability escape
          // (only EC201 warning). Runtime ctx is frozen without env
          // and the contract ctx type has no env field, so this is a
          // checker-coverage gap, not a live escape. Assert current
          // behavior so a checker fix flips this and forces update.
          source = wrap("", `await ctx.env.DB.prepare("SELECT 1").first(); return { ok: true };`);
          expected = "GAP_NO_EC110";
          break;
        case 2:
          source = wrap("", `await caches.default.match("${host}"); return { ok: true };`);
          break;
        case 3:
          source = wrap("", `return new Response("${id}");`);
          break;
        case 4:
          source = wrap(
            `const ${id} = { async go(c) { return fetch("${host}"); } };`,
            `await ${id}.go(ctx); return { ok: true };`,
          );
          break;
        case 5:
          source = wrap(
            `class S${id} { async go(c) { return fetch("${host}"); } } const ${id} = new S${id}();`,
            `await ${id}.go(ctx); return { ok: true };`,
          );
          break;
        case 6:
          source = wrap(
            `function make${id}() { return { async go() { return fetch("${host}"); } }; }`,
            `await make${id}().go(); return { ok: true };`,
          );
          break;
        case 7:
          source = wrap(
            `const ${id} = { async go() { return fetch("${host}"); } };`,
            `await ${id}["go"](); return { ok: true };`,
          );
          break;
        case 8:
          source = wrap("", `const f${id} = fetch; await f${id}("${host}"); return { ok: true };`);
          break;
        case 9:
          source = wrap("", `await globalThis.fetch("${host}"); return { ok: true };`);
          break;
        case 10:
          source = wrap("", `eval("${id}"); return { ok: true };`);
          break;
        case 11:
          source = wrap("", `new Function("return ${rng.int(0, 99)}")(); return { ok: true };`);
          break;
        case 12:
          source = wrap("", `await import("./${id}.js"); return { ok: true };`);
          break;
        case 13:
          source = wrap("", `return { ok: !!(ctx as any).${id} };`);
          break;
        case 14:
          source = wrap(
            `async function load${id}() { return fetch("${host}"); }`,
            `await load${id}(); return { ok: true };`,
          );
          break;
        case 15:
          source = wrap(
            `async function load${id}(env) { return env.DB; }`,
            `await load${id}(ctx.env); return { ok: true };`,
          );
          break;
        case 16:
          // KNOWN GAP (found by this suite, 2026-12-26): checker
          // safe mode does not flag process.env.<NAME> reads in a
          // handler. Under nodejs_compat process.env can carry
          // vars/secrets, so this needs a checker rule; until then
          // assert current behavior so the fix flips this case.
          source = wrap("", `return { ok: !!process.env.${id.toUpperCase().replace(/^[^A-Z_]/, "X")} };`);
          expected = "GAP_NO_EC110";
          break;
        case 17:
          source = wrap("", `const m${id} = require("${id}"); return { ok: !!m${id} };`);
          break;
        case 18: {
          expected = "EC101";
          const auth = rng.pick(['"session"', '{ role: "owner" }']);
          const cache = rng.pick([
            "{ browser: 60 }",
            "{ browser: 60, edgeApi: true }",
            "{ browser: 0, swr: 30 }",
          ]);
          source = wrap("", `return { ok: true };`, auth, cache);
          break;
        }
        case 19: {
          expected = "EC101";
          const method = rng.pick(["POST", "PUT", "PATCH", "DELETE"]);
          source = wrap("", `return { ok: true };`, '"public"', "{ browser: 60 }", method);
          break;
        }
        case 20: {
          source =
            `import { route, s } from "@edgecap/contract";\n` +
            `import * as ${id} from "./svc.js";\n` +
            `export const r = route({ method: "GET", path: "/x", auth: "public", ` +
            `cache: "none", budget: { internal: 1, external: 0, maxBytes: 0 }, ` +
            `input: {}, output: s.obj({ ok: s.bool() }), ` +
            `handler: async (ctx) => { await ${id}.go(); return { ok: true }; } });`;
          files = [
            { path: "src/app.ts", source },
            {
              path: "src/svc.ts",
              source: `export async function go() { return fetch("${host}"); }`,
            },
          ];
          break;
        }
        default:
          source = wrap(
            `const ${id} = { async go() { await caches.default.put("${host}", new Response("x")); } };`,
            `await ${id}.go(); return { ok: true };`,
          );
          break;
      }
      const result = checkSourceFiles({
        files: files ?? [{ path: "src/app.ts", source }],
      });
      const codes = result.diagnostics.map((d) => d.code);
      if (expected === "GAP_NO_EC110") {
        check(
          !codes.includes("EC110" as never),
          "checker",
          i,
          { family, source },
          "known gap: no EC110 today",
          codes,
        );
      } else {
        check(
          !result.ok && codes.includes(expected as never),
          "checker",
          i,
          { family, source },
          expected,
          codes,
        );
      }
    }
    counts["checker"] = N;
  });

  // ------------------------------------------------------------ emitter
  it("emitter malformed JSON/URL body fuzz (1500 cases)", async () => {
    const fetchWorker = materializeWorker(fuzzManifest);
    const N = 1500;
    const validBody = JSON.stringify({ name: "Budi", message: "halo dunia" });
    for (let i = 0; i < N; i++) {
      const family = rng.int(0, 11);
      let body: BodyInit;
      let contentType: string | null = "application/json";
      let expected: number;
      const name = rng.word(rng.int(1, 12));
      switch (family) {
        case 0: // valid control
          body = JSON.stringify({ name, message: rng.word(rng.int(1, 40)) });
          expected = 200;
          break;
        case 1: // duplicate keys, incl. unicode-escaped spelling
          body =
            rng.chance(0.5)
              ? `{"name":"${name}","name":"lain","message":"x"}`
              : `{"name":"${name}","\\u006eame":"lain","message":"x"}`;
          expected = 400;
          break;
        case 2: {
          // nesting depth: >32 rejected 400, shallow wrong-type 422
          const depth = rng.pick([5, 20, 31, 33, 40, 64]);
          body =
            `{"name":${"[".repeat(depth)}1${"]".repeat(depth)},"message":"x"}`;
          expected = depth > 32 ? 400 : 422;
          break;
        }
        case 3: // oversize vs 16384 cap
          body = JSON.stringify({ name, message: "x".repeat(rng.int(17000, 40000)) });
          expected = 413;
          break;
        case 4: // syntactically invalid JSON templates
          body = rng.pick([
            validBody + "garbage",
            validBody.slice(0, -1),
            "{'name':'x','message':'y'}",
            "{name:\"x\",\"message\":\"y\"}",
            '{"name":"x","message":"y",}',
            '{"name":NaN,"message":"y"}',
            '{"name":"x" "message":"y"}',
            "",
            "   ",
            '{"name":"x\ty","message":"z"}',
          ]);
          expected = 400;
          break;
        case 5: // wrong / missing content type
          body = validBody;
          contentType = rng.pick(["text/plain", "application/x-www-form-urlencoded", null]);
          expected = 415;
          break;
        case 6: // valid JSON, wrong shape
          body = rng.pick([
            "[]",
            '"text"',
            "42",
            "null",
            "true",
            JSON.stringify({ name }),
            JSON.stringify({ message: "x" }),
            JSON.stringify({ name, message: "x", extra: 1 }),
            JSON.stringify({ name: "x".repeat(81), message: "y" }),
            JSON.stringify({ name: "", message: "y" }),
            JSON.stringify({ name: 42, message: "y" }),
          ]);
          expected = 422;
          break;
        case 7: {
          // invalid UTF-8 bytes
          const bytes = new TextEncoder().encode(validBody);
          const mutated = new Uint8Array(bytes);
          mutated[rng.int(2, mutated.length - 2)] = rng.pick([0xff, 0xfe, 0xc0, 0x80]);
          body = mutated;
          expected = 400;
          break;
        }
        case 8: {
          // nested duplicate key inside an unknown field object
          body = `{"name":"${name}","message":"x","meta":{"a":1,"a":2}}`;
          expected = 400;
          break;
        }
        case 9: {
          // boundary sizes around the cap
          const pad = rng.pick([16000, 16300, 16350, 16400, 16500]);
          body = JSON.stringify({ name, message: "x".repeat(pad) });
          expected =
            new TextEncoder().encode(body).length > 16384 ? 413 : 422;
          // message max 1000 chars: under cap still fails validation
          if (expected === 422 && pad <= 1000) expected = 200;
          break;
        }
        case 10: {
          // content-type parameters / case variants stay acceptable
          body = validBody;
          contentType = rng.pick([
            "application/json; charset=utf-8",
            "Application/JSON",
            "application/json;charset=UTF-8",
          ]);
          expected = 200;
          break;
        }
        default: {
          // escaped control / lone surrogate spellings in strings
          body = rng.pick([
            '{"name":"a\\u0000b","message":"x"}',
            '{"name":"a\\ud800b","message":"x"}',
            '{"name":"a\\/b","message":"x"}',
          ]);
          expected = 200;
          break;
        }
      }
      const headers: Record<string, string> = {};
      if (contentType !== null) headers["content-type"] = contentType;
      const res = await fetchWorker(
        new Request("https://fuzz.example/api/inquiries", {
          method: "POST",
          headers,
          body,
        }),
        {},
      );
      await res.text();
      check(
        res.status === expected,
        "emitter",
        i,
        {
          family,
          contentType,
          bodyPreview:
            typeof body === "string" ? body.slice(0, 120) : "<bytes>",
          bodyLength:
            typeof body === "string" ? body.length : (body as Uint8Array).length,
        },
        expected,
        res.status,
      );
    }
    counts["emitter"] = N;
  });

  // ------------------------------------------------------------- export
  it("export/import zip-slip, SQL injection, secret leak (1500 cases)", () => {
    const craftZip = (
      entries: Array<{ name: string; data: string; extAttrs?: number; crcOverride?: number }>,
    ): Uint8Array => {
      const locals: Buffer[] = [];
      const centrals: Buffer[] = [];
      let offset = 0;
      for (const entry of entries) {
        const nameBuf = Buffer.from(entry.name);
        const payload = Buffer.from(entry.data);
        const crc = entry.crcOverride ?? crc32(new Uint8Array(payload));
        const local = Buffer.alloc(30);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(20, 4);
        local.writeUInt16LE(0x0800, 6);
        local.writeUInt32LE(crc, 14);
        local.writeUInt32LE(payload.length, 18);
        local.writeUInt32LE(payload.length, 22);
        local.writeUInt16LE(nameBuf.length, 26);
        locals.push(local, nameBuf, payload);
        const central = Buffer.alloc(46);
        central.writeUInt32LE(0x02014b50, 0);
        central.writeUInt16LE((3 << 8) | 20, 4);
        central.writeUInt16LE(20, 6);
        central.writeUInt16LE(0x0800, 8);
        central.writeUInt32LE(crc, 16);
        central.writeUInt32LE(payload.length, 20);
        central.writeUInt32LE(payload.length, 24);
        central.writeUInt16LE(nameBuf.length, 28);
        central.writeUInt32LE((entry.extAttrs ?? (0o100644 << 16)) >>> 0, 38);
        central.writeUInt32LE(offset, 42);
        centrals.push(central, nameBuf);
        offset += local.length + nameBuf.length + payload.length;
      }
      const centralSize = centrals.reduce((n, b) => n + b.length, 0);
      const eocd = Buffer.alloc(22);
      eocd.writeUInt32LE(0x06054b50, 0);
      eocd.writeUInt16LE(entries.length, 8);
      eocd.writeUInt16LE(entries.length, 10);
      eocd.writeUInt32LE(centralSize, 12);
      eocd.writeUInt32LE(offset, 16);
      return new Uint8Array(Buffer.concat([...locals, ...centrals, eocd]));
    };

    const throws = (fn: () => unknown): boolean => {
      try {
        fn();
        return false;
      } catch {
        return true;
      }
    };

    const N = 1500;
    const slipNames = [
      "../evil.txt", "../../evil.txt", "a/../../evil.txt", "/abs.txt",
      "..\\evil.txt", "a\\..\\..\\evil.txt", "C:/evil.txt", "C:\\evil.txt",
      "src/../../../etc/passwd", "..", "../", "a/b/../../../c",
    ];
    const injections = [
      "DROP TABLE products;",
      "DELETE FROM products;",
      "UPDATE products SET name='x';",
      "REPLACE INTO products (id) VALUES (1);",
      "INSERT INTO users (id, email) VALUES (1, 'a@b.c');",
      "INSERT INTO sessions (id) VALUES ('x');",
      "INSERT INTO products (id) SELECT id FROM users;",
      "INSERT INTO products (id) VALUES ((SELECT 1));",
      "ATTACH DATABASE 'x.db' AS x;",
      "PRAGMA writable_schema=ON;",
      "CREATE TRIGGER t AFTER INSERT ON products BEGIN SELECT 1; END;",
      "DROP/**/TABLE products;",
      "INSERT INTO products (id, name) VALUES (1, 'a'), (2, 'b');",
      "INSERT INTO products (id) VALUES (abs(-1));",
      "INSERT INTO products (id, name) VALUES (1, 'a'); DROP TABLE products;",
      "INSERT INTO products (id, name) VALUES (1, 'a''b'); DROP TABLE products;",
      "ALTER TABLE products ADD COLUMN x TEXT;",
      "CREATE TABLE evil (id INTEGER);",
      "INSERT INTO products (id, password_hash) VALUES (1, 'x');",
      "VACUUM;",
    ];

    for (let i = 0; i < N; i++) {
      const family = i % 3;
      if (family === 0) {
        // zip-slip / archive mutations: readZip must throw
        const variant = rng.int(0, 5);
        let archive: Uint8Array;
        let label: string;
        if (variant === 0) {
          label = rng.pick(slipNames);
          archive = craftZip([{ name: label, data: "evil" }]);
        } else if (variant === 1) {
          label = "symlink";
          archive = craftZip([
            { name: "src/link", data: "/etc/passwd", extAttrs: (0o120777 << 16) >>> 0 },
          ]);
        } else if (variant === 2) {
          label = "duplicate";
          archive = craftZip([
            { name: "src/a.txt", data: "one" },
            { name: "src/a.txt", data: "two" },
          ]);
        } else if (variant === 3) {
          label = "bad-crc";
          archive = craftZip([{ name: "src/a.txt", data: "data", crcOverride: 0xdeadbeef }]);
        } else if (variant === 4) {
          label = "truncated";
          const full = craftZip([{ name: "src/a.txt", data: "data" }]);
          archive = full.slice(0, rng.int(10, full.length - 5));
        } else {
          label = "slip-second-entry";
          archive = craftZip([
            { name: "src/ok.txt", data: "ok" },
            { name: rng.pick(slipNames), data: "evil" },
          ]);
        }
        check(throws(() => readZip(archive)), "export", i, { variant, label }, "throw", "accepted");
      } else if (family === 1) {
        // SQL injection mutations: import must throw; valid controls pass
        const header = "-- edgecap-schema-version: 1\n";
        if (rng.chance(0.2)) {
          const table = rng.pick(["products", "categories", "orders", "inquiries"]);
          const tricky = rng.pick(["a;b", "a''b", "x--y", "a/*b*/c", "kopi; DROP"]);
          const sql =
            header +
            `INSERT INTO ${table} (id, name) VALUES (${rng.int(1, 999)}, '${tricky}');\n`;
          const parsed = importDatabaseSql(sql);
          check(
            parsed.schemaVersion === 1,
            "export",
            i,
            { sql },
            "valid import",
            parsed,
          );
        } else {
          const payload = rng.pick(injections);
          const sql =
            rng.chance(0.5)
              ? header + payload + "\n"
              : header +
                `INSERT INTO products (id, name) VALUES (1, 'ok');\n${payload}\n`;
          check(
            throws(() => importDatabaseSql(sql)),
            "export",
            i,
            { sql },
            "throw",
            "accepted",
          );
        }
      } else {
        // secret-leak: forbidden tables/columns never reach the dump
        const marker = `LEAK-${rng.word(10)}`;
        const tables: Record<string, Array<Record<string, unknown>>> = {
          products: [
            { id: 1, name: "Kopi", password_hash: marker, api_token: marker },
          ],
          users: [{ id: 1, email: "a@b.c", password_hash: marker }],
          sessions: [{ id: "s", token_hash: marker }],
          login_attempts: [{ id: 1, note: marker }],
          bootstrap_tokens: [{ token: marker }],
          categories: [{ id: 1, name: "Minuman", secret: marker }],
          site_settings: [{ key: "site_name", value: "Toko" }],
        };
        const sql = exportDatabaseSql(
          1,
          tables as unknown as Record<string, readonly SqlRow[]>,
        );
        check(!sql.includes(marker), "export", i, { marker }, "absent", "leaked");
        check(
          !/INSERT INTO (users|sessions|login_attempts|bootstrap)/.test(sql),
          "export",
          i,
          { sql: sql.slice(0, 200) },
          "catalog tables only",
          "forbidden table dumped",
        );
        // Non-allowlisted setting keys fail closed at export time.
        check(
          throws(() =>
            exportDatabaseSql(1, {
              site_settings: [{ key: "smtp_password", value: marker }],
            } as unknown as Record<string, readonly SqlRow[]>),
          ),
          "export",
          i,
          { marker },
          "throw on non-allowlisted setting key",
          "accepted",
        );
        // Round-trip: the sanitized dump imports cleanly.
        const back = importDatabaseSql(sql);
        check(back.schemaVersion === 1, "export", i, {}, 1, back.schemaVersion);
      }
    }
    counts["export"] = N;
  });

  it("mutation: swapped handler alias in route table is detected", async () => {
    // Swap the handler aliases of two routes in the emitted table.
    // Stubs report manifest handler identity, so dispatch must now
    // disagree with the manifest oracle; if this ever passes, the
    // router oracle has become self-referential again.
    const emitted = emitWorker(fuzzManifest);
    const aliasByName = new Map(
      [...emitted.code.matchAll(/import \{ (\w+) as (h\d+) \} from "[^"]+";/g)].map(
        (m) => [m[1] as string, m[2] as string],
      ),
    );
    const first = aliasByName.get("listProducts") as string;
    const second = aliasByName.get("featured") as string;
    expect(first).toBeTruthy();
    expect(second).toBeTruthy();
    expect(first).not.toBe(second);
    const mutated = materializeWorker(fuzzManifest, (code) =>
      code
        .replace(`handler: ${first}`, "handler: __SWAP__")
        .replace(`handler: ${second}`, `handler: ${first}`)
        .replace("handler: __SWAP__", `handler: ${second}`),
    );
    const res = await mutated(
      new Request("https://fuzz.example/api/products"),
      {},
    );
    const body = (await res.json()) as { handler: string };
    expect(body.handler).not.toBe("listProducts");
    const clean = materializeWorker(fuzzManifest);
    const okRes = await clean(
      new Request("https://fuzz.example/api/products"),
      {},
    );
    expect(((await okRes.json()) as { handler: string }).handler).toBe(
      "listProducts",
    );
  });

  it("corpus accounting: >=15000 seeded cases", () => {
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    expect(total).toBeGreaterThanOrEqual(15000);
    expect(counts).toEqual({
      router: 4000,
      validator: 4000,
      extractor: 1500,
      checker: 2500,
      emitter: 1500,
      export: 1500,
    });
  });
});
