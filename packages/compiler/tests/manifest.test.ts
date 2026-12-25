import { describe, expect, it } from "vitest";
import { extractManifest, type ExtractInput } from "../src/index.js";

const HEADER = `import { defineApp, route, s } from "@edgecap/contract";\n`;
const HANDLER = `export function handler() { return { ok: true }; }\n`;
const OK_ROUTE = `route({ method: "GET", path: "/items", auth: "public", cache: { browser: 60 },
  budget: { internal: 2, external: 0, maxBytes: 1024 },
  input: { query: s.obj({ q: s.opt(s.str({ max: 64 })) }) },
  output: s.obj({ ok: s.bool() }), handler })`;

function app(body: string, extra: Record<string, string> = {}): ExtractInput {
  return {
    entry: "src/app.ts",
    files: { "src/app.ts": `${HEADER}${HANDLER}${body}`, ...extra },
  };
}

const codes = (input: ExtractInput): string[] =>
  extractManifest(input).diagnostics.map((d) => d.code);

describe("compiler manifest extractor (issue #8)", () => {
  it("extracts cross-file routes, const policies, and schema trees", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}
          import { listItems } from "./routes/items.js";
          import { updateItem } from "./routes/admin.js";
          export default defineApp({ routes: [updateItem, listItems] });`,
        "src/routes/items.ts": `${HEADER}
          import { MAX_NAME, pageQuery } from "../shared.js";
          export const listItems = route({ method: "GET", path: "/items", auth: "public",
            cache: { browser: 300, swr: 30, edgeApi: true },
            budget: { internal: 2, external: 0, maxBytes: 1024 },
            input: { query: pageQuery },
            output: s.obj({ items: s.arr(s.obj({ id: s.int({ min: 1 }),
              name: s.str({ max: MAX_NAME }), kind: s.enum(["b", "a"]) }), { max: 50 }) }),
            handler: listHandler });
          function listHandler() { return { items: [] }; }`,
        "src/routes/admin.ts": `${HEADER}
          import { adminBudget } from "../shared.js";
          export const updateItem = route({ method: "PUT", path: "/items/:id",
            auth: { role: "admin" }, cache: "none", budget: adminBudget,
            input: { params: s.obj({ id: s.int({ min: 1 }) }),
                     body: s.obj({ name: s.str({ max: 80 }) }) },
            output: s.obj({ ok: s.bool() }),
            handler: async () => ({ ok: true }) });`,
        "src/shared.ts": `${HEADER}
          export const MAX_NAME = 80;
          export const pageQuery = s.obj({ cursor: s.opt(s.str({ max: 64 })),
            limit: s.opt(s.int({ min: 1, max: 50 })) });
          export const adminBudget = { internal: 2, external: 0, maxBytes: 4096 };`,
      },
    });
    expect(result.diagnostics).toEqual([]);
    expect(result.ok).toBe(true);
    expect(result.manifest?.routes.map((r) => `${r.method} ${r.path}`)).toEqual([
      "GET /items",
      "PUT /items/:id",
    ]);
    const [list, update] = result.manifest!.routes;
    expect(list?.cache).toEqual({ browser: 300, swr: 30, edgeApi: true });
    expect(list?.handler).toEqual({ file: "src/routes/items.ts", name: "listHandler" });
    expect(update?.auth).toEqual({ role: "admin" });
    expect(update?.params).toEqual(["id"]);
    expect(update?.handler).toEqual({ file: "src/routes/admin.ts", name: null });
    expect(result.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(result.manifestJson?.endsWith("\n")).toBe(true);
  });

  it("shuffled route/key/file order yields byte-identical manifest + sha", () => {
    const routeA = (order: boolean): string => order
      ? `export const a = route({ method: "GET", path: "/a", auth: "public", cache: "none",
           budget: { internal: 1, external: 0, maxBytes: 512 }, input: {},
           output: s.obj({ ok: s.bool(), n: s.int() }), handler });`
      : `export const a = route({ handler, output: s.obj({ n: s.int(), ok: s.bool() }),
           input: {}, budget: { maxBytes: 512, external: 0, internal: 1 },
           cache: "none", auth: "public", path: "/a", method: "GET" });`;
    const routeB = `export const b = route({ method: "POST", path: "/b", auth: "session",
      cache: "none", budget: { internal: 1, external: 0, maxBytes: 512 },
      input: { body: s.obj({ kind: s.enum(["x", "y"]) }) },
      output: s.obj({ ok: s.bool() }), handler });`;
    const first = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import { a } from "./a.js"; import { b } from "./b.js";
          export default defineApp({ routes: [a, b] });`,
        "src/a.ts": `${HEADER}${HANDLER}${routeA(true)}`,
        "src/b.ts": `${HEADER}${HANDLER}${routeB}`,
      },
    });
    const shuffled = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/b.ts": `${HEADER}${HANDLER}${routeB.replace('["x", "y"]', '["y", "x"]')}`,
        "src/a.ts": `${HEADER}${HANDLER}${routeA(false)}`,
        "src/app.ts": `${HEADER}import { b } from "./b.js"; import { a } from "./a.js";
          export default defineApp({ routes: [b, a] });`,
      },
    });
    expect(first.ok).toBe(true);
    expect(shuffled.ok).toBe(true);
    expect(shuffled.manifestJson).toBe(first.manifestJson);
    expect(shuffled.sha256).toBe(first.sha256);
  });

  it("supports namespace contract imports and route aliases", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `import * as ec from "@edgecap/contract";
          ${HANDLER}
          const list = ec.route({ method: "GET", path: "/items", auth: "public",
            cache: "none", budget: { internal: 1, external: 0, maxBytes: 512 },
            input: {}, output: ec.s.obj({ ok: ec.s.bool() }), handler });
          export default ec.defineApp({ routes: [list] });`,
      },
    });
    expect(result.diagnostics).toEqual([]);
    expect(result.manifest?.routes).toHaveLength(1);
  });

  const illegal: [string, ExtractInput, string][] = [
    ["EC001 spread in route config",
      app(`const base = { auth: "public" };
           export default defineApp({ routes: [route({ ...base, method: "GET", path: "/x",
             cache: "none", budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC001"],
    ["EC001 spread in routes array",
      app(`const more = [${OK_ROUTE}];
           export default defineApp({ routes: [...more] });`),
      "EC001"],
    ["EC002 computed path",
      app(`const p = "/items";
           export default defineApp({ routes: [route({ method: "GET", path: p + "/x",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC002"],
    ["EC002 helper-call schema",
      app(`function makeSchema() { return s.obj({ ok: s.bool() }); }
           export default defineApp({ routes: [route({ method: "GET", path: "/x",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: makeSchema(), handler })] });`),
      "EC002"],
    ["EC002 mutable let budget",
      app(`let budget = { internal: 1, external: 0, maxBytes: 512 };
           export default defineApp({ routes: [route({ method: "GET", path: "/x",
             auth: "public", cache: "none", budget,
             input: {}, output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC002"],
    ["EC003 dynamic registration via map",
      app(`const defs = ["/a", "/b"];
           export default defineApp({ routes: defs.map((path) => route({ method: "GET", path,
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: s.obj({ ok: s.bool() }), handler })) });`),
      "EC003"],
    ["EC003 no defineApp",
      app(`export const only = ${OK_ROUTE};`),
      "EC003"],
    ["EC003 two defineApp calls",
      app(`export const one = defineApp({ routes: [${OK_ROUTE}] });
           export const two = defineApp({ routes: [${OK_ROUTE}] });`),
      "EC003"],
    ["EC004 duplicate route",
      app(`export default defineApp({ routes: [${OK_ROUTE}, ${OK_ROUTE}] });`),
      "EC004"],
    ["EC005 param name conflict same shape",
      app(`const byId = route({ method: "GET", path: "/items/:id", auth: "public",
             cache: "none", budget: { internal: 1, external: 0, maxBytes: 512 },
             input: { params: s.obj({ id: s.int() }) },
             output: s.obj({ ok: s.bool() }), handler });
           const bySlug = route({ method: "GET", path: "/items/:slug", auth: "public",
             cache: "none", budget: { internal: 1, external: 0, maxBytes: 512 },
             input: { params: s.obj({ slug: s.str({ max: 64 }) }) },
             output: s.obj({ ok: s.bool() }), handler });
           export default defineApp({ routes: [byId, bySlug] });`),
      "EC005"],
    ["EC005 params schema mismatch",
      app(`export default defineApp({ routes: [route({ method: "GET", path: "/items/:id",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: { params: s.obj({ slug: s.str({ max: 64 }) }) },
             output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC005"],
    ["EC006 regex path",
      app(`export default defineApp({ routes: [route({ method: "GET",
             path: "/items/:id(\\\\d+)", auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: { params: s.obj({ id: s.int() }) },
             output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC006"],
    ["EC006 wildcard path",
      app(`export default defineApp({ routes: [route({ method: "GET", path: "/files/*",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC006"],
    ["EC007 auth + public cache",
      app(`export default defineApp({ routes: [route({ method: "GET", path: "/me",
             auth: "session", cache: { browser: 60 },
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC007"],
    ["EC007 missing budget field",
      app(`export default defineApp({ routes: [route({ method: "GET", path: "/x",
             auth: "public", cache: "none", input: {},
             output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC007"],
    ["EC008 unbounded s.str",
      app(`export default defineApp({ routes: [route({ method: "GET", path: "/x",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: s.obj({ name: s.str({}) }), handler })] });`),
      "EC008"],
    ["EC008 file over 256 KiB / PDF type",
      app(`export default defineApp({ routes: [route({ method: "POST", path: "/up",
             auth: "session", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: { body: s.obj({ f: s.file({ max: 999999, types: ["application/pdf"] }) }) },
             output: s.obj({ ok: s.bool() }), handler })] });`),
      "EC008"],
    ["EC008 forged schema descriptor",
      app(`export default defineApp({ routes: [route({ method: "GET", path: "/x",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: { kind: "obj", shape: {} }, handler })] });`),
      "EC008"],
    ["EC009 forged local route factory",
      { entry: "src/app.ts", files: { "src/app.ts": `
          import { defineApp, s } from "@edgecap/contract";
          ${HANDLER}
          function route(config) { return config; }
          export default defineApp({ routes: [route({ method: "GET", path: "/x",
            auth: "public", cache: "none",
            budget: { internal: 1, external: 0, maxBytes: 512 },
            input: {}, output: s.obj({ ok: s.bool() }), handler })] });` } },
      "EC009"],
    ["EC009 unresolved route import",
      app(`import { ghost } from "./ghost.js";
           export default defineApp({ routes: [ghost] });`),
      "EC009"],
    ["EC009 circular const schema",
      app(`const a = b; const b = a;
           export default defineApp({ routes: [route({ method: "GET", path: "/x",
             auth: "public", cache: "none",
             budget: { internal: 1, external: 0, maxBytes: 512 },
             input: {}, output: a, handler })] });`),
      "EC009"],
  ];

  it.each(illegal)("%s is rejected fail-closed", (_name, input, code) => {
    const result = extractManifest(input);
    expect(result.ok).toBe(false);
    expect(result.manifest).toBeUndefined();
    expect(result.manifestJson).toBeUndefined();
    expect(codes(input)).toContain(code);
    for (const diagnostic of result.diagnostics) {
      expect(diagnostic.severity).toBe("error");
      expect(diagnostic.file).toMatch(/\.ts$/);
      expect(diagnostic.line).toBeGreaterThanOrEqual(1);
      expect(diagnostic.fix.length).toBeGreaterThan(0);
    }
  });

  it("rejects __proto__ literal keys (prototype-setting JS semantics)", () => {
    const literal = extractManifest(app(
      `export default defineApp({ routes: [route({ method: "POST", path: "/x",
         auth: "session", cache: "none",
         budget: { internal: 1, external: 0, maxBytes: 512 },
         input: { body: s.obj({ "__proto__": s.str({ max: 8 }) }) },
         output: s.obj({ ok: s.bool() }), handler })] });`,
    ));
    expect(literal.ok).toBe(false);
    expect(literal.diagnostics.map((d) => d.code)).toContain("EC002");
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("Dot R1: conditional defineApp registration is EC003", () => {
    const result = extractManifest(app(
      `const enabled = true;
       export const app = enabled ? defineApp({ routes: [${OK_ROUTE}] }) : null;`,
    ));
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC003");
  });

  it("Dot R1: imported const routes mutated after declaration is EC003", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import { routes } from "./routes.js";
          export default defineApp({ routes });`,
        "src/routes.ts": `${HEADER}${HANDLER}
          export const routes = [${OK_ROUTE}];
          routes.push(${OK_ROUTE});`,
      },
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC003");
  });

  it("Dot R1: top-level side effect in imported module is EC003", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import { list } from "./r.js";
          export default defineApp({ routes: [list] });`,
        "src/r.ts": `${HEADER}${HANDLER}
          console.log("boot");
          export const list = ${OK_ROUTE};`,
      },
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC003");
  });

  it("Dot R1: namespace handler must be callable", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import * as handlers from "./h.js";
          export default defineApp({ routes: [route({ method: "GET", path: "/x",
            auth: "public", cache: "none",
            budget: { internal: 1, external: 0, maxBytes: 512 },
            input: {}, output: s.obj({ ok: s.bool() }), handler: handlers.notFn })] });`,
        "src/h.ts": `export const notFn = 42;`,
      },
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC009");
  });

  it("Dot R1: duplicate normalized / escaping source paths are EC009", () => {
    const duplicate = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}${HANDLER}export default defineApp({ routes: [${OK_ROUTE}] });`,
        "./src/app.ts": `${HEADER}export default defineApp({ routes: [] });`,
      },
    });
    expect(duplicate.ok).toBe(false);
    expect(duplicate.diagnostics.map((d) => d.code)).toContain("EC009");
    const escaping = extractManifest({
      entry: "../app.ts",
      files: { "../app.ts": `${HEADER}export default defineApp({ routes: [] });` },
    });
    expect(escaping.ok).toBe(false);
    expect(escaping.diagnostics.map((d) => d.code)).toContain("EC009");
  });


  it("Dot R2: unused import side-effect module enters validation", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import { routes } from "./routes.js";
          import { unused } from "./side.js";
          export default defineApp({ routes });`,
        "src/routes.ts": `${HEADER}${HANDLER}
          export const routes = [${OK_ROUTE}];`,
        "src/side.ts": `import { routes } from "./routes.js";
          export const unused = 1;
          routes.push(routes[0]);`,
      },
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC003");
  });

  it("Dot R2: barrel re-export side-effect module enters validation", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import { routes } from "./routes.js";
          import { unused } from "./barrel.js";
          export default defineApp({ routes });`,
        "src/routes.ts": `${HEADER}${HANDLER}
          export const routes = [${OK_ROUTE}];`,
        "src/barrel.ts": `export { unused } from "./side.js";`,
        "src/side.ts": `import { routes } from "./routes.js";
          export const unused = 1;
          routes.length = 0;`,
      },
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC003");
  });

  it("Dot R2: type-only import of side-effect module is erased, allowed", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import type { Unused } from "./side.js";
          ${HANDLER}
          export default defineApp({ routes: [${OK_ROUTE}] });`,
        "src/side.ts": `export interface Unused { x: number }
          console.log("never evaluated via type-only import");`,
      },
    });
    expect(result.diagnostics).toEqual([]);
    expect(result.ok).toBe(true);
  });

  it("Dot R2: above-root relative import never clamps to a root file", () => {
    const result = extractManifest({
      entry: "src/app.ts",
      files: {
        "src/app.ts": `${HEADER}import { ghost } from "../../ghost.js";
          ${HANDLER}
          export default defineApp({ routes: [${OK_ROUTE}] });`,
        "ghost.ts": `export const ghost = 1;`,
      },
    });
    expect(result.ok).toBe(false);
    expect(result.diagnostics.map((d) => d.code)).toContain("EC009");
  });

  it("diagnostics carry exact file:line of the offending spread", () => {
    const result = extractManifest(app(
      `const base = { auth: "public" };\n` +
      `export default defineApp({ routes: [route({ ...base, method: "GET", path: "/x",\n` +
      `  cache: "none", budget: { internal: 1, external: 0, maxBytes: 512 },\n` +
      `  input: {}, output: s.obj({ ok: s.bool() }), handler })] });`,
    ));
    const spread = result.diagnostics.find((d) => d.code === "EC001");
    expect(spread?.file).toBe("src/app.ts");
    // HEADER(1) + HANDLER(1) + const base(1) => spread on line 4.
    expect(spread?.line).toBe(4);
  });
});
