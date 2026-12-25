import { describe, expect, it } from "vitest";
import * as contract from "../packages/contract/src/index.js";
import { defineApp, fail, route, s, sql } from "../packages/contract/src/index.js";

const budget = { internal: 10, external: 0, maxBytes: 16_384 } as const;

describe("contract public surface", () => {
  it("exports exactly defineApp/route/s/fail/sql", () => {
    expect(Object.keys(contract).sort()).toEqual(["defineApp", "fail", "route", "s", "sql"]);
  });
});

describe("s schema descriptors", () => {
  it("records bounded descriptors and freezes them", () => {
    const name = s.str({ max: 80, min: 1 });
    expect(name).toEqual({ kind: "str", max: 80, min: 1 });
    expect(Object.isFrozen(name)).toBe(true);
    expect(s.arr(s.int(), { max: 50 })).toMatchObject({ kind: "arr", max: 50 });
    expect(s.enum(["a", "b"])).toEqual({ kind: "enum", values: ["a", "b"] });
    expect(s.obj({ id: s.int() }).shape).toHaveProperty("id");
    expect(s.opt(s.str({ max: 10 })).kind).toBe("opt");
  });

  it("rejects invalid bounds at construction", () => {
    expect(() => s.str({ max: -1 })).toThrow(RangeError);
    expect(() => s.str({ max: 2.5 })).toThrow(RangeError);
    expect(() => s.str({ max: 5, min: 6 })).toThrow(RangeError);
    expect(() => s.arr(s.bool(), { max: Number.NaN })).toThrow(RangeError);
    expect(() => s.int({ min: 10, max: 1 })).toThrow(RangeError);
    expect(() => s.enum(["a", "a"])).toThrow(RangeError);
  });

  it("enforces the 256 KiB image-only file cap", () => {
    expect(s.file({ max: 256 * 1024 }).max).toBe(256 * 1024);
    expect(() => s.file({ max: 256 * 1024 + 1 })).toThrow(RangeError);
    expect(() => s.file({ max: 0 })).toThrow(RangeError);
    // @ts-expect-error PDF is not an allowed v1 media type.
    expect(() => s.file({ max: 1024, types: ["application/pdf"] })).toThrow(RangeError);
    // @ts-expect-error SVG is not an allowed v1 media type.
    expect(() => s.file({ max: 1024, types: ["image/svg+xml"] })).toThrow(RangeError);
  });
});

describe("route / defineApp descriptors", () => {
  const list = route({
    method: "GET",
    path: "/products",
    auth: "public",
    cache: { browser: 60, swr: 300 },
    budget,
    input: { query: s.obj({ q: s.opt(s.str({ max: 80 })) }) },
    output: s.obj({ items: s.arr(s.str({ max: 80 }), { max: 50 }) }),
    handler: () => ({ items: [] }),
  });

  it("preserves policy fields and freezes the descriptor", () => {
    expect(list.kind).toBe("route");
    expect(list.cache).toEqual({ browser: 60, swr: 300 });
    expect(Object.isFrozen(list)).toBe(true);
    expect(Object.isFrozen(list.budget)).toBe(true);
  });

  it("rejects cacheable authenticated or non-GET routes even via casts", () => {
    expect(() =>
      route({
        method: "GET",
        path: "/me",
        auth: "session",
        // @ts-expect-error authenticated routes must use cache: "none".
        cache: { browser: 60 },
        budget,
        input: {},
        output: s.obj({ ok: s.bool() }),
        handler: () => ({ ok: true }),
      }),
    ).toThrow(TypeError);
    expect(() =>
      route({
        method: "POST",
        path: "/inquiry",
        auth: "public",
        // @ts-expect-error non-GET routes must use cache: "none".
        cache: { browser: 60 },
        budget,
        input: {},
        output: s.obj({ ok: s.bool() }),
        handler: () => ({ ok: true }),
      }),
    ).toThrow(TypeError);
  });

  it("rejects invalid budget, path, role, and non-object params/query", () => {
    const base = {
      method: "GET",
      path: "/x",
      auth: "public",
      cache: "none",
      input: {},
      output: s.obj({ ok: s.bool() }),
      handler: () => ({ ok: true }),
    } as const;
    expect(() => route({ ...base, budget: { internal: -1, external: 0, maxBytes: 1 } })).toThrow(RangeError);
    expect(() => route({ ...base, budget: { internal: 0, external: 0, maxBytes: 0 } })).toThrow(RangeError);
    // @ts-expect-error path must start with "/".
    expect(() => route({ ...base, path: "x", budget })).toThrow(TypeError);
    expect(() =>
      route({ ...base, auth: { role: "" }, budget }),
    ).toThrow(TypeError);
    expect(() =>
      // @ts-expect-error params must be s.obj(...); cast exercises the runtime guard.
      route({ ...base, budget, input: { params: s.str({ max: 10 }) } }),
    ).toThrow(TypeError);
  });

  it("defineApp rejects empty and duplicate route tables", () => {
    expect(defineApp({ routes: [list] }).routes).toEqual([list]);
    expect(() => defineApp({ routes: [] })).toThrow(RangeError);
    expect(() => defineApp({ routes: [list, list] })).toThrow(TypeError);
  });
});

describe("fail problem descriptor", () => {
  it("builds an RFC 9457 body with stable code", () => {
    expect(fail(404, "product_not_found", "No such product")).toEqual({
      kind: "problem",
      status: 404,
      body: {
        type: "about:blank",
        title: "Not Found",
        status: 404,
        code: "product_not_found",
        detail: "No such product",
      },
    });
    expect(fail(429, "rate_limited").body).not.toHaveProperty("detail");
    // @ts-expect-error unsupported status literal.
    expect(() => fail(418, "teapot")).toThrow(RangeError);
    expect(() => fail(400, "")).toThrow(RangeError);
  });
});

describe("sql tagged template", () => {
  it("moves every interpolation into params, never into query text", () => {
    const id = "1 OR 1=1";
    const query = sql`SELECT id, name FROM products WHERE id = ${id} AND price < ${100} AND active = ${true} AND deleted_at IS ${null}`;
    expect(query.query).toBe(
      "SELECT id, name FROM products WHERE id = ? AND price < ? AND active = ? AND deleted_at IS ?",
    );
    expect(query.query).not.toContain(id);
    expect(query.params).toEqual([id, 100, true, null]);
    expect(Object.isFrozen(query.params)).toBe(true);
  });

  it("rejects non-bindable params and the string-call form", () => {
    // @ts-expect-error objects are not bindable SQL params.
    expect(() => sql`SELECT ${{ id: 1 }}`).toThrow(TypeError);
    // @ts-expect-error undefined is not a bindable SQL param; use null.
    expect(() => sql`SELECT ${undefined}`).toThrow(TypeError);
    expect(() => sql`SELECT ${Number.NaN}`).toThrow(TypeError);
    // @ts-expect-error sql is a tagged template only, never a string call.
    expect(() => sql("SELECT 1")).toThrow(TypeError);
  });
});
