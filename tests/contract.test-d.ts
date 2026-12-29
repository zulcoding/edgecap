/**
 * Compile-time contract tests. This file is typechecked by
 * `pnpm typecheck` (root tsconfig includes tests/**) and never executed.
 * Every @ts-expect-error below fails the build if the error disappears.
 */
import { defineApp, fail, route, s, sql } from "../packages/contract/src/index.js";

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
type Expect<T extends true> = T;

const budget = { internal: 10, external: 0, maxBytes: 16_384 } as const;

// --- ctx.user narrowing: public = null, session = user, role = literal ---
route({
  method: "GET",
  path: "/catalog",
  auth: "public",
  cache: { browser: 60 },
  budget,
  input: { query: s.obj({ q: s.opt(s.str({ max: 80 })), limit: s.int({ min: 1, max: 50 }) }) },
  output: s.obj({ items: s.arr(s.obj({ id: s.int(), name: s.str({ max: 80 }) }), { max: 50 }) }),
  handler: (ctx) => {
    type _User = Expect<Equal<typeof ctx.user, null>>;
    type _Query = Expect<Equal<typeof ctx.input.query, { limit: number; q?: string }>>;
    return { items: [{ id: 1, name: ctx.input.query.q ?? "all" }] };
  },
});

route({
  method: "PUT",
  path: "/admin/products/:id",
  auth: { role: "admin" },
  cache: "none",
  budget,
  input: {
    params: s.obj({ id: s.int() }),
    body: s.obj({ name: s.str({ max: 80 }), price: s.int({ min: 0 }) }),
  },
  output: s.obj({ ok: s.bool() }),
  handler: (ctx) => {
    // Non-null, role-literal user: no assertion needed.
    type _Role = Expect<Equal<typeof ctx.user.role, "admin">>;
    const ownerId: string = ctx.user.id;
    void ownerId;
    void ctx.input.params.id;
    void ctx.input.body.name;
    return ctx.input.body.price < 0 ? fail(422, "invalid_price") : { ok: true };
  },
});

route({
  method: "GET",
  path: "/me",
  auth: "session",
  cache: "none",
  budget,
  input: {},
  output: s.obj({ id: s.str({ max: 64 }) }),
  handler: (ctx) => ({ id: ctx.user.id }),
});

// --- schema inference ---
const status = s.enum(["draft", "live"]);
type _Status = Expect<Equal<typeof status._type, "draft" | "live" | undefined>>;
const photo = s.file({ max: 262_144, types: ["image/png", "image/jpeg"] });
type _PhotoMime = Expect<
  Equal<NonNullable<typeof photo._type>["type"], "image/png" | "image/jpeg">
>;

// --- bounded kinds require max ---
// @ts-expect-error s.str requires an explicit max.
s.str({});
// @ts-expect-error s.str requires options with max.
s.str();
// @ts-expect-error s.arr requires an explicit max.
s.arr(s.int(), {});
// @ts-expect-error s.file requires an explicit max.
s.file({});
// @ts-expect-error s.enum requires at least the values tuple.
s.enum();
// @ts-expect-error s.opt cannot wrap s.opt.
s.opt(s.opt(s.str({ max: 10 })));

// --- route policy omissions are compile errors ---
const output = s.obj({ ok: s.bool() });
const handler = () => ({ ok: true });

// @ts-expect-error method is required.
route({ path: "/x", auth: "public", cache: "none", budget, input: {}, output, handler });
// @ts-expect-error path is required.
route({ method: "GET", auth: "public", cache: "none", budget, input: {}, output, handler });
// @ts-expect-error auth is required (no silent public default).
route({ method: "GET", path: "/x", cache: "none", budget, input: {}, output, handler });
// @ts-expect-error cache is required (no silent cache default).
route({ method: "GET", path: "/x", auth: "public", budget, input: {}, output, handler });
// @ts-expect-error budget is required.
route({ method: "GET", path: "/x", auth: "public", cache: "none", input: {}, output, handler });
// @ts-expect-error input is required (use {} for no input).
route({ method: "GET", path: "/x", auth: "public", cache: "none", budget, output, handler });
// @ts-expect-error output is required.
route({ method: "GET", path: "/x", auth: "public", cache: "none", budget, input: {}, handler });
// @ts-expect-error handler is required.
route({ method: "GET", path: "/x", auth: "public", cache: "none", budget, input: {}, output });
// @ts-expect-error budget.maxBytes is required (unbounded body inexpressible).
route({ method: "POST", path: "/x", auth: "public", cache: "none", budget: { internal: 1, external: 0 }, input: {}, output, handler });

// --- auth/cache and method/cache combinations ---
route({
  method: "GET",
  path: "/private",
  auth: "session",
  // @ts-expect-error authenticated routes cannot declare a cache policy object.
  cache: { browser: 60 },
  budget,
  input: {},
  output,
  handler,
});
route({
  method: "POST",
  path: "/submit",
  auth: "public",
  // @ts-expect-error non-GET routes cannot declare a cache policy object.
  cache: { browser: 60 },
  budget,
  input: {},
  output,
  handler,
});

// --- handler output must match the output schema ---
route({
  method: "GET",
  path: "/typed",
  auth: "public",
  cache: "none",
  budget,
  input: {},
  output: s.obj({ count: s.int() }),
  // @ts-expect-error handler return does not match output schema.
  handler: () => ({ count: "many" }),
});

// --- sql: tagged template only, bindable params only ---
const byId = sql`SELECT id FROM products WHERE id = ${42}`;
type _Query = Expect<Equal<typeof byId.query, string>>;
// @ts-expect-error sql cannot be called with a plain string.
sql("SELECT id FROM products");
// @ts-expect-error objects cannot be interpolated as SQL params.
sql`SELECT ${{ id: 1 }}`;
// @ts-expect-error arrays cannot be interpolated as SQL params.
sql`SELECT ${[1, 2]}`;

// --- forged structural descriptors are not schemas/routes/problems ---
const rawSchema = { kind: "str" as const };
// @ts-expect-error unbranded forged schema cannot be an array item.
s.arr(rawSchema, { max: 4 });
route({
  method: "GET",
  path: "/forged",
  auth: "public",
  cache: "none",
  budget,
  input: {},
  // @ts-expect-error unbranded forged schema cannot be route output.
  output: rawSchema,
  handler: (() => "x") as never,
});

// --- union-typed auth cannot smuggle a cache policy ---
declare const maybeAuth: "public" | "session";
route({
  method: "GET",
  path: "/maybe",
  auth: maybeAuth,
  // @ts-expect-error union auth is not provably public, cache must be "none".
  cache: { browser: 60 },
  budget,
  input: {},
  output,
  handler,
});

// --- defineApp requires a routes table of route descriptors ---
const app = defineApp({
  routes: [
    route({ method: "GET", path: "/health", auth: "public", cache: "none", budget, input: {}, output, handler }),
  ],
});
type _Routes = Expect<Equal<(typeof app.routes)[number]["path"], "/health">>;
// @ts-expect-error routes is required.
defineApp({});
// @ts-expect-error routes must be route(...) descriptors.
defineApp({ routes: [{ method: "GET", path: "/x" }] });

// --- expressiveness: status / errorShape / csrf / fail statuses ---
route({
  method: "POST",
  path: "/created",
  auth: "public",
  cache: "none",
  budget,
  input: {},
  output,
  status: 201,
  errorShape: "error",
  csrf: "same-origin-or-absent",
  handler,
});
route({
  method: "DELETE",
  path: "/gone",
  auth: "session",
  cache: "none",
  budget,
  input: {},
  output: s.obj({}),
  status: 204,
  // 204 handler may return undefined/{} (no body) or fail(...), nothing else:
  // the Worker 500s a body result, so the type must reject it up front.
  handler: () => undefined,
});
route({
  method: "DELETE", path: "/gone-empty", auth: "session", cache: "none",
  budget, input: {}, output: s.obj({}), status: 204,
  handler: async () => ({}),
});
route({
  method: "DELETE", path: "/gone-fail", auth: "session", cache: "none",
  budget, input: {}, output: s.obj({}), status: 204,
  handler: () => fail(404, "gone_missing"),
});
route({
  method: "DELETE", path: "/gone-body", auth: "session", cache: "none",
  budget, input: {}, output: s.obj({}), status: 204,
  // @ts-expect-error 204 handler cannot return a body object.
  handler: () => ({ ok: true }),
});
route({
  method: "DELETE", path: "/gone-async-body", auth: "session", cache: "none",
  budget, input: {}, output: s.obj({}), status: 204,
  // @ts-expect-error async 204 handler cannot resolve a body object.
  handler: async () => ({ ok: true }),
});
// Empty output schema on a body status is Record<string, never> too:
// {} resolves, a body object does not typecheck.
route({
  method: "GET", path: "/empty", auth: "public", cache: "none",
  budget, input: {}, output: s.obj({}),
  handler: () => ({}),
});
route({
  method: "GET", path: "/empty-body", auth: "public", cache: "none",
  budget, input: {}, output: s.obj({}),
  // @ts-expect-error s.obj({}) output cannot return { ok: true }.
  handler: () => ({ ok: true }),
});
route({
  method: "POST",
  path: "/bad-status",
  auth: "public",
  cache: "none",
  budget,
  input: {},
  output,
  // @ts-expect-error redirect status is not expressible (no Location).
  status: 301,
  handler,
});
route({
  method: "POST",
  path: "/bad-shape",
  auth: "public",
  cache: "none",
  budget,
  input: {},
  output,
  // @ts-expect-error unknown error envelope.
  errorShape: "envelope",
  handler,
});
route({
  method: "POST",
  path: "/bad-csrf",
  auth: "session",
  cache: "none",
  budget,
  input: {},
  output,
  // @ts-expect-error CSRF cannot be switched off.
  csrf: "off",
  handler,
});
defineApp({
  routes: [
    route({ method: "GET", path: "/health2", auth: "public", cache: "none", budget, input: {}, output, handler }),
  ],
  errorShape: "error",
  csrf: "strict",
});
// fail() audited statuses typecheck; others do not.
fail(413, "media_too_large");
fail(415, "media_unsupported");
fail(410, "gone");
// @ts-expect-error teapot is not a fail status.
fail(418, "teapot");
