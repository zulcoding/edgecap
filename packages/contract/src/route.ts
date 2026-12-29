/**
 * Declarative route and app descriptors.
 *
 * Every policy field (`auth`, `cache`, `budget`, `input`, `output`) is
 * required: omitting one is a compile error, not a silent default. The
 * expressiveness fields (`status`, `errorShape`, `csrf`) are optional
 * precisely because their defaults are the safe historical behavior
 * (200, RFC 9457 problem, strict CSRF); declaring one is an explicit,
 * checker-visible opt-in. The
 * compiler extracts these descriptors statically and emits dispatch,
 * auth-before-body, cache, and validator code; nothing here serves HTTP.
 *
 * Route/app descriptors are branded with module-private symbols and
 * input/output schema trees are validated recursively at construction,
 * so forged structural descriptors fail closed. Deliberate forgery via
 * casts or symbol extraction is a checker safe-mode concern.
 */
import type { FailResult } from "./fail.js";
import { assertValidSchema, type AnySchema, type Infer, type Schema } from "./schema.js";

const routeBrand: unique symbol = Symbol("edgecap.route");
const appBrand: unique symbol = Symbol("edgecap.app");

/** Identity registry: spread clones of genuine routes reject in defineApp. */
const createdRoutes = new WeakSet<object>();

export type HttpMethod = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";

/**
 * Declared success status for a route (`status:` in the route config).
 * Allowlist only: 200 (default), 201 Created, 202 Accepted, and
 * 204 No Content. Redirects (301/302) are deliberately absent — a
 * redirect needs a `Location` the contract cannot express yet, so
 * declaring one would be a lie. 204 requires `output: s.obj({})` and
 * the generated Worker sends no body (handler returns `undefined` or
 * `{}`); the generated client resolves `undefined`.
 */
export type SuccessStatus = 200 | 201 | 202 | 204;

/**
 * Wire shape for every error this app/route emits — handler `fail()`,
 * validation, auth, and CSRF alike, so clients see one envelope.
 * `"problem"` (default) is RFC 9457 `application/problem+json`
 * (`{ type, title, status, code, detail?, diagnostics? }`).
 * `"error"` is the compact `{ error: code, detail?, diagnostics? }`
 * as `application/json` for APIs whose clients already branch on an
 * `error` field. Only those safe fields are ever emitted; internals,
 * stacks, and secrets never leak in either shape. Set per app in
 * `defineApp({ errorShape })` and/or override per route; the route
 * value wins. The generated client's `EdgecapProblemError` parses both.
 */
export type ErrorShape = "problem" | "error";

/**
 * CSRF policy for cookie-authenticated mutations (Bearer auth is not
 * ambient, so it is never CSRF-checked). `"strict"` (default,
 * unchanged): a present `Origin` must equal the request origin, and
 * an absent `Origin` passes only with `Sec-Fetch-Site` of
 * `same-origin`/`same-site`/`none` — a cookie mutation with neither
 * header is rejected. `"same-origin-or-absent"` additionally allows
 * an absent `Origin` when `Sec-Fetch-Site` is absent, `same-origin`,
 * or `none` (non-browser clients, same-origin form posts from older
 * browsers); a cross-site `Origin` or `Sec-Fetch-Site: cross-site`
 * is still always rejected, as is `same-site` without an `Origin`.
 * Risk: with both headers absent the Worker cannot distinguish a
 * forged cross-site form post from a legitimate non-browser client,
 * so only opt in when that trade-off is intended — the checker emits
 * a warning (EC206) wherever this relaxed policy is declared. Set
 * per app in `defineApp({ csrf })` and/or override per route; the
 * route value wins.
 */
export type CsrfPolicy = "strict" | "same-origin-or-absent";

export type AuthPolicy = "public" | "session" | { readonly role: string };

export interface AuthUser<Role extends string = string> {
  readonly id: string;
  readonly role: Role;
}

/**
 * `ctx.user` narrowing: `null` on public routes, a definite user on
 * session routes, and a role-literal user on role routes. Handlers never
 * need a non-null assertion for authenticated routes.
 */
export type UserFor<Auth extends AuthPolicy> = Auth extends "public"
  ? null
  : Auth extends { readonly role: infer Role extends string }
    ? AuthUser<Role>
    : AuthUser;

export type CachePolicy =
  | "none"
  | {
      /** Browser/shared-cache lifetime in seconds. */
      readonly browser: number;
      /** Stale-while-revalidate window in seconds. */
      readonly swr?: number;
      /** Opt in to edge API caching for this public route. */
      readonly edgeApi?: boolean;
    };

/**
 * Authenticated responses and non-GET/HEAD responses are never cacheable
 * through the contract: their cache policy is the literal `"none"`.
 * Auth + public cache is therefore a compile error, not just a checker
 * diagnostic. The conditional is non-distributive so a union-typed
 * auth/method variable cannot smuggle a cache policy object through.
 */
export type CacheFor<Auth extends AuthPolicy, Method extends HttpMethod> =
  [Auth] extends ["public"]
    ? [Method] extends ["GET" | "HEAD"]
      ? CachePolicy
      : "none"
    : "none";

export interface Budget {
  /** Internal subrequest/row budget units for one request. */
  readonly internal: number;
  /** External fetch budget for one request. */
  readonly external: number;
  /** Streaming request-body byte cap; unbounded bodies are inexpressible. */
  readonly maxBytes: number;
}

/** Params/query are always object schemas; body may be any schema. */
export type ObjectSchema = Schema<Record<string, unknown>, false, "obj">;

export interface RouteInput {
  readonly params?: ObjectSchema;
  readonly query?: ObjectSchema;
  readonly body?: AnySchema;
}

type InputValue<Input extends RouteInput, Key extends keyof RouteInput> =
  Input[Key] extends AnySchema ? Infer<Input[Key]> : Key extends "body" ? undefined : Record<string, never>;

export interface RouteContext<Auth extends AuthPolicy, Input extends RouteInput> {
  readonly user: UserFor<Auth>;
  readonly input: {
    readonly params: InputValue<Input, "params">;
    readonly query: InputValue<Input, "query">;
    readonly body: InputValue<Input, "body">;
  };
}

export interface RouteConfig<
  Method extends HttpMethod,
  Path extends string,
  Auth extends AuthPolicy,
  Input extends RouteInput,
  Output extends AnySchema,
  Status extends SuccessStatus = 200,
> {
  readonly method: Method;
  readonly path: Path & `/${string}`;
  readonly auth: Auth;
  readonly cache: CacheFor<Auth, Method>;
  readonly budget: Budget;
  readonly input: Input;
  readonly output: Output;
  /** Success status; omitted means 200. See {@link SuccessStatus}. */
  readonly status?: Status;
  /** Error envelope override; omitted inherits the app/default. */
  readonly errorShape?: ErrorShape;
  /** CSRF policy override; omitted inherits the app/default. */
  readonly csrf?: CsrfPolicy;
  readonly handler: (
    ctx: RouteContext<Auth, Input>,
  ) => HandlerResult<Output, Status> | Promise<HandlerResult<Output, Status>>;
}

/**
 * What a handler may return. A 204 route has no body to describe, so
 * its result is narrowed to empty/`undefined` (plus `fail(...)`)
 * explicitly: a body object like `{ ok: true }` — which the generated
 * Worker rejects with a 500 — must not typecheck against the 204
 * output schema, whatever shape inference produces.
 */
export type HandlerResult<Output extends AnySchema, Status extends SuccessStatus> =
  [Status] extends [204]
    ? Record<string, never> | undefined | FailResult
    : Infer<Output> | FailResult;

export interface RouteDescriptor<
  Method extends HttpMethod = HttpMethod,
  Path extends string = string,
  Auth extends AuthPolicy = AuthPolicy,
  Input extends RouteInput = RouteInput,
  Output extends AnySchema = AnySchema,
  Status extends SuccessStatus = SuccessStatus,
> extends RouteConfig<Method, Path, Auth, Input, Output, Status> {
  readonly [routeBrand]: true;
  readonly kind: "route";
}

export interface AppConfig<Routes extends readonly RouteDescriptor[]> {
  readonly routes: Routes;
  /** Default error envelope for every route (route value wins). */
  readonly errorShape?: ErrorShape;
  /** Default CSRF policy for every route (route value wins). */
  readonly csrf?: CsrfPolicy;
}

export interface AppDescriptor<Routes extends readonly RouteDescriptor[]> {
  readonly [appBrand]: true;
  readonly kind: "app";
  readonly routes: Routes;
  readonly errorShape?: ErrorShape;
  readonly csrf?: CsrfPolicy;
}

const METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
const SUCCESS_STATUSES: ReadonlySet<number> = new Set([200, 201, 202, 204]);
const ERROR_SHAPES: ReadonlySet<string> = new Set(["problem", "error"]);
const CSRF_POLICIES: ReadonlySet<string> = new Set(["strict", "same-origin-or-absent"]);

function assertErrorShape(value: ErrorShape | undefined, where: string): void {
  if (value !== undefined && !ERROR_SHAPES.has(value)) {
    throw new TypeError(`${where} errorShape must be "problem" or "error", got ${JSON.stringify(value)}`);
  }
}

function assertCsrfPolicy(value: CsrfPolicy | undefined, where: string): void {
  if (value !== undefined && !CSRF_POLICIES.has(value)) {
    throw new TypeError(
      `${where} csrf must be "strict" or "same-origin-or-absent", got ${JSON.stringify(value)}`,
    );
  }
}

function assertBudget(budget: Budget): void {
  for (const key of ["internal", "external"] as const) {
    if (!Number.isInteger(budget[key]) || budget[key] < 0) {
      throw new RangeError(`route budget.${key} must be a non-negative integer, got ${budget[key]}`);
    }
  }
  if (!Number.isInteger(budget.maxBytes) || budget.maxBytes <= 0) {
    throw new RangeError(`route budget.maxBytes must be a positive integer, got ${budget.maxBytes}`);
  }
}

function assertCache(cache: CachePolicy, auth: AuthPolicy, method: HttpMethod): void {
  if (cache === "none") return;
  if (auth !== "public" || (method !== "GET" && method !== "HEAD")) {
    throw new TypeError("route cache policy object is only allowed on public GET/HEAD routes; use cache: \"none\"");
  }
  if (!Number.isInteger(cache.browser) || cache.browser < 0) {
    throw new RangeError(`route cache.browser must be a non-negative integer, got ${cache.browser}`);
  }
  if (cache.swr !== undefined && (!Number.isInteger(cache.swr) || cache.swr < 0)) {
    throw new RangeError(`route cache.swr must be a non-negative integer, got ${cache.swr}`);
  }
}

function assertInput(input: RouteInput): void {
  for (const key of ["params", "query"] as const) {
    const schema = input[key];
    if (schema !== undefined) {
      assertValidSchema(schema, `route input.${key}`);
      if (schema.kind !== "obj") {
        throw new TypeError(`route input.${key} must be an s.obj(...) schema`);
      }
    }
  }
  if (input.body !== undefined) {
    assertValidSchema(input.body, "route input.body");
  }
}

export function route<
  const Method extends HttpMethod,
  const Path extends string,
  const Auth extends AuthPolicy,
  const Input extends RouteInput,
  const Output extends AnySchema,
  const Status extends SuccessStatus = 200,
>(
  config: RouteConfig<Method, Path, Auth, Input, Output, Status>,
): RouteDescriptor<Method, Path, Auth, Input, Output, Status> {
  if (!METHODS.has(config.method)) {
    throw new TypeError(`route method must be one of ${[...METHODS].join(", ")}, got ${config.method}`);
  }
  if (!config.path.startsWith("/")) {
    throw new TypeError(`route path must start with "/", got ${config.path}`);
  }
  if (typeof config.auth === "object" && config.auth.role.length === 0) {
    throw new TypeError("route auth role must be a non-empty string");
  }
  if (typeof config.handler !== "function") {
    throw new TypeError("route handler must be a function");
  }
  assertBudget(config.budget);
  assertCache(config.cache, config.auth, config.method);
  assertInput(config.input);
  assertValidSchema(config.output, "route output");
  if (config.status !== undefined && !SUCCESS_STATUSES.has(config.status)) {
    throw new RangeError(
      `route status must be one of 200, 201, 202, 204 (redirects are not expressible yet), got ${config.status}`,
    );
  }
  if (config.status === 204) {
    const output = config.output as { kind?: string; shape?: Record<string, unknown> };
    if (output.kind !== "obj" || output.shape === undefined ||
        Object.keys(output.shape).length !== 0) {
      throw new TypeError(
        "route status 204 (No Content) requires output: s.obj({}); a 204 response has no body to describe",
      );
    }
  }
  assertErrorShape(config.errorShape, "route");
  assertCsrfPolicy(config.csrf, "route");
  const created = {
    ...config,
    kind: "route" as const,
    budget: Object.freeze({ ...config.budget }),
    cache:
      config.cache === "none"
        ? "none"
        : Object.freeze({ ...(config.cache as { readonly browser: number }) }),
    input: Object.freeze({ ...config.input }),
    auth:
      typeof config.auth === "object"
        ? Object.freeze({ ...(config.auth as { readonly role: string }) })
        : config.auth,
  };
  Object.defineProperty(created, routeBrand, { value: true, enumerable: false });
  createdRoutes.add(created);
  return Object.freeze(created) as RouteDescriptor<Method, Path, Auth, Input, Output, Status>;
}

export function defineApp<const Routes extends readonly RouteDescriptor[]>(
  config: AppConfig<Routes>,
): AppDescriptor<Routes> {
  assertErrorShape(config.errorShape, "defineApp");
  assertCsrfPolicy(config.csrf, "defineApp");
  if (config.routes.length === 0) {
    throw new RangeError("defineApp requires at least one route");
  }
  const seen = new Set<string>();
  for (const entry of config.routes) {
    if (
      typeof entry !== "object" ||
      entry === null ||
      (entry as unknown as Record<symbol, unknown>)[routeBrand] !== true ||
      !createdRoutes.has(entry) ||
      entry.kind !== "route"
    ) {
      throw new TypeError("defineApp routes must be built with route(...) (forged or spread-cloned descriptor rejected)");
    }
    const key = `${entry.method} ${entry.path}`;
    if (seen.has(key)) {
      throw new TypeError(`defineApp duplicate route: ${key}`);
    }
    seen.add(key);
  }
  const created = {
    kind: "app" as const,
    routes: Object.freeze([...config.routes]) as Routes,
    ...(config.errorShape === undefined ? {} : { errorShape: config.errorShape }),
    ...(config.csrf === undefined ? {} : { csrf: config.csrf }),
  };
  Object.defineProperty(created, appBrand, { value: true, enumerable: false });
  return Object.freeze(created) as AppDescriptor<Routes>;
}
