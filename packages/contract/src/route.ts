/**
 * Declarative route and app descriptors.
 *
 * Every policy field (`auth`, `cache`, `budget`, `input`, `output`) is
 * required: omitting one is a compile error, not a silent default. The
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
> {
  readonly method: Method;
  readonly path: Path & `/${string}`;
  readonly auth: Auth;
  readonly cache: CacheFor<Auth, Method>;
  readonly budget: Budget;
  readonly input: Input;
  readonly output: Output;
  readonly handler: (
    ctx: RouteContext<Auth, Input>,
  ) => Infer<Output> | FailResult | Promise<Infer<Output> | FailResult>;
}

export interface RouteDescriptor<
  Method extends HttpMethod = HttpMethod,
  Path extends string = string,
  Auth extends AuthPolicy = AuthPolicy,
  Input extends RouteInput = RouteInput,
  Output extends AnySchema = AnySchema,
> extends RouteConfig<Method, Path, Auth, Input, Output> {
  readonly [routeBrand]: true;
  readonly kind: "route";
}

export interface AppDescriptor<Routes extends readonly RouteDescriptor[]> {
  readonly [appBrand]: true;
  readonly kind: "app";
  readonly routes: Routes;
}

const METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);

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
>(
  config: RouteConfig<Method, Path, Auth, Input, Output>,
): RouteDescriptor<Method, Path, Auth, Input, Output> {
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
  return Object.freeze(created) as RouteDescriptor<Method, Path, Auth, Input, Output>;
}

export function defineApp<const Routes extends readonly RouteDescriptor[]>(
  config: { readonly routes: Routes },
): AppDescriptor<Routes> {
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
  };
  Object.defineProperty(created, appBrand, { value: true, enumerable: false });
  return Object.freeze(created) as AppDescriptor<Routes>;
}
