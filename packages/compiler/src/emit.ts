/**
 * Deterministic Worker emission (issue #9).
 *
 * Turns a manifest from `extractManifest` (issue #8) into a single
 * `.edge/worker.ts` with zero runtime dependencies: static route-table
 * dispatch, auth before body parsing, CSRF checks for cookie-auth
 * mutations (strict by default; `csrf: "same-origin-or-absent"` is an
 * explicit per-app/route opt-in), canonical public-GET caching,
 * declared success statuses (200 default, 201/202/204), error
 * responses in the declared envelope (RFC 9457 problem by default,
 * `{ error: code }` with `errorShape: "error"`),
 * security headers, static-assets fallthrough, a bound-params-only D1
 * capability, and bounded `waitUntil`. Handlers receive a frozen
 * capability context (`user`, validated `input`, `db`, `assertOwner`,
 * `waitUntil`) — never raw `env`, `fetch`, `caches`, `Request`, or
 * `Response`.
 *
 * Emission is fail-closed and deterministic: the manifest is
 * re-validated here (a forged manifest cannot smuggle an auth+cache
 * route or an escaping handler path past the extractor), routes and
 * imports are sorted, and shuffled input produces byte-identical
 * output. Inline handlers (`handler.name === null`) cannot be imported
 * by generated code, so they are an emit error: name and export the
 * handler.
 *
 * Input validation is compiled by issue #10: generated code imports
 * `validateInput` from a sibling module (default `./validators.js`)
 * whose source is returned as `validators` (inline per-node checks,
 * structured diagnostics surfaced in the 422 problem body), and
 * `client` carries the generated typed client. JSON bodies stream
 * under a 64KiB cap (route budget when smaller); routes whose body
 * schema contains s.file use their budget (base64 image wire form),
 * still enforced chunk-by-chunk during the read, never after.
 *
 * Auth resolution is a binding capability, not template schema
 * coupling: generated code SHA-256-hashes the session token and calls
 * `env.EDGECAP_AUTH.resolve(tokenHash)`. A route that needs auth with
 * no binding configured answers 503 — never silently public.
 */
import { createHash } from "node:crypto";
import type { Manifest, ManifestRoute } from "./manifest.js";
import { stableStringify } from "./manifest.js";
import { emitClient } from "./client.js";
import { emitValidators, schemaHasFile, ValidatorsError } from "./validators.js";

export interface EmitOptions {
  /** Module specifier generated code imports `validateInput` from. */
  validatorsImport?: string;
  /** Env binding name for static assets. Default "ASSETS". */
  assetsBinding?: string;
  /** Env binding name for D1. Default "DB". */
  dbBinding?: string;
  /** Env binding name for the auth resolver. Default "EDGECAP_AUTH". */
  authBinding?: string;
  /** Session cookie name. Default "edgecap_session". */
  sessionCookie?: string;
}

export interface EmitResult {
  /** Complete `.edge/worker.ts` source. */
  code: string;
  sha256: string;
  /** Compiled inline validators source for `.edge/validators.ts`. */
  validators: string;
  validatorsSha256: string;
  /** Generated typed client source for `.edge/client.ts`. */
  client: string;
  clientSha256: string;
  /** @deprecated Issue #9 name; now the real compiled validators. */
  validatorsStub: string;
  routeCount: number;
}

export class EmitError extends Error {
  readonly issues: readonly string[];
  constructor(issues: readonly string[]) {
    super(`cannot emit worker: ${issues.join("; ")}`);
    this.name = "EmitError";
    this.issues = issues;
  }
}

const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
const IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const PARAM_SEGMENT = /^:([A-Za-z_$][A-Za-z0-9_$]*)$/;
const STATIC_SEGMENT = /^[A-Za-z0-9._~-]+$/;
const MAX_BODY_BYTES = 1024 * 1024;

interface NormalizedRoute {
  method: string;
  path: string;
  segments: string[];
  params: string[];
  auth: ManifestRoute["auth"];
  cache: ManifestRoute["cache"];
  budget: { internal: number; external: number; maxBytes: number };
  status: number;
  errorShape: string;
  csrf: string;
  queryKeys: string[];
  hasParams: boolean;
  hasQuery: boolean;
  hasBody: boolean;
  hasFile: boolean;
  handlerFile: string;
  handlerName: string;
  alias: string;
}

function validateManifest(manifest: Manifest): { routes: NormalizedRoute[]; issues: string[] } {
  const issues: string[] = [];
  const routes: NormalizedRoute[] = [];
  if (!manifest || manifest.version !== 1 || !Array.isArray(manifest.routes) || manifest.routes.length === 0) {
    return { routes, issues: ["manifest must be version 1 with at least one route"] };
  }
  if (manifest.errorShape !== undefined && manifest.errorShape !== "problem" &&
      manifest.errorShape !== "error") {
    issues.push(`manifest errorShape must be "problem" or "error", got ${JSON.stringify(manifest.errorShape)}`);
  }
  const seen = new Set<string>();
  const shapes = new Map<string, string>();
  for (const route of manifest.routes) {
    const label = `${route?.method} ${route?.path}`;
    if (!METHODS.has(route.method)) issues.push(`${label}: unknown method`);
    if (typeof route.path !== "string" || !route.path.startsWith("/") || route.path.includes("\\")) {
      issues.push(`${label}: path must be an absolute posix path`);
      continue;
    }
    const segments = route.path === "/" ? [] : route.path.slice(1).split("/");
    const params: string[] = [];
    for (const segment of segments) {
      const param = PARAM_SEGMENT.exec(segment);
      if (param) {
        if (params.includes(param[1] as string)) issues.push(`${label}: duplicate param :${param[1]}`);
        params.push(param[1] as string);
      } else if (!STATIC_SEGMENT.test(segment) || segment === "." || segment === "..") {
        issues.push(`${label}: malformed segment "${segment}"`);
      }
    }
    if (JSON.stringify(params) !== JSON.stringify(route.params ?? [])) {
      issues.push(`${label}: manifest params do not match path params`);
    }
    const key = `${route.method} ${route.path}`;
    if (seen.has(key)) issues.push(`${label}: duplicate route`);
    seen.add(key);
    const shape = `${route.method} /${segments.map((s) => (s.startsWith(":") ? ":" : s)).join("/")}`;
    const priorShape = shapes.get(shape);
    if (priorShape !== undefined && priorShape !== route.path) {
      issues.push(`${label}: param shape conflicts with ${priorShape}`);
    }
    shapes.set(shape, route.path);
    const auth = route.auth;
    const authValid =
      auth === "public" || auth === "session" ||
      (typeof auth === "object" && auth !== null && typeof auth.role === "string" && auth.role.length > 0);
    if (!authValid) issues.push(`${label}: invalid auth policy`);
    if (route.cache !== "none") {
      // EC101 runtime twin: a forged manifest must not emit auth+cache.
      if (auth !== "public" || (route.method !== "GET" && route.method !== "HEAD")) {
        issues.push(`${label}: cache policy object only allowed on public GET/HEAD (EC101)`);
      }
      const cache = route.cache as { browser?: unknown; swr?: unknown; edgeApi?: unknown };
      if (!Number.isInteger(cache.browser) || (cache.browser as number) < 0 || (cache.browser as number) > 31536000) {
        issues.push(`${label}: cache.browser must be a non-negative integer`);
      }
      if (cache.swr !== undefined && (!Number.isInteger(cache.swr) || (cache.swr as number) < 0 || (cache.swr as number) > 31536000)) {
        issues.push(`${label}: cache.swr must be a non-negative integer`);
      }
      if (cache.edgeApi !== undefined && typeof cache.edgeApi !== "boolean") {
        issues.push(`${label}: cache.edgeApi must be boolean`);
      }
    }
    const budget = route.budget ?? ({} as ManifestRoute["budget"]);
    for (const field of ["internal", "external"] as const) {
      if (!Number.isInteger(budget[field]) || budget[field] < 0 || budget[field] > 100000) {
        issues.push(`${label}: budget.${field} must be a non-negative integer`);
      }
    }
    if (!Number.isInteger(budget.maxBytes) || budget.maxBytes <= 0 || budget.maxBytes > MAX_BODY_BYTES) {
      issues.push(`${label}: budget.maxBytes must be 1..${MAX_BODY_BYTES}`);
    }
    const handler = route.handler ?? ({} as ManifestRoute["handler"]);
    if (
      typeof handler.file !== "string" || handler.file.length === 0 ||
      handler.file.startsWith("/") || handler.file.includes("\\") ||
      handler.file.split("/").some((part) => part === ".." || part === "." || part === "") ||
      /[\u0000-\u001f\u007f]/.test(handler.file)
    ) {
      issues.push(`${label}: handler file must be a safe relative posix path`);
    }
    if (handler.name === null || handler.name === undefined) {
      issues.push(`${label}: inline handler cannot be emitted; name and export the handler function`);
    } else if (handler.name !== "default" && !IDENT.test(handler.name)) {
      issues.push(`${label}: handler name "${handler.name}" is not an identifier`);
    }
    const status = route.status === undefined ? 200 : route.status;
    if (status !== 200 && status !== 201 && status !== 202 && status !== 204) {
      issues.push(`${label}: status must be one of 200, 201, 202, 204, got ${JSON.stringify(route.status)}`);
    }
    if (status === 204 &&
        (route.output?.kind !== "obj" || route.output.shape === undefined ||
         Object.keys(route.output.shape).length !== 0)) {
      issues.push(`${label}: status 204 requires output s.obj({}) (no body)`);
    }
    const errorShape = route.errorShape !== undefined ? route.errorShape
      : manifest.errorShape !== undefined ? manifest.errorShape : "problem";
    if (errorShape !== "problem" && errorShape !== "error") {
      issues.push(`${label}: errorShape must be "problem" or "error", got ${JSON.stringify(route.errorShape)}`);
    }
    const csrf = route.csrf === undefined ? "strict" : route.csrf;
    if (csrf !== "strict" && csrf !== "same-origin-or-absent") {
      issues.push(`${label}: csrf must be "strict" or "same-origin-or-absent", got ${JSON.stringify(route.csrf)}`);
    }
    const queryShape = route.input?.query?.shape;
    routes.push({
      method: route.method,
      path: route.path,
      segments,
      params,
      auth,
      cache: route.cache,
      budget: { internal: budget.internal, external: budget.external, maxBytes: budget.maxBytes },
      status,
      errorShape,
      csrf,
      queryKeys: queryShape ? Object.keys(queryShape).sort() : [],
      hasParams: route.input?.params !== undefined,
      hasQuery: route.input?.query !== undefined,
      hasBody: route.input?.body !== undefined,
      hasFile: schemaHasFile(route.input?.body),
      handlerFile: handler.file,
      handlerName: handler.name ?? "",
      alias: "",
    });
  }
  routes.sort((a, b) =>
    a.path === b.path ? (a.method < b.method ? -1 : 1) : a.path < b.path ? -1 : 1);
  const aliases = new Map<string, string>();
  for (const route of routes) {
    const id = `${route.handlerFile}\n${route.handlerName}`;
    let alias = aliases.get(id);
    if (alias === undefined) {
      alias = `h${aliases.size}`;
      aliases.set(id, alias);
    }
    route.alias = alias;
  }
  return { routes, issues };
}

function handlerImportPath(file: string): string {
  return `../${file.replace(/\.(ts|mts|tsx)$/, ".js")}`;
}

export function emitWorker(manifest: Manifest, options: EmitOptions = {}): EmitResult {
  const validatorsImport = options.validatorsImport ?? "./validators.js";
  const assetsBinding = options.assetsBinding ?? "ASSETS";
  const dbBinding = options.dbBinding ?? "DB";
  const authBinding = options.authBinding ?? "EDGECAP_AUTH";
  const sessionCookie = options.sessionCookie ?? "edgecap_session";
  const issues: string[] = [];
  if (!/^\.\.?\/[A-Za-z0-9._/-]+$/.test(validatorsImport) || validatorsImport.split("/").includes("..")) {
    issues.push(`validatorsImport "${validatorsImport}" must be a safe relative specifier`);
  }
  for (const [name, value] of [["assetsBinding", assetsBinding], ["dbBinding", dbBinding], ["authBinding", authBinding]] as const) {
    if (!IDENT.test(value)) issues.push(`${name} "${value}" is not an identifier`);
  }
  if (!/^[A-Za-z0-9_-]+$/.test(sessionCookie)) issues.push(`sessionCookie "${sessionCookie}" is malformed`);
  const { routes, issues: manifestIssues } = validateManifest(manifest);
  issues.push(...manifestIssues);
  if (issues.length > 0) throw new EmitError(issues);

  const imports = new Map<string, { file: string; name: string; alias: string }>();
  for (const route of routes) {
    imports.set(route.alias, { file: route.handlerFile, name: route.handlerName, alias: route.alias });
  }
  const importLines = [...imports.values()]
    .sort((a, b) => (a.alias < b.alias ? -1 : 1))
    .map((entry) =>
      entry.name === "default"
        ? `import ${entry.alias} from ${JSON.stringify(handlerImportPath(entry.file))};`
        : `import { ${entry.name} as ${entry.alias} } from ${JSON.stringify(handlerImportPath(entry.file))};`);

  const routeLines = routes.map((route) => {
    const entry = {
      key: `${route.method} ${route.path}`,
      method: route.method,
      path: route.path,
      segments: route.segments,
      params: route.params,
      auth: route.auth,
      cache: route.cache,
      budget: route.budget,
      status: route.status,
      errorShape: route.errorShape,
      csrf: route.csrf,
      queryKeys: route.queryKeys,
      hasParams: route.hasParams,
      hasQuery: route.hasQuery,
      hasBody: route.hasBody,
      hasFile: route.hasFile,
    };
    // Route comment carries only validated method/path; handler
    // file/name are untrusted manifest text and never enter comments.
    return `  // ${route.method} ${route.path}\n` +
      `  { ...${stableStringify(entry).trim()}, handler: ${route.alias} },`;
  });

  // Substitute binding placeholders only in the fixed template
  // sections, then splice untrusted imports/routes between them: a
  // literal route path "/__AUTH__" or handler file "__DB__.ts" must
  // survive verbatim, and replacement-string "$" patterns in
  // manifest data must never expand.
  const [beforeImports, afterImports] = GENERATED.split("__IMPORTS__") as [string, string];
  const [beforeRoutes, afterRoutes] = afterImports.split("__ROUTES__") as [string, string];
  const appErrorShape = manifest.errorShape ?? "problem";
  const fill = (section: string): string => section
    .replace("__VALIDATORS_IMPORT__", () => JSON.stringify(validatorsImport))
    .replace("__APP_ERROR_SHAPE__", () => JSON.stringify(appErrorShape))
    .replaceAll("__ASSETS__", () => assetsBinding)
    .replaceAll("__DB__", () => dbBinding)
    .replaceAll("__AUTH__", () => authBinding)
    .replaceAll("__COOKIE__", () => sessionCookie);
  const code =
    fill(beforeImports) + importLines.join("\n") +
    fill(beforeRoutes) + routeLines.join("\n") +
    fill(afterRoutes);
  let validators: ReturnType<typeof emitValidators>;
  let client: ReturnType<typeof emitClient>;
  try {
    validators = emitValidators(manifest);
    client = emitClient(manifest);
  } catch (error) {
    if (error instanceof ValidatorsError) throw new EmitError([...error.issues]);
    throw error;
  }
  return {
    code,
    sha256: createHash("sha256").update(code).digest("hex"),
    validators: validators.code,
    validatorsSha256: validators.sha256,
    client: client.code,
    clientSha256: client.sha256,
    validatorsStub: validators.code,
    routeCount: routes.length,
  };
}

// The generated Worker. No backticks / ${} inside: plain concatenation
// keeps this template literal safe and the output byte-stable.
const GENERATED = `// Generated by @edgecap/compiler from the route manifest. Do not edit.
// Zero runtime dependencies. Every internal top-level identifier is
// __edgecap_worker_-prefixed (validators use __edgecap_validators_)
// so this module can be concatenated with the
// generated validators (and user handlers) into one file without
// namespace collisions; only validateInput is imported by name.
// Handlers get a frozen capability context:
// no raw env, fetch, caches, Request, or Response escape.
__IMPORTS__
import { validateInput } from __VALIDATORS_IMPORT__;

interface __edgecap_worker_AuthUser { id: string; role: string }
interface __edgecap_worker_AuthBinding { resolve(tokenHash: string): Promise<__edgecap_worker_AuthUser | null> }
interface __edgecap_worker_D1Statement {
  bind(...params: unknown[]): __edgecap_worker_D1Statement;
  all(): Promise<{ results: unknown[]; meta?: Record<string, unknown> }>;
  first(): Promise<unknown>;
  run(): Promise<{ meta?: Record<string, unknown> }>;
}
interface __edgecap_worker_D1Binding { prepare(query: string): __edgecap_worker_D1Statement }
interface __edgecap_worker_AssetsBinding { fetch(request: Request): Promise<Response> }
interface __edgecap_worker_Env {
  __DB__?: __edgecap_worker_D1Binding;
  __ASSETS__?: __edgecap_worker_AssetsBinding;
  __AUTH__?: __edgecap_worker_AuthBinding;
}
interface __edgecap_worker_ExecCtx { waitUntil(promise: Promise<unknown>): void }
interface __edgecap_worker_SqlQueryLike { kind: "sql"; query: string; params: readonly unknown[] }
interface __edgecap_worker_Db {
  query<T = Record<string, unknown>>(q: __edgecap_worker_SqlQueryLike): Promise<T[]>;
  first<T = Record<string, unknown>>(q: __edgecap_worker_SqlQueryLike): Promise<T | null>;
  run(q: __edgecap_worker_SqlQueryLike): Promise<{ changes: number }>;
}
interface __edgecap_worker_Ctx {
  user: __edgecap_worker_AuthUser | null;
  ownerId: string | null;
  input: { params: Record<string, string>; query: Record<string, string>; body: unknown };
  db: __edgecap_worker_Db;
  assertOwner(ownerId: string): void;
  waitUntil(promise: Promise<unknown>): boolean;
}
type __edgecap_worker_Handler = (ctx: __edgecap_worker_Ctx) => unknown;
interface __edgecap_worker_Route {
  key: string; method: string; path: string; segments: string[]; params: string[];
  auth: "public" | "session" | { role: string };
  cache: "none" | { browser: number; swr?: number; edgeApi?: boolean };
  budget: { internal: number; external: number; maxBytes: number };
  status: number; errorShape: string; csrf: string;
  queryKeys: string[]; hasParams: boolean; hasQuery: boolean; hasBody: boolean; hasFile: boolean;
  handler: __edgecap_worker_Handler;
}

const __edgecap_worker_ROUTES: __edgecap_worker_Route[] = [
__ROUTES__
];

// App-level error envelope for dispatch errors with no matched route;
// matched routes carry their own effective errorShape.
const __edgecap_worker_APP_ERROR_SHAPE: string = __APP_ERROR_SHAPE__;

const __edgecap_worker_TITLES: Record<number, string> = {
  400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
  405: "Method Not Allowed", 406: "Not Acceptable", 408: "Request Timeout",
  409: "Conflict", 410: "Gone", 412: "Precondition Failed",
  413: "Content Too Large", 415: "Unsupported Media Type",
  422: "Unprocessable Content", 428: "Precondition Required",
  429: "Too Many Requests", 431: "Request Header Fields Too Large",
  500: "Internal Server Error", 502: "Bad Gateway",
  503: "Service Unavailable", 504: "Gateway Timeout",
};

interface __edgecap_worker_ValidationDiagnostic {
  code: string; route: string; path: string; reason: string; suggestedFix: string;
}

class __edgecap_worker_HttpProblem extends Error {
  status: number; code: string; diagnostics: __edgecap_worker_ValidationDiagnostic[] | undefined;
  constructor(status: number, code: string, diagnostics?: __edgecap_worker_ValidationDiagnostic[]) {
    super(code); this.status = status; this.code = code; this.diagnostics = diagnostics;
  }
}

function __edgecap_worker_securityHeaders(headers: Headers): Headers {
  headers.set("x-content-type-options", "nosniff");
  headers.set("referrer-policy", "no-referrer");
  headers.set("x-frame-options", "DENY");
  headers.set("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
  headers.set("strict-transport-security", "max-age=31536000");
  headers.set("permissions-policy", "camera=(), microphone=(), geolocation=()");
  return headers;
}

function __edgecap_worker_problem(status: number, code: string, extra?: Record<string, string>, detail?: string, diagnostics?: __edgecap_worker_ValidationDiagnostic[], shape?: string): Response {
  // One envelope per app/route for handler fail(), validation, auth,
  // and CSRF alike. Only safe fields are emitted in either shape:
  // code, optional handler detail (length-capped by the caller), and
  // sanitized validation diagnostics. Never internals or stacks.
  const errorShape = shape ?? __edgecap_worker_APP_ERROR_SHAPE;
  const headers = __edgecap_worker_securityHeaders(new Headers({
    "content-type": errorShape === "error" ? "application/json" : "application/problem+json",
    "cache-control": "no-store",
    ...(extra ?? {}),
  }));
  const body = errorShape === "error"
    ? JSON.stringify({
        error: code,
        ...(detail === undefined ? {} : { detail }),
        ...(diagnostics === undefined ? {} : { diagnostics }),
      })
    : JSON.stringify({
        type: "about:blank", title: __edgecap_worker_TITLES[status] ?? "Error", status, code,
        ...(detail === undefined ? {} : { detail }),
        ...(diagnostics === undefined ? {} : { diagnostics }),
      });
  return new Response(body, { status, headers });
}

function __edgecap_worker_rawPathname(url: string): string | null {
  const match = /^[a-z][a-z0-9+.-]*:\\/\\/[^/?#]+([^?#]*)/i.exec(url);
  if (!match) return null;
  return match[1] === "" ? "/" : (match[1] as string);
}

function __edgecap_worker_pathnameRejected(raw: string): boolean {
  if (raw.includes("\\\\") || raw.includes("//")) return true;
  if (/%2f|%5c|%00|%2e/i.test(raw)) return true;
  if (/%(?![0-9a-f]{2})/i.test(raw)) return true;
  for (const segment of raw.split("/")) {
    if (segment === "." || segment === "..") return true;
    for (let i = 0; i < segment.length; i++) {
      const c = segment.charCodeAt(i);
      if (c < 0x20 || c === 0x7f) return true;
    }
  }
  return false;
}

function __edgecap_worker_matchSegments(route: __edgecap_worker_Route, segments: string[]): Record<string, string> | null {
  if (route.segments.length !== segments.length) return null;
  const params: Record<string, string> = Object.create(null) as Record<string, string>;
  for (let i = 0; i < segments.length; i++) {
    const want = route.segments[i] as string;
    const got = segments[i] as string;
    if (want.startsWith(":")) {
      let decoded: string;
      try { decoded = decodeURIComponent(got); } catch { return null; }
      if (decoded.length === 0 || decoded.length > 512 || decoded.includes("/") || decoded.includes("\\\\")) return null;
      params[want.slice(1)] = decoded;
    } else if (want !== got) {
      return null;
    }
  }
  return params;
}

function __edgecap_worker_specificity(route: __edgecap_worker_Route): number {
  return route.segments.reduce((n, s) => n + (s.startsWith(":") ? 0 : 1), 0);
}

async function __edgecap_worker_sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function __edgecap_worker_sessionToken(request: Request): { token: string; viaCookie: boolean } | null {
  const auth = request.headers.get("authorization");
  if (auth && auth.startsWith("Bearer ")) {
    return { token: auth.slice(7).trim(), viaCookie: false };
  }
  const cookie = request.headers.get("cookie");
  if (cookie) {
    for (const part of cookie.split(";")) {
      const eq = part.indexOf("=");
      if (eq > 0 && part.slice(0, eq).trim() === "__COOKIE__") {
        return { token: part.slice(eq + 1).trim(), viaCookie: true };
      }
    }
  }
  return null;
}

async function __edgecap_worker_resolveUser(request: Request, env: __edgecap_worker_Env, route: __edgecap_worker_Route): Promise<{ user: __edgecap_worker_AuthUser | null; viaCookie: boolean }> {
  if (route.auth === "public") return { user: null, viaCookie: false };
  const found = __edgecap_worker_sessionToken(request);
  if (!found || !/^[A-Za-z0-9_-]{16,256}$/.test(found.token)) {
    throw new __edgecap_worker_HttpProblem(401, "unauthorized");
  }
  const binding = env.__AUTH__;
  if (!binding || typeof binding.resolve !== "function") {
    throw new __edgecap_worker_HttpProblem(503, "auth_unavailable");
  }
  let user: __edgecap_worker_AuthUser | null;
  try {
    user = await binding.resolve(await __edgecap_worker_sha256Hex(found.token));
  } catch {
    throw new __edgecap_worker_HttpProblem(503, "auth_unavailable");
  }
  if (!user || typeof user.id !== "string" || user.id.length === 0 || typeof user.role !== "string") {
    throw new __edgecap_worker_HttpProblem(401, "unauthorized");
  }
  if (typeof route.auth === "object" && user.role !== route.auth.role) {
    throw new __edgecap_worker_HttpProblem(403, "forbidden");
  }
  return { user: { id: user.id, role: user.role }, viaCookie: found.viaCookie };
}

function __edgecap_worker_checkCsrf(request: Request, url: URL, viaCookie: boolean, policy: string): void {
  if (!viaCookie) return;
  const origin = request.headers.get("origin");
  const site = request.headers.get("sec-fetch-site");
  if (policy === "same-origin-or-absent") {
    // Relaxed opt-in (checker EC206): absent Origin is allowed only
    // when Sec-Fetch-Site is absent/same-origin/none. Cross-site in
    // either header is always rejected, as is same-site with no
    // Origin. Both headers absent cannot be distinguished from a
    // forged cross-site form post; that is the documented trade-off.
    if (site === "cross-site") throw new __edgecap_worker_HttpProblem(403, "csrf_rejected");
    if (origin !== null) {
      if (origin !== url.origin) throw new __edgecap_worker_HttpProblem(403, "csrf_rejected");
      return;
    }
    if (site === null || site === "same-origin" || site === "none") return;
    throw new __edgecap_worker_HttpProblem(403, "csrf_rejected");
  }
  // Strict default, unchanged: present Origin must match; absent
  // Origin passes only on a same-origin/same-site/none fetch site.
  if (origin !== null) {
    if (origin !== url.origin) throw new __edgecap_worker_HttpProblem(403, "csrf_rejected");
    return;
  }
  if (site === "same-origin" || site === "same-site" || site === "none") return;
  throw new __edgecap_worker_HttpProblem(403, "csrf_rejected");
}

function __edgecap_worker_parseQuery(url: URL, route: __edgecap_worker_Route): Record<string, string> {
  const query: Record<string, string> = Object.create(null) as Record<string, string>;
  const allowed = new Set(route.queryKeys);
  for (const [key, value] of url.searchParams) {
    if (!allowed.has(key)) throw new __edgecap_worker_HttpProblem(400, "unknown_query_key");
    if (key in query) throw new __edgecap_worker_HttpProblem(400, "duplicate_query_key");
    if (value.length > 2048) throw new __edgecap_worker_HttpProblem(400, "query_value_too_long");
    query[key] = value;
  }
  return query;
}

function __edgecap_worker_canonicalUrl(url: URL, route: __edgecap_worker_Route, segments: string[], query: Record<string, string>): string {
  const parts = route.queryKeys
    .filter((key) => key in query)
    .map((key) => encodeURIComponent(key) + "=" + encodeURIComponent(query[key] as string));
  // Actual request segments, never the route template: /items/1 and
  // /items/2 must not share an edge cache entry.
  const path = "/" + segments
    .map((segment) => encodeURIComponent(decodeURIComponent(segment)))
    .join("/");
  return url.origin + path + (parts.length ? "?" + parts.join("&") : "");
}

// Duplicate object keys and excessive nesting reject before JSON.parse
// semantics (last-wins) can hide a smuggled second value.
function __edgecap_worker_jsonShapeRejected(text: string): boolean {
  const stack: Array<Set<string> | null> = [];
  let i = 0;
  const readString = (): string | null => {
    const start = i;
    // Fast path: jump to the closing quote natively. Only strings
    // containing escapes need the char scan, and only object KEYS
    // need JSON.parse (duplicate detection); a 350KB base64 value
    // string must not be copied/parsed here -- JSON.parse below
    // validates it once. CPU: live spike 2026-12-26.
    let end = text.indexOf('"', start + 1);
    if (end === -1) return null;
    if (text.slice(start + 1, end).includes("\\\\")) {
      i = start + 1;
      end = -1;
      while (i < text.length) {
        const ch = text[i] as string;
        if (ch === "\\\\") { i += 2; continue; }
        if (ch === '"') { end = i; break; }
        i++;
      }
      if (end === -1) return null;
    }
    i = end + 1;
    let j = i;
    while (j < text.length && " \\t\\n\\r".includes(text[j] as string)) j++;
    if (text[j] !== ":") return "";
    try { return JSON.parse(text.slice(start, i)) as string; } catch { return null; }
  };
  while (i < text.length) {
    const ch = text[i] as string;
    if (ch === '"') {
      const value = readString();
      if (value === null) return true;
      let j = i;
      while (j < text.length && " \\t\\n\\r".includes(text[j] as string)) j++;
      const top = stack[stack.length - 1];
      if (top && text[j] === ":") {
        if (top.has(value)) return true;
        top.add(value);
      }
      continue;
    }
    if (ch === "{" || ch === "[") {
      stack.push(ch === "{" ? new Set<string>() : null);
      if (stack.length > 32) return true;
    } else if (ch === "}" || ch === "]") {
      stack.pop();
    }
    i++;
  }
  return false;
}

async function __edgecap_worker_readBody(request: Request, route: __edgecap_worker_Route): Promise<unknown> {
  if (!route.hasBody) {
    const length = request.headers.get("content-length");
    if (length !== null && Number(length) > 0) throw new __edgecap_worker_HttpProblem(400, "unexpected_body");
    return undefined;
  }
  const type = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (type !== "application/json") throw new __edgecap_worker_HttpProblem(415, "unsupported_media_type");
  // JSON cap 64KiB on Free; s.file routes use their budget for the
  // base64 wire form. Either way the cap is enforced while streaming.
  const cap = route.hasFile ? route.budget.maxBytes : Math.min(route.budget.maxBytes, 65536);
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declared) && declared > cap) {
    throw new __edgecap_worker_HttpProblem(413, "body_too_large");
  }
  if (!request.body) throw new __edgecap_worker_HttpProblem(400, "invalid_json");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > cap) {
      await reader.cancel().catch(() => undefined);
      throw new __edgecap_worker_HttpProblem(413, "body_too_large");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new __edgecap_worker_HttpProblem(400, "invalid_json");
  }
  if (__edgecap_worker_jsonShapeRejected(text)) throw new __edgecap_worker_HttpProblem(400, "invalid_json");
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new __edgecap_worker_HttpProblem(400, "invalid_json");
  }
}

function __edgecap_worker_makeDb(env: __edgecap_worker_Env, route: __edgecap_worker_Route): __edgecap_worker_Db {
  let remaining = route.budget.internal;
  const prepare = (q: __edgecap_worker_SqlQueryLike): __edgecap_worker_D1Statement => {
    if (!q || q.kind !== "sql" || typeof q.query !== "string" || !Array.isArray(q.params)) {
      throw new __edgecap_worker_HttpProblem(500, "invalid_query");
    }
    const placeholders = q.query.split("?").length - 1;
    if (placeholders !== q.params.length) throw new __edgecap_worker_HttpProblem(500, "invalid_query");
    for (const param of q.params) {
      const ok = param === null || typeof param === "string" || typeof param === "boolean" ||
        (typeof param === "number" && Number.isFinite(param)) || param instanceof Uint8Array;
      if (!ok) throw new __edgecap_worker_HttpProblem(500, "invalid_query");
    }
    if (remaining <= 0) throw new __edgecap_worker_HttpProblem(503, "budget_exceeded");
    remaining--;
    const binding = env.__DB__;
    if (!binding || typeof binding.prepare !== "function") {
      throw new __edgecap_worker_HttpProblem(503, "db_unavailable");
    }
    return binding.prepare(q.query).bind(...q.params);
  };
  return Object.freeze({
    async query<T>(q: __edgecap_worker_SqlQueryLike): Promise<T[]> {
      const result = await prepare(q).all();
      return (result.results ?? []) as T[];
    },
    async first<T>(q: __edgecap_worker_SqlQueryLike): Promise<T | null> {
      return (await prepare(q).first()) as T | null;
    },
    async run(q: __edgecap_worker_SqlQueryLike): Promise<{ changes: number }> {
      const result = await prepare(q).run();
      const changes = result.meta?.["changes"];
      return { changes: typeof changes === "number" ? changes : 0 };
    },
  });
}

function __edgecap_worker_isProblemResult(value: unknown): value is { status: number; body: Record<string, unknown> } {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return record["kind"] === "problem" && typeof record["status"] === "number" &&
    typeof record["body"] === "object" && record["body"] !== null;
}

function __edgecap_worker_cacheControl(route: __edgecap_worker_Route, request: Request): string {
  if (route.cache === "none" || route.auth !== "public") return "no-store";
  if (request.headers.has("cookie") || request.headers.has("authorization")) {
    return "private, no-store";
  }
  let value = "public, max-age=" + route.cache.browser + ", s-maxage=" + route.cache.browser;
  if (route.cache.swr !== undefined) value += ", stale-while-revalidate=" + route.cache.swr;
  return value;
}

async function __edgecap_worker_dispatch(request: Request, env: __edgecap_worker_Env, exec: __edgecap_worker_ExecCtx | undefined): Promise<Response> {
  const url = new URL(request.url);
  if (url.username || url.password) return __edgecap_worker_problem(400, "invalid_url");
  const raw = __edgecap_worker_rawPathname(request.url);
  if (raw === null || __edgecap_worker_pathnameRejected(raw)) return __edgecap_worker_problem(400, "invalid_path");
  const segments = raw === "/" ? [] : raw.slice(1).split("/");
  const method = request.method.toUpperCase();

  const pathMatches: Array<{ route: __edgecap_worker_Route; params: Record<string, string> }> = [];
  for (const route of __edgecap_worker_ROUTES) {
    const params = __edgecap_worker_matchSegments(route, segments);
    if (params) pathMatches.push({ route, params });
  }
  pathMatches.sort((a, b) => __edgecap_worker_specificity(b.route) - __edgecap_worker_specificity(a.route));

  if (pathMatches.length === 0) {
    if ((method === "GET" || method === "HEAD") && env.__ASSETS__) {
      const headers = new Headers(request.headers);
      headers.delete("cookie");
      headers.delete("authorization");
      const asset = await env.__ASSETS__.fetch(new Request(request.url, { method, headers }));
      if (asset.status === 404) return __edgecap_worker_problem(404, "not_found");
      const out = new Response(method === "HEAD" ? null : asset.body, asset);
      __edgecap_worker_securityHeaders(out.headers);
      if (!out.headers.has("cache-control")) out.headers.set("cache-control", "public, max-age=3600");
      return out;
    }
    return __edgecap_worker_problem(404, "not_found");
  }

  // All routes matching the concrete path count (including overlaps).
  const methods = new Set(pathMatches.map((m) => m.route.method));
  const allowHeader = (refused?: string): string => {
    const allow = [...methods].filter((candidate) => candidate !== refused);
    if (allow.includes("GET") && !methods.has("HEAD")) allow.push("HEAD");
    allow.push("OPTIONS");
    return allow.sort().join(", ");
  };
  if (method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: __edgecap_worker_securityHeaders(new Headers({
        allow: allowHeader(), "cache-control": "no-store",
      })),
    });
  }
  // An explicit HEAD route wins with its own auth/cache policy;
  // GET is only the fallback when no HEAD route is declared.
  const match = pathMatches.find((m) => m.route.method === method) ??
    (method === "HEAD" ? pathMatches.find((m) => m.route.method === "GET") : undefined);
  if (!match) {
    return __edgecap_worker_problem(405, "method_not_allowed", { allow: allowHeader() }, undefined, undefined, __edgecap_worker_APP_ERROR_SHAPE);
  }
  const route = match.route;
  try {
    return await __edgecap_worker_dispatchMatched(
      request, env, exec, url, method, segments, route, match.params, allowHeader);
  } catch (error) {
    // Every matched-route failure uses the route envelope, including
    // handler throws: internals never leak in either shape.
    if (error instanceof __edgecap_worker_HttpProblem) {
      return __edgecap_worker_problem(error.status, error.code, undefined, undefined, error.diagnostics, route.errorShape);
    }
    return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, route.errorShape);
  }
}

async function __edgecap_worker_dispatchMatched(
  request: Request, env: __edgecap_worker_Env,
  exec: __edgecap_worker_ExecCtx | undefined, url: URL, method: string,
  segments: string[], route: __edgecap_worker_Route,
  params: Record<string, string>, allowHeader: (refused: string) => string,
): Promise<Response> {
  // Auth and CSRF run before the body is touched: an unauthenticated
  // oversized body is rejected without a single byte being read.
  const { user, viaCookie } = await __edgecap_worker_resolveUser(request, env, route);
  if (method !== "GET" && method !== "HEAD") __edgecap_worker_checkCsrf(request, url, viaCookie, route.csrf);
  const query = __edgecap_worker_parseQuery(url, route);

  // An explicit HEAD route bypasses the GET edge cache entirely: its
  // handler/status semantics are its own and must never be answered
  // from a warmed GET entry. Only GET-fallback HEAD shares the key.
  const edgeCacheable =
    route.cache !== "none" && route.cache.edgeApi === true && route.auth === "public" &&
    (method === "GET" || (method === "HEAD" && route.method === "GET")) &&
    !request.headers.has("cookie") && !request.headers.has("authorization");
  const cacheStore = edgeCacheable
    ? (globalThis as { caches?: { default?: Cache } }).caches?.default
    : undefined;
  const cacheKey = edgeCacheable ? new Request(__edgecap_worker_canonicalUrl(url, route, segments, query)) : null;
  if (cacheStore && cacheKey) {
    const hit = await cacheStore.match(cacheKey);
    // A warm entry from a previous deployment whose declared status
    // differs (e.g. cached 200 body, route now 204/201) must never
    // override the current contract: treat it as a miss and let the
    // handler answer (the put below overwrites the stale entry).
    if (hit && hit.status === route.status) {
      const out = new Response(method === "HEAD" ? null : hit.body, hit);
      __edgecap_worker_securityHeaders(out.headers);
      return out;
    }
  }

  const body = method === "GET" || method === "HEAD" ? undefined : await __edgecap_worker_readBody(request, route);
  const input = { params, query, body };
  const verdict = await validateInput(route.key, input, {
    hasParams: route.hasParams, hasQuery: route.hasQuery, hasBody: route.hasBody,
  }) as { ok?: unknown; value?: unknown; diagnostics?: unknown } | null;
  if (!verdict || verdict.ok !== true) {
    // Status selection scans the full diagnostic set (bounded), never
    // just the retained slice: truncation must not turn a 413/415
    // into a 422 because unknown-field diagnostics crowded out the
    // file diagnostic. Retention keeps the file diagnostic inside
    // the 20-diagnostic cap by displacing a non-file entry.
    const raw = Array.isArray(verdict?.diagnostics)
      ? verdict.diagnostics.slice(0, 1000) : [];
    const diagnostics: __edgecap_worker_ValidationDiagnostic[] = [];
    let fileTooLarge = false;
    let fileType = false;
    for (const entry of raw) {
      if (typeof entry !== "object" || entry === null) continue;
      const d = entry as Record<string, unknown>;
      const clean = (v: unknown, max: number): string =>
        typeof v === "string" ? v.slice(0, max) : "";
      const diagnostic = {
        code: clean(d["code"], 64), route: route.key,
        path: clean(d["path"], 256), reason: clean(d["reason"], 256),
        suggestedFix: clean(d["suggestedFix"], 256),
      };
      if (!/^[A-Z0-9_]+$/.test(diagnostic.code) || diagnostic.path.length === 0) continue;
      const isFile = diagnostic.code.startsWith("EC_VAL_FILE_");
      if (diagnostic.code === "EC_VAL_FILE_TOO_LARGE") fileTooLarge = true;
      if (diagnostic.code === "EC_VAL_FILE_TYPE" ||
          diagnostic.code === "EC_VAL_FILE_MAGIC") fileType = true;
      if (diagnostics.length < 20) {
        diagnostics.push(diagnostic);
      } else if (isFile) {
        // Status-ranked retention (413 > 415 > other file > non-file),
        // mirroring the validators: the status-determining diagnostic
        // is always among the retained 20.
        const rank = (c: string): number =>
          c === "EC_VAL_FILE_TOO_LARGE" ? 3
          : c === "EC_VAL_FILE_TYPE" || c === "EC_VAL_FILE_MAGIC" ? 2
          : c.startsWith("EC_VAL_FILE_") ? 1 : 0;
        let lowest = 0;
        for (let i = 1; i < diagnostics.length; i++) {
          if (rank(diagnostics[i]!.code) <= rank(diagnostics[lowest]!.code)) lowest = i;
        }
        if (rank(diagnostic.code) > rank(diagnostics[lowest]!.code)) {
          diagnostics[lowest] = diagnostic;
        }
      }
    }
    // File validation carries its true HTTP status: decoded oversize
    // is 413, unsupported/mismatched media type is 415 (413 wins when
    // both); every other validation failure stays 422. Diagnostics
    // ride along in whichever envelope the route declared.
    if (fileTooLarge) {
      throw new __edgecap_worker_HttpProblem(413, "payload_too_large", diagnostics);
    }
    if (fileType) {
      throw new __edgecap_worker_HttpProblem(415, "unsupported_media_type", diagnostics);
    }
    throw new __edgecap_worker_HttpProblem(422, "validation_failed", diagnostics);
  }
  const validated = (verdict.value ?? input) as __edgecap_worker_Ctx["input"];

  let waitCount = 0;
  const ctx: __edgecap_worker_Ctx = Object.freeze({
    user,
    ownerId: user ? user.id : null,
    input: Object.freeze({
      params: Object.freeze({ ...validated.params }),
      query: Object.freeze({ ...validated.query }),
      body: validated.body,
    }),
    db: __edgecap_worker_makeDb(env, route),
    assertOwner(ownerId: string): void {
      if (!user || user.id !== ownerId) throw new __edgecap_worker_HttpProblem(403, "forbidden");
    },
    waitUntil(promise: Promise<unknown>): boolean {
      if (waitCount >= 8) return false;
      waitCount++;
      const tracked = Promise.resolve(promise).catch(() => undefined);
      if (exec) exec.waitUntil(tracked);
      return true;
    },
  });

  const result = await route.handler(ctx);
  if (__edgecap_worker_isProblemResult(result)) {
    const status = result.status;
    const code = result.body["code"];
    if (!Object.prototype.hasOwnProperty.call(__edgecap_worker_TITLES, status) ||
        typeof code !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(code)) {
      return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, route.errorShape);
    }
    const detail = result.body["detail"];
    // Exclude the refusing route's method. For a fallback HEAD that
    // also removes its source GET and therefore the implicit HEAD.
    const extra = status === 405 ? { allow: allowHeader(route.method) } : undefined;
    return __edgecap_worker_problem(status, code, extra,
      typeof detail === "string" && detail.length <= 256 ? detail : undefined,
      undefined, route.errorShape);
  }
  if (result instanceof Response) {
    return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, route.errorShape);
  }
  if (route.status === 204) {
    // No Content is enforced, not just declared: only undefined or an
    // empty plain object may succeed, and no body/content-type is sent.
    const proto = typeof result === "object" && result !== null ? Object.getPrototypeOf(result) : undefined;
    const empty = result === undefined ||
      ((proto === Object.prototype || proto === null) && Reflect.ownKeys(result as object).length === 0);
    if (!empty) {
      return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, route.errorShape);
    }
    const headers = __edgecap_worker_securityHeaders(new Headers({
      "cache-control": __edgecap_worker_cacheControl(route, request),
    }));
    const response = new Response(null, { status: 204, headers });
    // A cacheable public GET 204 is edge-cached like any declared
    // status: repeat GET/HEAD serve the warm 204 (status-checked on
    // hit) instead of re-running the handler every time.
    if (cacheStore && cacheKey && method === "GET" && !response.headers.has("set-cookie")) {
      const stored = new Response(null, { status: 204, headers: new Headers(headers) });
      const put = cacheStore.put(cacheKey, stored).catch(() => undefined);
      if (exec) exec.waitUntil(put);
    }
    return response;
  }
  let payload: string;
  try {
    payload = JSON.stringify(result) as string;
  } catch {
    return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, route.errorShape);
  }
  if (payload === undefined) {
    return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, route.errorShape);
  }
  const headers = __edgecap_worker_securityHeaders(new Headers({
    "content-type": "application/json",
    "cache-control": __edgecap_worker_cacheControl(route, request),
  }));
  const response = new Response(method === "HEAD" ? null : payload, { status: route.status, headers });
  if (cacheStore && cacheKey && method === "GET" && !response.headers.has("set-cookie")) {
    const stored = new Response(payload, { status: route.status, headers: new Headers(headers) });
    const put = cacheStore.put(cacheKey, stored).catch(() => undefined);
    if (exec) exec.waitUntil(put);
  }
  return response;
}

export default {
  async fetch(request: Request, env: __edgecap_worker_Env, exec?: __edgecap_worker_ExecCtx): Promise<Response> {
    try {
      return await __edgecap_worker_dispatch(request, env ?? {}, exec);
    } catch (error) {
      if (error instanceof __edgecap_worker_HttpProblem) return __edgecap_worker_problem(error.status, error.code, undefined, undefined, error.diagnostics, __edgecap_worker_APP_ERROR_SHAPE);
      // Never leak handler errors, stacks, or secrets to the client.
      return __edgecap_worker_problem(500, "internal_error", undefined, undefined, undefined, __edgecap_worker_APP_ERROR_SHAPE);
    }
  },
};
`;
