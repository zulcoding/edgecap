/**
 * @edgecap/checker — TypeScript AST/source rules (issue #4):
 * EC101-EC103, EC106, EC109-EC111, EC115, EC201-EC204, EC206.
 * (EC104/EC105 are the
 * EXPLAIN gate in ./explain.ts; EC107/EC108 are wrangler snapshot rules.)
 *
 * Pure, offline, deterministic: callers pass already-read source files;
 * this module parses them with the TypeScript compiler API, never
 * executes them, never reads disk, and never calls Cloudflare.
 *
 * Honest boundary (Dot R4): static AST cannot prove arbitrary TypeScript
 * safe. Safe mode (default) therefore defines a supported subset and
 * fails closed: non-literal route policy, transitive imports that were
 * not supplied for checking, dynamic import/eval/Function, `any`,
 * suppressions, and raw env/SQL/fetch/cache/Response bypass inside
 * edgecap route handlers are EC110 errors, not presumed safe. Hono/raw
 * mode is advisory for the quota traps (N+1, SQL interpolation, raw
 * unbounded body, KV session writes) but the same fail-closed rules
 * apply to constructs the checker cannot model. EC101
 * (auth + public cache) is nonsuppressible: suppression comments are
 * themselves EC110 and never silence EC101.
 *
 * Route config qualification is inline-only (Dot PR26 R1): route()
 * config must be an object literal in the call itself; a named config
 * object or aliased route() is EC110, never silently unassessed. The
 * handler may be inline OR a named exported reference (identifier,
 * imported named/default, or namespace member — the form the compiler
 * extractor/emitter require) when its body resolves in the supplied
 * sources; the resolved body is then visited with this route's
 * auth/cache/budget context and the same capability/delegation rules
 * as an inline handler. A handler whose body is not supplied,
 * unresolvable, mutated, ambiguous, or dynamic is EC110 fail-closed.
 * The same inline-only rule applies to Hono handlers, barrel `export ... from`
 * re-exports (checked like imports, exact canonical resolved path, no
 * same-suffix guessing, no root escape), and iteration callbacks: a
 * named local callback is proven from its body (I/O body = EC106),
 * an imported/member/unresolved callback is EC110. Member delegation
 * from a handler (service.load(), ns.load(), helper["load"]()) is
 * likewise proven only for approved contract/schema receivers, bounded
 * pure receivers/data methods, and local object/class methods whose
 * bodies touch no raw capability.
 *
 * Two governed capability delegations extend that proof without any
 * name-only suppression (PR #41): (1) an identifier call from a handler
 * to a function imported from a supplied module is proven exactly like
 * a local helper — its resolved body must transitively touch no raw
 * capability; an unsupplied, mutated, ambiguous, or raw-touching body
 * stays EC110. (2) The repository capability: `repositoryFromContext(ctx)`
 * is proven only when the imported/local declaration has the exact
 * governed shape (injected `ctx.repo`, else a factory over `ctx.db`,
 * else null) AND every method of the factory's returned object literal
 * is proven to use only the bound-params db capability
 * (query/first/run + sql tag) and pure/local-proven helpers. A handler
 * variable bound once from that call (or `ctx.repo` itself, when the
 * handler module imports the governed declaration) may then call only
 * method names present in that verified factory object; any other
 * method, alias, reassignment, or shadowed binding is EC110, and a
 * repository call inside a loop is EC106. `ctx.deps` is governed the
 * same way through a verified `defaultUmkmDeps` object literal
 * (exactly now/newId, proven bodies). The injected `ctx.repo`/`ctx.deps`
 * themselves are host-supplied capabilities like `ctx.db`: the checker
 * governs which methods may be called, the host must supply a
 * conforming implementation (the template wrapper does).
 *
 * EC111 file routes: budget.maxBytes may exceed the 64KiB JSON cap
 * only when the route input contains bounded `s.file({max})` schemas
 * (max <= 256KiB each, aggregate <=1MiB, literal) and maxBytes stays within the base64
 * wire ceiling of those files plus a bounded JSON envelope per file.
 * Any excess, a computed/oversized file max, or a file schema outside
 * the input keeps EC111.
 */
import ts from "typescript";
import type { CheckResult, Diagnostic, DiagnosticCode } from "./index.js";

export interface SourceFileInput {
  path: string;
  source: string;
}

export interface SourceCheckInput {
  files: readonly SourceFileInput[];
  framework?: "edgecap" | "hono" | "raw";
  /** Default true. Safe mode rejects unproven constructs (EC110). */
  safeMode?: boolean;
}

/** JSON body cap on Free: streaming maxBytes must stay <= 64KiB. */
export const MAX_JSON_BODY_BYTES = 64 * 1024;
/** Upload cap: contract MAX_FILE_BYTES 256KiB; compiler total body 1MiB. */
export const MAX_UPLOAD_BYTES = 256 * 1024;
export const MAX_TOTAL_BODY_BYTES = 1024 * 1024;
/**
 * Bounded JSON envelope allowance per s.file field on the wire
 * ({name,type,data} keys, name <=255 chars, type, punctuation) on top
 * of the canonical base64 ceiling 4*ceil(max/3). EC111 file-route
 * budget.maxBytes must stay within ceiling + this allowance per file.
 */
export const MAX_FILE_WIRE_ENVELOPE_BYTES = 4096;
/** Cloudflare Free external subrequests per invocation. */
export const FREE_EXTERNAL_SUBREQUESTS = 50;
/** Cloudflare Free internal (D1/KV/R2) subrequests per invocation. */
export const FREE_INTERNAL_SUBREQUESTS = 1000;

const ALLOWED_PACKAGES = new Set(["hono", "@edgecap/contract", "@edgecap/checker"]);
/** Actual @edgecap/contract export names, modeled for star-export
 *  resolution so checker/compiler/bundler agree on collision vs
 *  disjoint names (unsupported runtime exports still fail closed). */
const CONTRACT_EXPORTS = new Set(["defineApp", "route", "s", "fail", "sql"]);
const DB_METHODS = new Set(["prepare", "exec", "query", "run", "all", "first", "batch"]);
const BODY_METHODS = new Set(["json", "text", "arrayBuffer", "formData", "blob"]);
const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "all"]);
const ROUTE_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
const ITERATION_METHODS = new Set([
  "forEach", "map", "flatMap", "filter", "find", "findIndex", "findLast",
  "findLastIndex", "some", "every", "reduce", "reduceRight", "sort",
]);
/** Receivers whose methods are bounded/pure (no capability access). */
const PURE_RECEIVERS = new Set([
  "Math", "JSON", "Object", "Array", "String", "Number", "Boolean",
  "BigInt", "Date", "Promise",
]);
/**
 * Bounded pure data methods. Only consulted after provenance checks:
 * a local/imported service object method with one of these names is
 * still proven from its body (or rejected), never trusted by name.
 */
const PURE_METHODS = new Set([
  ...ITERATION_METHODS,
  "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase",
  "toLocaleLowerCase", "toLocaleUpperCase", "startsWith", "endsWith",
  "includes", "indexOf", "lastIndexOf", "join", "slice", "substring",
  "split", "replace", "replaceAll", "padStart", "padEnd", "repeat",
  "concat", "flat", "at", "keys", "values", "entries", "toString",
  "valueOf", "toFixed", "toPrecision", "toExponential", "toISOString",
  "getTime", "charAt", "charCodeAt", "codePointAt", "normalize",
  "match", "matchAll", "search", "reverse",
]);
/** Identifier callees/callbacks with no capability access, proven pure. */
const PURE_GLOBALS = new Set([
  "String", "Number", "Boolean", "BigInt", "Array", "Object",
  "parseInt", "parseFloat", "isNaN", "isFinite",
  "encodeURIComponent", "decodeURIComponent", "encodeURI", "decodeURI",
  "structuredClone", "atob", "btoa",
]);
/** Bounded numeric DataView getters (header parsing; no capability). */
const DATA_VIEW_GETTERS = new Set([
  "getInt8", "getUint8", "getInt16", "getUint16", "getInt32", "getUint32",
  "getFloat32", "getFloat64", "getBigInt64", "getBigUint64",
]);

/** Governed repository/deps capability bindings proven for one handler. */
interface CapabilityBindings {
  /** First handler parameter name (the capability ctx), if an identifier. */
  ctxName: string | undefined;
  /** Verified factory method names for direct ctx.repo.* calls. */
  repoMethods: Set<string> | undefined;
  /** Verified method names for direct ctx.deps.* calls (now/newId). */
  depsMethods: Set<string> | undefined;
  /** Local const name -> verified repository method names. */
  repoVars: Map<string, Set<string>>;
  /** Local const name -> verified deps method names. */
  depsVars: Map<string, Set<string>>;
  /** Local names that resolve to the governed repositoryFromContext. */
  repositoryResolvers: Set<string>;
}

interface RouteCtx {
  method: string | undefined;
  auth: string | undefined; // "public" | "session" | "role" | undefined=unknown
  cacheNone: boolean | undefined;
  budgetExternal: number | undefined;
  handler: ts.Node | undefined;
  /** Handler parameter names (ctx): no callable methods in contract. */
  handlerParams?: Set<string>;
  /** Named handler resolved to a supplied body, analyzed with this route. */
  resolvedHandler?: ResolvedHandler;
  /** Governed repository/deps bindings for this handler body. */
  capability?: CapabilityBindings;
  node: ts.Node;
  framework: "edgecap" | "hono";
}

/**
 * Cross-module proof context for one checkSourceFiles call: supplied
 * modules by canonical path plus caches for governed capability
 * verification (repository factory / deps object literal).
 */
interface CapabilityProof {
  modulesByCanon: Map<string, ModuleCtx>;
  duplicatePaths: Set<string>;
  repositoryCache: Map<string, Set<string> | null>;
  depsCache: Map<string, Set<string> | null>;
}

type FunctionLike =
  | ts.ArrowFunction
  | ts.FunctionExpression
  | ts.FunctionDeclaration
  | ts.MethodDeclaration;

interface ResolvedHandler {
  mod: ModuleCtx;
  fn: FunctionLike;
}

interface ExportEntry {
  local?: string;
  fn?: FunctionLike;
  expr?: ts.Expression;
  spec?: string;
  original?: string;
}

interface ModuleCtx {
  file: SourceFileInput;
  sf: ts.SourceFile;
  canon: string | undefined;
  imports: ImportBindings;
  delegates: LocalDelegates;
  ioFunctions: Set<string>;
  /** Top-level const/function declarations by name (handler candidates). */
  functions: Map<string, FunctionLike>;
  ambiguousFunctions: Set<string>;
  exports: Map<string, ExportEntry>;
  ambiguousExports: Set<string>;
  starExports: string[];
  /** Assignment sites by name, for conservative or scope-aware lookups. */
  assignmentsByName: Map<string, ts.Identifier[]>;
}

function diag(
  sf: ts.SourceFile,
  node: ts.Node,
  code: DiagnosticCode,
  severity: "error" | "warning",
  message: string,
  fix: string,
): Diagnostic {
  const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  const file = sf.fileName;
  return {
    code,
    severity,
    path: `${file}:${pos.line + 1}:${pos.character + 1}`,
    file,
    line: pos.line + 1,
    column: pos.character + 1,
    message,
    fix,
  };
}

function propName(node: ts.PropertyAssignment | ts.ShorthandPropertyAssignment): string | undefined {
  return node.name && (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name))
    ? node.name.text
    : undefined;
}

function objectProps(node: ts.Node | undefined): Map<string, ts.Expression> | undefined {
  if (!node || !ts.isObjectLiteralExpression(node)) return undefined;
  const out = new Map<string, ts.Expression>();
  for (const p of node.properties) {
    if (ts.isPropertyAssignment(p)) {
      const n = propName(p);
      if (n) out.set(n, p.initializer);
    } else if (ts.isShorthandPropertyAssignment(p)) {
      out.set(p.name.text, p.name);
    } else {
      return undefined; // spread/computed: unproven shape
    }
  }
  return out;
}

function literalString(node: ts.Expression | undefined): string | undefined {
  if (!node) return undefined;
  const unwrapped = unwrapExpression(node);
  return ts.isStringLiteral(unwrapped) ||
    ts.isNoSubstitutionTemplateLiteral(unwrapped)
    ? unwrapped.text : undefined;
}

function literalNumber(node: ts.Expression | undefined): number | undefined {
  if (!node) return undefined;
  node = unwrapExpression(node);
  if (ts.isNumericLiteral(node)) return Number(node.text);
  if (ts.isBinaryExpression(node)) {
    const l = literalNumber(node.left);
    const r = literalNumber(node.right);
    if (l === undefined || r === undefined) return undefined;
    if (node.operatorToken.kind === ts.SyntaxKind.AsteriskToken) return l * r;
    if (node.operatorToken.kind === ts.SyntaxKind.PlusToken) return l + r;
  }
  if (ts.isPrefixUnaryExpression(node) &&
      (node.operator === ts.SyntaxKind.PlusToken || node.operator === ts.SyntaxKind.MinusToken)) {
    const value = literalNumber(node.operand);
    if (value !== undefined) return node.operator === ts.SyntaxKind.MinusToken ? -value : value;
  }
  return undefined;
}

function calleeName(node: ts.CallExpression): string | undefined {
  const e = node.expression;
  if (ts.isIdentifier(e)) return e.text;
  if (ts.isPropertyAccessExpression(e)) return e.name.text;
  return undefined;
}

function receiverText(sf: ts.SourceFile, node: ts.CallExpression): string {
  return ts.isPropertyAccessExpression(node.expression)
    ? node.expression.expression.getText(sf)
    : "";
}

function isDbCall(sf: ts.SourceFile, node: ts.CallExpression): boolean {
  const name = calleeName(node);
  if (!name || !DB_METHODS.has(name)) return false;
  const recv = receiverText(sf, node);
  return /\b(db|DB|d1|D1|database|env\.\w+|ctx\.db)\b/.test(recv) || name === "prepare" || name === "batch";
}

function isKvWrite(sf: ts.SourceFile, node: ts.CallExpression): "session" | "kv" | undefined {
  const name = calleeName(node);
  if (name !== "put" && name !== "delete") return undefined;
  const recv = receiverText(sf, node);
  if (/session/i.test(recv)) return "session";
  if (/\b(kv|KV|env\.[A-Z_]*KV|cache_kv)\b/.test(recv) || /\.KV\b/.test(recv)) return "kv";
  return undefined;
}

function isFetchCall(node: ts.CallExpression): boolean {
  if (ts.isIdentifier(node.expression)) return node.expression.text === "fetch";
  // globalThis.fetch / window.fetch / self.fetch are the same capability.
  return ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === "fetch" &&
    ts.isIdentifier(node.expression.expression) &&
    ["globalThis", "window", "self"].includes(node.expression.expression.text);
}

function isIoCall(sf: ts.SourceFile, node: ts.CallExpression): boolean {
  return isDbCall(sf, node) || isKvWrite(sf, node) !== undefined || isFetchCall(node) ||
    (calleeName(node) === "get" && /\b(kv|KV|session)/i.test(receiverText(sf, node)));
}

export function checkSourceFiles(input: SourceCheckInput): CheckResult {
  const diagnostics: Diagnostic[] = [];
  const safeMode = input.safeMode !== false;
  const files = Array.isArray(input?.files) ? input.files : [];
  if (files.length === 0) {
    return {
      ok: false,
      diagnostics: [{
        code: "EC110", severity: "error", path: "files",
        message: "No source files supplied: AST rules cannot verify anything (UNVERIFIED, not presumed safe).",
        fix: "Pass { files: [{ path, source }] } including every transitive local import.",
      }],
    };
  }
  // Exact canonical supplied paths only: no same-suffix guessing, and a
  // path that escapes the supplied root or duplicates another supplied
  // file after canonicalization is ambiguous/unproven (EC110 below).
  const knownPaths = new Set<string>();
  const duplicatePaths = new Set<string>();
  for (const f of files) {
    const c = canonicalPath(f.path);
    if (c !== undefined) {
      if (knownPaths.has(c)) duplicatePaths.add(c);
      knownPaths.add(c);
    }
  }
  const seenPaths = new Set<string>();
  const modules: ModuleCtx[] = files.map(buildModule);
  const modulesByCanon = new Map<string, ModuleCtx>();
  for (const mod of modules) {
    if (mod.canon !== undefined && !duplicatePaths.has(mod.canon)) {
      modulesByCanon.set(mod.canon, mod);
    }
  }
  const proof: CapabilityProof = {
    modulesByCanon, duplicatePaths,
    repositoryCache: new Map(), depsCache: new Map(),
  };
  // Handler bodies bound to a route are analyzed once per route with
  // that route's context; the standalone pass skips them so diagnostics
  // are neither duplicated nor downgraded to advisory warnings.
  const resolvedHandlerFns = new Set<ts.Node>();
  for (const mod of modules) {
    const scan = (node: ts.Node, scopeDepth: number): void => {
      if (ts.isCallExpression(node) && isEdgecapRouteCall(node, mod.imports)) {
        const handler = objectProps(node.arguments[0])?.get("handler");
        if (handler && !ts.isArrowFunction(handler) && !ts.isFunctionExpression(handler)) {
          const resolved = resolveHandler(
            mod, handler, modulesByCanon, duplicatePaths, scopeDepth);
          if (resolved) resolvedHandlerFns.add(resolved.fn);
        }
      }
      const childScope = scopeDepth + (increasesScope(node) ? 1 : 0);
      ts.forEachChild(node, (child) => scan(child, childScope));
    };
    scan(mod.sf, 0);
  }
  const analyzingHandlers = new Set<ts.Node>();

  for (const mod of modules) {
    const file = mod.file;
    const sf = mod.sf;
    const routes: RouteCtx[] = [];
    const canon = mod.canon;
    if (safeMode && canon === undefined) {
      diagnostics.push(diag(sf, sf, "EC110", "error",
        `Supplied path ${JSON.stringify(file.path)} escapes the checked root: its identity is UNPROVEN.`,
        "Supply files with root-relative paths like \"src/app.ts\" and include every transitive local file."));
    }
    if (safeMode && canon !== undefined && duplicatePaths.has(canon) && seenPaths.has(canon)) {
      diagnostics.push(diag(sf, sf, "EC110", "error",
        `Supplied path ${JSON.stringify(file.path)} duplicates another supplied file after canonicalization (${canon}): which source an import resolves to is ambiguous.`,
        "Supply each canonical file exactly once (one of .ts/.js, no ./ or ../ aliases of the same file)."));
    }
    if (canon !== undefined) seenPaths.add(canon);

    const visit = (
      node: ts.Node, route: RouteCtx | undefined, inLoop: boolean,
      mod: ModuleCtx, scopeDepth: number,
    ): void => {
      const sf = mod.sf;
      const imports = mod.imports;
      const delegates = mod.delegates;
      const localFunctions = delegates.functions;
      const ioFunctions = mod.ioFunctions;
      // A named handler body is analyzed with its route context (below),
      // never standalone where raw fetch/env would only warn.
      if (route === undefined && resolvedHandlerFns.has(node)) return;
      // --- comments: suppressions are EC110 and never honored ---
      // (handled once per file below)

      // --- imports / barrel re-exports: transitive restriction ---
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        checkImport(sf, node, node.moduleSpecifier.text, knownPaths, safeMode, diagnostics);
      }
      if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
        // Barrel `export ... from` pulls in the same transitive code as an
        // import; it must not bypass the supplied-source contract.
        checkImport(sf, node, node.moduleSpecifier.text, knownPaths, safeMode, diagnostics);
      }
      if (ts.isImportEqualsDeclaration(node) && safeMode) {
        diagnostics.push(diag(sf, node, "EC110", "error",
          "import-equals / require-style binding is outside the supported subset and cannot be statically proven.",
          "Use a static ES import of a supplied local file or an allowed package."));
      }
      // Aliasing a capability/route constructor one identifier away must
      // not move it outside the rules that name it (route/fetch/eval/...).
      if (safeMode && ts.isVariableDeclaration(node) && node.initializer) {
        const init = node.initializer;
        const aliased =
          (ts.isIdentifier(init) &&
            (imports.routeNames.has(init.text) ||
              ["fetch", "eval", "Function", "Response"].includes(init.text)) &&
            !(ts.isIdentifier(node.name) && node.name.text === init.text)) ||
          ((ts.isPropertyAccessExpression(init) || ts.isElementAccessExpression(init)) &&
            accessedName(init) === "route") ||
          (ts.isObjectBindingPattern(node.name) &&
            node.name.elements.some((el) =>
              (el.propertyName && (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName))
                ? el.propertyName.text
                : ts.isIdentifier(el.name) ? el.name.text : undefined) === "route"));
        if (aliased) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            "Aliasing route/fetch/eval/Function/Response to another name is outside the supported subset: the alias would escape the rules that qualify the original.",
            "Call route({...}) inline with a literal config and an inline or named exported handler; use approved capabilities directly, never through an alias."));
        }
      }
      if (safeMode && ts.isBinaryExpression(node) &&
          node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
          ts.isIdentifier(node.right) &&
          (imports.routeNames.has(node.right.text) ||
            ["fetch", "eval", "Function", "Response"].includes(node.right.text)) &&
          !(ts.isIdentifier(node.left) && node.left.text === node.right.text)) {
        diagnostics.push(diag(sf, node, "EC110", "error",
          "Assigning route/fetch/eval/Function/Response to another name is outside the supported subset: the alias would escape the rules that qualify the original.",
          "Call route({...}) inline with a literal config and an inline or named exported handler; use approved capabilities directly, never through an alias."));
      }
      // contract["route"](...) / globalThis["fetch"] style element access
      if (safeMode && ts.isElementAccessExpression(node)) {
        const accessed = accessedName(node);
        const globalRecv = ts.isIdentifier(node.expression) &&
          ["globalThis", "window", "self"].includes(node.expression.text);
        if (accessed !== undefined &&
            (["route", "eval", "Function", "fetch"].includes(accessed) ||
              (globalRecv && ["env", "caches", "Response"].includes(accessed)))) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            `Element-access ${JSON.stringify(accessed)} is outside the supported subset: it reaches a qualified capability without naming it statically.`,
            "Use the direct named form (route({...}) inline, approved capabilities) so the checker can qualify it."));
        }
      }
      if (safeMode && ts.isNewExpression(node)) {
        const ctor = ts.isIdentifier(node.expression) ? node.expression.text
          : ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : undefined;
        if (ctor !== undefined && (imports.routeNames.has(ctor) || ctor === "Proxy")) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            `new ${ctor}(...) is outside the supported subset and cannot be statically qualified.`,
            "Call route({...}) inline with a literal config and an inline or named exported handler; do not wrap capabilities in a Proxy."));
        }
      }
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        if (safeMode) diagnostics.push(diag(sf, node, "EC110", "error",
          "Dynamic import() is outside the supported subset: the checker cannot prove what code loads at runtime.",
          "Use a static import of a supplied local file or an allowed package (hono, @edgecap/contract)."));
      }
      if (ts.isCallExpression(node) && calleeName(node) === "require") {
        if (safeMode) diagnostics.push(diag(sf, node, "EC110", "error",
          "require() is outside the supported subset and cannot be statically proven.",
          "Use a static ES import of a supplied local file or an allowed package."));
      }
      if ((ts.isCallExpression(node) && calleeName(node) === "eval") ||
          (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function")) {
        diagnostics.push(diag(sf, node, "EC110", "error",
          "eval/Function executes unproven code and bypasses every static rule.",
          "Remove dynamic code execution; write the logic as checked static code."));
      }
      // any / as any
      if (node.kind === ts.SyntaxKind.AnyKeyword) {
        diagnostics.push(diag(sf, node, "EC110", "error",
          "`any` disables the type proof the checker and compiler rely on (safe-mode reject).",
          "Use a bounded schema (s.*) or a concrete type; unknown input goes through route input validation."));
      }

      let childRoute = route;
      let childLoop = inLoop;

      if (ts.isCallExpression(node)) {
        const name = calleeName(node);
        const recv = receiverText(sf, node);
        // Indirect route invocation: route.call/apply/bind(null, config)
        const callee = unwrapExpression(node.expression);
        if (safeMode && (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))) {
          const member = accessedName(callee);
          const receiver = unwrapExpression(callee.expression);
          if (member && ["call", "apply", "bind"].includes(member) &&
              ts.isIdentifier(receiver) && imports.routeNames.has(receiver.text)) {
            diagnostics.push(diag(sf, node, "EC110", "error",
              `route.${member}(...) invokes the route constructor indirectly: auth/cache/budget policy is UNPROVEN.`,
              "Call route({ method, path, auth, cache, budget, input, output, handler }) directly with a literal config and an inline or named exported handler."));
          }
        }
        if (safeMode && ts.isPropertyAccessExpression(node.expression) &&
            ts.isIdentifier(node.expression.expression) &&
            node.expression.expression.text === "Reflect") {
          diagnostics.push(diag(sf, node, "EC110", "error",
            "Reflect.* is outside the supported subset: it can reach qualified capabilities without naming them statically.",
            "Use direct named calls (route({...}) inline, approved capabilities) so the checker can qualify them."));
        }
        // --- edgecap route(...) — EVERY argument shape is assessed ---
        // Requiring an object literal before calling checkEdgecapRoute let
        // route(config) skip EC101/EC110 entirely (Dot PR26 P1). A named,
        // computed, or missing config is now EC110 inside the check.
        if (isEdgecapDefineAppCall(node, imports)) {
          checkDefineAppConfig(mod, node, diagnostics, safeMode, modulesByCanon, duplicatePaths);
        }
        if (isContractCall(node, imports, "fail", imports.failNames)) {
          checkFailCall(sf, node, diagnostics);
        }
        if (isEdgecapRouteCall(node, imports)) {
          childRoute = checkEdgecapRoute(
            mod, node, diagnostics, safeMode, modulesByCanon, duplicatePaths, scopeDepth, proof);
          routes.push(childRoute);
          const resolved = childRoute.resolvedHandler;
          if (resolved && !analyzingHandlers.has(resolved.fn)) {
            analyzingHandlers.add(resolved.fn);
            for (const param of resolved.fn.parameters) {
              visit(param, childRoute, false, resolved.mod, scopeDepth + 1);
            }
            if (resolved.fn.body) {
              visit(resolved.fn.body, childRoute, false, resolved.mod, scopeDepth + 1);
            }
            analyzingHandlers.delete(resolved.fn);
          }
        }
        // --- Hono app.get/post/...("/path", handler) ---
        if (name && HTTP_METHODS.has(name) && ts.isPropertyAccessExpression(node.expression) &&
            node.arguments[0] && ts.isStringLiteral(node.arguments[0]) &&
            node.arguments[0].text.startsWith("/")) {
          const handler = node.arguments[node.arguments.length - 1];
          childRoute = {
            method: name.toUpperCase(), auth: undefined, cacheNone: undefined,
            budgetExternal: undefined, handler, node, framework: "hono",
          };
          routes.push(childRoute);
          // Named/imported handler or middleware references are never
          // visited with this route context, so raw body/KV/cache use in
          // their declarations would pass unassessed. Inline only.
          if (safeMode && (node.arguments.length < 2 ||
              node.arguments.slice(1).some((a) =>
                !ts.isArrowFunction(a) && !ts.isFunctionExpression(a)))) {
            diagnostics.push(diag(sf, node, "EC110", "error",
              "Hono route handler/middleware must be an inline function in safe mode; a named or imported reference is never visited with route context (raw body, KV writes, and cache policy would be UNPROVEN).",
              "Inline the handler: app.get(\"/path\", async (c) => { ... }) so every rule sees it with its route."));
          }
          if (name === "get" && handler &&
              (ts.isArrowFunction(handler) || ts.isFunctionExpression(handler)) &&
              !handlerTextHasCache(sf, handler)) {
            diagnostics.push(diag(sf, node, "EC201", "warning",
              "Public Hono GET route declares no cache policy: every hit runs the Worker and burns the 100k/day Free quota.",
              "Add an explicit Cache-Control policy for anonymous GET (browser cache saves quota), or document cache:'none' intent in edgecap route config."));
          }
        }
        // Hono middleware / app.on(method, path, handler): handlers run on
        // read paths too, so qualify them with a GET route context and
        // require inline functions like app.get handlers.
        if ((name === "use" || name === "on") &&
            ts.isPropertyAccessExpression(node.expression) &&
            /(^|\.)(app|router|server)$/.test(recv)) {
          const fnArgs = node.arguments.filter((a) => !ts.isStringLiteral(a));
          if (safeMode && (fnArgs.length === 0 ||
              fnArgs.some((a) => !ts.isArrowFunction(a) && !ts.isFunctionExpression(a)))) {
            diagnostics.push(diag(sf, node, "EC110", "error",
              `Hono ${recv}.${name}(...) handler/middleware must be an inline function in safe mode; a named or imported reference is never visited with route context (raw body, KV writes, and cache policy would be UNPROVEN).`,
              `Inline the handler: ${recv}.${name}(async (c, next) => { ... }) so every rule sees it with its route.`));
          }
          childRoute = {
            method: name === "on" && node.arguments[0] && ts.isStringLiteral(node.arguments[0])
              ? node.arguments[0].text.toUpperCase() : "GET",
            auth: undefined, cacheNone: undefined, budgetExternal: undefined,
            handler: fnArgs[fnArgs.length - 1], node, framework: "hono",
          };
          routes.push(childRoute);
        } else if (safeMode && name && HTTP_METHODS.has(name) &&
            ts.isPropertyAccessExpression(node.expression) &&
            /(^|\.)(app|router|server)$/.test(recv) && node.arguments.length >= 2 &&
            !(node.arguments[0] && ts.isStringLiteral(node.arguments[0]) &&
              node.arguments[0].text.startsWith("/"))) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            `Route registration ${recv}.${name}(...) with a non-literal path is UNPROVEN: the handler cannot be qualified with a route context.`,
            "Register routes with a literal path and inline handler: app.get(\"/path\", async (c) => { ... })."));
        }
        // Iteration callbacks: inline bodies are visited as loop bodies; a
        // named local callback is proven from its body (I/O body = EC106,
        // pure body = ok); imported/member/unresolved callbacks cannot be
        // proven per-item and are EC110 in safe mode.
        if (name && ITERATION_METHODS.has(name) && node.arguments[0]) {
          if (safeMode && route?.framework === "edgecap" &&
              !isProvenMemberCall(node, delegates, imports, route.handlerParams, new Set(), new Set(), proof, mod)) {
            diagnostics.push(diag(sf, node, "EC110", "error",
              `Edgecap handler delegates to an unproven member call .${name}(...): a local/imported service method is not qualified by this route's auth/cache/budget policy.`,
              "Iterate plain data in the handler, define a proven pure local helper, or use approved contract capabilities (ctx, sql tag, fail)."));
          }
          const cb = node.arguments[0];
          if (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) {
            visit(node.expression, route, inLoop, mod, scopeDepth);
            visit(cb, route, true, mod, scopeDepth);
            for (const a of node.arguments.slice(1)) visit(a, route, inLoop, mod, scopeDepth);
            return;
          }
          if (ts.isIdentifier(cb) && ioFunctions.has(cb.text)) {
            diagnostics.push(diag(sf, node, "EC106", "error",
              `I/O callback ${cb.text} passed to .${name}(...) runs once per item (N+1): one subrequest/row-scan per item burns D1 rows-read and subrequest quota on Free.`,
              "Batch it: one query with IN (...) / db.batch([...]), or a JOIN; then map results in memory."));
            visit(node.expression, route, inLoop, mod, scopeDepth);
            for (const a of node.arguments.slice(1)) visit(a, route, inLoop, mod, scopeDepth);
            return;
          }
          if (ts.isIdentifier(cb) && (localFunctions.has(cb.text) || PURE_GLOBALS.has(cb.text))) {
            // Proven: local body collected above has no I/O/imported call,
            // or a pure global conversion. Body already visited standalone.
            visit(node.expression, route, inLoop, mod, scopeDepth);
            for (const a of node.arguments.slice(1)) visit(a, route, inLoop, mod, scopeDepth);
            return;
          }
          if (safeMode) {
            diagnostics.push(diag(sf, node, "EC110", "error",
              `Callback passed to .${name}(...) is not an inline function or a proven local function: whether it performs I/O once per item (N+1) is UNPROVEN.`,
              "Inline the callback, define it locally in this file so its body can be proven, or batch the I/O outside the iteration."));
            visit(node.expression, route, inLoop, mod, scopeDepth);
            visit(cb, route, inLoop, mod, scopeDepth);
            for (const a of node.arguments.slice(1)) visit(a, route, inLoop, mod, scopeDepth);
            return;
          }
        }

        checkCall(sf, node, route, inLoop, ioFunctions, delegates, imports, safeMode, diagnostics, proof, mod);
      }

      if (ts.isForStatement(node) || ts.isForOfStatement(node) || ts.isForInStatement(node) ||
          ts.isWhileStatement(node) || ts.isDoStatement(node)) {
        childLoop = true;
      }

      // Aliasing a global is banned in the safe subset (Dot PR40 R4):
      // const p = process / const p = globalThis.process / p = process
      // would let a differently-named root reach env through file-global
      // name-only alias tables. Plain config uses a different name and
      // a plain initializer, never the global spelling.
      if (safeMode) {
        const aliasInit = ts.isVariableDeclaration(node) ? node.initializer
          : ts.isBinaryExpression(node) &&
              node.operatorToken.kind === ts.SyntaxKind.EqualsToken ? node.right
          : undefined;
        if (aliasInit !== undefined) {
          const init = unwrapExpression(aliasInit);
          const aliasesGlobal =
            (ts.isIdentifier(init) &&
              ["process", "globalThis", "window", "self"].includes(init.text)) ||
            ((ts.isPropertyAccessExpression(init) || ts.isElementAccessExpression(init)) &&
              ts.isIdentifier(unwrapExpression(init.expression)) &&
              ["globalThis", "window", "self"].includes(
                (unwrapExpression(init.expression) as ts.Identifier).text) &&
              accessedName(init) === "process");
          if (aliasesGlobal) {
            diagnostics.push(diag(sf, node, "EC110", "error",
              "Aliasing a global (process/globalThis) in a supplied generated module reaches raw env/bindings outside any route's auth/cache/budget proof.",
              "Use a differently named plain config object or declare config/secrets as contract capabilities; never alias the global."));
          }
        }
      }

      // Actual global raw env at ANY depth (Dot PR40 P1 R1+R2): a
      // top-level `const MODE = process.env.MODE`, a helper called once
      // during module initialization, and an IIFE are the same secret
      // reach as reading it inside the handler, and execution timing
      // cannot be inferred syntactically. Supplied generated modules
      // get no process.env/globalThis.process.env/import.meta.env
      // spelling anywhere (safe subset, Dot R4); plain config data
      // under a different name is fine. Inside an
      // edgecap route the route-context rule below reports it instead.
      if (safeMode && route?.framework !== "edgecap") {
        const moduleEnvDiag = (at: ts.Node): void => {
          diagnostics.push(diag(sf, at, "EC110", "error",
            "Raw global env access (process.env/import.meta.env) in a supplied generated module captures bindings/secrets outside any route's auth/cache/budget proof, at module initialization, in a helper, or in an IIFE alike.",
            "Declare config/secrets as contract capabilities or route input; raw process secrets belong in locked template/deploy code, not generated modules."));
        };
        if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) &&
            isRawEnvAccess(node, new Set(), delegates, imports)) {
          moduleEnvDiag(node);
        }
        if (ts.isVariableDeclaration(node) && node.initializer &&
            ts.isObjectBindingPattern(node.name) &&
            destructuringRawEnv(bindingPaths(node.name), node.initializer,
              new Set(), delegates, imports)) {
          moduleEnvDiag(node);
        }
        if (ts.isBinaryExpression(node) &&
            node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
            ts.isObjectLiteralExpression(node.left) &&
            destructuringRawEnv(assignedPaths(node.left), node.right,
              new Set(), delegates, imports)) {
          moduleEnvDiag(node);
        }
      }

      // Raw bypass inside edgecap route handler
      if (route?.framework === "edgecap" && safeMode) {
        const rawEnvDiag = (at: ts.Node): void => {
          diagnostics.push(diag(sf, at, "EC110", "error",
            "Raw env access (ctx.env/process.env/import.meta.env, including aliasing or destructuring the binding) inside an edgecap route handler bypasses contract capabilities (auth/cache/budget proof) and can reach bindings/secrets the route never declared.",
            "Use approved capabilities only (ctx.db, ctx.kv, ctx.input, ctx.user, sql tag, fail); raw bindings and process secrets belong in locked template/deploy code, not generated routes."));
        };
        // A local variable named env/caches bound to proven plain data
        // (const { env } = ctx.input.body) is a schema field, not the
        // raw binding; every other bare env/caches reach is raw.
        const plainBoundEnvName = (id: ts.Identifier): boolean =>
          (id.text === "env" || id.text === "caches") &&
          isPlainBoundName(id, route.handlerParams, delegates, imports);
        if (((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) &&
              ts.isIdentifier(node.expression) &&
              (node.expression.text === "env" || node.expression.text === "caches") &&
              !plainBoundEnvName(node.expression)) ||
            (ts.isVariableDeclaration(node) && node.initializer &&
              ts.isIdentifier(node.initializer) &&
              (node.initializer.text === "env" || node.initializer.text === "caches") &&
              !plainBoundEnvName(node.initializer))) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            "Raw env/caches access (including aliasing or destructuring the binding) inside an edgecap route handler bypasses contract capabilities (auth/cache/budget proof).",
            "Use ctx.input/ctx.user and approved capabilities (sql tag, generated client); raw bindings belong in locked template code, not generated routes."));
        } else if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) &&
            isRawEnvAccess(node, route.handlerParams, delegates, imports)) {
          rawEnvDiag(node);
        }
        // Computed key on the capability object itself: ctx[k] with
        // k = "env" reaches the same binding without naming it.
        if (ts.isElementAccessExpression(node) &&
            !ts.isStringLiteral(node.argumentExpression) &&
            !ts.isNumericLiteral(node.argumentExpression)) {
          const recv = unwrapExpression(node.expression);
          if (ts.isIdentifier(recv)) {
            const root = resolveAlias(recv.text, delegates);
            if (route.handlerParams?.has(recv.text) || route.handlerParams?.has(root) ||
                root === "process" ||
                ["globalThis", "window", "self"].includes(root)) {
              rawEnvDiag(node);
            }
          }
        }
        // Enumerating/copying the capability object wholesale:
        // Object.values(ctx) / Object.assign({}, ctx) can reach env
        // without naming it.
        if (ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            ts.isIdentifier(node.expression.expression) &&
            node.expression.expression.text === "Object" &&
            ["values", "entries", "keys", "assign", "getOwnPropertyDescriptor",
              "getOwnPropertyDescriptors"].includes(node.expression.name.text) &&
            node.arguments.some((arg) => {
              const unwrapped = unwrapExpression(arg);
              if (!ts.isIdentifier(unwrapped)) return false;
              const root = resolveAlias(unwrapped.text, delegates);
              return route.handlerParams?.has(unwrapped.text) === true ||
                route.handlerParams?.has(root) === true || root === "process" ||
                ["globalThis", "window", "self"].includes(root);
            })) {
          rawEnvDiag(node);
        }
        // Destructuring the binding out: const { env } = ctx,
        // const { env: e } = c, const { DB } = ctx.env, ({ env } = ctx),
        // and a handler parameter that destructures env directly
        // (handler: async ({ env: e }) => e.DB...). Path-aware: env under
        // ctx.input/ctx.user is plain schema/profile data, not the binding.
        if (ts.isVariableDeclaration(node) && node.initializer &&
            ts.isObjectBindingPattern(node.name) &&
            destructuringRawEnv(bindingPaths(node.name), node.initializer,
              route.handlerParams, delegates, imports)) {
          rawEnvDiag(node);
        }
        if (ts.isBinaryExpression(node) &&
            node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
            ts.isObjectLiteralExpression(node.left) &&
            destructuringRawEnv(assignedPaths(node.left), node.right,
              route.handlerParams, delegates, imports)) {
          rawEnvDiag(node);
        }
        if (ts.isParameter(node) && ts.isObjectBindingPattern(node.name) &&
            pathsExtractRawEnv(bindingPaths(node.name), []) &&
            (node.parent === route.handler || node.parent === route.resolvedHandler?.fn)) {
          rawEnvDiag(node);
        }
        // Passing/returning the bare binding: helper(env), return env.
        // (Receiver position env.DB is the access rule above; declaration
        // alias const e = env is covered there too.)
        if (ts.isIdentifier(node) && (node.text === "env" || node.text === "caches") &&
            !plainBoundEnvName(node) &&
            node.parent !== undefined &&
            !((ts.isPropertyAccessExpression(node.parent) ||
                ts.isElementAccessExpression(node.parent)) &&
              node.parent.expression === node) &&
            !(ts.isVariableDeclaration(node.parent) && node.parent.name === node) &&
            !(ts.isVariableDeclaration(node.parent) && node.parent.initializer === node) &&
            !ts.isBindingElement(node.parent) && !ts.isParameter(node.parent) &&
            !ts.isShorthandPropertyAssignment(node.parent) &&
            !("name" in node.parent && node.parent.name === node)) {
          rawEnvDiag(node);
        }
        if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Response") {
          diagnostics.push(diag(sf, node, "EC110", "error",
            "new Response inside an edgecap route handler bypasses output schema, cache policy, and error envelope.",
            "Return the typed output value or fail(...) and let the compiler emit the Response."));
        }
        if (ts.isTaggedTemplateExpression(node) &&
            !(ts.isIdentifier(node.tag) && imports.allowed.has(node.tag.text))) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            "Tagged template with an unproven tag inside an edgecap route handler delegates to code this route's auth/cache/budget policy cannot qualify (only the approved sql tag is proven).",
            "Use the sql`` tagged template from @edgecap/contract, or plain string building with bounded pure methods."));
        }
      }

      const childScope = scopeDepth + (increasesScope(node) ? 1 : 0);
      ts.forEachChild(node, (child) => visit(child, childRoute, childLoop, mod, childScope));
    };
    visit(sf, undefined, false, mod, 0);
    checkSuppressions(sf, file, diagnostics);
    void routes;
  }

  diagnostics.sort((a, b) => a.path.localeCompare(b.path) || a.code.localeCompare(b.code));
  // A named handler bound to several routes is analyzed per route; the
  // identical diagnostic for the identical node is reported once.
  const seenDiag = new Set<string>();
  const deduped = diagnostics.filter((d) => {
    const key = `${d.code}\0${d.path}\0${d.message}`;
    if (seenDiag.has(key)) return false;
    seenDiag.add(key);
    return true;
  });
  return { ok: deduped.every((d) => d.severity !== "error"), diagnostics: deduped };
}

/**
 * Canonical root-relative path: "." segments dropped, ".." resolved,
 * source extension stripped. Returns undefined when the path escapes the
 * root — such a path can never be satisfied by a supplied file.
 */
function canonicalPath(p: string): string | undefined {
  const parts: string[] = [];
  for (const seg of p.replace(/\\/g, "/").split("/")) {
    if (seg === "." || seg === "") continue;
    if (seg === "..") {
      if (parts.length === 0) return undefined;
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  return parts.join("/").replace(/\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/, "");
}

function accessedName(
  node: ts.PropertyAccessExpression | ts.ElementAccessExpression,
): string | undefined {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  return literalString(node.argumentExpression);
}

interface ImportBindings {
  /** Local names imported from non-approved sources (relative/unapproved). */
  unproven: Set<string>;
  /** Local names imported from approved packages (hono/@edgecap/*). */
  allowed: Set<string>;
  /** Local names that invoke the edgecap route constructor. */
  routeNames: Set<string>;
  /** Local names that invoke the edgecap defineApp constructor. */
  defineAppNames: Set<string>;
  /** Local names that invoke the edgecap fail constructor. */
  failNames: Set<string>;
  /** Local name -> import origin, for named-handler resolution. */
  details: Map<string, { spec: string; original: string; namespace: boolean }>;
}

/**
 * Is this specifier the edgecap contract itself — the published
 * package, or the repo-relative contract source the template imports?
 * A same-named export from any other module is not the contract's.
 */
function isContractSpecifier(spec: string): boolean {
  return spec === "@edgecap/contract" ||
    (spec.startsWith(".") && /(^|\/)contract\/src\/index(\.(js|ts|mjs|mts))?$/.test(spec));
}

function collectImports(sf: ts.SourceFile): ImportBindings {
  const out: ImportBindings = {
    unproven: new Set(), allowed: new Set(), routeNames: new Set(["route"]),
    // No name-based default: an unrelated local `defineApp` must not
    // inherit contract app-config checks (EC115/EC206).
    defineAppNames: new Set(),
    failNames: new Set(),
    details: new Map(),
  };
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    const spec = stmt.moduleSpecifier.text;
    const pkg = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0] ?? spec;
    const approved = ALLOWED_PACKAGES.has(pkg);
    const clause = stmt.importClause;
    if (!clause || clause.isTypeOnly) continue;
    const bind = (local: string, original: string, namespace = false): void => {
      (approved ? out.allowed : out.unproven).add(local);
      if (original === "route") out.routeNames.add(local);
      if (original === "defineApp" && isContractSpecifier(spec)) out.defineAppNames.add(local);
      if (original === "fail" && isContractSpecifier(spec)) out.failNames.add(local);
      out.details.set(local, { spec, original, namespace });
    };
    if (clause.name) bind(clause.name.text, "default");
    const bindings = clause.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) {
      bind(bindings.name.text, "*", true);
    } else if (bindings && ts.isNamedImports(bindings)) {
      for (const el of bindings.elements) {
        if (!el.isTypeOnly) bind(el.name.text, el.propertyName ? el.propertyName.text : el.name.text);
      }
    }
  }
  return out;
}

function collectLocalFunctions(sf: ts.SourceFile): Map<string, ts.Node> {
  const out = new Map<string, ts.Node>();
  const walk = (node: ts.Node): void => {
    // Store the whole function node, not just the body: a renamed env
    // parameter destructure (load({ env: e })) is part of the proof.
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      out.set(node.name.text, node);
    }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer &&
        (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      out.set(node.name.text, node.initializer);
    }
    ts.forEachChild(node, walk);
  };
  walk(sf);
  return out;
}

/**
 * Everything an inline handler could delegate to by member call, with the
 * bodies needed to prove (or reject) that delegation: local object
 * methods (incl. nested objects, getters, shorthand, later assignment),
 * class methods + instances, and plain aliases. Imported/namespace
 * receivers have no local body and are therefore unproven.
 */
interface LocalDelegates {
  functions: Map<string, ts.Node>;
  /** "service.load" / "service.inner.load" -> method body */
  objectMethods: Map<string, ts.Node>;
  objectNames: Set<string>;
  /** "Service.load" -> method body */
  classMethods: Map<string, ts.Node>;
  /** variable -> class name for `const svc = new Service()` */
  instanceClass: Map<string, string>;
  /** variable -> aliased identifier `const svc = service` */
  aliases: Map<string, string>;
  /** Local class declaration/expression names (builtin shadow guard). */
  classNames: Set<string>;
}

function collectLocalDelegates(sf: ts.SourceFile): LocalDelegates {
  const out: LocalDelegates = {
    functions: collectLocalFunctions(sf),
    objectMethods: new Map(), objectNames: new Set(),
    classMethods: new Map(), instanceClass: new Map(), aliases: new Map(),
    classNames: new Set(),
  };
  const collectObject = (prefix: string, obj: ts.ObjectLiteralExpression): void => {
    out.objectNames.add(prefix.split(".")[0]!);
    for (const prop of obj.properties) {
      const key = prop.name && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
        ? `${prefix}.${prop.name.text}` : undefined;
      if (key === undefined) continue;
      if ((ts.isMethodDeclaration(prop) || ts.isGetAccessorDeclaration(prop)) && prop.body) {
        out.objectMethods.set(key, prop);
      } else if (ts.isPropertyAssignment(prop)) {
        const init = prop.initializer;
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
          out.objectMethods.set(key, init);
        } else if (ts.isObjectLiteralExpression(init)) {
          collectObject(key, init);
        } else if (ts.isIdentifier(init) && out.functions.has(init.text)) {
          out.objectMethods.set(key, out.functions.get(init.text)!);
        }
      } else if (ts.isShorthandPropertyAssignment(prop) && out.functions.has(prop.name.text)) {
        out.objectMethods.set(key, out.functions.get(prop.name.text)!);
      }
    }
  };
  const collectClass = (className: string, members: readonly ts.ClassElement[]): void => {
    out.classNames.add(className);
    for (const member of members) {
      if ((ts.isMethodDeclaration(member) || ts.isGetAccessorDeclaration(member)) &&
          member.body && member.name &&
          (ts.isIdentifier(member.name) || ts.isStringLiteral(member.name))) {
        out.classMethods.set(`${className}.${member.name.text}`, member);
      }
      // Arrow-function class fields: load = async () => { ... }
      if (ts.isPropertyDeclaration(member) && member.initializer &&
          (ts.isArrowFunction(member.initializer) || ts.isFunctionExpression(member.initializer)) &&
          member.name && (ts.isIdentifier(member.name) || ts.isStringLiteral(member.name))) {
        out.classMethods.set(`${className}.${member.name.text}`, member.initializer);
      }
    }
  };
  const walk = (node: ts.Node): void => {
    if (ts.isClassDeclaration(node) && node.name) collectClass(node.name.text, node.members);
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const name = node.name.text;
      const init = node.initializer;
      if (ts.isObjectLiteralExpression(init)) {
        collectObject(name, init);
        // const c = { ...ctx }: spread copy still reaches ctx.env.
        for (const prop of init.properties) {
          if (ts.isSpreadAssignment(prop) && ts.isIdentifier(prop.expression)) {
            out.aliases.set(name, prop.expression.text);
          }
        }
      }
      else if (ts.isIdentifier(init)) out.aliases.set(name, init.text);
      else if (ts.isNewExpression(init) && ts.isIdentifier(init.expression)) {
        out.instanceClass.set(name, init.expression.text);
      } else if (ts.isClassExpression(init)) collectClass(name, init.members);
    }
    // const { ...rest } = ctx: rest.env is still the raw binding.
    if (ts.isVariableDeclaration(node) && ts.isObjectBindingPattern(node.name) &&
        node.initializer && ts.isIdentifier(node.initializer)) {
      for (const el of node.name.elements) {
        if (el.dotDotDotToken && ts.isIdentifier(el.name)) {
          out.aliases.set(el.name.text, node.initializer.text);
        }
      }
    }
    // service.load = async () => { ... } after declaration
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isPropertyAccessExpression(node.left) && ts.isIdentifier(node.left.expression) &&
        (ts.isArrowFunction(node.right) || ts.isFunctionExpression(node.right))) {
      out.objectNames.add(node.left.expression.text);
      out.objectMethods.set(
        `${node.left.expression.text}.${node.left.name.text}`, node.right);
    }
    ts.forEachChild(node, walk);
  };
  walk(sf);
  return out;
}

function unwrapExpression(node: ts.Expression): ts.Expression {
  let current = node;
  while (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) ||
      ts.isSatisfiesExpression(current) || ts.isNonNullExpression(current) ||
      ts.isTypeAssertionExpression(current)) {
    current = current.expression;
  }
  return current;
}

/**
 * Is this access node the innermost raw `env` reach — `ctx.env`,
 * `c.foo.env`, `ctx["env"]`, `process.env`, `globalThis.process.env`,
 * `import.meta.env` — rather than an approved capability (`ctx.db`,
 * `ctx.kv`, `ctx.input`, `ctx.user`)? Only the node whose accessed name
 * is exactly "env" qualifies, so `ctx.env.DB.prepare(...)` reports once
 * at `ctx.env`. Roots are alias-resolved (`const c = ctx; c.env`).
 * `ctx.input...env` / `ctx.user...env` is validated plain data (a schema
 * field literally named env), never the raw binding.
 *
 * With handlerParams (route context) the root must be a handler
 * parameter or the process/global/import.meta env source; a plain data
 * field (`config.env` on a local object) is not raw access. Without
 * handlerParams (proving a delegated helper body, where parameter
 * provenance is unknown) any `x.env` chain whose root is not proven
 * local data / an approved import is raw: `load(ctx)` must not smuggle
 * `ctx.env` past the route that qualified the delegation.
 */
function isRawEnvAccess(
  node: ts.PropertyAccessExpression | ts.ElementAccessExpression,
  handlerParams: Set<string> | undefined,
  delegates: LocalDelegates,
  imports: ImportBindings,
  plainRoots: Set<string> = new Set(),
): boolean {
  if (accessedName(node) !== "env") return false;
  const receiver = unwrapExpression(node.expression);
  if (ts.isMetaProperty(receiver)) {
    return receiver.keywordToken === ts.SyntaxKind.ImportKeyword &&
      receiver.name.text === "meta"; // import.meta.env
  }
  const segments: (string | undefined)[] = [];
  let cursor: ts.Expression = receiver;
  while (ts.isPropertyAccessExpression(cursor) || ts.isElementAccessExpression(cursor)) {
    segments.unshift(accessedName(cursor));
    cursor = unwrapExpression(cursor.expression);
  }
  if (!ts.isIdentifier(cursor)) return false;
  // Parameter proven plain data at the call site (mode(ctx.input.body)
  // with function mode(body) { return body.env }): not the binding.
  if (plainRoots.has(cursor.text)) return false;
  // Safe subset (Dot PR40 R4): spelling a global env path is banned
  // outright, decided BEFORE name-only alias resolution — delegates
  // alias/object collections span every lexical scope, so an unrelated
  // helper's local `process = config` alias must never remap the
  // genuine module global, and a shadowed local named process/globalThis
  // is not distinguished either. Plain config uses a different name
  // (config.env passes below). Aliasing a global is banned at the
  // declaration/assignment site (see visit).
  if (cursor.text === "process" && segments.length === 0) return true;
  if (["globalThis", "window", "self"].includes(cursor.text) &&
      segments.length === 1 && segments[0] === "process") return true;
  // Approved plain-data roots: ctx.input.body.env / ctx.user.env is a
  // validated schema/profile field, not the raw binding (Dot PR40 P2).
  if (segments[0] === "input" || segments[0] === "user") return false;
  const root = resolveAlias(cursor.text, delegates);
  if (handlerParams?.has(cursor.text) || handlerParams?.has(root)) return true;
  const shadowedLocal = delegates.objectNames.has(root) ||
    delegates.functions.has(root) || delegates.instanceClass.has(root) ||
    imports.allowed.has(root);
  // Alias root resolving to a global (const p = process; p.env): the
  // alias declaration itself is banned, and this stays fail-closed
  // unless the aliased name is a lexically proven plain shadow.
  if (root === "process" && segments.length === 0 &&
      !isShadowedGlobalName(cursor, delegates, imports)) return true;
  if (["globalThis", "window", "self"].includes(root) &&
      segments.length === 1 && segments[0] === "process" &&
      !isShadowedGlobalName(cursor, delegates, imports)) return true;
  if (handlerParams === undefined) return !shadowedLocal;
  return false;
}

/** Leaf property paths a binding pattern extracts, e.g. {input:{body:{env}}} -> [["input","body","env"]]. Rest elements are alias-tracked elsewhere and excluded; a computed key is an undefined segment. */
function bindingPaths(
  pattern: ts.ObjectBindingPattern,
  prefix: (string | undefined)[] = [],
): (string | undefined)[][] {
  const out: (string | undefined)[][] = [];
  for (const el of pattern.elements) {
    if (el.dotDotDotToken) continue;
    const prop = el.propertyName
      ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)
          ? el.propertyName.text : undefined)
      : ts.isIdentifier(el.name) ? el.name.text : undefined;
    const path = [...prefix, prop];
    if (ts.isObjectBindingPattern(el.name)) out.push(...bindingPaths(el.name, path));
    else out.push(path);
  }
  return out;
}

/** Leaf property paths an assignment destructuring extracts: ({input:{body:{env}}} = ctx). */
function assignedPaths(
  obj: ts.ObjectLiteralExpression,
  prefix: (string | undefined)[] = [],
): (string | undefined)[][] {
  const out: (string | undefined)[][] = [];
  for (const prop of obj.properties) {
    if (ts.isSpreadAssignment(prop)) continue;
    const name = prop.name && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
      ? prop.name.text : undefined;
    const path = [...prefix, name];
    if (ts.isPropertyAssignment(prop) && ts.isObjectLiteralExpression(prop.initializer)) {
      out.push(...assignedPaths(prop.initializer, path));
    } else {
      out.push(path);
    }
  }
  return out;
}

/**
 * Does an extracted path reach the raw env slot? The effective path is
 * source segments + pattern path. Anything under an approved plain-data
 * root (input/user) is schema/profile data, env field included. Else an
 * `env` segment anywhere, or a computed key that could name env, is raw:
 * {env} / {env:e} / {db:{env}} from ctx, {env} from ctx.db, {MODE} from
 * process.env.
 */
function pathsExtractRawEnv(
  paths: (string | undefined)[][],
  sourceSegments: (string | undefined)[],
): boolean {
  return paths.some((path) => {
    const effective = [...sourceSegments, ...path];
    if (effective[0] === "input" || effective[0] === "user") return false;
    return effective.includes("env") || effective.includes(undefined);
  });
}

interface SourceChain {
  rootText: string;
  root: string;
  rootNode: ts.Identifier | undefined;
  segments: (string | undefined)[];
  meta: boolean;
}

function sourceChain(source: ts.Expression, delegates: LocalDelegates): SourceChain | undefined {
  const unwrapped = unwrapExpression(source);
  if (ts.isMetaProperty(unwrapped)) {
    return { rootText: "import.meta", root: "import.meta", rootNode: undefined, segments: [], meta: true };
  }
  const segments: (string | undefined)[] = [];
  let cursor: ts.Expression = unwrapped;
  while (ts.isPropertyAccessExpression(cursor) || ts.isElementAccessExpression(cursor)) {
    segments.unshift(accessedName(cursor));
    cursor = unwrapExpression(cursor.expression);
  }
  if (!ts.isIdentifier(cursor)) return undefined;
  return {
    rootText: cursor.text,
    // Global spelling is never remapped through the file-global alias
    // table (Dot PR40 R4 destructuring leak).
    root: ["process", "globalThis", "window", "self"].includes(cursor.text)
      ? cursor.text
      : resolveAlias(cursor.text, delegates),
    rootNode: cursor,
    segments,
    meta: false,
  };
}

/**
 * Does destructuring `paths` out of `source` reach raw env?
 * `const { env } = ctx`, `const { env: e } = c`, `({ env } = ctx)`,
 * `const { DB } = ctx.env`, `const { env } = process` are raw;
 * `const { env } = ctx.input.body` and
 * `const { input: { body: { env } } } = ctx` are plain data.
 */
function destructuringRawEnv(
  paths: (string | undefined)[][],
  source: ts.Expression,
  handlerParams: Set<string> | undefined,
  delegates: LocalDelegates,
  imports: ImportBindings,
  plainRoots: Set<string> = new Set(),
): boolean {
  const chain = sourceChain(source, delegates);
  if (chain === undefined) return false;
  if (chain.meta) return pathsExtractRawEnv(paths, []);
  if (plainRoots.has(chain.rootText)) return false;
  // Global spelling destructuring is banned outright (safe subset);
  // only an alias root may claim a lexically proven plain shadow.
  if ((chain.root === "process" ||
        ["globalThis", "window", "self"].includes(chain.root)) &&
      chain.rootText !== chain.root &&
      chain.rootNode !== undefined &&
      isShadowedGlobalName(chain.rootNode, delegates, imports)) return false;
  const shadowedLocal = delegates.objectNames.has(chain.root) ||
    delegates.functions.has(chain.root) || delegates.instanceClass.has(chain.root) ||
    imports.allowed.has(chain.root);
  if (handlerParams?.has(chain.rootText) || handlerParams?.has(chain.root)) {
    return pathsExtractRawEnv(paths, chain.segments);
  }
  if (chain.root === "process" ||
      ["globalThis", "window", "self"].includes(chain.root)) {
    return pathsExtractRawEnv(paths, chain.segments);
  }
  // Helper-body mode: unknown provenance root (a parameter the handler
  // may have filled with ctx) is raw unless proven local data/approved.
  if (handlerParams === undefined && !shadowedLocal) {
    return pathsExtractRawEnv(paths, chain.segments);
  }
  return false;
}

/** Path of the binding element that binds `name`, if any. */
function bindingPathForName(
  pattern: ts.ObjectBindingPattern,
  name: string,
  prefix: (string | undefined)[] = [],
): (string | undefined)[] | undefined {
  for (const el of pattern.elements) {
    const prop = el.propertyName
      ? (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)
          ? el.propertyName.text : undefined)
      : ts.isIdentifier(el.name) ? el.name.text : undefined;
    const path = [...prefix, prop];
    if (ts.isIdentifier(el.name) && el.name.text === name) return path;
    if (ts.isObjectBindingPattern(el.name)) {
      const nested = bindingPathForName(el.name, name, path);
      if (nested !== undefined) return nested;
    }
  }
  return undefined;
}

/** Path of the assignment target that binds `name`, if any. */
function assignedPathForName(
  obj: ts.ObjectLiteralExpression,
  name: string,
  prefix: (string | undefined)[] = [],
): (string | undefined)[] | undefined {
  for (const prop of obj.properties) {
    if (ts.isSpreadAssignment(prop)) continue;
    const propName = prop.name && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
      ? prop.name.text : undefined;
    const path = [...prefix, propName];
    if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === name) return path;
    if (ts.isPropertyAssignment(prop)) {
      if (ts.isIdentifier(prop.initializer) && prop.initializer.text === name) return path;
      if (ts.isObjectLiteralExpression(prop.initializer)) {
        const nested = assignedPathForName(prop.initializer, name, path);
        if (nested !== undefined) return nested;
      }
    }
  }
  return undefined;
}

/**
 * Is identifier `name` (env/caches) bound in an enclosing scope to proven
 * plain data — `const { env } = ctx.input.body`, handler parameter
 * `{ input: { body: { env } } }`, `const env = config.env` — rather than
 * the raw binding? The first enclosing scope that binds the name decides;
 * a raw binding there (parameter `env`, `const { env } = ctx`) is not
 * plain. This keeps the bare-identifier rule from flagging a schema
 * field that happens to be named env.
 */
function isPlainBoundName(
  node: ts.Identifier,
  handlerParams: Set<string> | undefined,
  delegates: LocalDelegates,
  imports: ImportBindings,
): boolean {
  const name = node.text;
  const initializerIsRaw = (init: ts.Expression): boolean => {
    const unwrapped = unwrapExpression(init);
    if (ts.isIdentifier(unwrapped)) {
      return ["env", "caches", "process", "globalThis", "window", "self"]
        .includes(unwrapped.text);
    }
    return (ts.isPropertyAccessExpression(unwrapped) ||
        ts.isElementAccessExpression(unwrapped)) &&
      isRawEnvAccess(unwrapped, handlerParams, delegates, imports);
  };
  // Returns true/false when this scope binds `name`, undefined otherwise.
  const scopeBinding = (scope: ts.Node): boolean | undefined => {
    let result: boolean | undefined;
    const consider = (plain: boolean): void => {
      if (result === undefined) result = plain;
    };
    if (isFunctionLikeNode(scope)) {
      const fn = scope as ts.FunctionLikeDeclaration;
      for (const param of fn.parameters) {
        if (ts.isIdentifier(param.name) && param.name.text === name) consider(false);
        if (ts.isObjectBindingPattern(param.name)) {
          const path = bindingPathForName(param.name, name);
          if (path !== undefined) consider(!pathsExtractRawEnv([path], []));
        }
      }
    }
    const walk = (n: ts.Node): void => {
      if (result !== undefined) return;
      if (n !== scope && isFunctionLikeNode(n)) return; // nested scope decides itself
      if (ts.isVariableDeclaration(n)) {
        if (ts.isIdentifier(n.name) && n.name.text === name && n.initializer) {
          consider(!initializerIsRaw(n.initializer));
        } else if (ts.isObjectBindingPattern(n.name) && n.initializer &&
            bindingPathForName(n.name, name) !== undefined) {
          consider(!destructuringRawEnv(bindingPaths(n.name), n.initializer,
            handlerParams, delegates, imports));
        }
      }
      if (ts.isBinaryExpression(n) &&
          n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
          ts.isObjectLiteralExpression(n.left) &&
          assignedPathForName(n.left, name) !== undefined) {
        consider(!destructuringRawEnv(assignedPaths(n.left), n.right,
          handlerParams, delegates, imports));
      }
      ts.forEachChild(n, walk);
    };
    walk(scope);
    return result;
  };
  let cursor: ts.Node | undefined = node.parent;
  while (cursor !== undefined) {
    if (isFunctionLikeNode(cursor) || ts.isSourceFile(cursor)) {
      const bound = scopeBinding(cursor);
      if (bound !== undefined) return bound;
    }
    cursor = cursor.parent;
  }
  return false;
}

/**
 * Is this `process`/`globalThis`/`window`/`self` identifier shadowed by a
 * proven plain LEXICAL binding (`const process = { env: { MODE: "x" } }`
 * in an enclosing block/function/module scope, an approved-package
 * import, a local function/class of that name) rather than the actual
 * global? Resolution walks enclosing scopes only: a same-named binding
 * in an unrelated helper or sibling block does not shadow, a parameter
 * of that name / unproven import (node:process) / unknown initializer
 * (const process = getProcess()) is bound but NOT a proven shadow, and
 * unknown alias provenance fails closed. Alias chains recurse through
 * the initializer identifier's own lexical scope (const p = process
 * where that process is the plain object).
 */
function isShadowedGlobalName(
  node: ts.Identifier,
  delegates: LocalDelegates,
  imports: ImportBindings,
  seen: Set<string> = new Set(),
): boolean {
  const name = node.text;
  if (seen.has(name)) return false;
  seen.add(name);
  const initializerIsPlainShadow = (init: ts.Expression): boolean => {
    const unwrapped = unwrapExpression(init);
    if (ts.isObjectLiteralExpression(unwrapped) || ts.isArrayLiteralExpression(unwrapped) ||
        ts.isStringLiteral(unwrapped) || ts.isNumericLiteral(unwrapped)) return true;
    if (ts.isIdentifier(unwrapped)) {
      if (["process", "globalThis", "window", "self"].includes(unwrapped.text)) {
        return isShadowedGlobalName(unwrapped, delegates, imports, seen);
      }
      if (["env", "caches"].includes(unwrapped.text)) return false;
      return delegates.objectNames.has(unwrapped.text) ||
        delegates.functions.has(unwrapped.text) ||
        delegates.instanceClass.has(unwrapped.text) ||
        imports.allowed.has(unwrapped.text);
    }
    if (ts.isPropertyAccessExpression(unwrapped) || ts.isElementAccessExpression(unwrapped)) {
      const chain = sourceChain(unwrapped, delegates);
      if (chain === undefined || chain.meta) return false;
      if (chain.segments[0] === "input" || chain.segments[0] === "user") return true;
      if (chain.segments.includes("env") || chain.segments.includes(undefined)) return false;
      return delegates.objectNames.has(chain.root) || imports.allowed.has(chain.root);
    }
    return false; // call/new/conditional: unknown provenance, fail closed
  };
  // Binding declared directly in a statement list (one lexical block):
  // true = proven plain shadow, false = bound but unproven, undefined =
  // not bound here. Nested blocks/functions are separate scopes.
  const statementListBinding = (
    statements: readonly ts.Statement[],
  ): boolean | undefined => {
    for (const stmt of statements) {
      if (ts.isImportDeclaration(stmt) && stmt.importClause) {
        const clause = stmt.importClause;
        const bound: string[] = [];
        if (clause.name) bound.push(clause.name.text);
        if (clause.namedBindings) {
          if (ts.isNamespaceImport(clause.namedBindings)) bound.push(clause.namedBindings.name.text);
          else for (const el of clause.namedBindings.elements) bound.push(el.name.text);
        }
        if (bound.includes(name)) return imports.allowed.has(name);
      }
      if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) &&
          stmt.name?.text === name) return true;
      if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name) && decl.name.text === name) {
            return decl.initializer !== undefined &&
              initializerIsPlainShadow(decl.initializer);
          }
          if (ts.isObjectBindingPattern(decl.name) &&
              bindingPathForName(decl.name, name) !== undefined) {
            return false; // destructured provenance unknown for a global name
          }
        }
      }
    }
    return undefined;
  };
  // `var` hoists to the enclosing function/module: scan that body for var
  // declarations of this name outside nested functions.
  const varBinding = (scope: ts.Node): boolean | undefined => {
    let result: boolean | undefined;
    const walk = (n: ts.Node): void => {
      if (result !== undefined) return;
      if (n !== scope && isFunctionLikeNode(n)) return;
      if (ts.isVariableDeclarationList(n) &&
          (n.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) === 0) {
        for (const decl of n.declarations) {
          if (ts.isIdentifier(decl.name) && decl.name.text === name) {
            result = decl.initializer !== undefined &&
              initializerIsPlainShadow(decl.initializer);
            return;
          }
        }
      }
      ts.forEachChild(n, walk);
    };
    walk(scope);
    return result;
  };
  let cursor: ts.Node | undefined = node.parent;
  while (cursor !== undefined) {
    if (ts.isBlock(cursor) || ts.isSourceFile(cursor) || ts.isModuleBlock(cursor) ||
        ts.isCaseBlock(cursor)) {
      const bound = ts.isCaseBlock(cursor)
        ? cursor.clauses.reduce<boolean | undefined>(
            (acc, clause) => acc ?? statementListBinding(clause.statements), undefined)
        : statementListBinding(cursor.statements);
      if (bound !== undefined) return bound;
      if (ts.isSourceFile(cursor)) {
        const varBound = varBinding(cursor);
        if (varBound !== undefined) return varBound;
      }
    } else if (isFunctionLikeNode(cursor)) {
      const fn = cursor as ts.FunctionLikeDeclaration;
      if ((ts.isFunctionExpression(cursor)) && cursor.name?.text === name) return true;
      for (const param of fn.parameters) {
        if (bindingNames(param.name).includes(name)) return false;
      }
      const varBound = varBinding(cursor);
      if (varBound !== undefined) return varBound;
    } else if (ts.isClassExpression(cursor) && cursor.name?.text === name) {
      return true;
    } else if (ts.isCatchClause(cursor) && cursor.variableDeclaration &&
        bindingNames(cursor.variableDeclaration.name).includes(name)) {
      return false;
    } else if ((ts.isForStatement(cursor) || ts.isForOfStatement(cursor) ||
        ts.isForInStatement(cursor)) && cursor.initializer &&
        ts.isVariableDeclarationList(cursor.initializer)) {
      for (const decl of cursor.initializer.declarations) {
        if (bindingNames(decl.name).includes(name)) {
          return decl.initializer !== undefined &&
            initializerIsPlainShadow(decl.initializer);
        }
      }
    }
    cursor = cursor.parent;
  }
  return false;
}

/** Parameter bindings proven plain data by the call-site argument. */
interface PlainParams {
  names: Set<string>;
  patterns: Set<ts.Node>;
}

function bindingNames(pattern: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(pattern)) out.push(pattern.text);
  else for (const el of pattern.elements) {
    if (ts.isBindingElement(el)) bindingNames(el.name, out);
  }
  return out;
}

/**
 * Conservative plain-data argument provenance for helper delegation
 * (Dot PR40 P2 R2): mode(ctx.input.body) / mode(ctx.user) / a local
 * variable initialized from those / an object or array literal of plain
 * values proves the callee parameter is validated data, so
 * mode({ env: label }) is a schema field read. mode(ctx), mode(ctx.env),
 * mode(ctx.db), an unknown identifier/call result prove nothing.
 * Inside a helper (handlerParams undefined) an input/user projection of
 * an unknown parameter (c.input.body) is still the approved shape.
 */
function isPlainDataArgument(
  arg: ts.Expression,
  handlerParams: Set<string> | undefined,
  delegates: LocalDelegates,
  imports: ImportBindings,
  outerPlainRoots: Set<string>,
  depth = 0,
): boolean {
  if (depth > 8) return false;
  const node = unwrapExpression(arg);
  if (ts.isStringLiteral(node) || ts.isNumericLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      node.kind === ts.SyntaxKind.TrueKeyword ||
      node.kind === ts.SyntaxKind.FalseKeyword ||
      node.kind === ts.SyntaxKind.NullKeyword) return true;
  if (ts.isObjectLiteralExpression(node)) {
    return node.properties.every((prop) => {
      if (ts.isSpreadAssignment(prop)) {
        return isPlainDataArgument(prop.expression, handlerParams, delegates, imports,
          outerPlainRoots, depth + 1);
      }
      if (ts.isPropertyAssignment(prop)) {
        return isPlainDataArgument(prop.initializer, handlerParams, delegates, imports,
          outerPlainRoots, depth + 1);
      }
      if (ts.isShorthandPropertyAssignment(prop)) {
        return isPlainDataArgument(prop.name, handlerParams, delegates, imports,
          outerPlainRoots, depth + 1);
      }
      return false; // method/getter value: not plain data
    });
  }
  if (ts.isArrayLiteralExpression(node)) {
    return node.elements.every((el) =>
      isPlainDataArgument(el, handlerParams, delegates, imports, outerPlainRoots, depth + 1));
  }
  if (ts.isConditionalExpression(node)) {
    return isPlainDataArgument(node.whenTrue, handlerParams, delegates, imports,
        outerPlainRoots, depth + 1) &&
      isPlainDataArgument(node.whenFalse, handlerParams, delegates, imports,
        outerPlainRoots, depth + 1);
  }
  if (ts.isBinaryExpression(node) &&
      [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken,
        ts.SyntaxKind.AmpersandAmpersandToken].includes(node.operatorToken.kind)) {
    return isPlainDataArgument(node.left, handlerParams, delegates, imports,
        outerPlainRoots, depth + 1) &&
      isPlainDataArgument(node.right, handlerParams, delegates, imports,
        outerPlainRoots, depth + 1);
  }
  if (ts.isIdentifier(node)) {
    if (outerPlainRoots.has(node.text)) return true;
    if (node.text === "undefined") return true;
    if ((node.text === "env" || node.text === "caches") &&
        isPlainBoundName(node, handlerParams, delegates, imports)) return true;
    if (handlerParams?.has(node.text)) return false; // ctx itself
    if (imports.allowed.has(node.text)) return true;
    if (imports.unproven.has(node.text)) return false;
    // Local variable: provenance is its initializer, first binding scope.
    let cursor: ts.Node | undefined = node.parent;
    while (cursor !== undefined) {
      if (isFunctionLikeNode(cursor) || ts.isSourceFile(cursor)) {
        let found: boolean | undefined;
        const walk = (n: ts.Node): void => {
          if (found !== undefined) return;
          if (n !== cursor && isFunctionLikeNode(n)) return;
          if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) &&
              n.name.text === node.text) {
            found = n.initializer !== undefined &&
              isPlainDataArgument(n.initializer, handlerParams, delegates, imports,
                outerPlainRoots, depth + 1);
            return;
          }
          if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) &&
              n.initializer && bindingPathForName(n.name, node.text) !== undefined) {
            const path = bindingPathForName(n.name, node.text)!;
            found = !pathsExtractRawEnv([path], []) &&
              isPlainDataArgument(n.initializer, handlerParams, delegates, imports,
                outerPlainRoots, depth + 1);
            return;
          }
          ts.forEachChild(n, walk);
        };
        if (isFunctionLikeNode(cursor)) {
          const fn = cursor as ts.FunctionLikeDeclaration;
          for (const param of fn.parameters) {
            if (bindingNames(param.name).includes(node.text)) found = false;
          }
        }
        if (found === undefined) walk(cursor);
        if (found !== undefined) return found;
      }
      cursor = cursor.parent;
    }
    return false;
  }
  if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
    const chain = sourceChain(node, delegates);
    if (chain === undefined || chain.meta) return false;
    if (outerPlainRoots.has(chain.rootText)) return true;
    if (chain.segments[0] === "input" || chain.segments[0] === "user") {
      return !["process", "globalThis", "window", "self"].includes(chain.root) &&
        !imports.unproven.has(chain.root);
    }
    if (chain.segments.includes("env") || chain.segments.includes(undefined) ||
        ["db", "kv", "caches"].includes(chain.segments[0] ?? "")) return false;
    if (handlerParams?.has(chain.rootText) || handlerParams?.has(chain.root)) return false;
    return delegates.objectNames.has(chain.root) ||
      delegates.instanceClass.has(chain.root) || imports.allowed.has(chain.root);
  }
  return false;
}

/** Which callee parameters this call site proves are plain data. */
function provenPlainParams(
  fn: ts.Node,
  args: readonly ts.Expression[],
  handlerParams: Set<string> | undefined,
  delegates: LocalDelegates,
  imports: ImportBindings,
  outerPlainRoots: Set<string> = new Set(),
): PlainParams {
  const out: PlainParams = { names: new Set(), patterns: new Set() };
  if (!isFunctionLikeNode(fn)) return out;
  const params = (fn as ts.FunctionLikeDeclaration).parameters;
  params.forEach((param, i) => {
    const arg = args[i];
    if (arg === undefined) return;
    if (!isPlainDataArgument(arg, handlerParams, delegates, imports, outerPlainRoots)) return;
    for (const name of bindingNames(param.name)) out.names.add(name);
    if (ts.isObjectBindingPattern(param.name)) out.patterns.add(param);
  });
  return out;
}

function resolveAlias(name: string, delegates: LocalDelegates): string {
  const seen = new Set<string>();
  let current = name;
  while (delegates.aliases.has(current) && !seen.has(current)) {
    seen.add(current);
    current = delegates.aliases.get(current)!;
  }
  return current;
}

/** Function-like nodes: their children run at call time, not module init. */
function isFunctionLikeNode(node: ts.Node): boolean {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) || ts.isMethodDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node) ||
    ts.isConstructorDeclaration(node);
}

/** Entering these nodes means identifiers may be shadowed by locals. */
function increasesScope(node: ts.Node): boolean {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) || ts.isMethodDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node) ||
    ts.isConstructorDeclaration(node) || ts.isBlock(node) ||
    ts.isCatchClause(node) || ts.isCaseBlock(node) || ts.isClassStaticBlockDeclaration(node) ||
    ts.isForStatement(node) || ts.isForOfStatement(node) || ts.isForInStatement(node);
}

function isEdgecapRouteCall(node: ts.CallExpression, imports: ImportBindings): boolean {
  const callee = unwrapExpression(node.expression);
  return (ts.isIdentifier(callee) && imports.routeNames.has(callee.text)) ||
    ((ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
      accessedName(callee) === "route" &&
      // app.route("/sub", subApp) is a Hono mount, not edgecap route();
      // the sub-app's own registrations are checked where defined.
      literalString(node.arguments[0]) === undefined);
}

function handlerParamNames(fn: FunctionLike): Set<string> {
  const out = new Set<string>();
  for (const param of fn.parameters) {
    if (ts.isIdentifier(param.name)) out.add(param.name.text);
    else for (const el of param.name.elements) {
      if (ts.isBindingElement(el) && ts.isIdentifier(el.name)) out.add(el.name.text);
    }
  }
  return out;
}

/**
 * Resolve a relative specifier against the importing file. Exact
 * canonical path only; escaping the supplied root is reported, never
 * clamped to a same-named supplied file.
 */
function resolveRelativeSpecifier(
  sf: ts.SourceFile, spec: string,
): { resolved: string | undefined; escapes: boolean; explicitExtension: boolean } {
  const importer = canonicalPath(sf.fileName);
  const dir = importer === undefined ? [] : importer.split("/").slice(0, -1);
  const parts = [...dir];
  let escapes = importer === undefined;
  for (const seg of spec.split("/")) {
    if (seg === "." || seg === "") continue;
    else if (seg === "..") {
      if (parts.length === 0) escapes = true;
      else parts.pop();
    } else parts.push(seg);
  }
  return {
    resolved: escapes ? undefined : canonicalPath(parts.join("/")),
    escapes,
    explicitExtension:
      /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs|json)$/.test(spec.split("/").pop() ?? ""),
  };
}

function buildModule(file: SourceFileInput): ModuleCtx {
  const sf = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true);
  const imports = collectImports(sf);
  const delegates = collectLocalDelegates(sf);
  const ioFunctions = new Set<string>();
  collectIoFunctions(sf, delegates, imports.unproven, ioFunctions);
  const { functions, ambiguous } = collectTopLevelFunctions(sf);
  const { exports, ambiguousExports, starExports } = collectExports(sf);
  return {
    file, sf, canon: canonicalPath(file.path), imports, delegates, ioFunctions,
    functions, ambiguousFunctions: ambiguous, exports, ambiguousExports,
    starExports, assignmentsByName: collectAssignments(sf),
  };
}

/**
 * Handler candidates: top-level function declarations and const-bound
 * arrow/function expressions only. let/var bindings can be reassigned
 * after registration, so they are not proven handler identity.
 */
function collectTopLevelFunctions(
  sf: ts.SourceFile,
): { functions: Map<string, FunctionLike>; ambiguous: Set<string> } {
  const functions = new Map<string, FunctionLike>();
  const ambiguous = new Set<string>();
  const add = (name: string, fn: FunctionLike): void => {
    if (functions.has(name) || ambiguous.has(name)) {
      functions.delete(name);
      ambiguous.add(name);
    } else functions.set(name, fn);
  };
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body) {
      add(stmt.name.text, stmt);
    }
    if (ts.isVariableStatement(stmt) &&
        (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0) {
      for (const decl of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
        const init = unwrapExpression(decl.initializer);
        if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) add(decl.name.text, init);
      }
    }
  }
  return { functions, ambiguous };
}

function collectExports(sf: ts.SourceFile): {
  exports: Map<string, ExportEntry>;
  ambiguousExports: Set<string>;
  starExports: string[];
} {
  const exports = new Map<string, ExportEntry>();
  const ambiguousExports = new Set<string>();
  const starExports: string[] = [];
  const add = (name: string, entry: ExportEntry): void => {
    if (exports.has(name) || ambiguousExports.has(name)) {
      exports.delete(name);
      ambiguousExports.add(name);
    } else exports.set(name, entry);
  };
  const hasModifier = (node: ts.Node, kind: ts.SyntaxKind): boolean =>
    ts.canHaveModifiers(node) &&
    (ts.getModifiers(node) ?? []).some((m) => m.kind === kind);
  for (const stmt of sf.statements) {
    const exported = hasModifier(stmt, ts.SyntaxKind.ExportKeyword);
    const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword);
    if (exported && ts.isFunctionDeclaration(stmt) && stmt.body) {
      if (isDefault) {
        add("default", stmt.name ? { local: stmt.name.text } : { fn: stmt });
      } else if (stmt.name) add(stmt.name.text, { local: stmt.name.text });
    } else if (exported && ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        for (const name of bindingNames(decl.name)) add(name, { local: name });
      }
    } else if (exported && (ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt) ||
                           ts.isModuleDeclaration(stmt))) {
      if (isDefault) add("default", {});
      else if (stmt.name) add(stmt.name.text, {});
    } else if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly) {
      const spec = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
        ? stmt.moduleSpecifier.text : undefined;
      if (!stmt.exportClause && spec !== undefined) {
        // Includes @edgecap/contract: its export names participate in
        // star ambiguity exactly like a relative barrel (see
        // findExportBinding), never ignored wholesale.
        starExports.push(spec); // export * from "..."
      } else if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          if (el.isTypeOnly) continue;
          const original = el.propertyName ? el.propertyName.text : el.name.text;
          add(el.name.text, spec !== undefined ? { spec, original } : { local: original });
        }
      } else if (stmt.exportClause && ts.isNamespaceExport(stmt.exportClause)) {
        // export * as ns from "...": a namespace object, not a handler.
        add(stmt.exportClause.name.text, spec !== undefined ? { spec, original: "*" } : { original: "*" });
      }
    } else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      add("default", { expr: stmt.expression }); // synthetic binding, unlike `export { x as default }`
    }
  }
  return { exports, ambiguousExports, starExports };
}

/** Every identifier rebound by an assignment target, incl. destructuring. */
function visitAssignmentTargets(node: ts.Node, add: (id: ts.Identifier) => void): void {
  if (ts.isIdentifier(node)) {
    add(node);
  } else if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
      ts.isTypeAssertionExpression(node) || ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) {
    visitAssignmentTargets(node.expression, add);
  } else if (ts.isObjectLiteralExpression(node)) {
    // ({ handler } = obj) / ({ x: handler } = obj) / ({ handler = d } = obj)
    for (const prop of node.properties) {
      if (ts.isPropertyAssignment(prop)) {
        visitAssignmentTargets(prop.initializer, add);
      } else if (ts.isShorthandPropertyAssignment(prop)) {
        add(prop.name);
      } else if (ts.isSpreadAssignment(prop)) {
        visitAssignmentTargets(prop.expression, add);
      }
    }
  } else if (ts.isArrayLiteralExpression(node)) {
    // [handler] = [evil] / [...handler] = evil
    for (const el of node.elements) visitAssignmentTargets(el, add);
  } else if (ts.isSpreadElement(node)) {
    visitAssignmentTargets(node.expression, add);
  } else if (ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    // Destructuring default: [handler = fallback] / ({ x: handler = f })
    visitAssignmentTargets(node.left, add);
  }
  // Property/element targets (handler.foo = ...) mutate a property,
  // not the handler binding identity itself.
}

function collectAssignments(sf: ts.SourceFile): Map<string, ts.Identifier[]> {
  const out = new Map<string, ts.Identifier[]>();
  const add = (id: ts.Identifier): void => {
    const targets = out.get(id.text);
    if (targets) targets.push(id);
    else out.set(id.text, [id]);
  };
  const walk = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) &&
        node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      visitAssignmentTargets(node.left, add);
    }
    // for (handler of [...]) / for ({ handler } of [...]) rebinds an
    // existing binding; a declaration list would shadow instead.
    if ((ts.isForOfStatement(node) || ts.isForInStatement(node)) &&
        !ts.isVariableDeclarationList(node.initializer)) {
      visitAssignmentTargets(node.initializer, add);
    }
    if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
        (node.operator === ts.SyntaxKind.PlusPlusToken ||
          node.operator === ts.SyntaxKind.MinusMinusToken)) {
      const operand = unwrapExpression(node.operand);
      if (ts.isIdentifier(operand)) add(operand);
    }
    if (ts.isDeleteExpression(node)) {
      const target = unwrapExpression(node.expression);
      if (ts.isIdentifier(target)) add(target);
    }
    ts.forEachChild(node, walk);
  };
  walk(sf);
  return out;
}

function suppliedModule(
  from: ModuleCtx, spec: string,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
): ModuleCtx | undefined {
  if (!spec.startsWith(".")) return undefined; // package body not supplied
  const { resolved, escapes, explicitExtension } = resolveRelativeSpecifier(from.sf, spec);
  if (escapes || resolved === undefined) return undefined;
  const canon = modulesByCanon.has(resolved) ? resolved
    : !explicitExtension && modulesByCanon.has(`${resolved}/index`)
      ? `${resolved}/index` : undefined;
  if (canon === undefined || duplicatePaths.has(canon)) return undefined;
  return modulesByCanon.get(canon);
}

// Resolve binding identity before filtering by value kind. A competing export
// must contribute to ambiguity even if it isn't a handler or static const.
type ExportBinding = { mod: ModuleCtx; entry: ExportEntry } | null | undefined;

function findExportBinding(
  mod: ModuleCtx, name: string,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  seen = new Set<string>(),
): ExportBinding {
  const key = `${mod.canon ?? mod.file.path}#${name}`;
  if (seen.has(key)) return undefined;
  if (mod.ambiguousExports.has(name)) return null;
  seen.add(key);
  const follow = (spec: string, original: string): ExportBinding => {
    const target = suppliedModule(mod, spec, modulesByCanon, duplicatePaths);
    return target ? findExportBinding(target, original, modulesByCanon, duplicatePaths, seen) : null;
  };
  try {
    const entry = mod.exports.get(name);
    if (entry) {
      if (entry.spec !== undefined && entry.original !== undefined && entry.original !== "*") {
        return follow(entry.spec, entry.original) ?? null;
      }
      if (entry.local !== undefined) {
        const detail = mod.imports.details.get(entry.local);
        if (detail && !detail.namespace) {
          return hasUnshadowedAssignment(mod, entry.local) ? null
            : follow(detail.spec, detail.original) ?? null;
        }
      }
      return { mod, entry };
    }
    if (name === "default") return undefined;
    let found: ExportBinding;
    for (const spec of mod.starExports) {
      const candidate: ExportBinding = spec === "@edgecap/contract"
        ? (CONTRACT_EXPORTS.has(name)
          ? { mod, entry: { spec, original: name } }
          : undefined)
        : follow(spec, name);
      if (candidate === undefined) continue;
      if (candidate === null) return null;
      const sameContract = found?.entry.spec === "@edgecap/contract" &&
        candidate.entry.spec === "@edgecap/contract" &&
        found.entry.original === candidate.entry.original;
      if (found && !sameContract && (found.mod !== candidate.mod ||
          (found.entry !== candidate.entry &&
           (found.entry.local === undefined || found.entry.local !== candidate.entry.local)))) return null;
      found = candidate;
    }
    return found;
  } finally {
    seen.delete(key);
  }
}

function resolveImportedHandler(
  from: ModuleCtx, spec: string, original: string,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  seen: Set<string>,
): ResolvedHandler | undefined {
  const target = suppliedModule(from, spec, modulesByCanon, duplicatePaths);
  const found = target && findExportBinding(target, original, modulesByCanon, duplicatePaths);
  if (!found) return undefined;
  const { mod, entry } = found;
  if (entry.fn) return { mod, fn: entry.fn };
  const expr = entry.expr && unwrapExpression(entry.expr);
  if (expr && (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr))) return { mod, fn: expr };
  const local = entry.local ?? (expr && ts.isIdentifier(expr) ? expr.text : undefined);
  return local === undefined ? undefined
    : resolveLocalHandler(mod, local, modulesByCanon, duplicatePaths, seen);
}

function resolveLocalHandler(
  mod: ModuleCtx, local: string,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  seen: Set<string>,
): ResolvedHandler | undefined {
  const key = `${mod.canon ?? mod.file.path}@${local}`;
  if (seen.has(key) || hasUnshadowedAssignment(mod, local) || mod.ambiguousFunctions.has(local)) {
    return undefined;
  }
  seen.add(key);
  const fn = mod.functions.get(local);
  if (fn) return { mod, fn };
  const detail = mod.imports.details.get(local);
  if (detail && !detail.namespace) {
    return resolveImportedHandler(
      mod, detail.spec, detail.original, modulesByCanon, duplicatePaths, seen);
  }
  return undefined;
}

/**
 * Resolve a route handler reference to a supplied function body.
 * Supported: top-level identifier (local const/function or imported
 * named/default, incl. barrel re-export chains) and namespace member
 * (handlers.listProducts / handlers["listProducts"]) from a supplied
 * relative module. Everything else — computed, aliased through a
 * variable, call result, package import, unsupplied file, mutated or
 * ambiguous binding, or a reference inside a nested scope where the
 * name could be shadowed — is unproven and returns undefined.
 */
function resolveHandler(
  mod: ModuleCtx, expr: ts.Expression,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  scopeDepth: number,
): ResolvedHandler | undefined {
  if (scopeDepth > 0) return undefined;
  const node = unwrapExpression(expr);
  if (ts.isIdentifier(node)) {
    return resolveLocalHandler(mod, node.text, modulesByCanon, duplicatePaths, new Set());
  }
  if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
    const member = accessedName(node);
    const receiver = unwrapExpression(node.expression);
    if (member === undefined || !ts.isIdentifier(receiver)) return undefined;
    const detail = mod.imports.details.get(receiver.text);
    if (!detail || !detail.namespace) return undefined;
    return resolveImportedHandler(
      mod, detail.spec, member, modulesByCanon, duplicatePaths, new Set());
  }
  return undefined;
}

function checkImport(
  sf: ts.SourceFile, node: ts.Node, spec: string,
  knownPaths: Set<string>, safeMode: boolean, out: Diagnostic[],
): void {
  if (!safeMode) return;
  if (spec.startsWith("node:") || ["fs", "child_process", "net", "http", "https", "os", "path"].includes(spec)) {
    out.push(diag(sf, node, "EC110", "error",
      `Import of ${JSON.stringify(spec)} is outside the Workers supported subset and cannot run/prove on Cloudflare Free.`,
      "Remove Node built-ins; use Workers APIs through approved capabilities."));
    return;
  }
  if (spec.startsWith("/") || spec.startsWith("\\") || spec.includes("\\")) {
    out.push(diag(sf, node, "EC110", "error",
      `Import ${JSON.stringify(spec)} is not a root-relative or approved package specifier: its target is UNPROVEN.`,
      "Use a relative import of a supplied local file (\"./helper.js\") or an allowed package (hono, @edgecap/contract)."));
    return;
  }
  if (spec.startsWith(".")) {
    // Resolve relative to the importing file's directory and require an
    // EXACT canonical supplied path (or its /index). A same-named file in
    // another directory never satisfies the import, and escaping the
    // supplied root is rejected rather than clamped.
    const { resolved, escapes, explicitExtension } = resolveRelativeSpecifier(sf, spec);
    // Directory-index resolution only for extensionless specifiers: an
    // explicit "./helper.js" names that file, and a supplied
    // helper/index.ts is a different module that must not satisfy it.
    if (resolved === undefined ||
        (!knownPaths.has(resolved) &&
          (explicitExtension || !knownPaths.has(`${resolved}/index`)))) {
      out.push(diag(sf, node, "EC110", "error",
        escapes
          ? `Transitive import ${JSON.stringify(spec)} escapes the supplied root: its code is UNPROVEN and cannot be satisfied by a same-named supplied file.`
          : `Transitive import ${JSON.stringify(spec)} was not supplied to the checker at its exact resolved path: its code is UNPROVEN (it could read private data or bypass cache/auth).`,
        "Include every transitive local file in checkSourceFiles({ files }) at its exact root-relative path so the whole route graph is checked."));
    }
    return;
  }
  const pkg = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0] ?? spec;
  if (!ALLOWED_PACKAGES.has(pkg)) {
    out.push(diag(sf, node, "EC110", "error",
      `Package import ${JSON.stringify(spec)} is not in the approved capability set (hono, @edgecap/contract): unproven transitive code in safe mode.`,
      "Remove the dependency, vendor it as supplied checked source, or get it approved into the capability set with review."));
  }
}

function handlerTextHasCache(sf: ts.SourceFile, handler: ts.Node | undefined): boolean {
  if (!handler) return false;
  const text = handler.getText(sf);
  return /Cache-Control|cache\s*\(|caches\.|header\(['"]cache/i.test(text);
}

/**
 * Contract export only, bound by import — never by name alone.
 * Plain/aliased named import from the contract, or `ns.<export>` /
 * `ns["<export>"]` on a contract namespace import; a local function,
 * an unrelated object's method, a same-named import from another
 * module, or a shadowed binding is not the contract's export and
 * gets no contract EC115/EC206 checks.
 */
function isContractCall(
  node: ts.CallExpression, imports: ImportBindings,
  exportName: string, localNames: Set<string>,
): boolean {
  const callee = unwrapExpression(node.expression);
  if (ts.isIdentifier(callee)) {
    return localNames.has(callee.text) && !lexicallyBound(callee, callee.text, false);
  }
  if ((ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
      accessedName(callee) === exportName) {
    const receiver = unwrapExpression(callee.expression);
    if (!ts.isIdentifier(receiver)) return false;
    const detail = imports.details.get(receiver.text);
    return detail !== undefined && detail.namespace &&
      isContractSpecifier(detail.spec) && !lexicallyBound(receiver, receiver.text, false);
  }
  return false;
}

function isEdgecapDefineAppCall(node: ts.CallExpression, imports: ImportBindings): boolean {
  return isContractCall(node, imports, "defineApp", imports.defineAppNames);
}

const FAIL_STATUSES = new Set([
  400, 401, 403, 404, 405, 406, 408, 409, 410, 412,
  413, 415, 422, 428, 429, 431, 500, 502, 503, 504,
]);

/**
 * Literal fail(status, code) alignment: the same status allowlist and
 * `[A-Za-z0-9_-]{1,64}` code format contract construction and the
 * generated Worker enforce, caught at check time as EC115 instead of
 * a runtime throw / wire 500. Non-literal arguments are left to the
 * contract type + runtime validation.
 */
function checkFailCall(
  sf: ts.SourceFile, node: ts.CallExpression, out: Diagnostic[],
): void {
  const status = literalNumber(node.arguments[0]);
  if (status !== undefined && !FAIL_STATUSES.has(status)) {
    out.push(diag(sf, node.arguments[0] ?? node, "EC115", "error",
      `fail() status ${status} is not an expressible failure status.`,
      "Use an allowlisted fail status (400/401/403/404/405/406/408/409/410/412/413/415/422/428/429/431/500/502/503/504)."));
  }
  const code = literalString(node.arguments[1]);
  if (code !== undefined && !/^[A-Za-z0-9_-]{1,64}$/.test(code)) {
    out.push(diag(sf, node.arguments[1] ?? node, "EC115", "error",
      `fail() code ${JSON.stringify(code)} does not match [A-Za-z0-9_-]{1,64}: contract construction rejects it and the generated Worker would collapse it to a 500.`,
      "Use a stable machine code like \"media_too_large\" or \"unsupported-media-type\" (letters, digits, underscore, hyphen; max 64 chars)."));
  }
}

const ROUTE_FIELDS = new Set([
  "method", "path", "auth", "cache", "budget", "input", "output", "handler",
  "status", "errorShape", "csrf",
]);
const APP_FIELDS = new Set(["routes", "errorShape", "csrf"]);

/**
 * errorShape/csrf literal validation shared by route() and defineApp().
 * Invalid values are EC115 errors; non-literal values are EC110 in
 * safe mode (unproven policy); the relaxed CSRF opt-in is always an
 * EC206 warning with a concrete suggestedFix, never silent.
 */
function checkErrorShapeAndCsrf(
  sf: ts.SourceFile, props: Map<string, ts.Expression>, out: Diagnostic[],
  safeMode: boolean, where: string,
): void {
  const errorShapeNode = props.get("errorShape");
  if (errorShapeNode !== undefined) {
    const value = literalString(errorShapeNode);
    if (value === undefined) {
      if (safeMode) out.push(diag(sf, errorShapeNode, "EC110", "error",
        `${where} errorShape is not a static literal: the error envelope is UNPROVEN.`,
        "Write errorShape: \"problem\" (RFC 9457, default) or errorShape: \"error\" ({ error: code }) as a literal, or omit it."));
    } else if (value !== "problem" && value !== "error") {
      out.push(diag(sf, errorShapeNode, "EC115", "error",
        `${where} errorShape ${JSON.stringify(value)} is not a known error envelope.`,
        "Use errorShape: \"problem\" for RFC 9457 problem+json (default) or errorShape: \"error\" for { error: code }; omit the field for the default."));
    }
  }
  const csrfNode = props.get("csrf");
  if (csrfNode !== undefined) {
    const value = literalString(csrfNode);
    if (value === undefined) {
      if (safeMode) out.push(diag(sf, csrfNode, "EC110", "error",
        `${where} csrf is not a static literal: the CSRF policy is UNPROVEN.`,
        "Write csrf: \"strict\" (default) or csrf: \"same-origin-or-absent\" as a literal, or omit it for strict."));
    } else if (value !== "strict" && value !== "same-origin-or-absent") {
      out.push(diag(sf, csrfNode, "EC115", "error",
        `${where} csrf ${JSON.stringify(value)} is not a known CSRF policy.`,
        "Use csrf: \"strict\" (default) or csrf: \"same-origin-or-absent\" (relaxed, EC206); omit the field for strict."));
    } else if (value === "same-origin-or-absent") {
      out.push(diag(sf, csrfNode, "EC206", "warning",
        `${where} declares csrf: "same-origin-or-absent": cookie-authenticated mutations with absent Origin and absent Sec-Fetch-Site are allowed, so the Worker cannot distinguish a forged cross-site form post from a legitimate non-browser client (cross-site Origin/Sec-Fetch-Site is still rejected).`,
        "Suggested fix: prefer csrf: \"strict\" (or omit csrf) so cookie mutations require a same-origin Origin or Sec-Fetch-Site; keep \"same-origin-or-absent\" only for routes that must accept non-browser clients without those headers, and document that trade-off."));
    }
  }
}

/** A static expression with its declaring module for further lookups. */
interface StaticExpression {
  mod: ModuleCtx;
  expr: ts.Expression;
}

function hasUnshadowedAssignment(mod: ModuleCtx, name: string): boolean {
  return mod.assignmentsByName.get(name)?.some((id) => !shadowedAt(id, name)) === true;
}

function resolveImportedStaticExpression(
  from: ModuleCtx, spec: string, original: string,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  seen: Set<string>,
): StaticExpression | undefined {
  const target = suppliedModule(from, spec, modulesByCanon, duplicatePaths);
  const found = target && findExportBinding(target, original, modulesByCanon, duplicatePaths);
  if (!found) return undefined;
  const { mod, entry } = found;
  if (entry.local !== undefined) {
    return resolveLocalStaticExpression(mod, entry.local, modulesByCanon, duplicatePaths, seen);
  }
  if (entry.expr === undefined) return undefined;
  const key = `${mod.canon ?? mod.file.path}#default`;
  if (seen.has(key)) return undefined;
  seen.add(key);
  return resolveStaticExpression(mod, entry.expr, modulesByCanon, duplicatePaths, seen);
}

function resolveLocalStaticExpression(
  mod: ModuleCtx, name: string,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  seen: Set<string>,
): StaticExpression | undefined {
  const key = `${mod.canon ?? mod.file.path}@${name}`;
  if (seen.has(key) || hasUnshadowedAssignment(mod, name)) {
    return undefined;
  }
  seen.add(key);
  let found: ts.VariableDeclaration | undefined;
  let count = 0;
  for (const stmt of mod.sf.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) &&
        stmt.name?.text === name) return undefined;
    if (!ts.isVariableStatement(stmt)) continue;
    const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0;
    for (const decl of stmt.declarationList.declarations) {
      if (!bindingNames(decl.name).includes(name)) continue;
      count++;
      if (!isConst || !ts.isIdentifier(decl.name)) return undefined;
      found = decl;
    }
  }
  if (count > 1) return undefined;
  if (count === 1) {
    if (found?.initializer === undefined) return undefined;
    return resolveStaticExpression(mod, found.initializer, modulesByCanon, duplicatePaths, seen);
  }
  const detail = mod.imports.details.get(name);
  if (detail && !detail.namespace) {
    return resolveImportedStaticExpression(
      mod, detail.spec, detail.original, modulesByCanon, duplicatePaths, seen);
  }
  return undefined;
}

/** Is `name` shadowed by a nested binding enclosing `node`? */
function shadowedAt(node: ts.Node, name: string): boolean {
  return lexicallyBound(node, name, false, false);
}

/** Unwrap static expressions and follow unshadowed, top-level const aliases. */
function resolveStaticExpression(
  mod: ModuleCtx, arg: ts.Expression | undefined,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  seen = new Set<string>(),
): StaticExpression | undefined {
  if (arg === undefined) return undefined;
  const node = unwrapExpression(arg);
  if (ts.isIdentifier(node)) {
    if (shadowedAt(node, node.text)) return undefined;
    return resolveLocalStaticExpression(
      mod, node.text, modulesByCanon, duplicatePaths, seen);
  }
  if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
    const receiver = unwrapExpression(node.expression);
    if (!ts.isIdentifier(receiver)) return undefined;
    const member = accessedName(node);
    const detail = mod.imports.details.get(receiver.text);
    if (member === undefined || !detail?.namespace || shadowedAt(receiver, receiver.text) ||
        hasUnshadowedAssignment(mod, receiver.text)) return undefined;
    return resolveImportedStaticExpression(mod, detail.spec, member, modulesByCanon, duplicatePaths, seen);
  }
  return { mod, expr: node };
}

function checkDefineAppConfig(
  mod: ModuleCtx, node: ts.CallExpression, out: Diagnostic[], safeMode: boolean,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
): void {
  const sf = mod.sf;
  const resolved = resolveStaticExpression(
    mod, node.arguments[0], modulesByCanon, duplicatePaths);
  const props = objectProps(resolved?.expr);
  if (!resolved || !props) {
    if (safeMode) out.push(diag(sf, node, "EC110", "error",
      "defineApp() config is not a static object literal or top-level const config: app errorShape/csrf policy is UNPROVEN.",
      "Write defineApp({ routes: [...], errorShape?, csrf? }) inline, or pass a top-level/imported const config object literal from a supplied file, with literal policy fields."));
    return;
  }
  for (const key of props.keys()) {
    if (!APP_FIELDS.has(key)) {
      out.push(diag(sf, node, "EC115", "error",
        `defineApp() declares unknown field ${JSON.stringify(key)}: it is ignored at runtime, so a typo here silently drops policy.`,
        "defineApp fields are routes, errorShape, csrf; fix the spelling or remove the field."));
    }
  }
  checkErrorShapeAndCsrf(resolved.mod.sf, props, out, safeMode, "defineApp()");
}

/**
 * Flag definite body returns from a 204 handler. Spread-only literals
 * aren't inherently bodies: spreading an empty object contributes no
 * keys. If a spread's keys depend on a binding or on computed data,
 * defer to the contract type and the Worker's runtime check.
 */
function check204HandlerReturns(
  sf: ts.SourceFile, fn: FunctionLike, out: Diagnostic[],
): void {
  const returns: ts.Expression[] = [];
  if (fn.body !== undefined && !ts.isBlock(fn.body)) {
    returns.push(fn.body);
  } else if (fn.body !== undefined) {
    const walk = (node: ts.Node): void => {
      if (node !== fn.body && isFunctionLikeNode(node)) return;
      if (ts.isReturnStatement(node) && node.expression !== undefined) {
        returns.push(node.expression);
      }
      ts.forEachChild(node, walk);
    };
    walk(fn.body);
  }
  const spreadAddsKeys = (expr: ts.Expression): boolean => {
    const node = unwrapExpression(expr);
    if (ts.isObjectLiteralExpression(node)) return node.properties.some(addsOwnKey);
    if (ts.isConditionalExpression(node)) {
      return spreadAddsKeys(node.whenTrue) && spreadAddsKeys(node.whenFalse);
    }
    if (ts.isArrayLiteralExpression(node)) {
      return node.elements.some((el) => !ts.isOmittedExpression(el) && !ts.isSpreadElement(el));
    }
    return (literalString(node)?.length ?? 0) > 0;
  };
  const addsOwnKey = (prop: ts.ObjectLiteralElementLike): boolean => {
    if (ts.isSpreadAssignment(prop)) return spreadAddsKeys(prop.expression);
    // A literal __proto__ setter sets the prototype, not an own key.
    return !(ts.isPropertyAssignment(prop) &&
      (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name)) && prop.name.text === "__proto__");
  };
  const inspect = (expr: ts.Expression): void => {
    const node = unwrapExpression(expr);
    if (ts.isConditionalExpression(node)) {
      inspect(node.whenTrue);
      inspect(node.whenFalse);
      return;
    }
    // Direct return: a __proto__ setter with a null/primitive value is
    // ignored or nulls the prototype (empty, Worker-accepted); an
    // object value installs a custom prototype the Worker rejects.
    const isBodyProp = (prop: ts.ObjectLiteralElementLike): boolean => {
      if (addsOwnKey(prop)) return true;
      if (!ts.isPropertyAssignment(prop)) return false;
      const value = unwrapExpression(prop.initializer);
      return !(value.kind === ts.SyntaxKind.NullKeyword ||
        value.kind === ts.SyntaxKind.TrueKeyword ||
        value.kind === ts.SyntaxKind.FalseKeyword ||
        ts.isStringLiteral(value) || ts.isNoSubstitutionTemplateLiteral(value) ||
        ts.isNumericLiteral(value) ||
        (ts.isPrefixUnaryExpression(value) && ts.isNumericLiteral(value.operand)));
    };
    const isBody =
      (ts.isObjectLiteralExpression(node) && node.properties.some(isBodyProp)) ||
      ts.isArrayLiteralExpression(node) ||
      ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateExpression(node) || ts.isNumericLiteral(node) ||
      node.kind === ts.SyntaxKind.TrueKeyword ||
      node.kind === ts.SyntaxKind.FalseKeyword ||
      node.kind === ts.SyntaxKind.NullKeyword;
    if (isBody) {
      out.push(diag(sf, node, "EC115", "error",
        "route() status 204 (No Content) handler returns a body value: a 204 response has no body to send, so the generated Worker rejects this result with a 500.",
        "Return undefined (or {}) on success and fail(...) on failure for a 204 route, or declare a body-carrying status (200/201/202)."));
    }
  };
  for (const expr of returns) inspect(expr);
}

/** A 204 output must resolve to `s.obj` with an empty object shape. */
function isEmptyObjSchema(
  mod: ModuleCtx, output: ts.Expression | undefined,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
): boolean {
  const schema = resolveStaticExpression(mod, output, modulesByCanon, duplicatePaths);
  if (!schema || !ts.isCallExpression(schema.expr)) return false;
  const call = schema.expr;
  const callee = unwrapExpression(call.expression);
  if ((!ts.isPropertyAccessExpression(callee) && !ts.isElementAccessExpression(callee)) ||
      accessedName(callee) !== "obj" || call.arguments.length !== 1) return false;
  const receiver = unwrapExpression(callee.expression);
  const namespace = ts.isPropertyAccessExpression(receiver) || ts.isElementAccessExpression(receiver);
  if (namespace && accessedName(receiver) !== "s") return false;
  const binding = namespace ? unwrapExpression(receiver.expression) : receiver;
  if (!ts.isIdentifier(binding) || shadowedAt(binding, binding.text) ||
      hasUnshadowedAssignment(schema.mod, binding.text)) return false;
  const imported = schema.mod.imports.details.get(binding.text);
  if (!imported || !isContractSpecifier(imported.spec) ||
      (namespace ? !imported.namespace : imported.original !== "s")) return false;
  const shape = resolveStaticExpression(schema.mod, call.arguments[0], modulesByCanon, duplicatePaths);
  return shape !== undefined && ts.isObjectLiteralExpression(shape.expr) &&
    shape.expr.properties.length === 0;
}

function checkEdgecapRoute(
  mod: ModuleCtx, node: ts.CallExpression, out: Diagnostic[], safeMode: boolean,
  modulesByCanon: Map<string, ModuleCtx>, duplicatePaths: Set<string>,
  scopeDepth: number, proof: CapabilityProof,
): RouteCtx {
  const sf = mod.sf;
  const props = objectProps(node.arguments[0]);
  const ctx: RouteCtx = {
    method: undefined, auth: undefined, cacheNone: undefined,
    budgetExternal: undefined, handler: undefined, node, framework: "edgecap",
  };
  if (!props) {
    if (safeMode) out.push(diag(sf, node, "EC110", "error",
      "route() config is not an inline static object literal (named config object, spread, computed, or missing): auth/cache/budget policy is UNPROVEN and EC101 cannot be assessed.",
      "Write route({ method, path, auth, cache, budget, input, output, handler }) inline with literal policy fields and an inline or named exported handler; do not pass a named config object."));
    return ctx;
  }
  const method = literalString(props.get("method"));
  ctx.method = method !== undefined && ROUTE_METHODS.has(method) ? method : undefined;
  const path = literalString(props.get("path"));
  const authNode = props.get("auth");
  const authLiteral = literalString(authNode);
  if (authLiteral === "public" || authLiteral === "session") {
    ctx.auth = authLiteral;
  } else {
    const authProps = objectProps(authNode);
    const role = authProps && authProps.size === 1
      ? literalString(authProps.get("role")) : undefined;
    ctx.auth = role !== undefined && role.length > 0 ? "role" : undefined;
  }
  const cacheNode = props.get("cache");
  if (literalString(cacheNode) === "none") {
    ctx.cacheNone = true;
  } else {
    const cacheProps = objectProps(cacheNode);
    const browser = cacheProps ? literalNumber(cacheProps.get("browser")) : undefined;
    const swr = cacheProps?.has("swr") ? literalNumber(cacheProps.get("swr")) : 0;
    const edgeApi = cacheProps?.get("edgeApi");
    const shapeOk = cacheProps !== undefined &&
      [...cacheProps.keys()].every((k) => ["browser", "swr", "edgeApi"].includes(k)) &&
      browser !== undefined && browser >= 0 &&
      swr !== undefined && swr >= 0 &&
      (edgeApi === undefined ||
        edgeApi.kind === ts.SyntaxKind.TrueKeyword ||
        edgeApi.kind === ts.SyntaxKind.FalseKeyword);
    ctx.cacheNone = shapeOk ? false : undefined;
  }
  ctx.handler = props.get("handler");

  // Expressiveness fields (status/errorShape/csrf): unknown fields are
  // EC115 (a typo silently drops policy at runtime), invalid values
  // EC115, non-literals EC110 in safe mode, relaxed CSRF EC206.
  for (const key of props.keys()) {
    if (!ROUTE_FIELDS.has(key)) {
      out.push(diag(sf, node, "EC115", "error",
        `route() declares unknown field ${JSON.stringify(key)}: it is ignored at runtime, so a typo here silently drops policy.`,
        "route fields are method, path, auth, cache, budget, input, output, handler, status, errorShape, csrf; fix the spelling or remove the field."));
    }
  }
  const statusNode = props.get("status");
  const declaredStatus = literalNumber(statusNode);
  if (statusNode !== undefined) {
    const status = declaredStatus;
    if (status === undefined) {
      if (safeMode) out.push(diag(sf, statusNode, "EC110", "error",
        "route() status is not a static numeric literal: the success status is UNPROVEN.",
        "Write status: 201, 202, or 204 as a literal, or omit it for 200."));
    } else if (status !== 200 && status !== 201 && status !== 202 && status !== 204) {
      out.push(diag(sf, statusNode, "EC115", "error",
        `route() status ${status} is not an expressible success status (redirects need a Location the contract cannot express yet).`,
        "Use status: 201 for creates, 202 for accepted work, 204 for no-content, or omit status for 200."));
    } else if (status === 204 &&
        !isEmptyObjSchema(mod, props.get("output"), modulesByCanon, duplicatePaths)) {
      out.push(diag(sf, props.get("output") ?? statusNode, "EC115", "error",
        "route() status 204 (No Content) requires an empty object output schema: a 204 response has no body to describe or send.",
        "Set output: s.obj({}) (inline or through a static const) and return undefined from the handler, or declare a body-carrying status (200/201/202)."));
    }
  }
  checkErrorShapeAndCsrf(sf, props, out, safeMode, "route()");

  if (safeMode && (ctx.method === undefined || path === undefined || !path.startsWith("/") ||
      ctx.auth === undefined || ctx.cacheNone === undefined ||
      !props.has("input") || !props.has("output"))) {
    out.push(diag(sf, node, "EC110", "error",
      "route() method/path/auth/cache/input/output must be static literals in safe mode (method GET|HEAD|POST|PUT|PATCH|DELETE, path \"/...\", auth \"public\"|\"session\"|{role:\"admin\"}, cache \"none\"|{browser:<seconds>}); a computed or malformed policy cannot be proven (unknown = reject).",
      "Use literal method:\"GET\", path:\"/api/...\", auth:\"public\"|\"session\"|{role:\"admin\"}, cache:\"none\"|{browser:60}, with input/output schemas present."));
  }
  // Inline handler, or a named exported reference whose body resolves in
  // the supplied sources (the extractor/emitter form). The resolved body
  // is visited with this route context by the caller, so raw
  // env/caches/Response/fetch in its declaration cannot false-pass
  // (Dot PR26 P1). Anything unresolvable/dynamic is EC110 fail-closed.
  const handlerExpr = ctx.handler && unwrapExpression(ctx.handler as ts.Expression);
  const inlineHandler = handlerExpr &&
    (ts.isArrowFunction(handlerExpr) || ts.isFunctionExpression(handlerExpr))
    ? handlerExpr : undefined;
  if (inlineHandler) {
    ctx.handler = inlineHandler;
    ctx.handlerParams = handlerParamNames(inlineHandler);
  } else if (ctx.handler) {
    const resolved = resolveHandler(
      mod, ctx.handler as ts.Expression, modulesByCanon, duplicatePaths, scopeDepth);
    if (resolved) {
      ctx.resolvedHandler = resolved;
      ctx.handlerParams = handlerParamNames(resolved.fn);
    }
  }
  if (safeMode && !inlineHandler && !ctx.resolvedHandler) {
    out.push(diag(sf, ctx.handler ?? node, "EC110", "error",
      "route() handler must be an inline function or a named exported handler whose body is supplied and resolvable (identifier, imported named/default, or namespace member from a supplied file) in safe mode; an unsupplied, unresolvable, mutated, or computed handler reference cannot be visited with route context, so raw capability use in its declaration is UNPROVEN.",
      "Inline the handler (handler: async (ctx) => { ... }) or export it by name from a supplied file (export async function listProducts(ctx) { ... }) and reference it directly; include every transitive file in checkSourceFiles({ files })."));
  }
  if (declaredStatus === 204 && (inlineHandler || ctx.resolvedHandler)) {
    check204HandlerReturns(
      ctx.resolvedHandler?.mod.sf ?? sf,
      ctx.resolvedHandler?.fn ?? inlineHandler!,
      out,
    );
  }
  // Governed repository/deps capability bindings for this handler body
  // (verified factory/deps declarations anchored in the handler module).
  if (safeMode && (inlineHandler || ctx.resolvedHandler)) {
    ctx.capability = analyzeCapabilityBindings(
      ctx.resolvedHandler?.mod ?? mod,
      ctx.resolvedHandler?.fn ?? inlineHandler!,
      proof,
    );
  }
  // EC101 nonsuppressible
  if (ctx.auth !== undefined && ctx.auth !== "public" && ctx.cacheNone === false) {
    out.push(diag(sf, cacheNode ?? node, "EC101", "error",
      `Authenticated route (auth=${ctx.auth}) declares a public cache policy: a shared/browser cache can serve one user's private response to another. Nonsuppressible.`,
      "Set cache:\"none\" on every session/role route; cache only anonymous public GET responses."));
  }
  if (ctx.method !== undefined && ctx.method !== "GET" && ctx.method !== "HEAD" && ctx.cacheNone === false) {
    out.push(diag(sf, cacheNode ?? node, "EC101", "error",
      `Mutating route (${ctx.method}) declares a cache policy: non-GET responses must never be publicly cached. Nonsuppressible.`,
      "Set cache:\"none\" on every non-GET/HEAD route."));
  }
  // EC201 public GET no cache
  if (ctx.method === "GET" && ctx.auth === "public" && ctx.cacheNone === true) {
    out.push(diag(sf, cacheNode ?? node, "EC201", "warning",
      "Public GET route uses cache:\"none\": every anonymous hit runs the Worker against the 100k/day Free quota.",
      "If the response is anonymous and stable, use cache:{browser:60}; browser cache is the quota-saving layer (Cache API still invokes the Worker)."));
  }
  // Budget EC111/EC204
  const budget = objectProps(props.get("budget"));
  if (budget) {
    const maxBytes = literalNumber(budget.get("maxBytes"));
    const external = literalNumber(budget.get("external"));
    const internal = literalNumber(budget.get("internal"));
    ctx.budgetExternal = external;
    if (maxBytes !== undefined && maxBytes > MAX_JSON_BODY_BYTES) {
      // File-route semantics: a bounded s.file input travels as base64
      // inside the JSON body, so the streaming wire cap may cover the
      // base64 ceiling of the declared file maxima plus a bounded
      // envelope per file — and nothing more. A non-file route, a
      // computed/oversized file max, or any excess keeps EC111.
      const inputProps = objectProps(props.get("input")); const wireCap = fileSchemaWireCap(inputProps?.get("body"), mod.imports);
      if (wireCap === undefined || maxBytes > wireCap) {
        out.push(diag(sf, budget.get("maxBytes") ?? node, "EC111", "error",
          wireCap === undefined
            ? `budget.maxBytes=${maxBytes} exceeds the ${MAX_JSON_BODY_BYTES}-byte (64KiB) JSON body cap: oversized bodies burn the 10ms CPU/128MB isolate budget on Free.`
            : `budget.maxBytes=${maxBytes} exceeds the bounded file-route wire cap of ${wireCap} bytes (base64 ceiling of the s.file maxima + ${MAX_FILE_WIRE_ENVELOPE_BYTES}-byte JSON envelope per file): a larger streaming cap admits bodies the file schema can never accept.`,
          `Cap JSON bodies at <=${MAX_JSON_BODY_BYTES} bytes with streaming enforcement; uploads go through the bounded file schema (<=${MAX_UPLOAD_BYTES} bytes) with budget.maxBytes within its base64 wire ceiling + envelope.`));
      }
    }
    if (external !== undefined && external > FREE_EXTERNAL_SUBREQUESTS) {
      out.push(diag(sf, budget.get("external") ?? node, "EC204", "warning",
        `budget.external=${external} exceeds the Cloudflare Free limit of ${FREE_EXTERNAL_SUBREQUESTS} external subrequests per invocation (Cache API calls count too, +2 per edge-cache use).`,
        `Reduce external calls to <=${FREE_EXTERNAL_SUBREQUESTS} (batch/cache); the platform will fail requests past the limit.`));
    }
    if (internal !== undefined && internal > FREE_INTERNAL_SUBREQUESTS) {
      out.push(diag(sf, budget.get("internal") ?? node, "EC204", "warning",
        `budget.internal=${internal} exceeds the Cloudflare Free limit of ${FREE_INTERNAL_SUBREQUESTS} internal (D1/KV/R2) subrequests per invocation.`,
        `Batch D1 work (db.batch/IN lists) so internal subrequests stay <=${FREE_INTERNAL_SUBREQUESTS}.`));
    }
    if (safeMode && (maxBytes === undefined || external === undefined || internal === undefined)) {
      out.push(diag(sf, props.get("budget") ?? node, "EC110", "error",
        "budget.internal/external/maxBytes must be numeric literals in safe mode; a computed budget is UNPROVEN.",
        "Write budget:{ internal: 2, external: 0, maxBytes: 16384 } with literal numbers."));
    }
  } else if (safeMode) {
    out.push(diag(sf, node, "EC110", "error",
      "route() budget is missing or not a static object literal: quota budget is UNPROVEN.",
      "Add budget:{ internal, external, maxBytes } literals to every route."));
  }
  return ctx;
}

/**
 * Local functions whose body performs I/O, delegates to another such
 * local function (transitive, fixed point), or calls an imported
 * (unproven) helper — calling any of them once per item is an N+1 shape.
 * A local function absent from this set is proven I/O-free within this
 * file, which is what licenses it as a named iteration callback.
 */
function collectIoFunctions(
  sf: ts.SourceFile, delegates: LocalDelegates,
  unprovenImports: Set<string>, out: Set<string>,
): void {
  const localFunctions = delegates.functions;
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name, body] of localFunctions) {
      if (out.has(name)) continue;
      let hasIo = false;
      const inner = (n: ts.Node): void => {
        if (ts.isCallExpression(n)) {
          if (isIoCall(sf, n)) hasIo = true;
          if (ts.isIdentifier(n.expression) &&
              (out.has(n.expression.text) || unprovenImports.has(n.expression.text))) {
            hasIo = true;
          }
          if (ts.isPropertyAccessExpression(n.expression) &&
              ts.isIdentifier(n.expression.expression)) {
            const root = resolveAlias(n.expression.expression.text, delegates);
            if (unprovenImports.has(root) ||
                ((delegates.objectNames.has(root) || delegates.instanceClass.has(root)) &&
                  !PURE_METHODS.has(n.expression.name.text))) {
              hasIo = true;
            }
          }
        }
        ts.forEachChild(n, inner);
      };
      inner(body);
      if (hasIo) { out.add(name); changed = true; }
    }
  }
}

/**
 * Is a member call (service.load(), ns.load(), helper["load"](), ...)
 * proven safe to delegate to from an edgecap handler? Allowlist only:
 * approved contract/schema receivers, bounded pure receivers, pure data
 * methods on data-shaped receivers, and local object/class methods whose
 * bodies transitively touch no raw capability. Imported/namespace,
 * aliased-to-imported, call-result, ctx-method, and unresolved member
 * delegation is unproven (Dot PR26 R2 P1).
 */
function isProvenMemberCall(
  node: ts.CallExpression, delegates: LocalDelegates,
  imports: ImportBindings, handlerParams: Set<string> | undefined,
  seen: Set<string>, outerPlainRoots: Set<string> = new Set(),
  proof?: CapabilityProof, mod?: ModuleCtx,
): boolean {
  const expr = node.expression;
  if (!ts.isPropertyAccessExpression(expr) && !ts.isElementAccessExpression(expr)) {
    return true; // not a member call; identifier delegation handled elsewhere
  }
  const method = accessedName(expr);
  if (method === undefined) return false; // computed member name
  let receiver: ts.Expression = expr.expression;
  while (ts.isParenthesizedExpression(receiver)) receiver = receiver.expression;

  const provenBody = (key: string, body: ts.Node | undefined): boolean =>
    body !== undefined && !seen.has(key) &&
    !bodyTouchesRawCapability(body, delegates, imports, new Set([...seen, key]),
      provenPlainParams(body, node.arguments, handlerParams, delegates, imports,
        outerPlainRoots), proof, mod);

  if (ts.isIdentifier(receiver)) {
    const root = resolveAlias(receiver.text, delegates);
    if (imports.allowed.has(root)) return true;
    if (handlerParams?.has(receiver.text)) return false; // ctx has no methods
    if (imports.unproven.has(root)) return false;
    // Local provenance before the pure-receiver name: a local object,
    // class, or instance named JSON/Math/Object shadows the global and
    // must be proven from its body, never trusted by name.
    if (delegates.objectNames.has(root) || delegates.objectMethods.has(`${root}.${method}`)) {
      return provenBody(`${root}.${method}`, delegates.objectMethods.get(`${root}.${method}`));
    }
    const className = delegates.instanceClass.get(root);
    if (className !== undefined) {
      // Bounded builtin instance: const view = new DataView(...) with a
      // numeric getter. Proven from the lexical initializer, and only
      // when no local/imported DataView shadows the builtin.
      if (className === "DataView" && DATA_VIEW_GETTERS.has(method) &&
          !delegates.classNames.has("DataView") &&
          !delegates.functions.has("DataView") &&
          !delegates.objectNames.has("DataView") &&
          !imports.unproven.has("DataView") && !imports.allowed.has("DataView") &&
          lexicalInitializerIsNew(receiver, "DataView")) {
        return true;
      }
      return provenBody(`${className}.${method}`, delegates.classMethods.get(`${className}.${method}`));
    }
    // Bounded builtin capability: crypto.randomUUID/getRandomValues,
    // only when `crypto` is the unshadowed global (no lexical binding,
    // local declaration, or import of that name in this module).
    if (receiver.text === "crypto" &&
        (method === "randomUUID" || method === "getRandomValues") &&
        !delegates.functions.has("crypto") && !delegates.objectNames.has("crypto") &&
        !delegates.classNames.has("crypto") &&
        !imports.unproven.has("crypto") && !imports.allowed.has("crypto") &&
        !lexicallyBound(receiver, "crypto")) {
      return true;
    }
    if (delegates.classMethods.has(`${root}.${method}`)) {
      return provenBody(`${root}.${method}`, delegates.classMethods.get(`${root}.${method}`));
    }
    if (PURE_RECEIVERS.has(root)) {
      // Provenance-mutating Object methods would invalidate body proofs.
      return !(root === "Object" &&
        ["assign", "defineProperty", "defineProperties", "setPrototypeOf"].includes(method));
    }
    if (delegates.functions.has(root)) return false; // helper.call/apply/custom
    // Plain local data variable: bounded pure methods only.
    return PURE_METHODS.has(method);
  }

  if (ts.isPropertyAccessExpression(receiver) || ts.isElementAccessExpression(receiver)) {
    // Receiver chain a.b.c: rebuild dotted path + root provenance.
    const segments: string[] = [];
    let cursor: ts.Expression = receiver;
    while (ts.isPropertyAccessExpression(cursor) || ts.isElementAccessExpression(cursor)) {
      const seg = accessedName(cursor);
      if (seg === undefined) return false;
      segments.unshift(seg);
      cursor = cursor.expression;
      while (ts.isParenthesizedExpression(cursor)) cursor = cursor.expression;
    }
    if (!ts.isIdentifier(cursor)) return PURE_METHODS.has(method);
    const root = resolveAlias(cursor.text, delegates);
    if (imports.allowed.has(root)) return true; // ns.s.obj(...), contract.s.*
    if (imports.unproven.has(root)) return false;
    if (handlerParams?.has(cursor.text)) return PURE_METHODS.has(method); // ctx.input.body.name.trim()
    if (delegates.objectNames.has(root)) {
      // Shadowed pure-receiver name (local JSON/Math object): prove body.
      const key = [root, ...segments, method].join(".");
      return provenBody(key, delegates.objectMethods.get(key));
    }
    if (PURE_RECEIVERS.has(root)) return PURE_METHODS.has(method); // Math.PI.toFixed()
    // Bounded builtin capability: crypto.subtle.digest(...) on the
    // unshadowed global only (same guard as crypto.randomUUID above).
    if (cursor.text === "crypto" && segments.length === 1 && segments[0] === "subtle" &&
        method === "digest" &&
        !delegates.functions.has("crypto") && !delegates.objectNames.has("crypto") &&
        !delegates.classNames.has("crypto") &&
        !lexicallyBound(cursor, "crypto")) {
      return true;
    }
    if (delegates.instanceClass.has(root) || delegates.functions.has(root)) return false;
    return PURE_METHODS.has(method); // plain data chain: user.profile.name.trim()
  }

  if (ts.isCallExpression(receiver)) {
    if (["then", "catch", "finally"].includes(method)) return true;
    const inner = receiver.expression;
    // String(x).trim(), Array.from(x).join(): pure-global result + pure method
    if (ts.isIdentifier(inner) && (PURE_GLOBALS.has(inner.text) || imports.allowed.has(inner.text))) {
      return PURE_METHODS.has(method);
    }
    // s.str({...}).optional(): approved schema builder chain
    if ((ts.isPropertyAccessExpression(inner) || ts.isElementAccessExpression(inner)) &&
        isProvenMemberCall(receiver, delegates, imports, handlerParams, seen, outerPlainRoots, proof, mod)) {
      let root: ts.Expression = inner.expression;
      while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root)) {
        root = root.expression;
      }
      if (ts.isIdentifier(root) && imports.allowed.has(resolveAlias(root.text, delegates))) {
        return true;
      }
      return PURE_METHODS.has(method); // ctx.input.name.trim().toUpperCase(), items.map(..).join()
    }
    return false; // getService().load() and other call-result delegation
  }

  if (ts.isObjectLiteralExpression(receiver)) {
    // ({ load: async () => fetch(...) }).load(): prove from inline body,
    // never from the method name.
    for (const prop of receiver.properties) {
      const propName = prop.name && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
        ? prop.name.text : undefined;
      if (propName !== method) continue;
      if ((ts.isMethodDeclaration(prop) || ts.isGetAccessorDeclaration(prop)) && prop.body) {
        return !bodyTouchesRawCapability(prop, delegates, imports, seen,
          provenPlainParams(prop, node.arguments, handlerParams, delegates, imports,
            outerPlainRoots), proof, mod);
      }
      if (ts.isPropertyAssignment(prop) &&
          (ts.isArrowFunction(prop.initializer) || ts.isFunctionExpression(prop.initializer))) {
        return !bodyTouchesRawCapability(prop.initializer, delegates, imports, seen,
          provenPlainParams(prop.initializer, node.arguments, handlerParams, delegates,
            imports, outerPlainRoots), proof, mod);
      }
      return false;
    }
    return PURE_METHODS.has(method); // ({}).toString()
  }

  if (ts.isAwaitExpression(receiver)) {
    return ["then", "catch", "finally"].includes(method) || PURE_METHODS.has(method);
  }
  if (ts.isNewExpression(receiver)) {
    // new Date().toISOString(); new Map().get() stays unproven (get not pure)
    return ts.isIdentifier(receiver.expression) &&
      ["Date", "String", "Number", "Boolean", "Array"].includes(receiver.expression.text) &&
      PURE_METHODS.has(method);
  }
  if (ts.isStringLiteral(receiver) || ts.isTemplateExpression(receiver) ||
      ts.isNoSubstitutionTemplateLiteral(receiver) || ts.isArrayLiteralExpression(receiver) ||
      ts.isBinaryExpression(receiver) || ts.isPrefixUnaryExpression(receiver)) {
    return PURE_METHODS.has(method);
  }
  return false; // conditional/other receiver shapes: unproven delegation
}

/**
 * Does a local function/method body (transitively through local and
 * member calls) touch raw capabilities that are only qualified inside an
 * edgecap route handler? Used when an inline handler delegates: the
 * helper declaration itself is visited without route context.
 */
function bodyTouchesRawCapability(
  body: ts.Node, delegates: LocalDelegates,
  imports: ImportBindings, seen: Set<string>,
  plain: PlainParams = { names: new Set(), patterns: new Set() },
  proof?: CapabilityProof, mod?: ModuleCtx,
  dbNames: Set<string> = new Set(),
): boolean {
  const localFunctions = delegates.functions;
  let found = false;
  const inner = (
    n: ts.Node, plainRoots: Set<string>, childDbNames: Set<string>,
  ): void => {
    if (found) return;
    // A nested function parameter shadowing a proven-plain name (or the
    // governed db capability name) loses that provenance inside the
    // nested scope.
    let childPlainRoots = plainRoots;
    let nestedDbNames = childDbNames;
    if (n !== body && isFunctionLikeNode(n)) {
      const shadowed = new Set<string>();
      for (const param of (n as ts.FunctionLikeDeclaration).parameters) {
        for (const name of bindingNames(param.name)) shadowed.add(name);
      }
      if ([...shadowed].some((name) => plainRoots.has(name))) {
        childPlainRoots = new Set([...plainRoots].filter((name) => !shadowed.has(name)));
      }
      if ([...shadowed].some((name) => childDbNames.has(name))) {
        nestedDbNames = new Set([...childDbNames].filter((name) => !shadowed.has(name)));
      }
    }
    if ((ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) &&
        ts.isIdentifier(n.expression) &&
        (n.expression.text === "env" || n.expression.text === "caches") &&
        !plainRoots.has(n.expression.text) &&
        !isPlainBoundName(n.expression, undefined, delegates, imports)) found = true;
    // ctx.env / process.env / import.meta.env inside a delegated helper:
    // parameter provenance is unknown here, so any env chain not rooted
    // in proven local data or an approved import is raw (load(ctx) must
    // not smuggle the binding past the qualifying route).
    if ((ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) &&
        isRawEnvAccess(n, undefined, delegates, imports, plainRoots)) found = true;
    // Computed key on a ctx-shaped parameter: load(ctx) + c[k] ("env").
    if (ts.isElementAccessExpression(n) &&
        !ts.isStringLiteral(n.argumentExpression) &&
        !ts.isNumericLiteral(n.argumentExpression) &&
        ts.isIdentifier(unwrapExpression(n.expression)) &&
        !plainRoots.has((unwrapExpression(n.expression) as ts.Identifier).text) &&
        ["ctx", "c", "process", "globalThis", "window", "self"]
          .includes(resolveAlias((unwrapExpression(n.expression) as ts.Identifier).text, delegates))) {
      found = true;
    }
    if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.initializer) &&
        (n.initializer.text === "env" || n.initializer.text === "caches") &&
        !plainRoots.has(n.initializer.text) &&
        !isPlainBoundName(n.initializer, undefined, delegates, imports)) found = true;
    if (ts.isVariableDeclaration(n) && n.initializer &&
        ts.isObjectBindingPattern(n.name) &&
        destructuringRawEnv(bindingPaths(n.name), n.initializer,
          undefined, delegates, imports, plainRoots)) found = true;
    // Helper signature included (whole function node stored): renamed
    // env parameter load({ env: e }) is raw unless the call site proves
    // plain data (mode(ctx.input.body)); load({ input: { body: { env } } })
    // is plain data by shape.
    if (ts.isParameter(n) && ts.isObjectBindingPattern(n.name) &&
        !plain.patterns.has(n) &&
        pathsExtractRawEnv(bindingPaths(n.name), [])) found = true;
    if (ts.isCallExpression(n) &&
        ts.isPropertyAccessExpression(n.expression) &&
        ts.isIdentifier(n.expression.expression) &&
        n.expression.expression.text === "Object" &&
        ["values", "entries", "keys", "assign", "getOwnPropertyDescriptor",
          "getOwnPropertyDescriptors"].includes(n.expression.name.text) &&
        n.arguments.some((arg) => {
          const unwrapped = unwrapExpression(arg);
          return ts.isIdentifier(unwrapped) && !plainRoots.has(unwrapped.text) &&
            ["ctx", "c", "process", "globalThis", "window", "self"]
              .includes(resolveAlias(unwrapped.text, delegates));
        })) found = true;
    if (ts.isNewExpression(n) && ts.isIdentifier(n.expression) &&
        ["Response", "Proxy", "Function"].includes(n.expression.text)) found = true;
    // Tagged template inside a delegated body: only the approved
    // contract tag (sql) is proven; a local/imported tag function is
    // delegation the route cannot qualify.
    if (ts.isTaggedTemplateExpression(n) &&
        !(ts.isIdentifier(n.tag) && imports.allowed.has(n.tag.text))) found = true;
    if (ts.isCallExpression(n)) {
      if (isFetchCall(n)) found = true;
      const callee = calleeName(n);
      if (callee === "eval" || callee === "require") found = true;
      if (ts.isIdentifier(n.expression)) {
        const target = n.expression.text;
        if (localFunctions.has(target) && !seen.has(target)) {
          seen.add(target);
          const targetFn = localFunctions.get(target)!;
          if (bodyTouchesRawCapability(targetFn, delegates, imports, seen,
              provenPlainParams(targetFn, n.arguments, undefined, delegates, imports,
                plainRoots), proof, mod, nestedDbNames)) {
            found = true;
          }
        } else if (!localFunctions.has(target) && proof !== undefined && mod !== undefined &&
            imports.unproven.has(target) &&
            !lexicallyBound(n.expression, target, false)) {
          // Cross-module delegation, proven from the supplied body
          // under the same standard as a local helper. Unsupplied,
          // mutated, ambiguous, or raw-touching bodies fail closed.
          const resolved = resolveLocalHandler(
            mod, target, proof.modulesByCanon, proof.duplicatePaths, new Set());
          const key = resolved
            ? `${resolved.mod.canon ?? resolved.mod.file.path}#${target}` : undefined;
          if (resolved === undefined || key === undefined) {
            found = true;
          } else if (!seen.has(key)) {
            seen.add(key);
            if (bodyTouchesRawCapability(
                resolved.fn, resolved.mod.delegates, resolved.mod.imports, seen,
                provenPlainParams(resolved.fn, n.arguments, undefined, delegates,
                  imports, plainRoots),
                proof, resolved.mod)) {
              found = true;
            }
          }
        } else if (!localFunctions.has(target) && !imports.allowed.has(target) &&
            !imports.routeNames.has(target) && !PURE_GLOBALS.has(target)) {
          found = true; // unresolved identifier delegation inside helper
        }
      } else if (
        // Governed db capability inside a verified repository factory
        // method: db.query/first/run with bound-params sql descriptors
        // only. Any other db method (prepare/exec/batch/...) is raw.
        ts.isPropertyAccessExpression(n.expression) &&
        ts.isIdentifier(n.expression.expression) &&
        nestedDbNames.has(n.expression.expression.text) &&
        ["query", "first", "run"].includes(n.expression.name.text)
      ) {
        // proven; arguments still visited below (sql tag, params)
      } else if (!isProvenMemberCall(
          n, delegates, imports, undefined, seen, plainRoots, proof, mod)) {
        found = true; // unproven member delegation inside helper
      }
    }
    ts.forEachChild(n, (child) => inner(child, childPlainRoots, nestedDbNames));
  };
  inner(body, plain.names, dbNames);
  return found;
}

function checkCall(
  sf: ts.SourceFile, node: ts.CallExpression, route: RouteCtx | undefined,
  inLoop: boolean, ioFunctions: Set<string>, delegates: LocalDelegates,
  imports: ImportBindings, safeMode: boolean, out: Diagnostic[],
  proof?: CapabilityProof, mod?: ModuleCtx,
): void {
  const localFunctions = delegates.functions;
  const name = calleeName(node);
  const recv = receiverText(sf, node);

  // EC102 raw unbounded body
  if (name && BODY_METHODS.has(name) && /\b(req|request|c\.req|ctx\.req)\b/.test(recv)) {
    out.push(diag(sf, node, "EC102", "error",
      `Raw unbounded body read ${recv}.${name}(): no streaming byte cap, so a large body can exhaust the 128MB isolate / 10ms CPU on Free before validation.`,
      "Declare route input schema + budget.maxBytes and read ctx.input (compiler emits streaming cap), or a bounded readBody(request, maxBytes) helper."));
  }
  if (name === "text" && /body/.test(recv)) {
    out.push(diag(sf, node, "EC102", "error",
      "Raw request body read without a streaming byte cap.",
      "Use route input schema + budget.maxBytes (streaming cap) instead of reading the raw body."));
  }

  // EC103 SQL interpolation into DB prepare/exec/query
  if (name && DB_METHODS.has(name) && node.arguments[0]) {
    const arg = node.arguments[0];
    const interpolated =
      ts.isTemplateExpression(arg) ||
      (ts.isBinaryExpression(arg) && arg.operatorToken.kind === ts.SyntaxKind.PlusToken);
    if (interpolated) {
      out.push(diag(sf, arg, "EC103", "error",
        "SQL built by string interpolation/concatenation: injection risk and unprovable query shape (EXPLAIN gate cannot verify it).",
        "Use the sql`` tagged template or prepare(\"... WHERE id = ?\").bind(id) with bound parameters only."));
    }
  }
  // sql tag is the approved form; a plain call sql(`...${}`) is not.
  if (name === "sql" && node.arguments[0] && ts.isTemplateExpression(node.arguments[0])) {
    out.push(diag(sf, node, "EC103", "error",
      "sql() called with an interpolated template string instead of the sql`` tagged template: parameters are not bound.",
      "Write sql`SELECT ... WHERE id = ${id}` as a tagged template so values become bound parameters."));
  }

  // Governed repository/deps capability call for this route, if any:
  // repo.<verifiedMethod>(...) / ctx.repo.<verifiedMethod>(...) /
  // deps.now|newId(...). Repository calls are I/O (EC106 in a loop);
  // deps calls are bounded pure capability.
  const capabilityKind = route?.framework === "edgecap"
    ? capabilityCallKind(node, route) : undefined;

  // EC106 N+1: I/O (or transitive local I/O helper) inside loop/map/forEach
  const provenIo = isIoCall(sf, node) || (name !== undefined && ioFunctions.has(name)) ||
    capabilityKind === "repo";
  if (inLoop && provenIo) {
    out.push(diag(sf, node, "EC106", "error",
      `I/O call ${name ?? "fetch"} inside a loop/map (N+1${name && ioFunctions.has(name) ? ", via local helper" : ""}): one subrequest/row-scan per item burns D1 rows-read and subrequest quota on Free.`,
      "Batch it: one query with IN (...) / db.batch([...]), or a JOIN; then map results in memory."));
  }
  // Per-item call to an imported/unresolved function: whether it performs
  // I/O once per item is UNPROVEN (imported I/O helper seam, Dot PR26).
  // Proven local functions and pure globals are exempt.
  if (safeMode && inLoop && !provenIo && ts.isIdentifier(node.expression)) {
    const callee = node.expression.text;
    if (!localFunctions.has(callee) && !imports.allowed.has(callee) &&
        !imports.routeNames.has(callee) && !PURE_GLOBALS.has(callee) &&
        // Inside an edgecap handler, an imported helper whose supplied
        // body is proven raw-capability-free is I/O-free per item,
        // exactly like a proven local helper. Outside a route the
        // imported-callback policy is unchanged (EC110).
        !(route?.framework === "edgecap" && proof !== undefined && mod !== undefined &&
          provenImportedCall(mod, callee, node, route, delegates, imports, proof))) {
      out.push(diag(sf, node, "EC110", "error",
        `Call to ${callee}(...) inside a loop/iteration callback is UNPROVEN: an imported or unresolved helper may perform I/O once per item (N+1).`,
        "Batch the I/O outside the loop (IN (...) / db.batch / JOIN), or define the helper locally in this file so its body can be proven I/O-free."));
    }
  }
  // Per-item member delegation in a loop (any framework): unresolved
  // service/imported method once per item is UNPROVEN N+1, the member
  // form of the identifier seam above. Proven pure data methods and
  // proven local object/class methods pass; edgecap handlers are
  // already covered by the member-delegation rule below.
  if (safeMode && inLoop && !provenIo && route?.framework !== "edgecap" &&
      (ts.isPropertyAccessExpression(node.expression) ||
        ts.isElementAccessExpression(node.expression)) &&
      !(name !== undefined && ITERATION_METHODS.has(name)) &&
      !isFetchCall(node) && isKvWrite(sf, node) === undefined &&
      !isProvenMemberCall(node, delegates, imports, route?.handlerParams, new Set(), new Set(), proof, mod)) {
    out.push(diag(sf, node, "EC110", "error",
      `Member call .${name ?? "computed"}(...) inside a loop/iteration callback is UNPROVEN: an unresolved service/imported method may perform I/O once per item (N+1).`,
      "Batch the I/O outside the loop (IN (...) / db.batch / JOIN), define the method locally with a raw-capability-free body, or use bounded pure data methods inside the iteration."));
  }
  // Edgecap handler delegating to a helper: the helper declaration is
  // visited without route context, so delegation is only proven when
  // the resolved body (local, or imported from a supplied module)
  // transitively touches no raw capability. Unsupplied, mutated,
  // ambiguous, or unresolved delegation is EC110; approved contract
  // calls (fail/sql/s) and pure globals are exempt. The governed
  // repositoryFromContext(ctx) call is proven by its verified shape
  // (see analyzeCapabilityBindings), never by name alone.
  if (safeMode && route?.framework === "edgecap" && ts.isIdentifier(node.expression) &&
      !isFetchCall(node)) {
    const callee = node.expression.text;
    if (!imports.allowed.has(callee) && !imports.routeNames.has(callee) &&
        !PURE_GLOBALS.has(callee)) {
      const capability = route.capability;
      if (capability?.repositoryResolvers.has(callee)) {
        const arg = node.arguments[0];
        const governed = !lexicallyBound(node.expression, callee, false) &&
          node.arguments.length === 1 && arg !== undefined &&
          ts.isIdentifier(unwrapExpression(arg)) &&
          (unwrapExpression(arg) as ts.Identifier).text === capability.ctxName;
        if (!governed) {
          out.push(diag(sf, node, "EC110", "error",
            `Governed repository resolver ${callee}(...) must be called exactly as ${callee}(ctx) with the handler capability context; any other argument is UNPROVEN.`,
            `Write const repo = ${callee}(ctx); and call only verified repository methods on repo (or ctx.repo).`));
        }
      } else {
        const body = localFunctions.get(callee);
        if (body !== undefined) {
          if (bodyTouchesRawCapability(body, delegates, imports, new Set([callee]),
              provenPlainParams(body, node.arguments, route.handlerParams, delegates, imports),
              proof, mod)) {
            out.push(diag(sf, node, "EC110", "error",
              `Edgecap handler delegates to local helper ${callee}(...), whose body touches raw env/caches/Response/fetch or an unproven helper: that use is not qualified by this route's auth/cache/budget policy.`,
              "Move the raw capability use out of the handler path; use ctx.input/ctx.user and approved capabilities (sql tag, fail) in the handler itself."));
          }
        } else if (!(proof !== undefined && mod !== undefined &&
            provenImportedCall(mod, callee, node, route, delegates, imports, proof))) {
          out.push(diag(sf, node, "EC110", "error",
            `Edgecap handler delegates to ${callee}(...), which is imported without a supplied proven body or unresolved: raw env/caches/Response/fetch use inside it is UNPROVEN under this route's auth/cache/budget policy.`,
            "Inline the logic in the handler, define a local helper in this file with no raw capability use, supply the imported helper's source so its body can be proven, or use approved contract capabilities (ctx, sql tag, fail)."));
        }
      }
    }
  }
  // Same delegation seam through a member call: service.load(),
  // ns.load(), helper["load"](), getService().load(). The method body is
  // declared outside route context, so only proven member calls pass
  // (approved contract/schema, pure receivers/data methods, local
  // object/class methods with raw-capability-free bodies). Direct
  // DB/KV/fetch calls keep their specific diagnostics instead.
  if (safeMode && route?.framework === "edgecap" &&
      (ts.isPropertyAccessExpression(node.expression) ||
        ts.isElementAccessExpression(node.expression)) &&
      !provenIo && capabilityKind === undefined &&
      !isFetchCall(node) && isKvWrite(sf, node) === undefined &&
      !isProvenMemberCall(
        node, delegates, imports, route.handlerParams, new Set(), new Set(), proof, mod)) {
    out.push(diag(sf, node, "EC110", "error",
      "Edgecap handler delegates to an unproven member call: a local/imported service method declared outside the route may use raw env/caches/Response/fetch, which is not qualified by this route's auth/cache/budget policy. Repository/deps capability calls are proven only for verified method names on a governed binding (const repo = repositoryFromContext(ctx), ctx.repo, const deps = ctx.deps ?? defaultUmkmDeps, ctx.deps).",
      "Inline the logic in the handler, define a local object/class method in this file with no raw capability use, use approved contract capabilities (ctx, sql tag, fail) and bounded pure data methods, or bind the governed repository/deps capability and call only its verified methods."));
  }

  // EC109 / EC203 KV writes
  const kv = isKvWrite(sf, node);
  if (kv === "session") {
    out.push(diag(sf, node, "EC109", "error",
      "KV session write: KV Free allows only 1,000 writes/day, so sessions in KV break under real login traffic.",
      "Store sessions in D1 (indexed, 100k row writes/day) with a signed cookie; never KV for sessions."));
  } else if (kv === "kv") {
    const inGet = route?.method === "GET" || route?.method === "HEAD";
    const authed = route?.auth !== undefined && route.auth !== "public";
    if (inGet || authed) {
      out.push(diag(sf, node, "EC109", "error",
        `KV write inside a ${inGet ? "GET/HEAD" : "authenticated"} route: KV Free writes are 1,000/day and read paths must not write.`,
        "Move the write to D1 or a mutating route with a budget; KV is for rarely-changing config/cache only."));
    } else {
      out.push(diag(sf, node, "EC203", "warning",
        "KV write: Cloudflare Free allows only 1,000 KV writes/deletes/list per day (reads 100k).",
        "Confirm this write is rare (config/feature flag); per-request or per-user writes belong in D1."));
    }
  }

  // EC202 external fetch unbudgeted / redirect
  if (isFetchCall(node)) {
    const url = node.arguments[0];
    const urlText = url ? url.getText(sf) : "";
    const external = /^["'`]https?:\/\//.test(urlText) || !/^["'`]\//.test(urlText);
    if (route?.framework === "edgecap" && safeMode) {
      out.push(diag(sf, node, "EC110", "error",
        "Raw fetch() inside an edgecap route handler bypasses budget.external proof.",
        "Declare budget.external and use the approved fetch capability, or move the call to locked template code."));
    } else if (external) {
      const opts = node.arguments[1]?.getText(sf) ?? "";
      const manual = /redirect\s*:\s*["']manual["']/.test(opts);
      out.push(diag(sf, node, "EC202", "warning",
        `External fetch is UNPROVEN against the ${FREE_EXTERNAL_SUBREQUESTS} external subrequest Free limit${manual ? "" : " and follows redirects by default (each redirect hop is another subrequest)"}.`,
        "Budget it explicitly (route budget.external), set redirect:\"manual\" and handle 3xx, cache bounded public responses, and count Cache API calls (+2) in the same budget."));
    }
  }

  // EC111 file schema max
  if (name === "file" && node.arguments[0]) {
    const props = objectProps(node.arguments[0]);
    const max = props ? literalNumber(props.get("max")) : undefined;
    if (max !== undefined && max > MAX_UPLOAD_BYTES) {
      out.push(diag(sf, node, "EC111", "error",
        `s.file max=${max} exceeds the ${MAX_UPLOAD_BYTES}-byte (256KiB) upload cap; large blobs in D1 burn rows/storage and CPU on Free.`,
        `Cap uploads at <=${MAX_UPLOAD_BYTES} bytes (template images <=262144); larger files stay on the Hostinger stack until R2 is approved.`));
    }
    if (safeMode && props && max === undefined) {
      out.push(diag(sf, node, "EC110", "error",
        "s.file({max}) must be a numeric literal in safe mode; an unbounded/computed upload cap is UNPROVEN.",
        "Write s.file({ max: 262144 }) with a literal byte cap."));
    }
  }

  // caches.default in authed/non-GET route = EC101 family
  if (name === "put" && /caches\./.test(recv) && route &&
      ((route.auth !== undefined && route.auth !== "public") ||
       (route.method !== undefined && route.method !== "GET" && route.method !== "HEAD"))) {
    out.push(diag(sf, node, "EC101", "error",
      "Cache API put inside an authenticated or mutating route: private responses must never enter a shared cache. Nonsuppressible.",
      "Cache only anonymous public GET responses with a canonical allowlisted query key; authenticated responses are no-store."));
  }
}

/**
 * Is `name` bound by any lexical declaration enclosing `node`
 * (parameter, variable, catch, import, function/class declaration)?
 * Used to prove a builtin global (crypto) is unshadowed at the call
 * site; any enclosing binding fails closed.
 */
const hoistedVars = new WeakMap<ts.Node, Set<string>>();

function bindsHoistedVar(scope: ts.Node, name: string): boolean {
  let names = hoistedVars.get(scope);
  if (names === undefined) {
    const bindings = new Set<string>();
    const visit = (node: ts.Node): void => {
      if (node !== scope && (isFunctionLikeNode(node) || ts.isModuleBlock(node) ||
          ts.isClassStaticBlockDeclaration(node))) return;
      if (ts.isVariableDeclarationList(node) && !(node.flags & ts.NodeFlags.BlockScoped)) {
        for (const decl of node.declarations) {
          for (const n of bindingNames(decl.name)) bindings.add(n);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(scope);
    hoistedVars.set(scope, names = bindings);
  }
  return names.has(name);
}

function lexicallyBound(node: ts.Node, name: string, includeImports = true, includeModule = true): boolean {
  let child = node;
  let cursor: ts.Node | undefined = node.parent;
  while (cursor !== undefined) {
    if (!includeModule && ts.isSourceFile(cursor)) break;
    if (isFunctionLikeNode(cursor)) {
      const fn = cursor as ts.FunctionLikeDeclaration;
      // Computed names evaluate outside the function; body vars are not
      // visible to default parameter initializers.
      if (child !== fn.name && fn.parameters.some((param) => bindingNames(param.name).includes(name))) {
        return true;
      }
      if (fn.body && child === fn.body && bindsHoistedVar(fn.body, name)) return true;
    } else if ((ts.isClassStaticBlockDeclaration(cursor) || ts.isModuleBlock(cursor) ||
                ts.isSourceFile(cursor)) && bindsHoistedVar(cursor, name)) {
      return true;
    }
    if ((ts.isFunctionExpression(cursor) || ts.isFunctionDeclaration(cursor)) &&
        cursor.name?.text === name && child !== cursor.name) return true;
    // Class/enum/namespace name binds inside its own body, but heritage,
    // decorators, and computed member names evaluate outside it.
    if ((ts.isClassDeclaration(cursor) || ts.isClassExpression(cursor) ||
         ts.isEnumDeclaration(cursor) || ts.isModuleDeclaration(cursor)) &&
        cursor.name?.text === name) {
      let insideOutsidePart = false;
      for (let n: ts.Node | undefined = node; n && n !== cursor; n = n.parent) {
        if (ts.isHeritageClause(n) || ts.isComputedPropertyName(n) ||
            n.kind === ts.SyntaxKind.Decorator) { insideOutsidePart = true; break; }
      }
      if (!insideOutsidePart && child !== cursor.name) return true;
    }
    // for-in/of iterable evaluates outside the loop binding.
    if ((ts.isForStatement(cursor) ||
         ((ts.isForOfStatement(cursor) || ts.isForInStatement(cursor)) &&
          child !== cursor.expression)) &&
        cursor.initializer !== undefined &&
        ts.isVariableDeclarationList(cursor.initializer) &&
        (cursor.initializer.flags & ts.NodeFlags.BlockScoped) !== 0 &&
        cursor.initializer.declarations.some((decl) =>
          bindingNames(decl.name).includes(name))) return true;
    if (ts.isCatchClause(cursor) && cursor.variableDeclaration &&
        bindingNames(cursor.variableDeclaration.name).includes(name)) return true;
    const bindsInList = (statements: readonly ts.Statement[]): boolean => statements.some((stmt) => {
      if (ts.isVariableStatement(stmt)) {
        return (stmt.declarationList.flags & ts.NodeFlags.BlockScoped) !== 0 &&
          stmt.declarationList.declarations.some((decl) => bindingNames(decl.name).includes(name));
      }
      if (ts.isImportEqualsDeclaration(stmt)) {
        // RHS resolves outside the imported alias binding.
        return stmt.name.text === name &&
          !(node.pos >= stmt.moduleReference.pos && node.end <= stmt.moduleReference.end);
      }
      if (ts.isClassDeclaration(stmt) && stmt.name?.text === name) {
        // Heritage/decorators/computed names see the outer binding.
        for (let n: ts.Node | undefined = node; n && n !== stmt; n = n.parent) {
          if (ts.isHeritageClause(n) || ts.isComputedPropertyName(n) ||
              n.kind === ts.SyntaxKind.Decorator) return false;
        }
        return true;
      }
      if (ts.isFunctionDeclaration(stmt) || ts.isEnumDeclaration(stmt) ||
          ts.isModuleDeclaration(stmt)) return stmt.name?.text === name;
      if (!includeImports || !ts.isImportDeclaration(stmt) || !stmt.importClause ||
          stmt.importClause.isTypeOnly) return false;
      const clause = stmt.importClause;
      if (clause.name?.text === name) return true;
      const bindings = clause.namedBindings;
      return bindings !== undefined && (ts.isNamespaceImport(bindings)
        ? bindings.name.text === name
        : bindings.elements.some((el) => !el.isTypeOnly && el.name.text === name));
    });
    if (ts.isCaseBlock(cursor)) {
      if (cursor.clauses.some((clause) => bindsInList(clause.statements))) return true;
    } else if (ts.isClassStaticBlockDeclaration(cursor)) {
      if (bindsInList(cursor.body.statements)) return true;
    } else if (ts.isBlock(cursor) || ts.isSourceFile(cursor) || ts.isModuleBlock(cursor)) {
      if (bindsInList(cursor.statements)) return true;
    }
    child = cursor;
    cursor = cursor.parent;
  }
  return false;
}

/**
 * Is the lexical binding of identifier `receiver` a const initialized
 * with `new <ctorName>(...)` in an enclosing scope? The first scope
 * that binds the name decides; a parameter or any other initializer
 * is not the builtin instance.
 */
function lexicalInitializerIsNew(receiver: ts.Identifier, ctorName: string): boolean {
  const name = receiver.text;
  let cursor: ts.Node | undefined = receiver.parent;
  while (cursor !== undefined) {
    if (isFunctionLikeNode(cursor)) {
      const fn = cursor as ts.FunctionLikeDeclaration;
      for (const param of fn.parameters) {
        if (bindingNames(param.name).includes(name)) return false;
      }
    }
    if (ts.isBlock(cursor) || ts.isSourceFile(cursor) || ts.isModuleBlock(cursor)) {
      for (const stmt of cursor.statements) {
        if (!ts.isVariableStatement(stmt)) continue;
        const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0;
        for (const decl of stmt.declarationList.declarations) {
          if (!bindingNames(decl.name).includes(name)) continue;
          if (!isConst || !ts.isIdentifier(decl.name) || decl.initializer === undefined) {
            return false;
          }
          const init = unwrapExpression(decl.initializer);
          return ts.isNewExpression(init) && ts.isIdentifier(init.expression) &&
            init.expression.text === ctorName;
        }
      }
    }
    cursor = cursor.parent;
  }
  return false;
}

/**
 * EC111 file-route wire cap for a route input expression: the sum of
 * canonical base64 ceilings of every bounded s.file({max}) schema in
 * the input, plus MAX_FILE_WIRE_ENVELOPE_BYTES per file. Returns
 * undefined when the input has no file schema, when a file schema is
 * not the approved contract `s.file` form, or when any file max is
 * missing/computed/oversized — in all those cases the plain 64KiB
 * JSON cap applies and EC111 stands.
 */
function fileSchemaWireCap(
  input: ts.Expression | undefined, imports: ImportBindings,
): number | undefined {
  if (input === undefined) return undefined;
  let files = 0;
  let ceiling = 0;
  let malformed = false;
  const walk = (node: ts.Node, multiplier: number): void => {
    if (malformed) return;
    // s.arr(<schema>, { max: N }) multiplies every file ceiling inside
    // it; an unbounded/computed array max proves no wire bound.
    if (ts.isCallExpression(node) &&
        (ts.isPropertyAccessExpression(node.expression) ||
          ts.isElementAccessExpression(node.expression)) &&
        accessedName(node.expression) === "arr") {
      let root: ts.Expression = node.expression.expression;
      while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root)) {
        root = root.expression;
      }
      const props = node.arguments[1] ? objectProps(node.arguments[1]) : undefined;
      const max = props ? literalNumber(props.get("max")) : undefined;
      if (!ts.isIdentifier(root) || !imports.allowed.has(root.text) ||
          lexicallyBound(node, root.text, false) ||
          max === undefined || max <= 0 || !Number.isInteger(max)) {
        // Only malformed when the array actually contains a file schema;
        // otherwise it is an ordinary bounded/unbounded data field and
        // the plain JSON cap governs. Peek without counting.
        let containsFile = false;
        const peek = (n: ts.Node): void => {
          if (ts.isCallExpression(n) &&
              (ts.isPropertyAccessExpression(n.expression) ||
                ts.isElementAccessExpression(n.expression)) &&
              accessedName(n.expression) === "file") containsFile = true;
          ts.forEachChild(n, peek);
        };
        if (node.arguments[0]) peek(node.arguments[0]);
        if (containsFile) malformed = true;
        return;
      }
      if (node.arguments[0]) walk(node.arguments[0], multiplier * max);
      return;
    }
    if (ts.isCallExpression(node) &&
        (ts.isPropertyAccessExpression(node.expression) ||
          ts.isElementAccessExpression(node.expression)) &&
        accessedName(node.expression) === "file") {
      // Only the approved contract schema builder counts: s.file(...)
      // where s is imported from an allowed package. A local/imported
      // lookalike named s proves nothing about the wire form.
      let root: ts.Expression = node.expression.expression;
      while (ts.isPropertyAccessExpression(root) || ts.isElementAccessExpression(root)) {
        root = root.expression;
      }
      const props = node.arguments[0] ? objectProps(node.arguments[0]) : undefined;
      const max = props ? literalNumber(props.get("max")) : undefined;
      if (!ts.isIdentifier(root) || !imports.allowed.has(root.text) ||
          lexicallyBound(node, root.text, false) ||
          max === undefined || max <= 0 || max > MAX_UPLOAD_BYTES) {
        malformed = true;
        return;
      }
      files += multiplier;
      ceiling += multiplier * 4 * Math.ceil(max / 3);
      return; // do not descend into the file schema arguments
    }
    ts.forEachChild(node, (child) => walk(child, multiplier));
  };
  walk(input, 1);
  if (malformed || files === 0) return undefined;
  return Math.min(ceiling + files * MAX_FILE_WIRE_ENVELOPE_BYTES, MAX_TOTAL_BODY_BYTES);
}

/**
 * Proven imported-function delegation from an edgecap handler: the
 * callee resolves (exact canonical supplied path, unmutated,
 * unambiguous) to an exported function whose body transitively
 * touches no raw capability — the same standard as a local helper.
 */
function provenImportedCall(
  mod: ModuleCtx, callee: string, node: ts.CallExpression, route: RouteCtx,
  delegates: LocalDelegates, imports: ImportBindings, proof: CapabilityProof,
): boolean {
  if (!imports.unproven.has(callee)) return false;
  // A lexical binding shadowing the import at the call site means the
  // call does not reach the imported body at all.
  if (ts.isIdentifier(node.expression) && lexicallyBound(node.expression, callee, false)) {
    return false;
  }
  const resolved = resolveLocalHandler(
    mod, callee, proof.modulesByCanon, proof.duplicatePaths, new Set());
  if (resolved === undefined) return false;
  const key = `${resolved.mod.canon ?? resolved.mod.file.path}#${callee}`;
  return !bodyTouchesRawCapability(
    resolved.fn, resolved.mod.delegates, resolved.mod.imports, new Set([key]),
    provenPlainParams(resolved.fn, node.arguments, route.handlerParams, delegates, imports),
    proof, resolved.mod);
}

/** Governed capability kind of a member call in this route, if proven. */
function capabilityCallKind(
  node: ts.CallExpression, route: RouteCtx,
): "repo" | "deps" | undefined {
  const capability = route.capability;
  if (capability === undefined) return undefined;
  const expr = node.expression;
  if (!ts.isPropertyAccessExpression(expr) && !ts.isElementAccessExpression(expr)) {
    return undefined;
  }
  const method = accessedName(expr);
  if (method === undefined) return undefined;
  const receiver = unwrapExpression(expr.expression);
  if (ts.isIdentifier(receiver)) {
    if (capability.repoVars.get(receiver.text)?.has(method)) return "repo";
    if (capability.depsVars.get(receiver.text)?.has(method)) return "deps";
    return undefined;
  }
  // Direct ctx.repo.<method>(...) / ctx.deps.<method>(...)
  if ((ts.isPropertyAccessExpression(receiver) || ts.isElementAccessExpression(receiver)) &&
      ts.isIdentifier(unwrapExpression(receiver.expression)) &&
      (unwrapExpression(receiver.expression) as ts.Identifier).text === capability.ctxName) {
    const slot = accessedName(receiver);
    if (slot === "repo" && capability.repoMethods?.has(method)) return "repo";
    if (slot === "deps" && capability.depsMethods?.has(method)) return "deps";
  }
  return undefined;
}

/**
 * Resolve a governed declaration by exact original name: imported
 * (non-namespace, supplied relative module) or defined locally under
 * that exact name. A renamed import of a different original, a
 * namespace member, or an unsupplied module resolves to undefined.
 */
function resolveGovernedFunction(
  mod: ModuleCtx, localName: string, originalName: string, proof: CapabilityProof,
): ResolvedHandler | undefined {
  const detail = mod.imports.details.get(localName);
  if (detail !== undefined) {
    if (detail.namespace || detail.original !== originalName) return undefined;
    return resolveImportedHandler(
      mod, detail.spec, detail.original, proof.modulesByCanon, proof.duplicatePaths,
      new Set());
  }
  if (localName !== originalName) return undefined;
  return resolveLocalHandler(
    mod, localName, proof.modulesByCanon, proof.duplicatePaths, new Set());
}

/** `ctx.<slot>` access on the governed context parameter, exactly. */
function isCtxSlot(node: ts.Node | undefined, ctxName: string, slot: string): boolean {
  if (node === undefined) return false;
  const unwrapped = unwrapExpression(node as ts.Expression);
  return (ts.isPropertyAccessExpression(unwrapped) ||
      ts.isElementAccessExpression(unwrapped)) &&
    accessedName(unwrapped) === slot &&
    ts.isIdentifier(unwrapExpression(unwrapped.expression)) &&
    (unwrapExpression(unwrapped.expression) as ts.Identifier).text === ctxName;
}

/** Single return statement, optionally braced: the returned expression. */
function singleReturn(stmt: ts.Statement): ts.Expression | undefined {
  if (ts.isReturnStatement(stmt)) return stmt.expression;
  if (ts.isBlock(stmt) && stmt.statements.length === 1) {
    return singleReturn(stmt.statements[0]!);
  }
  return undefined;
}

/**
 * Verify the governed repository capability anchored at
 * `localName` in `mod`: repositoryFromContext has the exact shape
 *   if (ctx.repo !== undefined) return ctx.repo;
 *   if (ctx.db !== undefined) return <factory>(ctx.db);
 *   return null;
 * and <factory> returns an object literal whose every method is
 * proven to use only the db capability (query/first/run), the sql
 * tag, pure methods, and proven local/imported helpers. Returns the
 * verified method-name set, or null when any part is unproven.
 * Cached per module+local name for the whole check.
 */
function verifyRepositoryCapability(
  mod: ModuleCtx, localName: string, proof: CapabilityProof,
): Set<string> | null {
  const cacheKey = `${mod.canon ?? mod.file.path}#${localName}`;
  const cached = proof.repositoryCache.get(cacheKey);
  if (cached !== undefined) return cached;
  const result = verifyRepositoryCapabilityUncached(mod, localName, proof);
  proof.repositoryCache.set(cacheKey, result);
  return result;
}

function verifyRepositoryCapabilityUncached(
  mod: ModuleCtx, localName: string, proof: CapabilityProof,
): Set<string> | null {
  const resolved = resolveGovernedFunction(mod, localName, "repositoryFromContext", proof);
  if (resolved === undefined) return null;
  const fn = resolved.fn;
  if (fn.parameters.length !== 1 || !ts.isIdentifier(fn.parameters[0]!.name) ||
      fn.body === undefined || !ts.isBlock(fn.body)) return null;
  const ctxName = fn.parameters[0]!.name.text;
  const stmts = fn.body.statements;
  if (stmts.length !== 3) return null;
  const branch = (
    stmt: ts.Statement, slot: string,
  ): ts.Expression | undefined => {
    if (!ts.isIfStatement(stmt) || stmt.elseStatement !== undefined) return undefined;
    const cond = unwrapExpression(stmt.expression);
    if (!ts.isBinaryExpression(cond) ||
        cond.operatorToken.kind !== ts.SyntaxKind.ExclamationEqualsEqualsToken ||
        !isCtxSlot(cond.left, ctxName, slot) ||
        !ts.isIdentifier(unwrapExpression(cond.right)) ||
        (unwrapExpression(cond.right) as ts.Identifier).text !== "undefined") {
      return undefined;
    }
    return singleReturn(stmt.thenStatement);
  };
  const repoReturn = branch(stmts[0]!, "repo");
  if (repoReturn === undefined || !isCtxSlot(repoReturn, ctxName, "repo")) return null;
  const dbReturn = branch(stmts[1]!, "db");
  if (dbReturn === undefined) return null;
  const factoryCall = unwrapExpression(dbReturn);
  if (!ts.isCallExpression(factoryCall) || !ts.isIdentifier(factoryCall.expression) ||
      factoryCall.arguments.length !== 1 ||
      !isCtxSlot(factoryCall.arguments[0], ctxName, "db")) return null;
  const tail = singleReturn(stmts[2]!);
  if (tail === undefined || unwrapExpression(tail).kind !== ts.SyntaxKind.NullKeyword) {
    return null;
  }
  // The factory resolves in the repository module (local or supplied
  // import), unmutated and unambiguous, like a handler body.
  const factory = resolveLocalHandler(
    resolved.mod, factoryCall.expression.text,
    proof.modulesByCanon, proof.duplicatePaths, new Set());
  if (factory === undefined) return null;
  const factoryFn = factory.fn;
  if (factoryFn.parameters.length !== 1 ||
      !ts.isIdentifier(factoryFn.parameters[0]!.name) ||
      factoryFn.body === undefined || !ts.isBlock(factoryFn.body)) return null;
  const dbName = factoryFn.parameters[0]!.name.text;
  if (factoryFn.body.statements.length !== 1) return null;
  const returned = singleReturn(factoryFn.body.statements[0]!);
  if (returned === undefined) return null;
  const object = unwrapExpression(returned);
  if (!ts.isObjectLiteralExpression(object) || object.properties.length === 0) return null;
  const methods = new Set<string>();
  for (const prop of object.properties) {
    const name = prop.name && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
      ? prop.name.text : undefined;
    if (name === undefined || methods.has(name)) return null;
    let methodBody: ts.Node | undefined;
    let methodParams: readonly ts.ParameterDeclaration[] = [];
    if (ts.isMethodDeclaration(prop) && prop.body !== undefined) {
      methodBody = prop;
      methodParams = prop.parameters;
    } else if (ts.isPropertyAssignment(prop) &&
        (ts.isArrowFunction(prop.initializer) || ts.isFunctionExpression(prop.initializer))) {
      methodBody = prop.initializer;
      methodParams = prop.initializer.parameters;
    } else {
      return null; // spread/getter/data property: not a proven method
    }
    // A method parameter named like the db capability would shadow it.
    if (methodParams.some((p) => bindingNames(p.name).includes(dbName))) return null;
    if (bodyTouchesRawCapability(
        methodBody, factory.mod.delegates, factory.mod.imports,
        new Set([`repo:${name}`]),
        { names: new Set(), patterns: new Set() },
        proof, factory.mod, new Set([dbName]))) {
      return null;
    }
    methods.add(name);
  }
  return methods;
}

/** Top-level const object literal by name in a module, if unmutated. */
function localConstObject(
  mod: ModuleCtx, name: string,
): { mod: ModuleCtx; object: ts.ObjectLiteralExpression } | undefined {
  if (hasUnshadowedAssignment(mod, name)) return undefined;
  let found: ts.ObjectLiteralExpression | undefined;
  for (const stmt of mod.sf.statements) {
    if (!ts.isVariableStatement(stmt) ||
        (stmt.declarationList.flags & ts.NodeFlags.Const) === 0) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (ts.isIdentifier(decl.name) && decl.name.text === name && decl.initializer) {
        const init = unwrapExpression(decl.initializer);
        if (!ts.isObjectLiteralExpression(init) || found !== undefined) return undefined;
        found = init;
      }
    }
  }
  return found === undefined ? undefined : { mod, object: found };
}

/** Resolve an exported const object literal across supplied modules. */
function resolveImportedConstObject(
  from: ModuleCtx, spec: string, original: string, proof: CapabilityProof,
): { mod: ModuleCtx; object: ts.ObjectLiteralExpression } | undefined {
  const { modulesByCanon, duplicatePaths } = proof;
  const target = suppliedModule(from, spec, modulesByCanon, duplicatePaths);
  const found = target && findExportBinding(target, original, modulesByCanon, duplicatePaths);
  return found && found.entry.local !== undefined ? localConstObject(found.mod, found.entry.local) : undefined;
}

/**
 * Verify the governed deps capability anchored at `localName`:
 * defaultUmkmDeps is a const object literal with exactly now/newId,
 * each a zero-parameter function whose body is proven
 * raw-capability-free (Date.now / crypto.randomUUID shape).
 */
function verifyDepsCapability(
  mod: ModuleCtx, localName: string, proof: CapabilityProof,
): Set<string> | null {
  const cacheKey = `${mod.canon ?? mod.file.path}#${localName}`;
  const cached = proof.depsCache.get(cacheKey);
  if (cached !== undefined) return cached;
  let result: Set<string> | null = null;
  const detail = mod.imports.details.get(localName);
  const resolved = detail !== undefined
    ? (detail.namespace || detail.original !== "defaultUmkmDeps"
        ? undefined
        : resolveImportedConstObject(mod, detail.spec, detail.original, proof))
    : localName === "defaultUmkmDeps"
      ? localConstObject(mod, localName)
      : undefined;
  if (resolved !== undefined) {
    const names = new Set<string>();
    let ok = resolved.object.properties.length === 2;
    for (const prop of resolved.object.properties) {
      const name = prop.name && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))
        ? prop.name.text : undefined;
      if (name === undefined || (name !== "now" && name !== "newId") || names.has(name)) {
        ok = false;
        break;
      }
      let body: ts.Node | undefined;
      let params: readonly ts.ParameterDeclaration[] = [];
      if (ts.isMethodDeclaration(prop) && prop.body !== undefined) {
        body = prop;
        params = prop.parameters;
      } else if (ts.isPropertyAssignment(prop) &&
          (ts.isArrowFunction(prop.initializer) || ts.isFunctionExpression(prop.initializer))) {
        body = prop.initializer;
        params = prop.initializer.parameters;
      }
      if (body === undefined || params.length !== 0 ||
          bodyTouchesRawCapability(
            body, resolved.mod.delegates, resolved.mod.imports,
            new Set([`deps:${name}`]),
            { names: new Set(), patterns: new Set() },
            proof, resolved.mod)) {
        ok = false;
        break;
      }
      names.add(name);
    }
    if (ok && names.size === 2) result = names;
  }
  proof.depsCache.set(cacheKey, result);
  return result;
}

/**
 * Analyze governed capability bindings for one handler body. Anchors
 * are the handler module's imports (or local definitions) of
 * repositoryFromContext / defaultUmkmDeps, verified against their
 * supplied declarations; a failed verification anchors nothing.
 * Local bindings are recognized only as top-level const declarations
 * in the handler body:
 *   const repo = repositoryFromContext(ctx);  |  const repo = ctx.repo;
 *   const deps = ctx.deps ?? defaultUmkmDeps; |  const deps = ctx.deps;
 * A binding name that is mutated anywhere in the module, redeclared,
 * or shadowed by any nested binding in the handler is disqualified.
 */
function analyzeCapabilityBindings(
  mod: ModuleCtx, fn: FunctionLike, proof: CapabilityProof,
): CapabilityBindings {
  const out: CapabilityBindings = {
    ctxName: undefined, repoMethods: undefined, depsMethods: undefined,
    repoVars: new Map(), depsVars: new Map(), repositoryResolvers: new Set(),
  };
  const firstParam = fn.parameters[0];
  if (firstParam === undefined || !ts.isIdentifier(firstParam.name)) return out;
  out.ctxName = firstParam.name.text;
  const ctxName = out.ctxName;

  // Anchors: every import of the governed originals must verify; one
  // unverified anchor disables that capability (fail closed).
  let repoAnchorFailed = false;
  let depsAnchorFailed = false;
  const depsLocals = new Set<string>();
  for (const [local, detail] of mod.imports.details) {
    if (detail.namespace) continue;
    if (detail.original === "repositoryFromContext") {
      const methods = verifyRepositoryCapability(mod, local, proof);
      if (methods === null) repoAnchorFailed = true;
      else {
        out.repositoryResolvers.add(local);
        out.repoMethods = methods;
      }
    }
    if (detail.original === "defaultUmkmDeps") {
      const methods = verifyDepsCapability(mod, local, proof);
      if (methods === null) depsAnchorFailed = true;
      else {
        depsLocals.add(local);
        out.depsMethods = methods;
      }
    }
  }
  if (out.repoMethods === undefined && !repoAnchorFailed &&
      mod.functions.has("repositoryFromContext")) {
    const methods = verifyRepositoryCapability(mod, "repositoryFromContext", proof);
    if (methods !== null) {
      out.repositoryResolvers.add("repositoryFromContext");
      out.repoMethods = methods;
    }
  }
  if (out.depsMethods === undefined && !depsAnchorFailed &&
      localConstObject(mod, "defaultUmkmDeps") !== undefined) {
    const methods = verifyDepsCapability(mod, "defaultUmkmDeps", proof);
    if (methods !== null) {
      depsLocals.add("defaultUmkmDeps");
      out.depsMethods = methods;
    }
  }
  if (repoAnchorFailed) {
    out.repoMethods = undefined;
    out.repositoryResolvers.clear();
  }
  if (depsAnchorFailed) {
    out.depsMethods = undefined;
    depsLocals.clear();
  }
  if (fn.body === undefined || !ts.isBlock(fn.body)) {
    out.repoMethods = undefined; out.depsMethods = undefined; out.repositoryResolvers.clear(); return out;
  }
  // Direct ctx provenance: shadow/reassignment of ctx anywhere in handler disqualifies all capability.
  {
    let ctxBindings = 0;
    const walkCtx = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && bindingNames(node.name).includes(ctxName)) ctxBindings++;
      if (node !== fn && isFunctionLikeNode(node)) for (const param of (node as ts.FunctionLikeDeclaration).parameters) if (bindingNames(param.name).includes(ctxName)) ctxBindings++;
      if (ts.isCatchClause(node) && node.variableDeclaration && bindingNames(node.variableDeclaration.name).includes(ctxName)) ctxBindings++;
      if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node) || ts.isFunctionExpression(node) || ts.isClassExpression(node)) && node.name?.text === ctxName) ctxBindings++;
      ts.forEachChild(node, walkCtx);
    };
    walkCtx(fn.body);
    if (ctxBindings > 0 || mod.assignmentsByName.has(ctxName)) {
      out.repoMethods = undefined; out.depsMethods = undefined; out.repositoryResolvers.clear(); return out;
    }
  }

  // Candidate bindings from top-level const declarations.
  const candidates = new Map<string, { kind: "repo" | "deps"; decl: ts.VariableDeclaration }>();
  for (const stmt of fn.body.statements) {
    if (!ts.isVariableStatement(stmt) ||
        (stmt.declarationList.flags & ts.NodeFlags.Const) === 0) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || decl.initializer === undefined) continue;
      const name = decl.name.text;
      if (name === ctxName || candidates.has(name)) continue;
      const init = unwrapExpression(decl.initializer);
      if (out.repoMethods !== undefined) {
        const fromResolver = ts.isCallExpression(init) &&
          ts.isIdentifier(init.expression) &&
          out.repositoryResolvers.has(init.expression.text) &&
          !lexicallyBound(init.expression, init.expression.text, false) &&
          init.arguments.length === 1 &&
          ts.isIdentifier(unwrapExpression(init.arguments[0]!)) &&
          (unwrapExpression(init.arguments[0]!) as ts.Identifier).text === ctxName;
        if (fromResolver || isCtxSlot(init, ctxName, "repo")) {
          candidates.set(name, { kind: "repo", decl });
          continue;
        }
      }
      if (out.depsMethods !== undefined) {
        const fromFallback = ts.isBinaryExpression(init) &&
          init.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken &&
          isCtxSlot(init.left, ctxName, "deps") &&
          ts.isIdentifier(unwrapExpression(init.right)) &&
          depsLocals.has((unwrapExpression(init.right) as ts.Identifier).text) &&
          !lexicallyBound(
            unwrapExpression(init.right),
            (unwrapExpression(init.right) as ts.Identifier).text, false);
        const fromDefault = ts.isIdentifier(init) && depsLocals.has(init.text) &&
          !lexicallyBound(init, init.text, false);
        if (fromFallback || fromDefault || isCtxSlot(init, ctxName, "deps")) {
          candidates.set(name, { kind: "deps", decl });
        }
      }
    }
  }
  // Disqualify mutated or shadowed/redeclared binding names: any other
  // binding of the same name inside the handler (nested variable,
  // parameter, catch) means a call site may not reach the governed
  // value, so the name proves nothing.
  for (const [name, candidate] of candidates) {
    if (mod.assignmentsByName.has(name)) continue;
    let bindings = 0;
    const walk = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && bindingNames(node.name).includes(name)) {
        bindings++;
      }
      if (node !== fn && isFunctionLikeNode(node)) {
        for (const param of (node as ts.FunctionLikeDeclaration).parameters) {
          if (bindingNames(param.name).includes(name)) bindings++;
        }
      }
      if (ts.isCatchClause(node) && node.variableDeclaration &&
          bindingNames(node.variableDeclaration.name).includes(name)) bindings++;
      ts.forEachChild(node, walk);
    };
    walk(fn.body);
    if (bindings !== 1) continue;
    if (candidate.kind === "repo" && out.repoMethods !== undefined) {
      out.repoVars.set(name, out.repoMethods);
    }
    if (candidate.kind === "deps" && out.depsMethods !== undefined) {
      out.depsVars.set(name, out.depsMethods);
    }
  }
  return out;
}

function checkSuppressions(sf: ts.SourceFile, file: SourceFileInput, out: Diagnostic[]): void {
  const lines = file.source.split("\n");
  lines.forEach((line, i) => {
    if (/edgecap-disable|@ts-ignore|@ts-expect-error|eslint-disable/.test(line)) {
      const pos = sf.getLineAndCharacterOfPosition(
        lines.slice(0, i).join("\n").length + (i > 0 ? 1 : 0),
      );
      out.push({
        code: "EC110", severity: "error",
        path: `${file.path}:${pos.line + 1}:1`, file: file.path,
        line: pos.line + 1, column: 1,
        message: "Suppression comment (edgecap-disable/@ts-ignore/@ts-expect-error/eslint-disable) is not honored in safe mode; EC101 is nonsuppressible and other rules must be fixed, not silenced.",
        fix: "Remove the suppression and fix the diagnostic; if the rule is wrong, change the checker with a reviewed fixture.",
      });
    }
  });
}
