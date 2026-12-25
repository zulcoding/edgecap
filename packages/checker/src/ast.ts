/**
 * @edgecap/checker — TypeScript AST/source rules (issue #4):
 * EC101-EC103, EC106, EC109-EC111, EC201-EC204. (EC104/EC105 are the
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
/** Upload cap v1: file schema max must stay <= 512KiB (template images <=256KiB). */
export const MAX_UPLOAD_BYTES = 512 * 1024;
/** Cloudflare Free external subrequests per invocation. */
export const FREE_EXTERNAL_SUBREQUESTS = 50;
/** Cloudflare Free internal (D1/KV/R2) subrequests per invocation. */
export const FREE_INTERNAL_SUBREQUESTS = 1000;

const ALLOWED_PACKAGES = new Set(["hono", "@edgecap/contract", "@edgecap/checker"]);
const DB_METHODS = new Set(["prepare", "exec", "query", "run", "all", "first", "batch"]);
const BODY_METHODS = new Set(["json", "text", "arrayBuffer", "formData", "blob"]);
const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "all"]);

interface RouteCtx {
  method: string | undefined;
  auth: string | undefined; // "public" | "session" | "role" | undefined=unknown
  cacheNone: boolean | undefined;
  budgetExternal: number | undefined;
  handler: ts.Node | undefined;
  node: ts.Node;
  framework: "edgecap" | "hono";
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
  return node && ts.isStringLiteral(node) ? node.text : undefined;
}

function literalNumber(node: ts.Expression | undefined): number | undefined {
  if (!node) return undefined;
  if (ts.isNumericLiteral(node)) return Number(node.text);
  if (ts.isBinaryExpression(node)) {
    const l = literalNumber(node.left);
    const r = literalNumber(node.right);
    if (l === undefined || r === undefined) return undefined;
    if (node.operatorToken.kind === ts.SyntaxKind.AsteriskToken) return l * r;
    if (node.operatorToken.kind === ts.SyntaxKind.PlusToken) return l + r;
  }
  if (ts.isParenthesizedExpression(node)) return literalNumber(node.expression);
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
  return ts.isIdentifier(node.expression) && node.expression.text === "fetch";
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
  const knownPaths = new Set(files.map((f) => normalize(f.path)));

  for (const file of files) {
    const sf = ts.createSourceFile(file.path, file.source, ts.ScriptTarget.Latest, true);
    const routes: RouteCtx[] = [];
    // Local functions whose body performs I/O (2-hop N+1).
    const ioFunctions = new Set<string>();
    collectIoFunctions(sf, ioFunctions);

    const visit = (node: ts.Node, route: RouteCtx | undefined, inLoop: boolean): void => {
      // --- comments: suppressions are EC110 and never honored ---
      // (handled once per file below)

      // --- imports: transitive restriction ---
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
        checkImport(sf, node, node.moduleSpecifier.text, knownPaths, safeMode, diagnostics);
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
        // --- edgecap route({...}) ---
        if (name === "route" && node.arguments[0] && ts.isObjectLiteralExpression(node.arguments[0])) {
          childRoute = checkEdgecapRoute(sf, node, diagnostics, safeMode);
          routes.push(childRoute);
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
          if (name === "get" && !handlerTextHasCache(sf, handler)) {
            diagnostics.push(diag(sf, node, "EC201", "warning",
              "Public Hono GET route declares no cache policy: every hit runs the Worker and burns the 100k/day Free quota.",
              "Add an explicit Cache-Control policy for anonymous GET (browser cache saves quota), or document cache:'none' intent in edgecap route config."));
          }
        }
        // loop callbacks: forEach/map/flatMap with I/O inside = N+1 shape
        if ((name === "forEach" || name === "map" || name === "flatMap") &&
            node.arguments[0] && (ts.isArrowFunction(node.arguments[0]) || ts.isFunctionExpression(node.arguments[0]))) {
          visit(node.expression, route, inLoop);
          visit(node.arguments[0], route, true);
          for (const a of node.arguments.slice(1)) visit(a, route, inLoop);
          return;
        }

        checkCall(sf, node, route, inLoop, ioFunctions, safeMode, diagnostics);
      }

      if (ts.isForStatement(node) || ts.isForOfStatement(node) || ts.isForInStatement(node) ||
          ts.isWhileStatement(node) || ts.isDoStatement(node)) {
        childLoop = true;
      }

      // Raw bypass inside edgecap route handler
      if (route?.framework === "edgecap" && safeMode) {
        if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) &&
            (node.expression.text === "env" || node.expression.text === "caches")) {
          diagnostics.push(diag(sf, node, "EC110", "error",
            `Raw ${node.expression.text}.* access inside an edgecap route handler bypasses contract capabilities (auth/cache/budget proof).`,
            "Use ctx.input/ctx.user and approved capabilities (sql tag, generated client); raw bindings belong in locked template code, not generated routes."));
        }
        if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Response") {
          diagnostics.push(diag(sf, node, "EC110", "error",
            "new Response inside an edgecap route handler bypasses output schema, cache policy, and error envelope.",
            "Return the typed output value or fail(...) and let the compiler emit the Response."));
        }
      }

      ts.forEachChild(node, (child) => visit(child, childRoute, childLoop));
    };
    visit(sf, undefined, false);
    checkSuppressions(sf, file, diagnostics);
    void routes;
  }

  diagnostics.sort((a, b) => a.path.localeCompare(b.path) || a.code.localeCompare(b.code));
  return { ok: diagnostics.every((d) => d.severity !== "error"), diagnostics };
}

function normalize(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\.(ts|tsx|mts|js|mjs)$/, "");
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
  if (spec.startsWith(".")) {
    // Resolve relative to importing file directory, extension-insensitive.
    const dir = normalize(sf.fileName).split("/").slice(0, -1);
    const parts = [...dir];
    for (const seg of spec.split("/")) {
      if (seg === "." || seg === "") continue;
      else if (seg === "..") parts.pop();
      else parts.push(seg);
    }
    const resolved = normalize(parts.join("/"));
    if (!knownPaths.has(resolved) && ![...knownPaths].some((k) => k.endsWith("/" + resolved) || resolved.endsWith("/" + k))) {
      out.push(diag(sf, node, "EC110", "error",
        `Transitive import ${JSON.stringify(spec)} was not supplied to the checker: its code is UNPROVEN (it could read private data or bypass cache/auth).`,
        "Include every transitive local file in checkSourceFiles({ files }) so the whole route graph is checked."));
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

function checkEdgecapRoute(
  sf: ts.SourceFile, node: ts.CallExpression, out: Diagnostic[], safeMode: boolean,
): RouteCtx {
  const props = objectProps(node.arguments[0]);
  const ctx: RouteCtx = {
    method: undefined, auth: undefined, cacheNone: undefined,
    budgetExternal: undefined, handler: undefined, node, framework: "edgecap",
  };
  if (!props) {
    if (safeMode) out.push(diag(sf, node, "EC110", "error",
      "route() config is not a static object literal (spread/computed): auth/cache/budget policy is UNPROVEN.",
      "Write route({ method, path, auth, cache, budget, input, output, handler }) with literal policy fields."));
    return ctx;
  }
  ctx.method = literalString(props.get("method"));
  const authNode = props.get("auth");
  ctx.auth = literalString(authNode) ?? (authNode && ts.isObjectLiteralExpression(authNode) ? "role" : undefined);
  const cacheNode = props.get("cache");
  ctx.cacheNone = literalString(cacheNode) === "none" ? true
    : cacheNode && ts.isObjectLiteralExpression(cacheNode) ? false : undefined;
  ctx.handler = props.get("handler");

  if (safeMode && (ctx.method === undefined || ctx.auth === undefined || ctx.cacheNone === undefined)) {
    out.push(diag(sf, node, "EC110", "error",
      "route() method/auth/cache must be static literals in safe mode; a computed policy cannot be proven (unknown = reject).",
      "Use literal method:\"GET\", auth:\"public\"|\"session\"|{role:\"admin\"}, cache:\"none\"|{browser:60}."));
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
      out.push(diag(sf, budget.get("maxBytes") ?? node, "EC111", "error",
        `budget.maxBytes=${maxBytes} exceeds the ${MAX_JSON_BODY_BYTES}-byte (64KiB) JSON body cap: oversized bodies burn the 10ms CPU/128MB isolate budget on Free.`,
        `Cap JSON bodies at <=${MAX_JSON_BODY_BYTES} bytes with streaming enforcement; uploads go through the bounded file schema (<=${MAX_UPLOAD_BYTES} bytes).`));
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

function collectIoFunctions(sf: ts.SourceFile, out: Set<string>): void {
  const walk = (node: ts.Node): void => {
    let name: string | undefined;
    let body: ts.Node | undefined;
    if (ts.isFunctionDeclaration(node) && node.name) { name = node.name.text; body = node.body; }
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer &&
        (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      name = node.name.text; body = node.initializer.body;
    }
    if (name && body) {
      let hasIo = false;
      const inner = (n: ts.Node): void => {
        if (ts.isCallExpression(n) && isIoCall(sf, n)) hasIo = true;
        ts.forEachChild(n, inner);
      };
      inner(body);
      if (hasIo) out.add(name);
    }
    ts.forEachChild(node, walk);
  };
  walk(sf);
}

function checkCall(
  sf: ts.SourceFile, node: ts.CallExpression, route: RouteCtx | undefined,
  inLoop: boolean, ioFunctions: Set<string>, safeMode: boolean, out: Diagnostic[],
): void {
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

  // EC106 N+1: I/O (or 2-hop I/O helper) inside loop/map/forEach
  if (inLoop && (isIoCall(sf, node) || (name !== undefined && ioFunctions.has(name)))) {
    out.push(diag(sf, node, "EC106", "error",
      `I/O call ${name ?? "fetch"} inside a loop/map (N+1${name && ioFunctions.has(name) ? ", via local helper" : ""}): one subrequest/row-scan per item burns D1 rows-read and subrequest quota on Free.`,
      "Batch it: one query with IN (...) / db.batch([...]), or a JOIN; then map results in memory."));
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
        `s.file max=${max} exceeds the ${MAX_UPLOAD_BYTES}-byte (512KiB) v1 upload cap; large blobs in D1 burn rows/storage and CPU on Free.`,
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
