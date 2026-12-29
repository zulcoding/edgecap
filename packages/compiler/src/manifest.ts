/**
 * Fail-closed manifest extraction (issue #8).
 *
 * Statically extracts the single `defineApp(...)` in the entry module —
 * routes may be inline or imported across files, policy values and
 * schema trees may reference `const` declarations across files — into a
 * deterministic manifest. Nothing is executed: input is an in-memory
 * source map, parsed with the TypeScript Compiler API, and only an
 * explicit static subset is accepted. Anything outside the subset
 * (spread, computed/dynamic values, dynamic registration, forged
 * contract functions, unresolved references) is an EC001-EC009 error
 * diagnostic with file:line, and no manifest is produced.
 *
 * Worker/client emission is issue #9; this module only proves the
 * contract is statically knowable and hashes it canonically.
 */
import { createHash } from "node:crypto";
import ts from "typescript";

export type CompilerDiagnosticCode =
  | "EC001" | "EC002" | "EC003" | "EC004" | "EC005"
  | "EC006" | "EC007" | "EC008" | "EC009";

export interface CompilerDiagnostic {
  code: CompilerDiagnosticCode;
  severity: "error";
  file: string;
  line: number;
  column: number;
  message: string;
  fix: string;
}

export interface CompilerRuleInfo {
  code: CompilerDiagnosticCode;
  title: string;
}

export const COMPILER_RULES: readonly CompilerRuleInfo[] = [
  { code: "EC001", title: "Spread in static contract position" },
  { code: "EC002", title: "Computed or dynamic value in static contract position" },
  { code: "EC003", title: "Dynamic route/app registration (not one static defineApp)" },
  { code: "EC004", title: "Duplicate route (same method + path)" },
  { code: "EC005", title: "Path param conflict or params schema mismatch" },
  { code: "EC006", title: "Regex/wildcard or malformed route path" },
  { code: "EC007", title: "Invalid route config field or policy value" },
  { code: "EC008", title: "Invalid schema tree (s.* bounds/kind/shape)" },
  { code: "EC009", title: "Unresolved, circular, or forged contract reference" },
];

export interface ManifestSchema {
  kind: "str" | "int" | "num" | "bool" | "enum" | "arr" | "obj" | "opt" | "file";
  max?: number;
  min?: number;
  values?: string[];
  item?: ManifestSchema;
  shape?: Record<string, ManifestSchema>;
  inner?: ManifestSchema;
  types?: string[];
}

export type ManifestAuth = "public" | "session" | { role: string };
/** Declared route success status; omitted in the manifest means 200. */
export type ManifestSuccessStatus = 200 | 201 | 202 | 204;
/** Error envelope; omitted means RFC 9457 "problem". */
export type ManifestErrorShape = "problem" | "error";
/** Cookie-mutation CSRF policy; omitted means "strict". */
export type ManifestCsrfPolicy = "strict" | "same-origin-or-absent";
export type ManifestCache =
  | "none"
  | { browser: number; swr?: number; edgeApi?: boolean };

export interface ManifestRoute {
  method: string;
  path: string;
  params: string[];
  auth: ManifestAuth;
  cache: ManifestCache;
  budget: { internal: number; external: number; maxBytes: number };
  /** Present only when non-200, so default manifests stay byte-identical. */
  status?: ManifestSuccessStatus;
  /**
   * Effective error shape when it differs from the app-level shape
   * (or from "problem" when the app declares none). Omitted = inherit.
   */
  errorShape?: ManifestErrorShape;
  /**
   * Effective CSRF policy when relaxed, or explicit "strict" when the
   * app default is relaxed and this route overrides back. Omitted =
   * strict.
   */
  csrf?: ManifestCsrfPolicy;
  input: { params?: ManifestSchema; query?: ManifestSchema; body?: ManifestSchema };
  output: ManifestSchema;
  handler: { file: string; name: string | null };
}

export interface Manifest {
  version: 1;
  routes: ManifestRoute[];
  /**
   * App-level error shape, present only when `defineApp` declared
   * `errorShape: "error"`. Governs dispatch-level errors with no
   * matched route (404/405/invalid path) and is the route default.
   * Omitted = "problem" everywhere unless a route overrides.
   */
  errorShape?: ManifestErrorShape;
}

export interface ExtractInput {
  /** Entry module key inside `files`, e.g. "src/app.ts". */
  entry: string;
  /** In-memory sources keyed by posix relative path. Never executed. */
  files: Readonly<Record<string, string>>;
}

export interface ExtractResult {
  ok: boolean;
  diagnostics: CompilerDiagnostic[];
  manifest?: Manifest;
  /** Canonical JSON (sorted keys, routes sorted) + trailing newline. */
  manifestJson?: string;
  sha256?: string;
}

const CONTRACT_PACKAGE = "@edgecap/contract";
const CONTRACT_EXPORTS = new Set(["defineApp", "route", "s", "fail", "sql"]);
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]);
const SCHEMA_KINDS = new Set(["str", "int", "num", "bool", "enum", "arr", "obj", "opt", "file"]);
const IMAGE_MIME_TYPES = new Set([
  "image/avif", "image/gif", "image/jpeg", "image/png", "image/webp",
]);
const MAX_FILE_BYTES = 256 * 1024;
const MAX_SCHEMA_DEPTH = 32;
const FAIL: unique symbol = Symbol("edgecap.extract.fail");
type Fail = typeof FAIL;

function normalizePath(path: string): string {
  const out: string[] = [];
  for (const part of path.replace(/\\/g, "/").split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

function dirname(path: string): string {
  const idx = path.lastIndexOf("/");
  return idx === -1 ? "" : path.slice(0, idx);
}

/** Resolve a relative import specifier against the in-memory file map. */
function resolveRelative(fromFile: string, specifier: string, files: ReadonlyMap<string, string>): string | null {
  if (specifier.startsWith("/") || specifier.includes("\\")) return null;
  const segments = dirname(fromFile) === "" ? [] : dirname(fromFile).split("/");
  for (const part of specifier.split("/")) {
    if (part === "" || part === ".") {
      if (part === "") return null;
      continue;
    }
    if (part === "..") {
      if (segments.length === 0) return null; // escaping the app root never clamps
      segments.pop();
    } else {
      segments.push(part);
    }
  }
  const base = segments.join("/");
  const candidates = [
    base,
    base.replace(/\.js$/, ".ts"),
    base.replace(/\.mjs$/, ".mts"),
    `${base}.ts`,
    `${base}/index.ts`,
  ];
  for (const candidate of candidates) {
    if (files.has(candidate)) return candidate;
  }
  return null;
}

type ImportBinding =
  | { kind: "contract"; name: string }
  | { kind: "contract-namespace" }
  | { kind: "local"; file: string; exportName: string }
  | { kind: "local-namespace"; file: string }
  | { kind: "external"; specifier: string; exportName: string }
  | { kind: "unresolved"; specifier: string };

interface LocalDecl {
  initializer: ts.Expression | undefined;
  isConst: boolean;
  node: ts.Node;
}

type ExportEntry =
  | { kind: "local"; localName: string }
  | { kind: "reexport"; file: string; exportName: string }
  | { kind: "expr"; expr: ts.Expression }
  | { kind: "opaque" };

// Resolve ESM binding identity before asking whether the value is static.
// null = unproven; undefined = absent (including a cyclic star path).
const AMBIGUOUS_EXPORT = Symbol("edgecap.ambiguousExport");
type ExportBinding = { file: string; entry: Exclude<ExportEntry, { kind: "reexport" }> }
  | typeof AMBIGUOUS_EXPORT | null | undefined;

function unwrapExpression(node: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
      ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node) ||
      ts.isNonNullExpression(node)) node = node.expression;
  return node;
}

function staticMember(node: ts.Expression): { receiver: ts.Expression; name: string } | undefined {
  const expr = unwrapExpression(node);
  if (ts.isPropertyAccessExpression(expr)) {
    return { receiver: unwrapExpression(expr.expression), name: expr.name.text };
  }
  if (ts.isElementAccessExpression(expr)) {
    const name = unwrapExpression(expr.argumentExpression);
    if (ts.isStringLiteral(name) || ts.isNoSubstitutionTemplateLiteral(name)) {
      return { receiver: unwrapExpression(expr.expression), name: name.text };
    }
  }
  return undefined;
}

/** Names bound by a binding element/pattern (params, declarations). */
function bindingNames(name: ts.BindingName, out: Set<string> = new Set()): Set<string> {
  if (ts.isIdentifier(name)) out.add(name.text);
  else for (const el of name.elements)
    if (ts.isBindingElement(el)) bindingNames(el.name, out);
  return out;
}

function isFunctionLike(node: ts.Node): node is ts.FunctionLikeDeclaration {
  return ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) || ts.isMethodDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) || ts.isSetAccessorDeclaration(node) ||
    ts.isConstructorDeclaration(node);
}

/** `var` names hoisted to the enclosing function (not nested functions). */
function hoistedVarNames(node: ts.Node, out: Set<string> = new Set()): Set<string> {
  const walk = (current: ts.Node): void => {
    if (current !== node && (isFunctionLike(current) || ts.isClassDeclaration(current) ||
        ts.isClassExpression(current))) return;
    if (ts.isVariableDeclarationList(current) &&
        (current.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) === 0) {
      for (const decl of current.declarations) bindingNames(decl.name, out);
    }
    current.forEachChild(walk);
  };
  walk(node);
  return out;
}

interface ModuleInfo {
  file: string;
  source: ts.SourceFile;
  imports: Map<string, ImportBinding>;
  locals: Map<string, LocalDecl>;
  functions: Map<string, ts.FunctionDeclaration>;
  exports: Map<string, ExportEntry>;
  ambiguousExports: Set<string>;
  starExports: (string | null)[];
}

class Extractor {
  readonly diagnostics: CompilerDiagnostic[] = [];
  private readonly files: ReadonlyMap<string, string>;
  private readonly modules = new Map<string, ModuleInfo>();

  constructor(files: ReadonlyMap<string, string>) {
    this.files = files;
  }

  private diag(
    code: CompilerDiagnosticCode,
    file: string,
    node: ts.Node | undefined,
    message: string,
    fix: string,
  ): Fail {
    let line = 1;
    let column = 1;
    const mod = this.modules.get(file);
    if (node && mod) {
      const pos = mod.source.getLineAndCharacterOfPosition(node.getStart(mod.source));
      line = pos.line + 1;
      column = pos.character + 1;
    }
    this.diagnostics.push({ code, severity: "error", file, line, column, message, fix });
    return FAIL;
  }

  /**
   * Parse the entry module; imported local modules parse lazily on
   * first reference (see module()). createSourceFile per file keeps
   * extraction fast enough for the dev-loop reload budget — a full
   * ts.Program with checker/lib loading is not needed because only
   * the static AST subset is read, never types.
   */
  load(entry: string): ModuleInfo | null {
    if (!this.files.has(entry)) {
      this.diag("EC009", entry, undefined,
        `entry module "${entry}" is not in the provided sources`,
        "pass the app entry file (the module exporting defineApp) in files");
      return null;
    }
    return this.module(entry);
  }

  private buildModule(file: string, source: ts.SourceFile): ModuleInfo {
    const mod: ModuleInfo = {
      file, source,
      imports: new Map(), locals: new Map(), functions: new Map(), exports: new Map(),
      ambiguousExports: new Set(), starExports: [],
    };
    const addExport = (name: string, entry: ExportEntry): void => {
      if (mod.exports.has(name)) mod.ambiguousExports.add(name);
      else mod.exports.set(name, entry);
    };
    const hasExport = (node: ts.Node): boolean =>
      ts.canHaveModifiers(node) &&
      (ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false);
    const isDefault = (node: ts.Node): boolean =>
      ts.canHaveModifiers(node) &&
      (ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword) ?? false);

    for (const stmt of source.statements) {
      if (ts.isImportDeclaration(stmt)) {
        const specifier = ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : "";
        const clause = stmt.importClause;
        if (!clause || clause.isTypeOnly) continue;
        const bind = (local: string, binding: ImportBinding): void => {
          mod.imports.set(local, binding);
        };
        const bindingFor = (exportName: string): ImportBinding => {
          if (specifier === CONTRACT_PACKAGE) {
            return CONTRACT_EXPORTS.has(exportName)
              ? { kind: "contract", name: exportName }
              : { kind: "unresolved", specifier };
          }
          if (specifier.startsWith(".")) {
            const target = resolveRelative(file, specifier, this.files);
            return target === null
              ? { kind: "unresolved", specifier }
              : { kind: "local", file: target, exportName };
          }
          return { kind: "external", specifier, exportName };
        };
        if (clause.name) bind(clause.name.text, bindingFor("default"));
        const named = clause.namedBindings;
        if (named && ts.isNamespaceImport(named)) {
          if (specifier === CONTRACT_PACKAGE) {
            bind(named.name.text, { kind: "contract-namespace" });
          } else if (specifier.startsWith(".")) {
            const target = resolveRelative(file, specifier, this.files);
            bind(named.name.text, target === null
              ? { kind: "unresolved", specifier }
              : { kind: "local-namespace", file: target });
          } else {
            bind(named.name.text, { kind: "external", specifier, exportName: "*" });
          }
        } else if (named && ts.isNamedImports(named)) {
          for (const element of named.elements) {
            if (!element.isTypeOnly) bind(element.name.text, bindingFor((element.propertyName ?? element.name).text));
          }
        }
      } else if (ts.isVariableStatement(stmt)) {
        const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0;
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name)) {
            mod.locals.set(decl.name.text, { initializer: decl.initializer, isConst, node: decl });
            if (hasExport(stmt)) {
              addExport(decl.name.text, { kind: "local", localName: decl.name.text });
            }
          } else if (hasExport(stmt)) {
            const addNames = (name: ts.BindingName): void => {
              if (ts.isIdentifier(name)) addExport(name.text, { kind: "opaque" });
              else for (const el of name.elements) if (ts.isBindingElement(el)) addNames(el.name);
            };
            addNames(decl.name);
          }
        }
      } else if (ts.isFunctionDeclaration(stmt) && stmt.body) {
        if (stmt.name) mod.functions.set(stmt.name.text, stmt);
        if (hasExport(stmt)) {
          if (stmt.name) addExport(isDefault(stmt) ? "default" : stmt.name.text,
            { kind: "local", localName: stmt.name.text });
          else if (isDefault(stmt)) addExport("default", { kind: "opaque" });
        }
      } else if ((ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt) ||
                  ts.isModuleDeclaration(stmt)) && hasExport(stmt)) {
        if (isDefault(stmt)) addExport("default", { kind: "opaque" });
        else if (stmt.name) addExport(stmt.name.text, { kind: "opaque" });
      } else if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly) {
        const specifier = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
          ? stmt.moduleSpecifier.text
          : undefined;
        const target = specifier?.startsWith(".")
          ? resolveRelative(file, specifier, this.files)
          : null;
        if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
          for (const element of stmt.exportClause.elements) {
            if (element.isTypeOnly) continue;
            const exported = element.name.text;
            const original = (element.propertyName ?? element.name).text;
            addExport(exported, specifier === undefined ? { kind: "local", localName: original }
              : target === null ? { kind: "opaque" }
              : { kind: "reexport", file: target, exportName: original });
          }
        } else if (stmt.exportClause && ts.isNamespaceExport(stmt.exportClause)) {
          addExport(stmt.exportClause.name.text, { kind: "opaque" });
        } else if (!stmt.exportClause && specifier !== undefined) {
          // Contract star keeps its sentinel: CONTRACT_EXPORTS names
          // participate in star ambiguity (findExport), disjoint
          // relative-star bindings stay provable, collisions agree
          // with checker/bundler instead of being ignored wholesale.
          mod.starExports.push(specifier === CONTRACT_PACKAGE ? CONTRACT_PACKAGE : target);
        }
      } else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
        addExport("default", { kind: "expr", expr: stmt.expression });
      }
    }
    return mod;
  }

  private module(file: string): ModuleInfo | null {
    const existing = this.modules.get(file);
    if (existing) return existing;
    const text = this.files.get(file);
    if (text === undefined) return null;
    const source = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
    const parseDiagnostics =
      (source as ts.SourceFile & { parseDiagnostics?: readonly ts.DiagnosticWithLocation[] })
        .parseDiagnostics ?? [];
    for (const diagnostic of parseDiagnostics) {
      const pos = source.getLineAndCharacterOfPosition(diagnostic.start);
      this.diagnostics.push({
        code: "EC002", severity: "error", file,
        line: pos.line + 1, column: pos.character + 1,
        message: `syntax error, not in the static subset: ${ts.flattenDiagnosticMessageText(diagnostic.messageText, " ")}`,
        fix: "fix the syntax error; the compiler only extracts statically parseable contract code",
      });
    }
    const mod = this.buildModule(file, source);
    this.modules.set(file, mod);
    return mod;
  }

  private findExport(file: string, name: string, seen = new Set<string>()): ExportBinding {
    const key = `${file}#${name}`;
    if (seen.has(key)) return undefined;
    const mod = this.module(file);
    if (!mod) return null;
    if (mod.ambiguousExports.has(name)) return AMBIGUOUS_EXPORT;
    seen.add(key);
    try {
      const entry = mod.exports.get(name);
      if (entry?.kind === "reexport") {
        return this.findExport(entry.file, entry.exportName, seen) ?? null;
      }
      if (entry) {
        const imported = entry.kind === "local" ? mod.imports.get(entry.localName) : undefined;
        if (imported?.kind === "local") {
          return this.findExport(imported.file, imported.exportName, seen) ?? null;
        }
        return { file, entry };
      }
      if (name === "default") return undefined;
      let found: Extract<ExportBinding, object> | undefined;
      let unproven = false;
      for (const target of mod.starExports) {
        const candidate = target === CONTRACT_PACKAGE
          ? (CONTRACT_EXPORTS.has(name)
            ? { file: CONTRACT_PACKAGE, entry: { kind: "opaque" as const } }
            : undefined)
          : target === null ? null : this.findExport(target, name, seen);
        if (candidate === undefined) continue;
        if (candidate === AMBIGUOUS_EXPORT) return AMBIGUOUS_EXPORT;
        if (candidate === null) {
          unproven = true;
          continue;
        }
        const sameContract = found?.file === CONTRACT_PACKAGE &&
          candidate.file === CONTRACT_PACKAGE;
        if (found && !sameContract && (found.file !== candidate.file ||
            (found.entry !== candidate.entry &&
             !(found.entry.kind === "local" && candidate.entry.kind === "local" &&
               found.entry.localName === candidate.entry.localName)))) return AMBIGUOUS_EXPORT;
        found = candidate;
      }
      return unproven ? null : found;
    } finally {
      seen.delete(key);
    }
  }

  /** Resolve a unique ESM export to a static initializer or function marker. */
  private resolveExport(
    file: string,
    exportName: string,
    stack: Set<string>,
    at: { file: string; node: ts.Node },
  ): { file: string; expr: ts.Expression } | { file: string; fn: string } | Fail {
    const found = this.findExport(file, exportName);
    if (!found || found === AMBIGUOUS_EXPORT || found.entry.kind === "opaque") {
      return this.diag("EC009", at.file, at.node,
        found === undefined ? `"${exportName}" is not exported by ${file}`
          : found === AMBIGUOUS_EXPORT ? `export "${exportName}" in ${file} is ambiguous`
          : `export "${exportName}" in ${file} cannot be resolved to a static binding`,
        "export one static binding explicitly (export const … or export { … } from a provided module)");
    }
    const { entry } = found;
    if (entry.kind === "expr") return { file: found.file, expr: entry.expr };
    return this.resolveLocal(found.file, entry.localName, stack, at);
  }

  private resolveLocal(
    file: string,
    localName: string,
    stack: Set<string>,
    at: { file: string; node: ts.Node },
  ): { file: string; expr: ts.Expression } | { file: string; fn: string } | Fail {
    const key = `${file}@${localName}`;
    if (stack.has(key)) {
      return this.diag("EC009", at.file, at.node,
        `circular reference through "${localName}" in ${file}`,
        "break the cycle; contract values must resolve to a static literal tree");
    }
    const mod = this.module(file);
    if (!mod) {
      return this.diag("EC009", at.file, at.node,
        `module "${file}" is not in the provided sources`,
        "include every local module the contract imports in files");
    }
    stack.add(key);
    try {
      const binding = mod.imports.get(localName);
      if (binding) {
        if (binding.kind === "local") {
          return this.resolveExport(binding.file, binding.exportName, stack, at);
        }
        return this.diag("EC009", at.file, at.node,
          `"${localName}" in ${file} is not a local static declaration`,
          "contract values must be literals or const declarations in provided sources");
      }
      if (mod.functions.has(localName)) return { file, fn: localName };
      const decl = mod.locals.get(localName);
      if (!decl) {
        return this.diag("EC009", at.file, at.node,
          `"${localName}" is not declared in ${file}`,
          "declare it as a const in a provided source file");
      }
      if (!decl.isConst) {
        return this.diag("EC002", file, decl.node,
          `"${localName}" is not const; mutable values cannot be extracted statically`,
          "change it to const with a static literal initializer");
      }
      if (!decl.initializer) {
        return this.diag("EC002", file, decl.node,
          `"${localName}" has no static initializer`,
          "initialize it inline with a static literal value");
      }
      return { file, expr: decl.initializer };
    } finally {
      stack.delete(key);
    }
  }

  /** Follow an identifier to its declaration expression (const chains). */
  private deref(
    node: ts.Expression,
    file: string,
    stack: Set<string>,
  ): { file: string; expr: ts.Expression } | Fail {
    let current = node;
    let currentFile = file;
    const visited = new Set<string>();
    for (;;) {
      current = unwrapExpression(current);
      const member = staticMember(current);
      const binding = member && ts.isIdentifier(member.receiver)
        ? this.modules.get(currentFile)?.imports.get(member.receiver.text) : undefined;
      const fromNamespace = member !== undefined && binding?.kind === "local-namespace";
      const name = ts.isIdentifier(current) ? current.text : fromNamespace ? member.name : undefined;
      if (name === undefined) return { file: currentFile, expr: current };
      const visitKey = fromNamespace ? `${binding.file}#${name}` : `${currentFile}@${name}`;
      if (visited.has(visitKey)) {
        return this.diag("EC009", currentFile, current,
          `circular reference through "${name}" in ${currentFile}`,
          "break the cycle; contract values must resolve to a static literal tree");
      }
      visited.add(visitKey);
      const at = { file: currentFile, node: current };
      const resolved = fromNamespace ? this.resolveExport(binding.file, name, stack, at)
        : this.resolveLocal(currentFile, name, stack, at);
      if (resolved === FAIL) return FAIL;
      if ("fn" in resolved) {
        return this.diag("EC002", currentFile, current,
          `"${name}" is a function, not a static contract value`,
          "use a static literal, const object/array, or s.* schema here");
      }
      current = resolved.expr;
      currentFile = resolved.file;
    }
  }

  /** Evaluate the static literal subset; anything else is EC001/EC002. */
  private evalStatic(node: ts.Expression, file: string, stack: Set<string>, depth = 0): unknown {
    if (depth > 64) {
      return this.diag("EC002", file, node, "static value nesting/cycle exceeds 64 levels",
        "flatten the value; cyclic const objects cannot be extracted");
    }
    const derefed = this.deref(node, file, stack);
    if (derefed === FAIL) return FAIL;
    const expr = derefed.expr;
    const at = derefed.file;
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return expr.text;
    if (ts.isNumericLiteral(expr)) return Number(expr.text);
    if (expr.kind === ts.SyntaxKind.TrueKeyword) return true;
    if (expr.kind === ts.SyntaxKind.FalseKeyword) return false;
    if (expr.kind === ts.SyntaxKind.NullKeyword) return null;
    if (ts.isPrefixUnaryExpression(expr) &&
        (expr.operator === ts.SyntaxKind.MinusToken || expr.operator === ts.SyntaxKind.PlusToken)) {
      const operand = this.evalStatic(expr.operand, at, stack, depth + 1);
      if (typeof operand === "number") {
        return expr.operator === ts.SyntaxKind.MinusToken ? -operand : operand;
      }
      return this.diag("EC002", at, expr, "unary +/- is only static on number literals",
        "inline a numeric literal");
    }
    if (ts.isArrayLiteralExpression(expr)) {
      const out: unknown[] = [];
      for (const element of expr.elements) {
        if (ts.isSpreadElement(element)) {
          return this.diag("EC001", at, element,
            "spread element in a static contract array",
            "list every element explicitly; spread hides values from the compiler");
        }
        const value = this.evalStatic(element, at, stack, depth + 1);
        if (value === FAIL) return FAIL;
        out.push(value);
      }
      return out;
    }
    if (ts.isObjectLiteralExpression(expr)) {
      const props = this.objectProps(expr, at);
      if (props === FAIL) return FAIL;
      const out: Record<string, unknown> = {};
      for (const [key, valueNode] of props) {
        const value = this.evalStatic(valueNode, at, stack, depth + 1);
        if (value === FAIL) return FAIL;
        // defineProperty so "__proto__" is an own key, not a prototype set.
        Object.defineProperty(out, key, { value, enumerable: true, writable: true, configurable: true });
      }
      return out;
    }
    if (ts.isPropertyAccessExpression(expr)) {
      const base = this.evalStatic(expr.expression, at, stack, depth + 1);
      if (base === FAIL) return FAIL;
      if (typeof base === "object" && base !== null && !Array.isArray(base) &&
          Object.prototype.hasOwnProperty.call(base, expr.name.text)) {
        return (base as Record<string, unknown>)[expr.name.text];
      }
      return this.diag("EC002", at, expr,
        `property access ".${expr.name.text}" is not statically resolvable`,
        "reference a const object property or inline the literal");
    }
    if (ts.isTemplateExpression(expr)) {
      return this.diag("EC002", at, expr,
        "template literal with substitutions in a static contract position",
        "inline a plain string literal");
    }
    if (ts.isCallExpression(expr)) {
      return this.diag("EC002", at, expr,
        "function call in a static contract position (only s.* schemas are static calls)",
        "inline the literal value or a const declaration");
    }
    return this.diag("EC002", at, expr,
      `dynamic expression (${ts.SyntaxKind[expr.kind]}) in a static contract position`,
      "use literals, const references, plain objects/arrays, or s.* schemas only");
  }

  /** Object literal properties with EC001/EC002 on spread/computed/methods. */
  private objectProps(
    expr: ts.ObjectLiteralExpression,
    file: string,
  ): Map<string, ts.Expression> | Fail {
    const props = new Map<string, ts.Expression>();
    for (const prop of expr.properties) {
      if (ts.isSpreadAssignment(prop)) {
        return this.diag("EC001", file, prop,
          "spread assignment in a static contract object",
          "list every field explicitly; spread hides policy from the compiler");
      }
      if (ts.isShorthandPropertyAssignment(prop)) {
        if (prop.objectAssignmentInitializer) {
          return this.diag("EC002", file, prop,
            "shorthand default value in a static contract object",
            "assign the static value explicitly");
        }
        if (prop.name.text === "__proto__") {
          return this.diag("EC002", file, prop,
            "\"__proto__\" literal key has prototype-setting JS semantics, not an own field",
            "rename the field; __proto__ cannot round-trip through the contract");
        }
        if (props.has(prop.name.text)) {
          return this.diag("EC002", file, prop, `duplicate key "${prop.name.text}"`,
            "keep exactly one value per key");
        }
        props.set(prop.name.text, prop.name);
        continue;
      }
      if (!ts.isPropertyAssignment(prop)) {
        return this.diag("EC002", file, prop,
          "method/getter/setter in a static contract object",
          "use plain field: value assignments only");
      }
      if (ts.isComputedPropertyName(prop.name)) {
        return this.diag("EC002", file, prop,
          "computed property name in a static contract object",
          "use a literal field name");
      }
      const key = prop.name.text;
      if (key === "__proto__") {
        return this.diag("EC002", file, prop,
          "\"__proto__\" literal key has prototype-setting JS semantics, not an own field",
          "rename the field; __proto__ cannot round-trip through the contract");
      }
      if (props.has(key)) {
        return this.diag("EC002", file, prop, `duplicate key "${key}"`,
          "keep exactly one value per key");
      }
      props.set(key, prop.initializer);
    }
    return props;
  }

  /** Is this callee the contract `s` builder (direct, alias, or namespace)? */
  private schemaKindOf(call: ts.CallExpression, file: string): string | null {
    const member = staticMember(call.expression);
    return member && this.contractExport(member.receiver, file) === "s" ? member.name : null;
  }

  private evalSchema(
    node: ts.Expression,
    file: string,
    stack: Set<string>,
    depth: number,
    label: string,
  ): ManifestSchema | Fail {
    if (depth > MAX_SCHEMA_DEPTH) {
      return this.diag("EC008", file, node, `${label}: schema nesting exceeds ${MAX_SCHEMA_DEPTH}`,
        "flatten the schema tree");
    }
    const derefed = this.deref(node, file, stack);
    if (derefed === FAIL) return FAIL;
    const expr = derefed.expr;
    const at = derefed.file;
    if (!ts.isCallExpression(expr)) {
      return this.diag("EC008", at, expr,
        `${label}: schema must be built with s.* from ${CONTRACT_PACKAGE}`,
        "use s.str/s.int/s.obj/… or a const referencing one; forged descriptors are rejected");
    }
    const kind = this.schemaKindOf(expr, at);
    if (kind === null) {
      return this.diag("EC002", at, expr,
        `${label}: only s.* schema calls are static; helper calls cannot be extracted`,
        "inline the s.* schema or reference a const schema declaration");
    }
    if (!SCHEMA_KINDS.has(kind)) {
      return this.diag("EC008", at, expr, `${label}: unknown schema builder s.${kind}`,
        `use one of ${[...SCHEMA_KINDS].map((k) => `s.${k}`).join(", ")}`);
    }
    const args = expr.arguments;
    const badArgs = (want: string): Fail =>
      this.diag("EC008", at, expr, `${label}: s.${kind} expects ${want}, got ${args.length} argument(s)`,
        `call s.${kind}(${want})`);
    const options = (index: number): Record<string, unknown> | Fail => {
      const arg = args[index];
      if (!arg) return badArgs("an options object");
      const value = this.evalStatic(arg, at, stack);
      if (value === FAIL) return FAIL;
      if (typeof value !== "object" || value === null || Array.isArray(value)) {
        return this.diag("EC008", at, arg, `${label}: s.${kind} options must be a static object`,
          "pass a literal options object, e.g. { max: 64 }");
      }
      return value as Record<string, unknown>;
    };
    const checkKeys = (opts: Record<string, unknown>, allowed: string[]): boolean => {
      for (const key of Object.keys(opts)) {
        if (!allowed.includes(key)) {
          this.diag("EC008", at, expr, `${label}: s.${kind} has unknown option "${key}"`,
            `allowed options: ${allowed.join(", ")}`);
          return false;
        }
      }
      return true;
    };
    const bound = (
      opts: Record<string, unknown>, key: "min" | "max",
      integer: boolean, nonNegative: boolean, required: boolean,
    ): number | undefined | Fail => {
      const value = opts[key];
      if (value === undefined) {
        if (required) {
          return this.diag("EC008", at, expr,
            `${label}: s.${kind} requires an explicit ${key} (unbounded is inexpressible)`,
            `add ${key}: <number> to the s.${kind} options`);
        }
        return undefined;
      }
      if (typeof value !== "number" || !Number.isFinite(value) ||
          (integer && !Number.isInteger(value)) || (nonNegative && value < 0)) {
        return this.diag("EC008", at, expr,
          `${label}: s.${kind} ${key} must be a ${nonNegative ? "non-negative " : ""}${integer ? "integer" : "finite number"}`,
          `set ${key} to a static ${integer ? "integer" : "number"} literal`);
      }
      return value;
    };
    const minMax = (
      opts: Record<string, unknown>, integer: boolean, nonNegative: boolean, maxRequired: boolean,
    ): { min?: number; max?: number } | Fail => {
      const min = bound(opts, "min", integer, nonNegative, false);
      if (min === FAIL) return FAIL;
      const max = bound(opts, "max", integer, nonNegative, maxRequired);
      if (max === FAIL) return FAIL;
      if (min !== undefined && max !== undefined && min > max) {
        return this.diag("EC008", at, expr, `${label}: s.${kind} min (${min}) exceeds max (${max})`,
          "make min <= max");
      }
      return { ...(min === undefined ? {} : { min }), ...(max === undefined ? {} : { max }) };
    };

    switch (kind) {
      case "str": {
        if (args.length !== 1) return badArgs("{ max }");
        const opts = options(0);
        if (opts === FAIL || !checkKeys(opts, ["min", "max"])) return FAIL;
        const bounds = minMax(opts, true, true, true);
        return bounds === FAIL ? FAIL : { kind: "str", ...bounds };
      }
      case "int":
      case "num": {
        if (args.length > 1) return badArgs("{ min?, max? }?");
        const opts = args.length === 0 ? {} : options(0);
        if (opts === FAIL || !checkKeys(opts, ["min", "max"])) return FAIL;
        const bounds = minMax(opts, kind === "int", false, false);
        return bounds === FAIL ? FAIL : { kind, ...bounds };
      }
      case "bool": {
        if (args.length !== 0) return badArgs("no arguments");
        return { kind: "bool" };
      }
      case "enum": {
        if (args.length !== 1) return badArgs("a values array");
        const value = this.evalStatic(args[0]!, at, stack);
        if (value === FAIL) return FAIL;
        if (!Array.isArray(value) || value.length === 0 ||
            value.some((v) => typeof v !== "string" || v.length === 0) ||
            new Set(value).size !== value.length) {
          return this.diag("EC008", at, expr,
            `${label}: s.enum requires unique non-empty string values`,
            "pass a literal array like s.enum([\"a\", \"b\"])");
        }
        return { kind: "enum", values: [...(value as string[])].sort() };
      }
      case "arr": {
        if (args.length !== 2) return badArgs("item schema, { max }");
        const item = this.evalSchema(args[0]!, at, stack, depth + 1, `${label}.item`);
        if (item === FAIL) return FAIL;
        const opts = options(1);
        if (opts === FAIL || !checkKeys(opts, ["min", "max"])) return FAIL;
        const bounds = minMax(opts, true, true, true);
        return bounds === FAIL ? FAIL : { kind: "arr", item, ...bounds };
      }
      case "obj": {
        if (args.length !== 1) return badArgs("a shape object");
        const shapeDeref = this.deref(args[0]!, at, stack);
        if (shapeDeref === FAIL) return FAIL;
        if (!ts.isObjectLiteralExpression(shapeDeref.expr)) {
          return this.diag("EC008", shapeDeref.file, shapeDeref.expr,
            `${label}: s.obj shape must be a static object literal`,
            "pass { field: s.… } inline or via a const object literal");
        }
        const props = this.objectProps(shapeDeref.expr, shapeDeref.file);
        if (props === FAIL) return FAIL;
        const shape: Record<string, ManifestSchema> = {};
        for (const key of [...props.keys()].sort()) {
          const field = this.evalSchema(props.get(key)!, shapeDeref.file, stack,
            depth + 1, `${label}.${key}`);
          if (field === FAIL) return FAIL;
          Object.defineProperty(shape, key,
            { value: field, enumerable: true, writable: true, configurable: true });
        }
        return { kind: "obj", shape };
      }
      case "opt": {
        if (args.length !== 1) return badArgs("an inner schema");
        const inner = this.evalSchema(args[0]!, at, stack, depth + 1, `${label}.inner`);
        if (inner === FAIL) return FAIL;
        if (inner.kind === "opt") {
          return this.diag("EC008", at, expr, `${label}: s.opt cannot wrap s.opt`,
            "keep a single s.opt layer");
        }
        return { kind: "opt", inner };
      }
      case "file": {
        if (args.length !== 1) return badArgs("{ max, types? }");
        const opts = options(0);
        if (opts === FAIL || !checkKeys(opts, ["max", "types"])) return FAIL;
        const max = bound(opts, "max", true, true, true);
        if (max === FAIL || max === undefined) return FAIL;
        if (max === 0 || max > MAX_FILE_BYTES) {
          return this.diag("EC008", at, expr,
            `${label}: s.file max must be 1..${MAX_FILE_BYTES} bytes (256 KiB v1 media cap), got ${max}`,
            "cap uploads at 256 KiB; larger media belongs on the Hostinger stack");
        }
        let types = [...IMAGE_MIME_TYPES];
        if (opts["types"] !== undefined) {
          const raw = opts["types"];
          if (!Array.isArray(raw) || raw.length === 0 ||
              raw.some((t) => typeof t !== "string" || !IMAGE_MIME_TYPES.has(t)) ||
              new Set(raw).size !== raw.length) {
            return this.diag("EC008", at, expr,
              `${label}: s.file types must be unique image MIME types (no PDF/SVG in v1)`,
              "use image/jpeg, image/png, image/webp, image/gif, or image/avif");
          }
          types = raw as string[];
        }
        return { kind: "file", max, types: [...types].sort() };
      }
      default:
        return this.diag("EC008", at, expr, `${label}: unknown schema builder s.${kind}`,
          "use a documented s.* builder");
    }
  }

  /** Imported contract export name, or null if not from the contract. */
  private contractExport(node: ts.Expression, file: string): string | null {
    const expr = unwrapExpression(node);
    if (ts.isIdentifier(expr)) {
      const binding = this.modules.get(file)?.imports.get(expr.text);
      return binding?.kind === "contract" ? binding.name : null;
    }
    const member = staticMember(expr);
    if (member && ts.isIdentifier(member.receiver)) {
      const binding = this.modules.get(file)?.imports.get(member.receiver.text);
      if (binding?.kind === "contract-namespace" && CONTRACT_EXPORTS.has(member.name)) return member.name;
    }
    return null;
  }

  private contractCallee(call: ts.CallExpression, file: string): string | null {
    return this.contractExport(call.expression, file);
  }

  private resolveHandler(
    node: ts.Expression,
    file: string,
    stack: Set<string>,
    seen: Set<string> = new Set(),
  ): { file: string; name: string | null } | Fail {
    node = unwrapExpression(node);
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
      return { file, name: null };
    }
    if (ts.isIdentifier(node)) {
      const seenKey = `${file}@${node.text}`;
      if (seen.has(seenKey)) {
        return this.diag("EC009", file, node,
          `circular handler reference through "${node.text}"`,
          "point the handler at a real function declaration");
      }
      seen.add(seenKey);
      const binding = this.modules.get(file)?.imports.get(node.text);
      const resolved = this.resolveLocal(file, node.text, stack, { file, node });
      if (resolved === FAIL) return FAIL;
      if ("fn" in resolved) {
        return binding?.kind === "local"
          ? { file: binding.file, name: binding.exportName }
          : { file: resolved.file, name: resolved.fn };
      }
      const initializer = unwrapExpression(resolved.expr);
      if (ts.isArrowFunction(initializer) || ts.isFunctionExpression(initializer)) {
        return binding?.kind === "local"
          ? { file: binding.file, name: binding.exportName }
          : { file: resolved.file, name: node.text };
      }
      if (ts.isIdentifier(initializer)) {
        const inner = this.resolveHandler(initializer, resolved.file, stack, seen);
        return inner !== FAIL && binding?.kind === "local"
          ? { file: binding.file, name: binding.exportName } : inner;
      }
    }
    const member = staticMember(node);
    if (member && ts.isIdentifier(member.receiver)) {
      const binding = this.modules.get(file)?.imports.get(member.receiver.text);
      if (binding?.kind === "local-namespace") {
        const resolved = this.resolveExport(binding.file, member.name, stack, { file, node });
        if (resolved === FAIL) return FAIL;
        if (!("fn" in resolved)) {
          const initializer = unwrapExpression(resolved.expr);
          if (ts.isIdentifier(initializer)) {
            const inner = this.resolveHandler(initializer, resolved.file, stack, seen);
            if (inner === FAIL) return FAIL;
          } else if (!ts.isArrowFunction(initializer) && !ts.isFunctionExpression(initializer)) {
            return this.diag("EC009", file, node,
              `handler "${member.name}" exported by ${binding.file} is not a function`,
              "point the handler at a function declaration or const arrow export");
          }
        }
        return { file: binding.file, name: member.name };
      }
    }
    const derefed = this.deref(node, file, stack);
    if (derefed !== FAIL &&
        (ts.isArrowFunction(derefed.expr) || ts.isFunctionExpression(derefed.expr))) {
      return { file: derefed.file, name: null };
    }
    return this.diag("EC009", file, node,
      "handler must be a statically resolvable function (inline, local, or imported declaration)",
      "define the handler as a function declaration or const arrow in a provided source");
  }

  private parseRoute(
    call: ts.CallExpression,
    file: string,
    stack: Set<string>,
  ): { route: ManifestRoute; node: ts.Node; file: string } | Fail {
    if (call.arguments.length !== 1) {
      return this.diag("EC007", file, call, "route(...) expects exactly one config object",
        "call route({ method, path, auth, cache, budget, input, output, handler, status?, errorShape?, csrf? })");
    }
    const configDeref = this.deref(call.arguments[0]!, file, stack);
    if (configDeref === FAIL) return FAIL;
    if (!ts.isObjectLiteralExpression(configDeref.expr)) {
      return this.diag("EC007", configDeref.file, configDeref.expr,
        "route config must be a static object literal",
        "pass the config inline or via a const object literal");
    }
    const at = configDeref.file;
    const props = this.objectProps(configDeref.expr, at);
    if (props === FAIL) return FAIL;
    const required = ["method", "path", "auth", "cache", "budget", "input", "output", "handler"];
    const optional = ["status", "errorShape", "csrf"];
    for (const key of props.keys()) {
      if (!required.includes(key) && !optional.includes(key)) {
        return this.diag("EC007", at, configDeref.expr,
          `unknown route config field "${key}"`,
          `route fields are: ${required.join(", ")} (required) and ${optional.join(", ")} (optional)`);
      }
    }
    for (const key of required) {
      if (!props.has(key)) {
        return this.diag("EC007", at, configDeref.expr,
          `route config is missing required field "${key}" (no silent defaults)`,
          `add ${key}: … to the route config`);
      }
    }
    const field = (key: string): ts.Expression => props.get(key)!;

    const method = this.evalStatic(field("method"), at, stack);
    if (method === FAIL) return FAIL;
    if (typeof method !== "string" || !METHODS.has(method)) {
      return this.diag("EC007", at, field("method"),
        `route method must be one of ${[...METHODS].join(", ")}, got ${JSON.stringify(method)}`,
        "use an uppercase HTTP method literal");
    }
    const path = this.evalStatic(field("path"), at, stack);
    if (path === FAIL) return FAIL;
    if (typeof path !== "string") {
      return this.diag("EC006", at, field("path"), "route path must be a string literal",
        "use a literal path like \"/items/:id\"");
    }
    const params = this.validatePath(path, at, field("path"));
    if (params === FAIL) return FAIL;

    const authRaw = this.evalStatic(field("auth"), at, stack);
    if (authRaw === FAIL) return FAIL;
    let auth: ManifestAuth;
    if (authRaw === "public" || authRaw === "session") {
      auth = authRaw;
    } else if (typeof authRaw === "object" && authRaw !== null && !Array.isArray(authRaw) &&
        Object.keys(authRaw).length === 1 &&
        typeof (authRaw as Record<string, unknown>)["role"] === "string" &&
        ((authRaw as Record<string, unknown>)["role"] as string).length > 0) {
      auth = { role: (authRaw as Record<string, string>)["role"]! };
    } else {
      return this.diag("EC007", at, field("auth"),
        "route auth must be \"public\", \"session\", or { role: \"<name>\" }",
        "declare auth explicitly on every route");
    }

    const cacheRaw = this.evalStatic(field("cache"), at, stack);
    if (cacheRaw === FAIL) return FAIL;
    let cache: ManifestCache;
    if (cacheRaw === "none") {
      cache = "none";
    } else if (typeof cacheRaw === "object" && cacheRaw !== null && !Array.isArray(cacheRaw)) {
      const c = cacheRaw as Record<string, unknown>;
      const keysOk = Object.keys(c).every((k) => ["browser", "swr", "edgeApi"].includes(k));
      const browserOk = Number.isInteger(c["browser"]) && (c["browser"] as number) >= 0;
      const swrOk = c["swr"] === undefined ||
        (Number.isInteger(c["swr"]) && (c["swr"] as number) >= 0);
      const edgeOk = c["edgeApi"] === undefined || typeof c["edgeApi"] === "boolean";
      if (!keysOk || !browserOk || !swrOk || !edgeOk) {
        return this.diag("EC007", at, field("cache"),
          "route cache object must be { browser: int>=0, swr?: int>=0, edgeApi?: boolean }",
          "fix the cache policy fields");
      }
      if (auth !== "public" || (method !== "GET" && method !== "HEAD")) {
        return this.diag("EC007", at, field("cache"),
          "cache policy object is only allowed on public GET/HEAD routes (auth+public cache is refused)",
          "use cache: \"none\" for authenticated or mutating routes");
      }
      cache = {
        browser: c["browser"] as number,
        ...(c["swr"] === undefined ? {} : { swr: c["swr"] as number }),
        ...(c["edgeApi"] === undefined ? {} : { edgeApi: c["edgeApi"] as boolean }),
      };
    } else {
      return this.diag("EC007", at, field("cache"),
        "route cache must be \"none\" or { browser, swr?, edgeApi? }",
        "declare the cache policy explicitly on every route");
    }

    const budgetRaw = this.evalStatic(field("budget"), at, stack);
    if (budgetRaw === FAIL) return FAIL;
    if (typeof budgetRaw !== "object" || budgetRaw === null || Array.isArray(budgetRaw)) {
      return this.diag("EC007", at, field("budget"),
        "route budget must be { internal, external, maxBytes }",
        "declare the per-route budget explicitly");
    }
    const b = budgetRaw as Record<string, unknown>;
    if (Object.keys(b).sort().join(",") !== "external,internal,maxBytes" ||
        !Number.isInteger(b["internal"]) || (b["internal"] as number) < 0 ||
        !Number.isInteger(b["external"]) || (b["external"] as number) < 0 ||
        !Number.isInteger(b["maxBytes"]) || (b["maxBytes"] as number) <= 0) {
      return this.diag("EC007", at, field("budget"),
        "route budget requires internal/external non-negative integers and maxBytes positive integer, no extra fields",
        "fix the budget fields");
    }
    const budget = {
      internal: b["internal"] as number,
      external: b["external"] as number,
      maxBytes: b["maxBytes"] as number,
    };

    const inputDeref = this.deref(field("input"), at, stack);
    if (inputDeref === FAIL) return FAIL;
    if (!ts.isObjectLiteralExpression(inputDeref.expr)) {
      return this.diag("EC007", inputDeref.file, inputDeref.expr,
        "route input must be a static object literal { params?, query?, body? }",
        "declare input schemas inline or via a const object literal");
    }
    const inputProps = this.objectProps(inputDeref.expr, inputDeref.file);
    if (inputProps === FAIL) return FAIL;
    const input: ManifestRoute["input"] = {};
    for (const key of inputProps.keys()) {
      if (!["params", "query", "body"].includes(key)) {
        return this.diag("EC007", inputDeref.file, inputDeref.expr,
          `unknown route input field "${key}"`, "input fields are params, query, body");
      }
    }
    for (const key of ["params", "query", "body"] as const) {
      const schemaNode = inputProps.get(key);
      if (!schemaNode) continue;
      const schema = this.evalSchema(schemaNode, inputDeref.file, stack, 0, `input.${key}`);
      if (schema === FAIL) return FAIL;
      if ((key === "params" || key === "query") && schema.kind !== "obj") {
        return this.diag("EC008", inputDeref.file, schemaNode,
          `route input.${key} must be an s.obj(...) schema`,
          `wrap the ${key} fields in s.obj({ … })`);
      }
      input[key] = schema;
    }
    const declaredParams = input.params?.shape ? Object.keys(input.params.shape) : [];
    const missing = params.filter((p) => !declaredParams.includes(p));
    const extra = declaredParams.filter((p) => !params.includes(p));
    if (missing.length > 0 || extra.length > 0) {
      return this.diag("EC005", at, field("input"),
        `path params [${params.join(", ")}] do not match input.params fields [${declaredParams.join(", ")}]`,
        "declare exactly the path params in input.params (bounded s.* schemas)");
    }

    const output = this.evalSchema(field("output"), at, stack, 0, "output");
    if (output === FAIL) return FAIL;
    const handler = this.resolveHandler(field("handler"), at, stack);
    if (handler === FAIL) return FAIL;

    // Expressiveness fields: declared values only here; extract()
    // resolves app defaults into the effective manifest fields.
    let status: ManifestSuccessStatus | undefined;
    if (props.has("status")) {
      const raw = this.evalStatic(field("status"), at, stack);
      if (raw === FAIL) return FAIL;
      if (raw !== 200 && raw !== 201 && raw !== 202 && raw !== 204) {
        return this.diag("EC007", at, field("status"),
          `route status must be one of 200, 201, 202, 204 (redirects are not expressible yet), got ${JSON.stringify(raw)}`,
          "declare status: 201 for creates, 202 for accepted work, 204 for no-content, or omit it for 200");
      }
      status = raw;
      if (status === 204 &&
          (output.kind !== "obj" || output.shape === undefined ||
           Object.keys(output.shape).length !== 0)) {
        return this.diag("EC007", at, field("output"),
          "route status 204 (No Content) requires output: s.obj({}); a 204 response has no body to describe",
          "set output: s.obj({}) and return undefined from the handler, or declare a body-carrying status");
      }
    }
    let errorShape: ManifestErrorShape | undefined;
    if (props.has("errorShape")) {
      const raw = this.evalStatic(field("errorShape"), at, stack);
      if (raw === FAIL) return FAIL;
      if (raw !== "problem" && raw !== "error") {
        return this.diag("EC007", at, field("errorShape"),
          `route errorShape must be "problem" (RFC 9457) or "error" ({ error: code }), got ${JSON.stringify(raw)}`,
          "use errorShape: \"error\" only for APIs whose clients branch on an error field; omit for problem+json");
      }
      errorShape = raw;
    }
    let csrf: ManifestCsrfPolicy | undefined;
    if (props.has("csrf")) {
      const raw = this.evalStatic(field("csrf"), at, stack);
      if (raw === FAIL) return FAIL;
      if (raw !== "strict" && raw !== "same-origin-or-absent") {
        return this.diag("EC007", at, field("csrf"),
          `route csrf must be "strict" or "same-origin-or-absent", got ${JSON.stringify(raw)}`,
          "omit csrf for the strict default; relax only with the documented absent-header risk");
      }
      csrf = raw;
    }

    return {
      route: {
        method, path, params, auth, cache, budget, input, output, handler,
        ...(status === undefined || status === 200 ? {} : { status }),
        ...(errorShape === undefined ? {} : { errorShape }),
        ...(csrf === undefined ? {} : { csrf }),
      },
      node: call,
      file,
    };
  }

  private validatePath(path: string, file: string, node: ts.Node): string[] | Fail {
    const bad = (message: string): Fail =>
      this.diag("EC006", file, node, `route path ${JSON.stringify(path)}: ${message}`,
        "use literal segments and whole-segment :param only, e.g. \"/items/:id\"");
    if (!path.startsWith("/")) return bad("must start with \"/\"");
    if (/[*+?()[\]{}|^$\\]/.test(path)) {
      return bad("regex/wildcard syntax is not supported in v1 paths");
    }
    if (path.includes("?") || path.includes("#") || path.includes("%") || path.includes(" ")) {
      return bad("query/fragment/percent-encoding/space is not allowed in a route path");
    }
    if (path.length > 1 && path.endsWith("/")) return bad("trailing slash is not allowed (except root \"/\")");
    if (path === "/") return [];
    const params: string[] = [];
    for (const segment of path.split("/").slice(1)) {
      if (segment === "") return bad("empty segment (\"//\") is not allowed");
      if (segment === "." || segment === "..") return bad("dot segments are not allowed");
      if (segment.startsWith(":")) {
        const name = segment.slice(1);
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
          return bad(`param segment "${segment}" must be :name with a valid identifier`);
        }
        if (params.includes(name)) {
          return this.diag("EC005", file, node,
            `route path ${JSON.stringify(path)} repeats param ":${name}"`,
            "give each path param a unique name");
        }
        params.push(name);
      } else if (segment.includes(":")) {
        return bad(`segment "${segment}" mixes literal text and param; params must own a whole segment`);
      }
    }
    return params;
  }

  private resolveRouteElement(
    node: ts.Expression,
    file: string,
    stack: Set<string>,
  ): { route: ManifestRoute; node: ts.Node; file: string } | Fail {
    if (ts.isSpreadElement(node)) {
      return this.diag("EC001", file, node,
        "spread element in defineApp routes array",
        "list every route explicitly; spread registration cannot be extracted");
    }
    const derefed = this.deref(node, file, stack);
    if (derefed === FAIL) return FAIL;
    const expr = derefed.expr;
    if (ts.isCallExpression(expr)) {
      const callee = this.contractCallee(expr, derefed.file);
      if (callee === "route") return this.parseRoute(expr, derefed.file, stack);
      return this.diag("EC009", derefed.file, expr,
        "routes must be built with route(...) imported from @edgecap/contract",
        "import { route } from \"@edgecap/contract\"; local/forged route factories are rejected");
    }
    return this.diag("EC003", file, node,
      "route registration must be a route(...) call or an identifier referencing one",
      "register routes statically in the defineApp routes array; loops/conditionals/maps are dynamic registration");
  }

  /**
   * Static-fidelity guard: every reachable contract module must be
   * side-effect-free at top level. A const routes array mutated after
   * declaration, a top-level push/call/loop, or a defineApp in an
   * imported module would make the manifest describe a different app
   * than the one that registers at runtime.
   */

  /**
   * Traverse the complete static runtime import/re-export graph from
   * the entry, including bindings the manifest never dereferences:
   * ESM evaluates those modules too, so an unused import or barrel
   * re-export with top-level side effects must enter validation.
   * Type-only imports/exports are erased at runtime and excluded.
   * Unresolved relative specifiers fail closed (EC009).
   */
  private loadImportGraph(entry: string): void {
    const queue = [entry];
    const visited = new Set<string>();
    while (queue.length > 0) {
      const file = queue.shift()!;
      if (visited.has(file)) continue;
      visited.add(file);
      const mod = this.module(file);
      if (!mod) continue;
      for (const stmt of mod.source.statements) {
        let specifier: string | undefined;
        if (ts.isImportDeclaration(stmt)) {
          const clause = stmt.importClause;
          const typeOnly = clause?.isTypeOnly === true ||
            (clause !== undefined && !clause.name &&
              clause.namedBindings !== undefined && ts.isNamedImports(clause.namedBindings) &&
              clause.namedBindings.elements.length > 0 &&
              clause.namedBindings.elements.every((element) => element.isTypeOnly));
          if (typeOnly) continue;
          specifier = ts.isStringLiteral(stmt.moduleSpecifier)
            ? stmt.moduleSpecifier.text : undefined;
        } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier) {
          if (stmt.isTypeOnly) continue;
          specifier = ts.isStringLiteral(stmt.moduleSpecifier)
            ? stmt.moduleSpecifier.text : undefined;
        } else {
          continue;
        }
        if (specifier === undefined || !specifier.startsWith(".")) continue;
        const target = resolveRelative(file, specifier, this.files);
        if (target === null) {
          this.diag("EC009", file, stmt,
            `relative import ${JSON.stringify(specifier)} does not resolve inside the provided sources`,
            "include the module in files and keep imports inside the app root");
          continue;
        }
        if (!visited.has(target)) queue.push(target);
      }
    }
  }

  private validateReachableModules(entry: string): void {
    for (const mod of this.modules.values()) {
      for (const stmt of mod.source.statements) {
        if (ts.isImportDeclaration(stmt)) {
          if (!stmt.importClause) {
            this.diag("EC003", mod.file, stmt,
              "side-effect import in a reachable contract module",
              "remove the side-effect import; contract modules must be pure declarations");
          }
          continue;
        }
        if (ts.isFunctionDeclaration(stmt) || ts.isInterfaceDeclaration(stmt) ||
            ts.isTypeAliasDeclaration(stmt) || ts.isExportDeclaration(stmt)) {
          continue;
        }
        if (ts.isVariableStatement(stmt)) {
          if ((stmt.declarationList.flags & ts.NodeFlags.Const) === 0) {
            this.diag("EC003", mod.file, stmt,
              "top-level let/var in a reachable contract module (mutable registration state)",
              "use const declarations only in contract modules");
            continue;
          }
          for (const decl of stmt.declarationList.declarations) {
            if (decl.initializer) this.validateStaticInitializer(decl.initializer, mod.file, entry);
          }
          continue;
        }
        if (ts.isExportAssignment(stmt)) {
          this.validateStaticInitializer(stmt.expression, mod.file, entry);
          continue;
        }
        this.diag("EC003", mod.file, stmt,
          `top-level ${ts.SyntaxKind[stmt.kind]} in a reachable contract module (side effect / dynamic registration)`,
          "contract modules may only import, declare consts/functions/types, and export; move side effects into handlers");
      }
    }
  }

  private validateStaticInitializer(node: ts.Node, file: string, entry: string): void {
    const walk = (current: ts.Node): void => {
      if (ts.isArrowFunction(current) || ts.isFunctionExpression(current) ||
          ts.isFunctionDeclaration(current) || ts.isMethodDeclaration(current)) {
        return;
      }
      if (ts.isCallExpression(current)) {
        const callee = this.contractCallee(current, file);
        const schemaKind = this.schemaKindOf(current, file);
        if (callee === "defineApp" && file !== entry) {
          this.diag("EC003", file, current,
            "defineApp(...) in an imported module (only the entry registers the app)",
            "register the single app in the entry module");
        } else if (callee === null && schemaKind === null) {
          this.diag("EC003", file, current,
            "top-level call in a reachable contract module (possible mutation of static contract state)",
            "top-level initializers may only call route/s/defineApp from @edgecap/contract; move other calls into handlers");
        }
      }
      if (ts.isTaggedTemplateExpression(current)) {
        const tag = current.tag;
        const binding = ts.isIdentifier(tag)
          ? this.modules.get(file)?.imports.get(tag.text)
          : undefined;
        if (!(binding?.kind === "contract" && binding.name === "sql")) {
          this.diag("EC003", file, current,
            "top-level tagged template in a reachable contract module",
            "only the contract sql tag is allowed at top level");
        }
      }
      if (ts.isBinaryExpression(current) &&
          current.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
          current.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        this.diag("EC003", file, current,
          "top-level assignment/mutation in a reachable contract module",
          "contract state is immutable const declarations; never mutate routes/schemas after declaration");
      }
      if ((ts.isPrefixUnaryExpression(current) || ts.isPostfixUnaryExpression(current)) &&
          (current.operator === ts.SyntaxKind.PlusPlusToken ||
           current.operator === ts.SyntaxKind.MinusMinusToken)) {
        this.diag("EC003", file, current,
          "top-level update expression in a reachable contract module",
          "contract state is immutable const declarations");
      }
      if (ts.isDeleteExpression(current) || ts.isAwaitExpression(current) ||
          ts.isYieldExpression(current) || ts.isNewExpression(current) ||
          ts.isClassExpression(current)) {
        this.diag("EC003", file, current,
          `top-level ${ts.SyntaxKind[current.kind]} in a reachable contract module`,
          "top-level initializers must be static contract declarations");
      }
      current.forEachChild(walk);
    };
    walk(node);
  }

  extract(entry: string): ExtractResult {
    const entryMod = this.load(entry);
    if (!entryMod || this.diagnostics.length > 0) return this.finish(null);

    // Exactly one defineApp call, as a direct top-level initializer or
    // export. Conditional/loop/function-wrapped registration would make
    // the manifest claim an app that may never register at runtime.
    const defineAppCalls: ts.CallExpression[] = [];
    const directCalls = new Set<ts.Node>();
    // Scope-aware: a local binding shadowing the contract import (param,
    // local helper, block/catch/for/class binding, hoisted var) is not
    // the contract's defineApp, however it is spelled. contractCallee
    // alone matches by import spelling, so shadowed roots are skipped.
    const calleeRoot = (call: ts.CallExpression): string | null => {
      const callee = unwrapExpression(call.expression);
      if (ts.isIdentifier(callee)) return callee.text;
      const member = staticMember(callee);
      return member && ts.isIdentifier(member.receiver) ? member.receiver.text : null;
    };
    // Shadow counts (not a set): heritage/decorator/computed-name and
    // for-of iterable positions evaluate OUTSIDE the binding they sit
    // next to, so that one binding is subtracted while any outer
    // shadow of the same name still applies.
    type Shadow = ReadonlyMap<string, number>;
    const extended = (base: Shadow, names: Iterable<string>): Shadow => {
      const next = new Map(base);
      for (const name of names) next.set(name, (next.get(name) ?? 0) + 1);
      return next;
    };
    const withoutOne = (base: Shadow, name: string | undefined): Shadow => {
      if (name === undefined || !base.has(name)) return base;
      const next = new Map(base);
      const count = next.get(name)! - 1;
      if (count <= 0) next.delete(name); else next.set(name, count);
      return next;
    };
    const lexicalNames = (statements: readonly ts.Statement[]): Set<string> => {
      const names = new Set<string>();
      for (const stmt of statements) {
        if (ts.isVariableStatement(stmt) &&
            (stmt.declarationList.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) !== 0) {
          for (const decl of stmt.declarationList.declarations) bindingNames(decl.name, names);
        } else if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) ||
            ts.isEnumDeclaration(stmt) || ts.isModuleDeclaration(stmt) ||
            ts.isImportEqualsDeclaration(stmt)) && stmt.name) {
          names.add(stmt.name.text);
        }
      }
      return names;
    };
    const visit = (node: ts.Node, shadowed: Shadow): void => {
      if (ts.isCallExpression(node)) {
        const root = calleeRoot(node);
        if ((root === null || !shadowed.has(root)) &&
            this.contractCallee(node, entry) === "defineApp") {
          defineAppCalls.push(node);
        }
      }
      // Class name binds inside members/static blocks/field inits only;
      // heritage, decorators, and computed member names evaluate outside
      // it (for a declaration, subtract the enclosing-block binding).
      if (ts.isClassDeclaration(node) || ts.isClassExpression(node)) {
        const name = node.name?.text;
        const outside = ts.isClassDeclaration(node) ? withoutOne(shadowed, name) : shadowed;
        const inside = name ? extended(shadowed, [name]) : shadowed;
        for (const decorator of ts.getDecorators(node) ?? []) visit(decorator, outside);
        for (const heritage of node.heritageClauses ?? []) visit(heritage, outside);
        for (const member of node.members) {
          if (ts.isClassStaticBlockDeclaration(member)) {
            visit(member, inside);
            continue;
          }
          let memberInner = inside;
          if (isFunctionLike(member)) {
            const names = new Set<string>();
            for (const param of member.parameters) bindingNames(param.name, names);
            if (member.body) hoistedVarNames(member.body, names);
            memberInner = extended(inside, names);
          }
          member.forEachChild((child) => {
            const childOutside = ts.isComputedPropertyName(child) ||
              child.kind === ts.SyntaxKind.Decorator;
            visit(child, childOutside ? outside : memberInner);
          });
        }
        return;
      }
      // for-in/of iterable evaluates outside the loop binding; the
      // binding pattern (incl. defaults) and body are inside it.
      if ((ts.isForInStatement(node) || ts.isForOfStatement(node)) &&
          ts.isVariableDeclarationList(node.initializer) &&
          (node.initializer.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) !== 0) {
        const names = new Set<string>();
        for (const decl of node.initializer.declarations) bindingNames(decl.name, names);
        const inner = extended(shadowed, names);
        visit(node.initializer, inner);
        visit(node.expression, shadowed);
        visit(node.statement, inner);
        return;
      }
      let inner: Shadow = shadowed;
      if (isFunctionLike(node)) {
        const names = new Set<string>();
        for (const param of node.parameters) bindingNames(param.name, names);
        if ((ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node)) && node.name)
          names.add(node.name.text);
        if (node.body) hoistedVarNames(node.body, names);
        inner = extended(shadowed, names);
      } else if (ts.isBlock(node) || ts.isCaseBlock(node) || ts.isModuleBlock(node) ||
          ts.isClassStaticBlockDeclaration(node)) {
        // Lexical declarations shadow for the whole block (TDZ included).
        const statements = ts.isCaseBlock(node)
          ? node.clauses.flatMap((clause) => [...clause.statements])
          : ts.isClassStaticBlockDeclaration(node) ? node.body.statements
          : node.statements;
        inner = extended(shadowed, lexicalNames(statements));
        if (ts.isClassStaticBlockDeclaration(node))
          inner = extended(inner, hoistedVarNames(node));
      } else if (ts.isCatchClause(node) && node.variableDeclaration) {
        inner = extended(shadowed, bindingNames(node.variableDeclaration.name));
      } else if (ts.isForStatement(node) && node.initializer &&
          ts.isVariableDeclarationList(node.initializer) &&
          (node.initializer.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const)) !== 0) {
        const names = new Set<string>();
        for (const decl of node.initializer.declarations) bindingNames(decl.name, names);
        inner = extended(shadowed, names);
      } else if ((ts.isEnumDeclaration(node) || ts.isModuleDeclaration(node)) && node.name) {
        // Enum/namespace name is visible inside its own body.
        inner = extended(shadowed, [node.name.text]);
      } else if (ts.isImportEqualsDeclaration(node)) {
        // RHS resolves outside the imported alias binding.
        visit(node.moduleReference, withoutOne(shadowed, node.name.text));
        return;
      }
      node.forEachChild((child) => visit(child, inner));
    };
    const addDirectCall = (initializer: ts.Expression): void => {
      const candidate = unwrapExpression(initializer);
      if (ts.isCallExpression(candidate) && this.contractCallee(candidate, entry) === "defineApp") {
        directCalls.add(candidate);
      }
    };
    for (const stmt of entryMod.source.statements) {
      if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (decl.initializer) addDirectCall(decl.initializer);
        }
      } else if (ts.isExportAssignment(stmt)) addDirectCall(stmt.expression);
      visit(stmt, new Map());
    }
    if (defineAppCalls.length !== 1) {
      this.diag("EC003", entry, entryMod.source,
        `entry module must contain exactly one defineApp(...) call, found ${defineAppCalls.length}`,
        "export a single defineApp({ routes: [...] }) from the entry module");
      return this.finish(null);
    }
    const call = defineAppCalls[0]!;
    if (!directCalls.has(call)) {
      this.diag("EC003", entry, call,
        "defineApp(...) must be a direct top-level initializer/export, not conditional, loop, or function-wrapped registration",
        "write export default defineApp({ routes: [...] }) or const app = defineApp({ routes: [...] }) at the top level");
      return this.finish(null);
    }
    if (call.arguments.length !== 1) {
      this.diag("EC003", entry, call, "defineApp(...) expects exactly one config object",
        "call defineApp({ routes: [...] })");
      return this.finish(null);
    }
    const stack = new Set<string>();
    const configDeref = this.deref(call.arguments[0]!, entry, stack);
    if (configDeref === FAIL) return this.finish(null);
    if (!ts.isObjectLiteralExpression(configDeref.expr)) {
      this.diag("EC003", configDeref.file, configDeref.expr,
        "defineApp config must be a static object literal",
        "call defineApp({ routes: [...] }) inline or via a const object literal");
      return this.finish(null);
    }
    const configProps = this.objectProps(configDeref.expr, configDeref.file);
    if (configProps === FAIL) return this.finish(null);
    for (const key of configProps.keys()) {
      if (!["routes", "errorShape", "csrf"].includes(key)) {
        this.diag("EC003", configDeref.file, configDeref.expr,
          `unknown defineApp field "${key}"`,
          "defineApp accepts { routes, errorShape?, csrf? }");
        return this.finish(null);
      }
    }
    let appErrorShape: ManifestErrorShape | undefined;
    if (configProps.has("errorShape")) {
      const raw = this.evalStatic(configProps.get("errorShape")!, configDeref.file, stack);
      if (raw === FAIL) return this.finish(null);
      if (raw !== "problem" && raw !== "error") {
        this.diag("EC007", configDeref.file, configProps.get("errorShape")!,
          `defineApp errorShape must be "problem" (RFC 9457) or "error" ({ error: code }), got ${JSON.stringify(raw)}`,
          "omit errorShape for problem+json, or set \"error\" for the compact envelope");
        return this.finish(null);
      }
      appErrorShape = raw;
    }
    let appCsrf: ManifestCsrfPolicy | undefined;
    if (configProps.has("csrf")) {
      const raw = this.evalStatic(configProps.get("csrf")!, configDeref.file, stack);
      if (raw === FAIL) return this.finish(null);
      if (raw !== "strict" && raw !== "same-origin-or-absent") {
        this.diag("EC007", configDeref.file, configProps.get("csrf")!,
          `defineApp csrf must be "strict" or "same-origin-or-absent", got ${JSON.stringify(raw)}`,
          "omit csrf for the strict default; relax only with the documented absent-header risk");
        return this.finish(null);
      }
      appCsrf = raw;
    }
    const routesNode = configProps.get("routes");
    if (!routesNode) {
      this.diag("EC003", configDeref.file, configDeref.expr,
        "defineApp config is missing routes", "call defineApp({ routes: [...] })");
      return this.finish(null);
    }
    const routesDeref = this.deref(routesNode, configDeref.file, stack);
    if (routesDeref === FAIL) return this.finish(null);
    if (!ts.isArrayLiteralExpression(routesDeref.expr)) {
      this.diag("EC003", routesDeref.file, routesDeref.expr,
        "defineApp routes must be a static array literal",
        "list routes explicitly: routes: [listItems, createItem, …]");
      return this.finish(null);
    }
    if (routesDeref.expr.elements.length === 0) {
      this.diag("EC003", routesDeref.file, routesDeref.expr,
        "defineApp requires at least one route", "register at least one route(...)");
      return this.finish(null);
    }

    const parsed: { route: ManifestRoute; node: ts.Node; file: string }[] = [];
    for (const element of routesDeref.expr.elements) {
      const result = this.resolveRouteElement(element, routesDeref.file, new Set());
      if (result !== FAIL) parsed.push(result);
    }
    this.loadImportGraph(entry);
    this.validateReachableModules(entry);
    if (this.diagnostics.length > 0) return this.finish(null);

    // Duplicate + param-shape conflicts.
    const seenExact = new Map<string, { node: ts.Node; file: string }>();
    const seenShape = new Map<string, { route: ManifestRoute; node: ts.Node; file: string }>();
    for (const entryRoute of parsed) {
      const { route } = entryRoute;
      const exactKey = `${route.method} ${route.path}`;
      if (seenExact.has(exactKey)) {
        this.diag("EC004", entryRoute.file, entryRoute.node,
          `duplicate route ${exactKey}`, "remove or rename one of the duplicate routes");
        continue;
      }
      seenExact.set(exactKey, entryRoute);
      const shape = route.path.split("/")
        .map((segment) => (segment.startsWith(":") ? ":" : segment)).join("/");
      const shapeKey = `${route.method} ${shape}`;
      const prior = seenShape.get(shapeKey);
      if (prior && prior.route.path !== route.path) {
        this.diag("EC005", entryRoute.file, entryRoute.node,
          `param conflict: ${route.method} ${route.path} has the same shape as ${prior.route.path} with different param names`,
          "use one param name per position, or merge the routes");
      } else if (!prior) {
        seenShape.set(shapeKey, entryRoute);
      }
    }
    if (this.diagnostics.length > 0) return this.finish(null);

    // Resolve app defaults into effective per-route fields, omitting
    // defaults so a manifest that declares none of the new fields is
    // byte-identical to the pre-expressiveness manifest.
    for (const { route } of parsed) {
      const effectiveShape = route.errorShape ?? appErrorShape ?? "problem";
      if (effectiveShape === (appErrorShape ?? "problem")) delete route.errorShape;
      else route.errorShape = effectiveShape;
      const effectiveCsrf = route.csrf ?? appCsrf ?? "strict";
      if (effectiveCsrf === "strict" && appCsrf !== "same-origin-or-absent") {
        delete route.csrf;
      } else {
        route.csrf = effectiveCsrf;
      }
    }
    const routes = parsed.map((p) => p.route).sort((a, b) =>
      a.path < b.path ? -1 : a.path > b.path ? 1
        : a.method < b.method ? -1 : a.method > b.method ? 1 : 0);
    return this.finish({
      version: 1,
      routes,
      ...(appErrorShape === "error" ? { errorShape: "error" as const } : {}),
    });
  }

  private finish(manifest: Manifest | null): ExtractResult {
    const seen = new Set<string>();
    const diagnostics = this.diagnostics
      .filter((d) => {
        const key = `${d.code}|${d.file}|${d.line}|${d.column}|${d.message}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      })
      .sort((a, b) =>
        a.file < b.file ? -1 : a.file > b.file ? 1
          : a.line - b.line || a.column - b.column ||
            (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
    if (manifest === null || diagnostics.length > 0) {
      return { ok: false, diagnostics };
    }
    const manifestJson = `${stableStringify(manifest)}\n`;
    const sha256 = createHash("sha256").update(manifestJson, "utf8").digest("hex");
    return { ok: true, diagnostics: [], manifest, manifestJson, sha256 };
  }
}

/** Canonical JSON: object keys sorted recursively, arrays preserved. */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(",")}}`;
}

/**
 * Extract the deterministic route manifest from in-memory sources.
 * Fail-closed: any EC001-EC009 diagnostic means `ok: false` and no
 * manifest. Shuffling route order, object key order, or the file map
 * yields byte-identical `manifestJson` and the same `sha256`.
 */
/** Strict source-path normalization: no absolute, escaping, or ambiguous keys. */
function strictNormalizePath(path: string): string | null {
  if (path.length === 0 || path.startsWith("/") || path.startsWith("\\") ||
      /^[A-Za-z]:/.test(path) || path.includes("\\")) {
    return null;
  }
  const out: string[] = [];
  for (const part of path.split("/")) {
    if (part === "") return null;
    if (part === ".") continue;
    if (part === "..") {
      if (out.length === 0) return null;
      out.pop();
    } else {
      out.push(part);
    }
  }
  return out.length === 0 ? null : out.join("/");
}

export function extractManifest(input: ExtractInput): ExtractResult {
  const files = new Map<string, string>();
  const diagnostics: CompilerDiagnostic[] = [];
  const reject = (file: string, message: string): void => {
    diagnostics.push({
      code: "EC009", severity: "error", file, line: 1, column: 1, message,
      fix: "key sources by unique posix relative paths inside the app root, e.g. \"src/app.ts\"",
    });
  };
  for (const [path, text] of Object.entries(input.files)) {
    const normalized = strictNormalizePath(path);
    if (normalized === null) {
      reject(path, `source path ${JSON.stringify(path)} is absolute, escaping, or ambiguous`);
      continue;
    }
    if (files.has(normalized)) {
      reject(normalized,
        `duplicate source path after normalization: ${JSON.stringify(path)} collides with an earlier key for "${normalized}"`);
      continue;
    }
    files.set(normalized, text);
  }
  const entry = strictNormalizePath(input.entry);
  if (entry === null) {
    reject(input.entry, `entry path ${JSON.stringify(input.entry)} is absolute, escaping, or ambiguous`);
  }
  if (diagnostics.length > 0 || entry === null) {
    return { ok: false, diagnostics };
  }
  return new Extractor(files).extract(entry);
}
