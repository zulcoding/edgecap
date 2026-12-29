#!/usr/bin/env node
/**
 * @edgecap/cli — thin LOCAL CLI (issue #19).
 * Commands: check | build | dev | export | import | doctor.
 * `deploy` is only an explicit not-implemented gate message: this CLI
 * never touches Cloudflare/OAuth/npm or the network beyond localhost.
 *
 * Layout (--dir, default cwd): src/app.ts entry [--entry], src TS files,
 * migrations SQL, public/ assets, .edge/ build output, .edgecap/ state.
 *
 * Build closes e2e GAP-3: deterministic single-file .edge/bundle.js with
 * handler imports resolved/inlined (relative src + contract sql/fail
 * only, else fail closed). Dev closes GAP-4 locally: bundle wrapper
 * injects EDGECAP_AUTH stub resolving seeded local session by SHA-256
 * token hash against local D1 sessions/users, only when no real binding
 * exists. Localhost stub, labelled in bundle header, never production.
 */
import { createHash, randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { basename, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { checkSourceFiles } from "../../checker/src/index.js";
import { emitWorker, extractManifest, type Manifest } from "../../compiler/src/index.js";
import {
  createDev,
  loadMigrations,
  type DevHandle,
  type Migration,
} from "../../dev/src/index.js";
import {
  EXPORTABLE_TABLES,
  exportAppZip,
  importAppZip,
  type ExportFile,
  type SqlRow,
} from "../../export/src/index.js";

export const PACKAGE_NAME = "@edgecap/cli" as const;

export interface CliDiagnostic {
  code: string;
  severity: "error" | "warning";
  route: string | null;
  path: string;
  reason: string;
  suggestedFix: string;
}

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  env: Record<string, string | undefined>;
  cwd: string;
}

const defaultIo = (): CliIo => ({
  stdout: (t) => process.stdout.write(t),
  stderr: (t) => process.stderr.write(t),
  env: process.env,
  cwd: process.cwd(),
});

export class CliError extends Error {
  readonly exitCode: number;
  constructor(message: string, exitCode = 1) {
    super(message);
    this.name = "CliError";
    this.exitCode = exitCode;
  }
}

// ------------------------------------------------------------------- args
interface Args {
  command: string;
  flags: Record<string, string | true>;
}
const BOOLEAN_FLAGS = new Set(["json", "strict", "seed-owner", "with-db", "help"]);

export function parseArgs(argv: string[]): Args {
  const [command = "", ...rest] = argv;
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (!arg.startsWith("--")) throw new CliError(`unexpected argument: ${arg}`, 2);
    const name = arg.slice(2);
    if (BOOLEAN_FLAGS.has(name)) {
      flags[name] = true;
      continue;
    }
    const value = rest[++i];
    if (value === undefined || value.startsWith("--"))
      throw new CliError(`flag --${name} requires a value`, 2);
    flags[name] = value;
  }
  return { command, flags };
}
const flagStr = (a: Args, name: string): string | undefined => {
  const v = a.flags[name];
  return typeof v === "string" ? v : undefined;
};

const USAGE = `edgecap — local-first CLI (no live Cloudflare in this build)

usage:
  edgecap check   [--dir app] [--entry src/app.ts] [--json] [--strict]
  edgecap build   [--dir app] [--entry src/app.ts] [--json]
  edgecap dev     [--dir app] [--port 8787] [--seed file.sql] [--seed-owner]
  edgecap export  [--dir app] [--out app.zip] [--name app] [--with-db]
  edgecap import  --in app.zip [--out dir]
  edgecap doctor  [--dir app] [--json]
  edgecap deploy  (not implemented: live deploy is a separate approval gate)
`;

// -------------------------------------------------------------- app loading
export interface AppSources {
  dir: string;
  entry: string;
  files: Record<string, string>;
}
const posix = (p: string): string => p.split(sep).join("/");

function normalizeSpecifier(source: string): string {
  const sf = ts.createSourceFile("source.ts", source, ts.ScriptTarget.Latest, true);
  const edits: { start: number; end: number; text: string }[] = [];
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) || ts.isExportDeclaration(stmt)) {
      const spec = stmt.moduleSpecifier;
      if (spec && ts.isStringLiteral(spec) &&
          (spec.text === "@edgecap/contract" || /contract\/src\/index\.js$/.test(spec.text))) {
        edits.push({ start: spec.getStart(sf), end: spec.end, text: '"@edgecap/contract"' });
      }
    }
  }
  for (const edit of edits.reverse())
    source = source.slice(0, edit.start) + edit.text + source.slice(edit.end);
  return source;
}

async function collectTs(dir: string, base: string, out: string[]): Promise<void> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = join(dir, e.name);
    if (e.isSymbolicLink())
      throw new CliError(`app source symlink refused: ${posix(full.slice(base.length + 1))}`);
    if (e.isDirectory()) await collectTs(full, base, out);
    else if (e.name.endsWith(".ts") && !e.name.endsWith(".d.ts"))
      out.push(posix(full.slice(base.length + 1)));
  }
}

export async function loadApp(dir: string, entry = "src/app.ts"): Promise<AppSources> {
  const abs = resolve(dir);
  const srcRoot = join(abs, "src");
  const srcStat = await lstat(srcRoot).catch(() => null);
  if (srcStat?.isSymbolicLink())
    throw new CliError("app source symlink refused: src");
  const realSrc = await realpath(srcRoot).catch(() => srcRoot);
  const rels: string[] = [];
  await collectTs(srcRoot, abs, rels);
  if (!rels.includes(entry))
    throw new CliError(`entry not found: ${entry} under ${abs} (expected src/app.ts)`);
  const files: Record<string, string> = {};
  for (const rel of rels.sort()) {
    const full = join(abs, rel);
    const real = await realpath(full);
    if (!real.startsWith(realSrc + sep))
      throw new CliError(`app source escapes src/ via symlink: ${rel}`);
    files[rel] = normalizeSpecifier(await readFile(full, "utf8"));
  }
  return { dir: abs, entry, files };
}

async function loadAppMigrations(dir: string): Promise<Migration[]> {
  try {
    await stat(join(dir, "migrations"));
  } catch {
    return [];
  }
  return loadMigrations(join(dir, "migrations"));
}

// ------------------------------------------------------------------- check
export interface CheckOutcome {
  ok: boolean;
  diagnostics: CliDiagnostic[];
  manifest?: Manifest;
  manifestJson?: string;
}

export function checkApp(app: AppSources): CheckOutcome {
  const diagnostics: CliDiagnostic[] = [];
  const checked = checkSourceFiles({
    files: Object.entries(app.files).map(([path, source]) => ({ path, source })),
  });
  for (const d of checked.diagnostics)
    diagnostics.push({
      code: d.code,
      severity: d.severity,
      route: null,
      path: d.file !== undefined ? `${d.file}:${d.line ?? 1}:${d.column ?? 1}` : d.path,
      reason: d.message,
      suggestedFix: d.fix,
    });
  const extracted = extractManifest({ entry: app.entry, files: app.files });
  for (const d of extracted.diagnostics)
    diagnostics.push({
      code: d.code,
      severity: d.severity,
      route: null,
      path: `${d.file}:${d.line}:${d.column}`,
      reason: d.message,
      suggestedFix: d.fix,
    });
  // No severity downgrade: the checker (PR #37) accepts a named exported
  // handler only when its supplied body is visited under the route's
  // auth/cache/budget context, so a named handler using a raw capability
  // (e.g. unbudgeted fetch) stays an EC110 error and check/build/dev
  // refuse. Extractor name resolution alone never qualifies a handler.
  diagnostics.sort((a, b) =>
    a.path === b.path ? (a.code < b.code ? -1 : 1) : a.path < b.path ? -1 : 1,
  );
  return {
    ok: !diagnostics.some((d) => d.severity === "error"),
    diagnostics,
    ...(extracted.manifest ? { manifest: extracted.manifest } : {}),
    ...(extracted.manifestJson ? { manifestJson: extracted.manifestJson } : {}),
  };
}

function printDiagnostics(io: CliIo, outcome: CheckOutcome, json: boolean): void {
  if (json) {
    io.stdout(JSON.stringify({ ok: outcome.ok, diagnostics: outcome.diagnostics }, null, 2) + "\n");
    return;
  }
  for (const d of outcome.diagnostics)
    io.stdout(
      `${d.severity === "error" ? "ERROR" : "warn "} ${d.code} ${d.path}\n  ${d.reason}\n  fix: ${d.suggestedFix}\n`,
    );
  io.stdout(
    outcome.ok
      ? `check ok (${outcome.diagnostics.length} warning(s))\n`
      : `check FAILED (${outcome.diagnostics.filter((d) => d.severity === "error").length} error(s))\n`,
  );
}

// ------------------------------------------------------------------ bundle
function transpile(source: string): string {
  return ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
}

interface NamedBinding { imported: string; local: string }
interface ImportSpec {
  specifier: string;
  defaultBinding?: string;
  namespaceBinding?: string;
  bindings: NamedBinding[];
}
interface ReexportSpec {
  specifier: string;
  /** "*" = star, otherwise namespace-export name or named bindings. */
  star: boolean;
  namespaceExport?: string;
  bindings: NamedBinding[];
}
type DepStatement =
  | { kind: "import"; spec: ImportSpec }
  | { kind: "reexport"; spec: ReexportSpec };

/** Parse transpiled JS with the TS AST. Regex line matching is unsafe
 *  here: a trailing comment (`import './side.js'; // init`) made the
 *  recognition regex miss the import while the broader deletion regex
 *  ate the import AND the following export line. AST statement ranges
 *  remove exactly one declaration and preserve surrounding comments. */
function parseJsModule(js: string, relPath: string): ts.SourceFile {
  const sf = ts.createSourceFile(
    relPath,
    js,
    ts.ScriptTarget.ES2022,
    /* setParentNodes */ true,
    ts.ScriptKind.JS,
  );
  const diagnostics = (sf as { parseDiagnostics?: readonly ts.DiagnosticWithLocation[] })
    .parseDiagnostics;
  if (diagnostics !== undefined && diagnostics.length > 0)
    throw new CliError(`cannot bundle: unsupported syntax in ${relPath}`);
  return sf;
}
function moduleExportName(name: ts.ModuleExportName, relPath: string): string {
  if (ts.isIdentifier(name) || ts.isStringLiteral(name)) return name.text;
  throw new CliError(`cannot bundle: unsupported import/export name in ${relPath}`);
}
function namedBindingList(
  elements: readonly (ts.ImportSpecifier | ts.ExportSpecifier)[],
  relPath: string,
): NamedBinding[] {
  return elements.map((el) => ({
    imported: el.propertyName
      ? moduleExportName(el.propertyName, relPath)
      : moduleExportName(el.name, relPath),
    local: moduleExportName(el.name, relPath),
  }));
}
/** Import + re-export declarations in source order, so dependency
 *  evaluation order matches the original module. Fail closed on any
 *  form the inliner cannot reproduce exactly. */
function parseDepStatements(js: string, relPath: string): DepStatement[] {
  const sf = parseJsModule(js, relPath);
  const deps: DepStatement[] = [];
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt)) {
      if (!ts.isStringLiteral(stmt.moduleSpecifier))
        throw new CliError(`cannot bundle: unsupported import specifier in ${relPath}`);
      if (stmt.attributes !== undefined)
        throw new CliError(
          `cannot bundle: import attributes unsupported in ${relPath}`,
        );
      const clause = stmt.importClause;
      const spec: ImportSpec = {
        specifier: stmt.moduleSpecifier.text,
        bindings: [],
      };
      if (clause?.name) spec.defaultBinding = clause.name.text;
      const named = clause?.namedBindings;
      if (named !== undefined) {
        if (ts.isNamespaceImport(named)) spec.namespaceBinding = named.name.text;
        else spec.bindings = namedBindingList(named.elements, relPath);
      }
      deps.push({ kind: "import", spec });
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier !== undefined) {
      if (!ts.isStringLiteral(stmt.moduleSpecifier))
        throw new CliError(`cannot bundle: unsupported re-export specifier in ${relPath}`);
      if (stmt.attributes !== undefined)
        throw new CliError(
          `cannot bundle: re-export attributes unsupported in ${relPath}`,
        );
      const clause = stmt.exportClause;
      const spec: ReexportSpec = {
        specifier: stmt.moduleSpecifier.text,
        star: clause === undefined,
        bindings: [],
      };
      if (clause !== undefined && ts.isNamespaceExport(clause))
        spec.namespaceExport = moduleExportName(clause.name, relPath);
      else if (clause !== undefined)
        spec.bindings = namedBindingList(clause.elements, relPath);
      deps.push({ kind: "reexport", spec });
    }
  }
  return deps;
}
function parseImports(js: string, relPath: string): ImportSpec[] {
  return parseDepStatements(js, relPath)
    .filter((d): d is Extract<DepStatement, { kind: "import" }> => d.kind === "import")
    .map((d) => d.spec);
}
function collectBindingNames(name: ts.BindingName, out: string[]): void {
  if (ts.isIdentifier(name)) {
    out.push(name.text);
    return;
  }
  // Object/array patterns (possibly empty: `const {} = x` binds and
  // exports nothing, which is valid and must not fail the bundle).
  for (const el of name.elements) {
    if (ts.isOmittedExpression(el)) continue;
    collectBindingNames(el.name, out);
  }
}
interface TransformedBody {
  body: string;
  exportNames: { local: string; exported: string }[];
  hasDefault: boolean;
  /** Expression naming the default export in the transformed body:
   *  the declaration name for `export default function foo() {}` /
   *  `export default class Foo {}` (local binding + hoisting kept),
   *  otherwise a fresh const the rewrite introduced. */
  defaultExpr: string | undefined;
  /** Top-level binding names declared in the module (imports excluded;
   *  the caller knows those), for validating `export { local }`. */
  declaredNames: string[];
}
/** Remove import/re-export/export-list statements by exact AST range
 *  and strip only `export`/`default` modifier tokens from declarations.
 *  Comments (including trailing comments on import lines) and all other
 *  code survive byte-for-byte. Any leftover top-level import/export in
 *  the result fails closed instead of shipping an unloadable bundle. */
function transformModuleBody(
  js: string,
  relPath: string,
  defaultName = "__default",
  exactDefaultName = false,
): TransformedBody {
  const sf = parseJsModule(js, relPath);
  const edits: { start: number; end: number; text: string }[] = [];
  const exportNames: { local: string; exported: string }[] = [];
  const declaredNames: string[] = [];
  let hasDefault = false;
  let defaultExpr: string | undefined;
  // The introduced default const must not collide with a user binding
  // (a module may legitimately declare its own `__default`). The
  // generated worker passes exactDefaultName: the auth stub references
  // that exact name, and generated code never declares it.
  let freshDefaultName = defaultName;
  if (!exactDefaultName)
    while (new RegExp(`\\b${freshDefaultName}\\b`).test(js))
      freshDefaultName += "_";
  let defaultCount = 0;
  const claimDefault = (expr: string): void => {
    if (++defaultCount > 1)
      throw new CliError(`cannot bundle: duplicate default export in ${relPath}`);
    hasDefault = true;
    defaultExpr = expr;
  };
  // `export { x as default }` counts toward the one-default rule but
  // carries its binding in exportNames, not defaultExpr.
  const claimExportListDefault = (): void => {
    if (++defaultCount > 1)
      throw new CliError(`cannot bundle: duplicate default export in ${relPath}`);
  };
  const removeStatement = (stmt: ts.Statement): void => {
    edits.push({ start: stmt.getStart(sf), end: stmt.end, text: "" });
  };
  for (const stmt of sf.statements) {
    if (ts.isVariableStatement(stmt))
      for (const decl of stmt.declarationList.declarations)
        collectBindingNames(decl.name, declaredNames);
    else if (
      (ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) &&
      stmt.name !== undefined
    )
      declaredNames.push(stmt.name.text);
    if (ts.isImportDeclaration(stmt)) {
      removeStatement(stmt);
      continue;
    }
    if (ts.isExportDeclaration(stmt)) {
      if (stmt.moduleSpecifier === undefined) {
        if (stmt.exportClause === undefined || ts.isNamespaceExport(stmt.exportClause))
          throw new CliError(`cannot bundle: unsupported export form in ${relPath}`);
        for (const b of namedBindingList(stmt.exportClause.elements, relPath)) {
          // `export { x as default }` is a default export too: a second
          // one (in any form) is a duplicate, not a silent overwrite.
          if (b.local === "default") claimExportListDefault();
          exportNames.push({ local: b.imported, exported: b.local });
        }
      }
      removeStatement(stmt);
      continue;
    }
    if (ts.isExportAssignment(stmt)) {
      if (stmt.isExportEquals)
        throw new CliError(`cannot bundle: export = unsupported in ${relPath}`);
      claimDefault(freshDefaultName);
      edits.push({ start: stmt.getStart(sf), end: stmt.getStart(sf), text: `const ${freshDefaultName} = ` });
      for (const child of stmt.getChildren(sf))
        if (
          child.kind === ts.SyntaxKind.ExportKeyword ||
          child.kind === ts.SyntaxKind.DefaultKeyword
        )
          edits.push({ start: child.getStart(sf), end: child.end, text: "" });
      continue;
    }
    const modifiers = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
    const exportMod = modifiers?.find((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    if (exportMod === undefined) continue;
    const defaultMod = modifiers?.find((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
    if (
      !ts.isVariableStatement(stmt) &&
      !ts.isFunctionDeclaration(stmt) &&
      !ts.isClassDeclaration(stmt)
    )
      throw new CliError(`cannot bundle: unsupported export form in ${relPath}`);
    edits.push({ start: exportMod.getStart(sf), end: exportMod.end, text: "" });
    if (defaultMod !== undefined) {
      if (ts.isVariableStatement(stmt))
        throw new CliError(`cannot bundle: unsupported export form in ${relPath}`);
      edits.push({ start: defaultMod.getStart(sf), end: defaultMod.end, text: "" });
      if (stmt.name !== undefined) {
        // Named default function/class: strip only the modifiers and
        // keep the declaration, so the local binding (and function
        // hoisting) survive exactly as in ESM. Rewriting to
        // `const __default = function foo() {}` would unbind `foo`
        // for the rest of the module.
        claimDefault(stmt.name.text);
      } else {
        claimDefault(freshDefaultName);
        edits.push({
          start: stmt.getStart(sf),
          end: stmt.getStart(sf),
          text: `const ${freshDefaultName} = `,
        });
      }
    } else if (ts.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        const names: string[] = [];
        collectBindingNames(decl.name, names);
        for (const name of names) exportNames.push({ local: name, exported: name });
      }
    } else if (stmt.name !== undefined) {
      exportNames.push({ local: stmt.name.text, exported: stmt.name.text });
    } else {
      throw new CliError(`cannot bundle: anonymous export unsupported in ${relPath}`);
    }
  }
  let body = js;
  for (const edit of edits.sort((a, b) => b.start - a.start || b.end - a.end))
    body = body.slice(0, edit.start) + edit.text + body.slice(edit.end);
  const check = parseJsModule(body, relPath);
  for (const stmt of check.statements) {
    const modifiers = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
    if (
      ts.isImportDeclaration(stmt) ||
      ts.isExportDeclaration(stmt) ||
      ts.isExportAssignment(stmt) ||
      modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)
    )
      throw new CliError(
        `cannot bundle: unsupported import/export form left in ${relPath}`,
      );
  }
  return { body, exportNames, hasDefault, defaultExpr, declaredNames };
}

let contractHelpers: Promise<string> | null = null;
function loadContractHelpers(): Promise<string> {
  contractHelpers ??= (async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const parts: string[] = [];
    for (const name of ["sql.ts", "fail.ts"]) {
      let source: string;
      try {
        source = await readFile(join(here, "../../contract/src", name), "utf8");
      } catch {
        throw new CliError(
          `cannot bundle: contract helper ${name} not found next to the CLI (monorepo layout expected in this pre-alpha build)`,
        );
      }
      parts.push(transformModuleBody(transpile(source), `contract/${name}`).body);
    }
    // Namespace-wrapped: generated worker defines its own fail() helper.
    return (
      `const __contract = (() => {\n${parts.join("\n")}\nreturn Object.freeze({ __proto__: null, sql, fail });\n})();\n` +
      `const __contractSql = __contract.sql;\nconst __contractFail = __contract.fail;`
    );
  })();
  return contractHelpers;
}

interface InlinedModule {
  /** Namespace const holding THIS module's exports (never a dependency's). */
  ownNamespace: string;
  /** Dependency definitions (deduped, first includer emits) + own namespace. */
  code: string;
  /** Exported names (including "default" when present). */
  exportNames: string[];
  /** Exported name -> defining binding identity, for star ambiguity. */
  exportOrigins: Map<string, string>;
  /** Names omitted by ESM star ambiguity, retained for parent barrels. */
  ambiguousExportNames: Set<string>;
  /** Contract names tracked for ambiguity but with no local runtime:
   *  named import/re-export rejects, namespace access throws (getter). */
  unsupportedExportNames: Set<string>;
}

const IDENT_RE = /^[A-Za-z_$][\w$]*$/;
const memberExpr = (ns: string, name: string): string =>
  IDENT_RE.test(name) ? `${ns}.${name}` : `${ns}[${JSON.stringify(name)}]`;
const keyExpr = (name: string): string =>
  name === "__proto__" ? `[${JSON.stringify(name)}]` :
    IDENT_RE.test(name) ? name : JSON.stringify(name);

/** Rewrite references to named/default import bindings to live
 *  namespace member reads (ESM live bindings; a prelude const would
 *  snapshot). Scope-aware: params, block declarations, catch and
 *  var-hoisted names shadow the import and are left alone. */
function rewriteLiveImports(
  body: string,
  live: Map<string, string>,
  relPath: string,
): string {
  if (live.size === 0) return body;
  const sf = parseJsModule(body, relPath);
  const edits: { start: number; end: number; text: string }[] = [];
  const isRef = (node: ts.Identifier): boolean => {
    const p = node.parent;
    if (ts.isPropertyAccessExpression(p) && p.name === node) return false;
    if (ts.isPropertyAssignment(p) && p.name === node) return false;
    if (ts.isBindingElement(p) && p.propertyName === node) return false;
    if ((ts.isBreakStatement(p) || ts.isContinueStatement(p) ||
        ts.isLabeledStatement(p)) && p.label === node) return false;
    if (ts.isShorthandPropertyAssignment(p)) return true;
    if (
      (ts.isVariableDeclaration(p) || ts.isParameter(p) ||
        ts.isBindingElement(p) || ts.isFunctionDeclaration(p) ||
        ts.isFunctionExpression(p) || ts.isClassDeclaration(p) ||
        ts.isClassExpression(p) || ts.isMethodDeclaration(p) ||
        ts.isGetAccessorDeclaration(p) || ts.isSetAccessorDeclaration(p) ||
        ts.isPropertyDeclaration(p) || ts.isEnumDeclaration(p) ||
        ts.isImportSpecifier(p) || ts.isExportSpecifier(p) ||
        ts.isNamespaceImport(p) || ts.isLabeledStatement(p) ||
        ts.isBreakStatement(p) || ts.isContinueStatement(p)) &&
      (p as { name?: ts.Node }).name === node
    ) return false;
    return true;
  };
  const blockNames = (stmts: readonly ts.Statement[]): Set<string> => {
    const out = new Set<string>();
    for (const stmt of stmts) {
      if (ts.isVariableStatement(stmt) &&
          !(stmt.declarationList.flags & ts.NodeFlags.BlockScoped) === false)
        for (const d of stmt.declarationList.declarations) {
          const names: string[] = [];
          collectBindingNames(d.name, names);
          for (const n of names) out.add(n);
        }
      else if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) &&
          stmt.name !== undefined)
        out.add(stmt.name.text);
    }
    return out;
  };
  const varNames = (node: ts.Node, out: Set<string>): void => {
    if (ts.isVariableDeclarationList(node) &&
        !(node.flags & ts.NodeFlags.BlockScoped))
      for (const d of node.declarations) {
        const names: string[] = [];
        collectBindingNames(d.name, names);
        for (const n of names) out.add(n);
      }
    ts.forEachChild(node, (child) => {
      if (!ts.isFunctionLike(child) && !ts.isClassDeclaration(child) &&
          !ts.isClassExpression(child))
        varNames(child, out);
    });
  };
  const visit = (node: ts.Node, scopes: Set<string>[]): void => {
    if (ts.isFunctionLike(node)) {
      // Parameter defaults resolve in parameter scope only: body
      // var declarations do not shadow imports there.
      const paramScope = new Set<string>();
      for (const param of node.parameters) {
        const names: string[] = [];
        collectBindingNames(param.name, names);
        for (const n of names) paramScope.add(n);
      }
      if ((ts.isFunctionExpression(node) || ts.isClassExpression(node)) &&
          node.name !== undefined)
        paramScope.add(node.name.text);
      for (const param of node.parameters)
        if (param.initializer !== undefined)
          visit(param.initializer, [...scopes, paramScope]);
      const scope = new Set(paramScope);
      if ("body" in node && node.body !== undefined) {
        varNames(node.body, scope);
        visit(node.body, [...scopes, scope]);
      }
      return;
    }
    let pushed = 0;
    if (ts.isBlock(node) || ts.isCaseBlock(node)) {
      scopes.push(blockNames(ts.isBlock(node)
        ? node.statements
        : node.clauses.flatMap((c) => [...c.statements]))); pushed++;
    } else if (ts.isCatchClause(node) && node.variableDeclaration !== undefined) {
      const names: string[] = [];
      collectBindingNames(node.variableDeclaration.name, names);
      scopes.push(new Set(names)); pushed++;
    } else if (
      (ts.isForStatement(node) || ts.isForInStatement(node) ||
        ts.isForOfStatement(node)) &&
      node.initializer !== undefined && ts.isVariableDeclarationList(node.initializer)
    ) {
      const scope = new Set<string>();
      for (const d of node.initializer.declarations) {
        const names: string[] = [];
        collectBindingNames(d.name, names);
        for (const n of names) scope.add(n);
      }
      scopes.push(scope); pushed++;
    }
    if (ts.isIdentifier(node) && live.has(node.text) &&
        !scopes.some((s) => s.has(node.text)) && isRef(node)) {
      const replacement = live.get(node.text)!;
      const shorthand = ts.isShorthandPropertyAssignment(node.parent);
      const callee =
        (ts.isCallExpression(node.parent) && node.parent.expression === node) ||
        (ts.isTaggedTemplateExpression(node.parent) && node.parent.tag === node);
      edits.push({
        start: node.getStart(sf), end: node.end,
        text: shorthand ? `${node.text}: ${replacement}`
          : callee ? `(0, ${replacement})` : replacement,
      });
    }
    ts.forEachChild(node, (child) => visit(child, scopes));
    while (pushed-- > 0) scopes.pop();
  };
  visit(sf, []);
  let out = body;
  for (const edit of edits.sort((a, b) => b.start - a.start))
    out = out.slice(0, edit.start) + edit.text + out.slice(edit.end);
  return out;
}

/** Inline one app module + relative deps as namespace IIFE. Fail closed
 *  on anything except relative src modules and contract {sql, fail}.
 *  Callers must reference `ownNamespace`: `code` concatenates dependency
 *  definitions BEFORE the owning namespace, so recovering the namespace
 *  by first regex match binds the wrong module. */
async function inlineModule(
  relPath: string,
  app: AppSources,
  seen: Map<string, InlinedModule>,
  stack: string[],
): Promise<InlinedModule> {
  const cached = seen.get(relPath);
  if (cached !== undefined) return cached;
  if (stack.includes(relPath))
    throw new CliError(`cannot bundle: circular import ${[...stack, relPath].join(" -> ")}`);
  const source = app.files[relPath];
  if (source === undefined)
    throw new CliError(`cannot bundle: module not in app sources: ${relPath}`);
  const js = transpile(source);
  const { body, exportNames, hasDefault, defaultExpr, declaredNames } =
    transformModuleBody(js, relPath);
  const depStmts = parseDepStatements(js, relPath);
  // Generated external references (__mod_N namespaces, __contract*)
  // are read inside this module's IIFE, where a user declaration or
  // import binding with the same name would shadow them. Capture any
  // colliding reference as an IIFE parameter under a fresh alias.
  const localNames = new Set<string>(declaredNames);
  for (const stmt of depStmts) {
    if (stmt.kind !== "import") continue;
    for (const b of stmt.spec.bindings) localNames.add(b.local);
    if (stmt.spec.defaultBinding) localNames.add(stmt.spec.defaultBinding);
    if (stmt.spec.namespaceBinding) localNames.add(stmt.spec.namespaceBinding);
  }
  // Decode \u escapes first: \u005f_mod_0$ is the identifier __mod_0$.
  const decoded = js.replace(
    /\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})/g,
    (m, braced: string | undefined, plain: string | undefined) => {
      const cp = parseInt(braced ?? plain!, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    },
  );
  const sourceIdents = new Set(decoded.match(/[A-Za-z_$][\w$]*/g) ?? []);
  const extAliases = new Map<string, string>();
  const extRef = (name: string): string => {
    let alias = extAliases.get(name);
    if (alias === undefined) {
      alias = name;
      while (localNames.has(alias) || sourceIdents.has(alias) ||
        [...extAliases.values()].includes(alias))
        alias += "$";
      extAliases.set(name, alias);
    }
    return alias;
  };
  // Capture an arbitrary top-level expression (evaluated outside the
  // module IIFE) under a fresh alias, e.g. the namespace factory.
  const extArg = (expr: string, base: string): string => {
    let alias = base;
    while (localNames.has(alias) || sourceIdents.has(alias) ||
      [...extAliases.values()].includes(alias))
      alias += "$";
    extAliases.set(expr, alias);
    return alias;
  };
  const prelude: string[] = [];
  const liveBindings = new Map<string, string>();
  const depCodes: string[] = [];
  // Local binding -> defining identity, so `export { imported }` and
  // star re-exports keep ESM ambiguity semantics (same binding via two
  // star paths is unambiguous; two different bindings are excluded).
  const localOrigins = new Map<string, string>();
  const inlineDep = async (specifier: string): Promise<{ depRel: string; dep: InlinedModule }> => {
    if (!specifier.startsWith("./") && !specifier.startsWith("../"))
      throw new CliError(
        `cannot bundle: unsupported import "${specifier}" in ${relPath} (relative src + contract sql/fail only)`,
      );
    const depAbs = resolve(dirname(join(app.dir, relPath)), specifier);
    const srcRoot = join(app.dir, "src");
    if (depAbs !== srcRoot && !depAbs.startsWith(srcRoot + sep))
      throw new CliError(
        `cannot bundle: relative import "${specifier}" in ${relPath} escapes app src/`,
      );
    const depRel = posix(depAbs.slice(app.dir.length + 1)).replace(/\.js$/, ".ts");
    const isNew = !seen.has(depRel);
    const dep = await inlineModule(depRel, app, seen, [...stack, relPath]);
    if (isNew) depCodes.push(dep.code);
    return { depRel, dep };
  };
  const explicitReturns: { exported: string; expr: string; origin: string }[] = [];
  const starDeps: { depRel: string; dep: InlinedModule }[] = [];
  let contractStar = false;
  const addLocal = (local: string, origin: string): void => {
    if (localOrigins.has(local))
      throw new CliError(`cannot bundle: duplicate import binding "${local}" in ${relPath}`);
    localOrigins.set(local, origin);
  };
  // Imports, side-effect imports, and re-exports in source order:
  // dependency evaluation order matches the original module exactly.
  for (const depStmt of depStmts) {
    if (depStmt.kind === "import") {
      const imp = depStmt.spec;
      if (imp.specifier === "@edgecap/contract") {
        if (imp.defaultBinding)
          throw new CliError(
            `cannot bundle: @edgecap/contract has no default export (imported as "${imp.defaultBinding}" in ${relPath})`,
          );
        for (const b of imp.bindings) {
          if (b.imported !== "sql" && b.imported !== "fail")
            throw new CliError(
              `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
            );
          prelude.push(
            `const ${b.local} = ${extRef(b.imported === "sql" ? "__contractSql" : "__contractFail")};`,
          );
          addLocal(b.local, `@edgecap/contract:${b.imported}`);
        }
        // Namespace import: the local bundle's contract runtime is
        // { sql, fail }; define the namespace so wrapped calls like
        // ((ec)["fail"])(415, ...) resolve instead of ReferenceError.
        if (imp.namespaceBinding) {
          prelude.push(`const ${imp.namespaceBinding} = ${extRef("__contract")};`);
          addLocal(imp.namespaceBinding, `${relPath}:${imp.namespaceBinding}:*import*`);
        }
        continue;
      }
      const { depRel, dep } = await inlineDep(imp.specifier);
      const depNs = extRef(dep.ownNamespace);
      for (const b of imp.bindings) {
        if (dep.ambiguousExportNames.has(b.imported))
          throw new CliError(`cannot bundle: "${b.imported}" is ambiguous in ${depRel} (imported from ${relPath})`);
        if (dep.unsupportedExportNames.has(b.imported))
          throw new CliError(
            `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
          );
        if (!dep.exportNames.includes(b.imported))
          throw new CliError(
            `cannot bundle: "${b.imported}" is not exported by ${depRel} (imported from ${relPath})`,
          );
        liveBindings.set(b.local, memberExpr(depNs, b.imported));
        addLocal(b.local, dep.exportOrigins.get(b.imported) ?? `${depRel}:${b.imported}`);
      }
      if (imp.defaultBinding) {
        if (!dep.exportNames.includes("default"))
          throw new CliError(
            `cannot bundle: ${depRel} has no default export (imported from ${relPath})`,
          );
        liveBindings.set(imp.defaultBinding, `${depNs}.default`);
        addLocal(
          imp.defaultBinding,
          dep.exportOrigins.get("default") ?? `${depRel}:default`,
        );
      }
      if (imp.namespaceBinding) {
        prelude.push(`const ${imp.namespaceBinding} = ${depNs};`);
        addLocal(imp.namespaceBinding, `${relPath}:${imp.namespaceBinding}:*import*`);
      }
      continue;
    }
    // Re-exports (barrels): `export * from`, `export * as ns from`, and
    // `export { a, b as c } from` inline the dependency and merge its
    // exports into this namespace instead of leaving `export` inside
    // the IIFE (which made the whole bundle unloadable).
    const re = depStmt.spec;
    if (re.specifier === "@edgecap/contract") {
      if (re.star) {
        contractStar = true;
      } else if (re.namespaceExport !== undefined) {
        explicitReturns.push({
          exported: re.namespaceExport,
          expr: extRef("__contract"),
          origin: `${relPath}:${re.namespaceExport}:*export*`,
        });
      } else {
        for (const b of re.bindings) {
          if (b.imported !== "sql" && b.imported !== "fail")
            throw new CliError(
              `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
            );
          explicitReturns.push({
            exported: b.local,
            expr: extRef(b.imported === "sql" ? "__contractSql" : "__contractFail"),
            origin: `@edgecap/contract:${b.imported}`,
          });
        }
      }
      continue;
    }
    const { depRel, dep } = await inlineDep(re.specifier);
    if (re.star) {
      if (!starDeps.some((s) => s.depRel === depRel)) starDeps.push({ depRel, dep });
    } else if (re.namespaceExport !== undefined) {
      explicitReturns.push({
        exported: re.namespaceExport,
        expr: extRef(dep.ownNamespace),
        origin: `${relPath}:${re.namespaceExport}:*export*`,
      });
    } else {
      for (const b of re.bindings) {
        if (dep.ambiguousExportNames.has(b.imported))
          throw new CliError(`cannot bundle: "${b.imported}" is ambiguous in ${depRel} (re-exported from ${relPath})`);
        if (dep.unsupportedExportNames.has(b.imported))
          throw new CliError(
            `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
          );
        if (!dep.exportNames.includes(b.imported))
          throw new CliError(
            `cannot bundle: "${b.imported}" is not exported by ${depRel} (re-exported from ${relPath})`,
          );
        explicitReturns.push({
          exported: b.local,
          expr: memberExpr(extRef(dep.ownNamespace), b.imported),
          origin: dep.exportOrigins.get(b.imported) ?? `${depRel}:${b.imported}`,
        });
      }
    }
  }
  // `export { default as x }` refers to this module's default binding,
  // however it was declared.
  const listDefaultLocal = exportNames.find((e) => e.exported === "default")?.local;
  // Canonical default identity is the declaration-local binding when
  // there is one: `export default function handler() {}` plus
  // `export { handler }` is ONE binding, so a diamond re-exporting it
  // as `default as handler` via one barrel and `handler` via another
  // is unambiguous. Recording `module:default` vs `module:handler`
  // made that valid diamond false-ambiguous and dropped the handler.
  // Anonymous/expression defaults keep the synthetic module:default.
  const defaultOrigin =
    defaultExpr !== undefined && declaredNames.includes(defaultExpr)
      ? (localOrigins.get(defaultExpr) ?? `${relPath}:${defaultExpr}`)
      : listDefaultLocal !== undefined && listDefaultLocal !== "default"
        ? (localOrigins.get(listDefaultLocal) ?? `${relPath}:${listDefaultLocal}`)
        : `${relPath}:default`;
  for (const e of exportNames) {
    let expr = e.local;
    if (e.local === "default") {
      const resolved =
        defaultExpr ?? (listDefaultLocal !== "default" ? listDefaultLocal : undefined);
      if (resolved === undefined)
        throw new CliError(
          `cannot bundle: "default" is not defined in ${relPath} (exported as "${e.exported}")`,
        );
      expr = resolved;
    } else if (!localOrigins.has(e.local) && !declaredNames.includes(e.local)) {
      // `export { missing }` must fail closed here, not ship a bundle
      // that throws ReferenceError when the namespace IIFE runs.
      throw new CliError(
        `cannot bundle: "${e.local}" is not defined in ${relPath} (exported as "${e.exported}")`,
      );
    }
    explicitReturns.push({
      exported: e.exported,
      expr: liveBindings.get(expr) ?? expr,
      origin: e.local === "default"
        ? defaultOrigin
        : (localOrigins.get(e.local) ?? `${relPath}:${e.local}`),
    });
  }
  if (hasDefault)
    explicitReturns.push({
      exported: "default",
      expr: liveBindings.get(defaultExpr ?? "__default") ??
        defaultExpr ?? "__default",
      origin: defaultOrigin,
    });
  {
    const seenExports = new Set<string>();
    for (const e of explicitReturns) {
      if (seenExports.has(e.exported))
        throw new CliError(
          `cannot bundle: duplicate export "${e.exported}" in ${relPath}`,
        );
      seenExports.add(e.exported);
    }
  }
  // Star merge: explicit exports win, `default` never forwards, and a
  // name provided by two different bindings is ambiguous (excluded,
  // matching ESM) instead of silently taking the last star.
  const explicitNames = new Set(explicitReturns.map((e) => e.exported));
  const starCandidates = new Map<string, { expr: string; origin: string; unsupported?: boolean }[]>();
  const inheritedAmbiguities = new Set<string>();
  if (contractStar) {
    // Track ALL contract export origins for star ambiguity agreement
    // with checker/compiler/native ESM. Only sql/fail have local
    // runtime; defineApp/route/s are unsupported: omitted when a
    // relative star collides, named import/re-export rejects, and
    // namespace access throws via getter (never an observable stub
    // value whose typeof/identity could be read).
    for (const name of ["defineApp", "route", "s", "sql", "fail"])
      if (!explicitNames.has(name))
        starCandidates.set(name, [{
          expr: extRef(name === "sql" ? "__contractSql" : "__contractFail"),
          origin: `@edgecap/contract:${name}`,
          unsupported: name !== "sql" && name !== "fail",
        }]);
  }
  for (const { depRel, dep } of starDeps) {
    for (const name of dep.ambiguousExportNames) {
      if (!explicitNames.has(name)) inheritedAmbiguities.add(name);
    }
    for (const name of dep.exportNames) {
      if (name === "default" || explicitNames.has(name)) continue;
      const origin = dep.exportOrigins.get(name) ?? `${depRel}:${name}`;
      const list = starCandidates.get(name) ?? [];
      if (!list.some((c) => c.origin === origin))
        list.push({
          expr: memberExpr(extRef(dep.ownNamespace), name), origin,
          unsupported: dep.unsupportedExportNames.has(name),
        });
      starCandidates.set(name, list);
    }
  }
  for (const [name, list] of starCandidates)
    if (list.length > 1) inheritedAmbiguities.add(name);
  const unsupportedExportNames = new Set<string>();
  // Getters, not snapshots: exported let/function reassignment by an
  // updater must be visible through the namespace (ESM live binding).
  const returns = [
    ...explicitReturns.map((e) => `${keyExpr(e.exported)}: () => ${e.expr}`),
    // Unsupported contract names are omitted from the namespace
    // value (matching the direct __contract namespace, sql/fail
    // only) so spread/keys reading supported names works; named
    // import/re-export still rejects via unsupportedExportNames.
    ...[...starCandidates.entries()]
      .filter(([name, list]) => list.length === 1 && !inheritedAmbiguities.has(name) &&
        !list[0]!.unsupported)
      .map(([name, list]) => `${keyExpr(name)}: () => ${list[0]!.expr}`),
  ];
  const exportOrigins = new Map<string, string>();
  for (const e of explicitReturns) exportOrigins.set(e.exported, e.origin);
  for (const [name, list] of starCandidates)
    if (list.length === 1 && !inheritedAmbiguities.has(name)) {
      exportOrigins.set(name, list[0]!.origin);
      if (list[0]!.unsupported) unsupportedExportNames.add(name);
    }
  const nsName = `__mod_${seen.size}`;
  // Module-namespace exotic emulation: live thunk entries behind a
  // Proxy reporting data descriptors (value/writable/enumerable,
  // non-configurable), frozen against writes, null prototype,
  // Symbol.toStringTag "Module". Factory is captured as an IIFE
  // argument evaluated at bundle top level, so no generated helper
  // name can capture an ambient user reference.
  const nsFactory = extArg(
    `(e) => { const t = { __proto__: null }; ` +
    `Object.defineProperty(t, Symbol.toStringTag, ` +
    `{ value: "Module", writable: false, enumerable: false, configurable: false }); ` +
    `for (const k of Object.keys(e)) Object.defineProperty(t, k, ` +
    `{ value: undefined, writable: true, enumerable: true, configurable: false }); ` +
    `Object.preventExtensions(t); ` +
    `const has = (p) => Object.prototype.hasOwnProperty.call(e, p); ` +
    `return new Proxy(t, { ` +
    `get: (_t, p) => p === Symbol.toStringTag ? "Module" : has(p) ? e[p]() : undefined, ` +
    `has: (_t, p) => has(p), ` +
    `ownKeys: () => [...Object.keys(e).sort(), Symbol.toStringTag], ` +
    `getOwnPropertyDescriptor: (_t, p) => p === Symbol.toStringTag ? ` +
    `{ value: "Module", writable: false, enumerable: false, configurable: false } : has(p) ? ` +
    `{ value: e[p](), writable: true, enumerable: true, configurable: false } : undefined, ` +
    `set: () => false, defineProperty: () => false, ` +
    `deleteProperty: () => false, setPrototypeOf: () => false }); }`,
    "__ns",
  );
  const liveBody = rewriteLiveImports(body, liveBindings, relPath);
  const code =
    [...depCodes, `const ${nsName} = ((${[...extAliases.values()].join(", ")}) => {\n${prelude.join("\n")}\n${liveBody}\nreturn ${nsFactory}({ __proto__: null, ${returns.join(", ")} });\n})(${[...extAliases.keys()].join(", ")});`].join("\n");
  const inlined: InlinedModule = {
    ownNamespace: nsName,
    code,
    exportNames: [...exportOrigins.keys()],
    exportOrigins,
    ambiguousExportNames: inheritedAmbiguities,
    unsupportedExportNames,
  };
  seen.set(relPath, inlined);
  return inlined;
}

const AUTH_STUB = `
// LOCAL-ONLY auth stub (edgecap dev): seeded local session by SHA-256
// token hash against local D1 sessions/users. Injected only when no real
// EDGECAP_AUTH binding exists. Never deploy this bundle as-is.
function __localAuth(env) {
  return {
    async resolve(tokenHash) {
      if (!env || !env.DB) return null;
      try {
        const row = await env.DB.prepare(
          "SELECT u.id AS id, u.role AS role FROM sessions s " +
          "JOIN users u ON u.id = s.user_id " +
          "WHERE s.token_hash = ? AND s.revoked_at IS NULL " +
          "AND s.expires_at > CAST(strftime('%s','now') AS INTEGER)"
        ).bind(tokenHash).first();
        return row ? { id: row.id, role: row.role } : null;
      } catch { return null; }
    },
  };
}
export default {
  fetch(request, env, ctx) {
    const withAuth = env && env.EDGECAP_AUTH ? env : { ...env, EDGECAP_AUTH: __localAuth(env) };
    return __edgecapWorker.fetch(request, withAuth, ctx);
  },
};
`;

export async function bundleWorker(
  app: AppSources,
  emitted: { code: string; validators: string },
): Promise<string> {
  const seen = new Map<string, InlinedModule>();
  const modules: string[] = [];
  const bindings: string[] = [];
  const emittedJs = transpile(emitted.code);
  for (const imp of parseImports(emittedJs, ".edge/worker.js")) {
    if (imp.specifier === "./validators.js") continue;
    // The compiler emits a default import for a default-exported
    // handler (`import alias from "..."`), named imports otherwise;
    // both (and namespace) must bundle. Only a bare side-effect
    // import is not a generated shape.
    if (
      imp.defaultBinding === undefined &&
      imp.namespaceBinding === undefined &&
      imp.bindings.length === 0
    )
      throw new CliError(
        `cannot bundle: unsupported generated import form "${imp.specifier}"`,
      );
    const depAbs = resolve(join(app.dir, ".edge"), imp.specifier);
    const srcRoot = join(app.dir, "src");
    if (!depAbs.startsWith(srcRoot + sep))
      throw new CliError(
        `cannot bundle: generated import "${imp.specifier}" escapes app src/`,
      );
    const depRel = posix(depAbs.slice(app.dir.length + 1)).replace(/\.js$/, ".ts");
    const isNew = !seen.has(depRel);
    const inlined = await inlineModule(depRel, app, seen, []);
    if (isNew) modules.push(inlined.code);
    for (const b of imp.bindings) {
      if (inlined.unsupportedExportNames.has(b.imported))
        throw new CliError(
          `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
        );
      if (!inlined.exportNames.includes(b.imported))
        throw new CliError(
          `cannot bundle: "${b.imported}" is not exported by ${depRel} (generated worker import)`,
        );
      bindings.push(`const ${b.local} = ${memberExpr(inlined.ownNamespace, b.imported)};`);
    }
    if (imp.defaultBinding !== undefined) {
      if (!inlined.exportNames.includes("default"))
        throw new CliError(
          `cannot bundle: ${depRel} has no default export (generated worker import)`,
        );
      bindings.push(`const ${imp.defaultBinding} = ${inlined.ownNamespace}.default;`);
    }
    if (imp.namespaceBinding !== undefined)
      bindings.push(`const ${imp.namespaceBinding} = ${inlined.ownNamespace};`);
  }
  const validatorsInner = transformModuleBody(
    transpile(emitted.validators),
    ".edge/validators.js",
  ).body;
  // Namespace-wrapped: validators and worker both define ROUTES etc.
  const validatorsBody =
    `const __validators = (() => {\n${validatorsInner}\nreturn { validateInput };\n})();\n` +
    `const validateInput = __validators.validateInput;`;
  const worker = transformModuleBody(
    emittedJs,
    ".edge/worker.js",
    "__edgecapWorker",
    /* exactDefaultName */ true,
  );
  if (!worker.hasDefault)
    throw new CliError("cannot bundle: generated worker shape not recognized");
  const bundle = [
    "// Generated by edgecap build — deterministic local bundle. Do not edit.",
    "// LOCAL ONLY: includes the dev auth stub. Deploy path is a separate gate.",
    await loadContractHelpers(),
    ...modules,
    ...bindings,
    validatorsBody,
    worker.body,
    AUTH_STUB,
  ].join("\n");
  // AST leftover check: only the auth stub's `export default` may remain.
  for (const stmt of parseJsModule(bundle, "bundle.js").statements)
    if (ts.isImportDeclaration(stmt))
      throw new CliError("cannot bundle: unresolved import left in bundle");
  return bundle;
}

// ------------------------------------------------------------------- build
export interface BuildOutcome {
  check: CheckOutcome;
  outDir: string;
  files: string[];
  bundleSha256: string;
}

export async function buildApp(app: AppSources): Promise<BuildOutcome> {
  const check = checkApp(app);
  if (!check.ok || !check.manifest || !check.manifestJson) {
    const errors = check.diagnostics.filter((d) => d.severity === "error");
    throw new CliError(`build refused: ${errors.length} checker/compiler error(s); run \`edgecap check\``);
  }
  const emitted = emitWorker(check.manifest);
  const bundle = await bundleWorker(app, emitted);
  const outDir = join(app.dir, ".edge");
  await mkdir(outDir, { recursive: true });
  const outputs: Record<string, string> = {
    "worker.ts": emitted.code,
    "validators.ts": emitted.validators,
    "client.ts": emitted.client,
    "manifest.json": check.manifestJson,
    "bundle.js": bundle,
  };
  for (const [name, content] of Object.entries(outputs))
    await writeFile(join(outDir, name), content);
  return {
    check,
    outDir,
    files: Object.keys(outputs).sort(),
    bundleSha256: createHash("sha256").update(bundle).digest("hex"),
  };
}

// --------------------------------------------------------------------- dev
export interface DevServer {
  url: string;
  handle: DevHandle;
  sessionToken?: string;
  close(): Promise<void>;
}

export async function startDevServer(options: {
  dir: string;
  entry?: string;
  port?: number;
  seedSql?: string;
  seedOwner?: boolean;
  watch?: boolean;
  io?: CliIo;
}): Promise<DevServer> {
  const io = options.io ?? defaultIo();
  const app = await loadApp(options.dir, options.entry);
  const built = await buildApp(app);
  const bundle = await readFile(join(built.outDir, "bundle.js"), "utf8");
  const migrations = await loadAppMigrations(app.dir);
  let assetsDir: string | undefined;
  try {
    await stat(join(app.dir, "public"));
    assetsDir = join(app.dir, "public");
  } catch {
    assetsDir = undefined;
  }
  const quotaBudgets: Record<string, { internal: number; external: number; maxBytes: number }> = {};
  for (const r of built.check.manifest!.routes) quotaBudgets[`${r.method} ${r.path}`] = r.budget;
  const handle = await createDev({
    script: bundle,
    stateDir: join(app.dir, ".edgecap"),
    migrations,
    ...(options.seedSql !== undefined ? { seedSql: options.seedSql } : {}),
    ...(assetsDir ? { assetsDir } : {}),
    quotaBudgets,
    env: io.env,
  });

  let sessionToken: string | undefined;
  if (options.seedOwner) {
    sessionToken = `local-${randomBytes(18).toString("hex")}`;
    const tokenHash = createHash("sha256").update(sessionToken).digest("hex");
    try {
      await handle.db.prepare(
        "INSERT INTO users (id, email, role, password_hash, created_at) VALUES " +
          "('local-owner', 'owner@local.test', 'owner', 'local-only-no-password', " +
          "CAST(strftime('%s','now') AS INTEGER)) ON CONFLICT(id) DO NOTHING",
      ).run();
      await handle.db.prepare(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, revoked_at) VALUES " +
          "(?, 'local-owner', CAST(strftime('%s','now') AS INTEGER), " +
          "CAST(strftime('%s','now') AS INTEGER) + 86400, NULL)",
      ).bind(tokenHash).run();
    } catch (err) {
      sessionToken = undefined;
      io.stderr(
        `warning: --seed-owner skipped (users/sessions tables unavailable): ${err instanceof Error ? err.message : String(err)}\n`,
      );
    }
  }

  let watchSession: { close(): void } | undefined;
  if (options.watch) {
    watchSession = handle.watch({
      paths: [join(app.dir, "src"), join(app.dir, "migrations")],
      build: async () => {
        const fresh = await loadApp(app.dir, app.entry);
        const outcome = checkApp(fresh);
        if (!outcome.ok || !outcome.manifest)
          return {
            script: bundle,
            diagnostics: outcome.diagnostics
              .filter((d) => d.severity === "error")
              .map((d) => ({
                code: d.code,
                severity: "error" as const,
                message: d.reason,
                fix: d.suggestedFix,
              })),
          };
        const rebuilt = await buildApp(fresh);
        return {
          script: await readFile(join(rebuilt.outDir, "bundle.js"), "utf8"),
          migrations: await loadAppMigrations(app.dir),
        };
      },
    });
  }

  const server: Server = createServer((req, res) => {
    void (async () => {
      try {
        // Localhost bridge only: the whole request is buffered here before
        // the worker's streaming cap sees it, so dev is NOT proof of
        // streaming-budget behaviour. The auth stub above is likewise
        // local-only and must never be deployed.
        const chunks: Buffer[] = [];
        for await (const chunk of req) chunks.push(chunk as Buffer);
        const body = Buffer.concat(chunks);
        const response = await handle.fetch(`http://127.0.0.1${req.url ?? "/"}`, {
          method: req.method ?? "GET",
          headers: req.headers as Record<string, string>,
          ...(body.length > 0 && req.method !== "GET" && req.method !== "HEAD" ? { body } : {}),
        });
        res.writeHead(response.status, Object.fromEntries(response.headers));
        res.end(Buffer.from(await response.arrayBuffer()));
      } catch (err) {
        res.writeHead(500, { "content-type": "text/plain" });
        res.end(`edgecap dev error: ${err instanceof Error ? err.message : String(err)}`);
      }
    })();
  });
  await new Promise<void>((r) => server.listen(options.port ?? 8787, "127.0.0.1", r));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : options.port;
  return {
    url: `http://127.0.0.1:${port}`,
    handle,
    ...(sessionToken ? { sessionToken } : {}),
    async close() {
      watchSession?.close();
      await new Promise<void>((r) => server.close(() => r()));
      await handle.dispose();
    },
  };
}

// ------------------------------------------------------------- export/import
async function collectFiles(dir: string, sub: string, prefix: string): Promise<ExportFile[]> {
  const out: ExportFile[] = [];
  const walk = async (current: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(current, e.name);
      if (e.isDirectory()) await walk(full);
      else
        out.push({
          path: `${prefix}/${posix(full.slice(join(dir, sub).length + 1))}`,
          data: await readFile(full),
        });
    }
  };
  await walk(join(dir, sub));
  return out;
}

async function exportCommand(app: AppSources, args: Args, io: CliIo): Promise<number> {
  const check = checkApp(app);
  if (!check.manifestJson)
    throw new CliError("export refused: app does not extract; run `edgecap check`");
  const name =
    flagStr(args, "name") ??
    app.dir.split(sep).filter(Boolean).pop()?.toLowerCase().replace(/[^a-z0-9-]/g, "-") ??
    "app";
  let database: { schemaVersion: number; tables: Record<string, SqlRow[]> } | undefined;
  if (args.flags["with-db"]) {
    const handle = await createDev({
      script: "export default { fetch: () => new Response('export') };",
      stateDir: join(app.dir, ".edgecap"),
      env: io.env,
    });
    try {
      // Explicit presence check first: only a confirmed-absent optional
      // table may be omitted. Any other read failure (existing table/view
      // that errors, presence query itself failing) aborts BEFORE the
      // archive is written — never a silently partial export.
      let present: Set<string>;
      try {
        const placeholders = EXPORTABLE_TABLES.map(() => "?").join(", ");
        const { results } = await handle.db
          .prepare(
            `SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name IN (${placeholders})`,
          )
          .bind(...EXPORTABLE_TABLES)
          .all<{ name: string }>();
        present = new Set(results.map((r) => r.name));
      } catch (err) {
        throw new CliError(
          `export --with-db refused: cannot determine which tables exist (${err instanceof Error ? err.message : String(err)}); no archive written`,
        );
      }
      const tables: Record<string, SqlRow[]> = {};
      for (const table of EXPORTABLE_TABLES) {
        if (!present.has(table)) continue; // confirmed absent optional table
        try {
          const { results } = await handle.db
            .prepare(`SELECT * FROM "${table}"`)
            .all<Record<string, unknown>>();
          tables[table] = results as SqlRow[];
        } catch (err) {
          throw new CliError(
            `export --with-db refused: reading existing table "${table}" failed (${err instanceof Error ? err.message : String(err)}); no archive written`,
          );
        }
      }
      database = { schemaVersion: 1, tables };
    } finally {
      await handle.dispose();
    }
  }
  const zip = exportAppZip({
    appName: name,
    source: Object.entries(app.files).sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([path, data]) => ({ path, data })),
    manifest: check.manifestJson,
    migrations: await collectFiles(app.dir, "migrations", "migrations"),
    assets: await collectFiles(app.dir, "public", "public"),
    ...(database ? { database } : {}),
  });
  const out = resolve(io.cwd, flagStr(args, "out") ?? `${name}.zip`);
  await writeFile(out, zip);
  io.stdout(`exported ${out} (${zip.length} bytes${database ? ", with local DB rows" : ""})\n`);
  return 0;
}

/**
 * Ensure every existing ancestor component of `dir` is a real directory
 * (never a symlink) and create missing ones one level at a time, so a
 * pre-existing symlink parent cannot redirect the import outside the
 * selected output. Returns nothing; throws CliError on any symlink or
 * non-directory component.
 */
async function ensureRealParentDir(dir: string): Promise<void> {
  const parts = dir.split(sep).filter(Boolean);
  let current: string = sep;
  for (const part of parts) {
    current = join(current, part);
    let info;
    try {
      info = await lstat(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      try {
        await mkdir(current);
        continue;
      } catch (mkdirErr) {
        if ((mkdirErr as NodeJS.ErrnoException).code !== "EEXIST") throw mkdirErr;
        info = await lstat(current); // raced creation: re-validate below
      }
    }
    if (info.isSymbolicLink())
      throw new CliError(`import refused: output path traverses a symlink: ${current}`);
    if (!info.isDirectory())
      throw new CliError(`import refused: output parent is not a directory: ${current}`);
  }
}

async function importCommand(args: Args, io: CliIo): Promise<number> {
  const input = flagStr(args, "in");
  if (!input) throw new CliError("import requires --in <file.zip>", 2);
  const imported = importAppZip(await readFile(resolve(io.cwd, input)));
  const outDir = resolve(io.cwd, flagStr(args, "out") ?? imported.appName);
  if (outDir === sep) throw new CliError("import refused: output dir is the filesystem root");

  // Validate the whole archive shape before touching the filesystem:
  // safe relative paths, no file/directory prefix conflicts.
  const entries = [...imported.files.entries()]
    .filter(([path]) => path !== "edgecap-export.json" && path !== "README-EXPORT.md")
    .sort(([a], [b]) => (a < b ? -1 : 1));
  const filePaths = new Set<string>();
  const dirPaths = new Set<string>();
  for (const [path] of entries) {
    const segments = path.split("/");
    if (
      path.startsWith("/") ||
      segments.some((s) => s === "" || s === "." || s === "..")
    )
      throw new CliError(`import refused: path escapes output dir: ${path}`);
    if (dirPaths.has(path))
      throw new CliError(`import refused: archive path conflicts with directory: ${path}`);
    for (let i = 1; i < segments.length; i++) {
      const prefix = segments.slice(0, i).join("/");
      if (filePaths.has(prefix))
        throw new CliError(`import refused: archive path conflicts with file: ${path}`);
      dirPaths.add(prefix);
    }
    filePaths.add(path);
  }

  // Destination must be absent (incl. no dangling symlink, which lstat
  // sees) or an existing EMPTY real directory. Anything else — symlink,
  // file, non-empty dir — is refused without writing anywhere.
  const parent = dirname(outDir);
  await ensureRealParentDir(parent);
  try {
    const info = await lstat(outDir);
    if (info.isSymbolicLink())
      throw new CliError(`import refused: output is a symlink, not following it: ${outDir}`);
    if (!info.isDirectory())
      throw new CliError(`import refused: output exists and is not a directory: ${outDir}`);
    if ((await readdir(outDir)).length > 0)
      throw new CliError(`import refused: output dir exists and is not empty, not overwriting: ${outDir}`);
  } catch (err) {
    if (err instanceof CliError) throw err;
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  // Stage the entire archive in a fresh same-parent directory with
  // exclusive file creation, then atomically publish by rename. Rename
  // onto a symlink or non-empty dir fails, so a destination swapped in
  // after the check above is never clobbered or followed; at worst an
  // empty directory created in the race window is replaced.
  const staging = await mkdtemp(join(parent, `.${basename(outDir)}.import-`));
  try {
    for (const [path, data] of entries) {
      const dest = join(staging, ...path.split("/"));
      await mkdir(dirname(dest), { recursive: true });
      await writeFile(dest, data, { flag: "wx" });
    }
    // mkdtemp is 0700; publish with normal umask directory permissions.
    await chmod(staging, 0o777 & ~process.umask());
    await rename(staging, outDir);
  } catch (err) {
    await rm(staging, { recursive: true, force: true }).catch(() => undefined);
    if (err instanceof CliError) throw err;
    throw new CliError(
      `import refused: could not publish to ${outDir} without overwriting (${err instanceof Error ? err.message : String(err)})`,
    );
  }
  io.stdout(
    `imported ${imported.appName} -> ${outDir}` +
      `${imported.database ? " (db/data.sql included; apply via dev seed/import)" : ""}\n`,
  );
  return 0;
}

// ------------------------------------------------------------------ doctor
export function doctorReport(app: AppSources, check: CheckOutcome): Record<string, unknown> {
  const routes = check.manifest?.routes ?? [];
  const authModes = [...new Set(routes.map((r) =>
    typeof r.auth === "string" ? r.auth : `role:${r.auth.role}`))].sort();
  return {
    node: process.version,
    nodeOk: Number(process.versions.node.split(".")[0]) >= 22,
    dir: app.dir,
    entry: app.entry,
    routes: routes.length,
    authModes,
    budget: {
      maxInternal: Math.max(0, ...routes.map((r) => r.budget.internal)),
      maxExternal: Math.max(0, ...routes.map((r) => r.budget.external)),
      maxBytes: Math.max(0, ...routes.map((r) => r.budget.maxBytes)),
      freeLimits: { cpuMs: 10, externalSubrequests: 50, internalSubrequests: 1000, kvWritesPerDay: 1000, d1Databases: 10 },
    },
    warnings: [
      ...(authModes.some((m) => m !== "public")
        ? ["auth routes present: password login is OFF by default (PBKDF2-600k ~156ms >> 10ms Free CPU); use passkey/identity, local dev resolves seeded sessions only"]
        : []),
      "local only: no live Cloudflare deploy in this CLI build",
    ],
    checkOk: check.ok,
    errors: check.diagnostics.filter((d) => d.severity === "error").length,
  };
}

// --------------------------------------------------------------------- main
export async function runCli(argv: string[], io: CliIo = defaultIo()): Promise<number> {
  try {
    const args = parseArgs(argv);
    const json = args.flags.json === true;
    if (args.command === "" || args.command === "help" || args.flags.help) {
      io.stdout(USAGE);
      return args.command === "" ? 2 : 0;
    }
    if (args.command === "deploy") {
      io.stderr(
        "edgecap deploy: NOT IMPLEMENTED in this local CLI build.\n" +
          "Live Cloudflare deploy/OAuth/publish is a separate approval gate; " +
          "nothing was sent anywhere. Use check/build/dev/export locally.\n",
      );
      return 2;
    }
    if (args.command === "import") return await importCommand(args, io);

    const dir = resolve(io.cwd, flagStr(args, "dir") ?? ".");
    const entry = flagStr(args, "entry") ?? "src/app.ts";
    const app = await loadApp(dir, entry);

    switch (args.command) {
      case "check": {
        const outcome = checkApp(app);
        printDiagnostics(io, outcome, json);
        if (!outcome.ok) return 1;
        if (args.flags.strict && outcome.diagnostics.length > 0) return 1;
        return 0;
      }
      case "build": {
        const outcome = checkApp(app);
        if (!outcome.ok) {
          printDiagnostics(io, outcome, json);
          return 1;
        }
        const built = await buildApp(app);
        if (json)
          io.stdout(JSON.stringify(
            { ok: true, outDir: built.outDir, files: built.files, bundleSha256: built.bundleSha256 },
            null, 2) + "\n");
        else
          io.stdout(`built ${built.files.join(", ")} -> ${built.outDir}\nbundle sha256 ${built.bundleSha256}\n`);
        return 0;
      }
      case "dev": {
        const seedFile = flagStr(args, "seed");
        const server = await startDevServer({
          dir,
          entry,
          port: Number(flagStr(args, "port") ?? 8787),
          watch: true,
          seedOwner: args.flags["seed-owner"] === true,
          io,
          ...(seedFile ? { seedSql: await readFile(resolve(io.cwd, seedFile), "utf8") } : {}),
        });
        io.stdout(`edgecap dev ${server.url}  (HUD ${server.url}/__edgecap/hud)\n`);
        if (server.sessionToken)
          io.stdout(
            `local owner session cookie: edgecap_session=${server.sessionToken}\n` +
              `(localhost only, expires in 24h, stored hashed in local D1)\n`,
          );
        await new Promise<void>((resolveWait) => {
          process.once("SIGINT", () => resolveWait());
          process.once("SIGTERM", () => resolveWait());
        });
        await server.close();
        return 0;
      }
      case "export":
        return await exportCommand(app, args, io);
      case "doctor": {
        const report = doctorReport(app, checkApp(app));
        if (json) io.stdout(JSON.stringify(report, null, 2) + "\n");
        else {
          const budget = report.budget as { maxInternal: number; maxExternal: number; maxBytes: number };
          io.stdout(
            `node ${report.node} (${report.nodeOk ? "ok" : "NEED >=22"})\n` +
              `app ${report.dir} entry ${report.entry} routes ${report.routes}\n` +
              `auth modes: ${(report.authModes as string[]).join(", ") || "none"}\n` +
              `budget max internal ${budget.maxInternal}/1000 external ${budget.maxExternal}/50 bytes ${budget.maxBytes}\n`,
          );
          for (const w of report.warnings as string[]) io.stdout(`warning: ${w}\n`);
        }
        return report.nodeOk && report.checkOk ? 0 : 1;
      }
      default:
        io.stderr(`unknown command: ${args.command}\n${USAGE}`);
        return 2;
    }
  } catch (err) {
    if (err instanceof CliError) {
      io.stderr(`error: ${err.message}\n`);
      return err.exitCode;
    }
    io.stderr(`error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) process.exitCode = await runCli(process.argv.slice(2));
