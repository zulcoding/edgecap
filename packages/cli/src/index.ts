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
  return source
    .replace(
      /from\s+(["'])(?:[^"']*contract\/src\/index\.js|@edgecap\/contract)\1/g,
      'from "@edgecap/contract"',
    )
    .replace(
      /^import\s+(["'])(?:[^"']*contract\/src\/index\.js|@edgecap\/contract)\1/gm,
      'import "@edgecap/contract"',
    );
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

interface ImportSpec { clause: string; specifier: string }
function parseImports(js: string): ImportSpec[] {
  // Single- and double-quoted specifiers both survive TS transpile;
  // matching only double quotes silently dropped single-quoted imports.
  return [...js.matchAll(/^import\s+(.+?)\s+from\s+(["'])([^"']+)\2;?\s*$/gm)].map((m) => ({
    clause: m[1]!.trim(),
    specifier: m[3]!,
  }));
}
function namedBindings(clause: string): { imported: string; local: string }[] {
  const inner = clause.match(/\{([^}]*)\}/)?.[1];
  if (inner === undefined) return [];
  return inner.split(",").map((s) => s.trim()).filter(Boolean).map((part) => {
    const [imported, local] = part.split(/\s+as\s+/);
    const unquote = (name: string): string =>
      name.trim().replace(/^(["'])(.*)\1$/, "$2");
    return { imported: unquote(imported!), local: unquote(local ?? imported!) };
  });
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
      parts.push(
        transpile(source)
          .replace(/^import[\s\S]*?;\s*$/gm, "")
          .replace(/^export\s+(?=(?:async\s+)?function|const|let|class)/gm, "")
          .replace(/^export\s*\{[^}]*\};?\s*$/gm, ""),
      );
    }
    // Namespace-wrapped: generated worker defines its own fail() helper.
    return (
      `const __contract = (() => {\n${parts.join("\n")}\nreturn { sql, fail };\n})();\n` +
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
}

const IDENT_RE = /^[A-Za-z_$][\w$]*$/;
const memberExpr = (ns: string, name: string): string =>
  IDENT_RE.test(name) ? `${ns}.${name}` : `${ns}[${JSON.stringify(name)}]`;
const keyExpr = (name: string): string =>
  IDENT_RE.test(name) ? name : JSON.stringify(name);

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
  const prelude: string[] = [];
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
  for (const imp of parseImports(js)) {
    const bindings = namedBindings(imp.clause);
    const defaultBinding = imp.clause.startsWith("{")
      ? undefined
      : imp.clause.match(/^([A-Za-z_$][\w$]*)\s*(?:,|$)/)?.[1];
    const nsBinding = imp.clause.match(/\*\s+as\s+([A-Za-z_$][\w$]*)/)?.[1];
    if (imp.specifier === "@edgecap/contract") {
      if (defaultBinding)
        throw new CliError(
          `cannot bundle: @edgecap/contract has no default export (imported as "${defaultBinding}" in ${relPath})`,
        );
      for (const b of bindings) {
        if (b.imported !== "sql" && b.imported !== "fail")
          throw new CliError(
            `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
          );
        prelude.push(
          `const ${b.local} = ${b.imported === "sql" ? "__contractSql" : "__contractFail"};`,
        );
        localOrigins.set(b.local, `@edgecap/contract:${b.imported}`);
      }
      // Namespace import: the local bundle's contract runtime is
      // { sql, fail }; define the namespace so wrapped calls like
      // ((ec)["fail"])(415, ...) resolve instead of ReferenceError.
      if (nsBinding) {
        prelude.push(`const ${nsBinding} = __contract;`);
        localOrigins.set(nsBinding, "@edgecap/contract:*");
      }
      continue;
    }
    const { depRel, dep } = await inlineDep(imp.specifier);
    const depNs = dep.ownNamespace;
    for (const b of bindings) {
      prelude.push(`const ${b.local} = ${memberExpr(depNs, b.imported)};`);
      localOrigins.set(b.local, dep.exportOrigins.get(b.imported) ?? `${depRel}:${b.imported}`);
    }
    if (defaultBinding) {
      prelude.push(`const ${defaultBinding} = ${depNs}.default;`);
      localOrigins.set(defaultBinding, dep.exportOrigins.get("default") ?? `${depRel}:default`);
    }
    if (nsBinding) {
      prelude.push(`const ${nsBinding} = ${depNs};`);
      localOrigins.set(nsBinding, `${depRel}:*`);
    }
  }
  // Side-effect imports evaluate the dependency module.
  for (const m of js.matchAll(/^import\s+(["'])([^"']+)\1;?\s*$/gm)) {
    if (m[2] !== "@edgecap/contract") await inlineDep(m[2]!);
  }
  // Re-exports (barrels): `export * from`, `export * as ns from`, and
  // `export { a, b as c } from` inline the dependency and merge its
  // exports into this namespace instead of leaving `export` inside the
  // IIFE (which made the whole bundle unloadable).
  const explicitReturns: { exported: string; expr: string; origin: string }[] = [];
  const starDeps: { depRel: string; dep: InlinedModule }[] = [];
  const reexportRe =
    /^export\s+(\*|\*\s+as\s+(?:[A-Za-z_$][\w$]*|"[^"]+"|'[^']+')|\{[^}]*\})\s+from\s+(["'])([^"']+)\3;?\s*$/gm;
  for (const m of js.matchAll(reexportRe)) {
    const clause = m[1]!.trim();
    const specifier = m[4]!;
    if (specifier === "@edgecap/contract") {
      if (clause === "*") {
        for (const name of ["sql", "fail"])
          explicitReturns.push({
            exported: name,
            expr: name === "sql" ? "__contractSql" : "__contractFail",
            origin: `@edgecap/contract:${name}`,
          });
      } else if (clause.startsWith("*")) {
        const ns = clause.match(/\*\s+as\s+(?:([A-Za-z_$][\w$]*)|"([^"]+)"|'([^']+)')/)!
          .slice(1).find((g) => g !== undefined)!;
        explicitReturns.push({ exported: ns, expr: "__contract", origin: "@edgecap/contract:*" });
      } else {
        for (const b of namedBindings(clause)) {
          if (b.imported !== "sql" && b.imported !== "fail")
            throw new CliError(
              `cannot bundle: @edgecap/contract export "${b.imported}" has no runtime in the local bundle (only sql/fail)`,
            );
          explicitReturns.push({
            exported: b.local,
            expr: b.imported === "sql" ? "__contractSql" : "__contractFail",
            origin: `@edgecap/contract:${b.imported}`,
          });
        }
      }
      continue;
    }
    const { depRel, dep } = await inlineDep(specifier);
    if (clause === "*") {
      if (!starDeps.some((s) => s.depRel === depRel)) starDeps.push({ depRel, dep });
    } else if (clause.startsWith("*")) {
      const ns = clause.match(/\*\s+as\s+(?:([A-Za-z_$][\w$]*)|"([^"]+)"|'([^']+)')/)!
          .slice(1).find((g) => g !== undefined)!;
      explicitReturns.push({ exported: ns, expr: dep.ownNamespace, origin: `${depRel}:*` });
    } else {
      for (const b of namedBindings(clause)) {
        if (!dep.exportNames.includes(b.imported))
          throw new CliError(
            `cannot bundle: "${b.imported}" is not exported by ${depRel} (re-exported from ${relPath})`,
          );
        explicitReturns.push({
          exported: b.local,
          expr: memberExpr(dep.ownNamespace, b.imported),
          origin: dep.exportOrigins.get(b.imported) ?? `${depRel}:${b.imported}`,
        });
      }
    }
  }
  const exportNames: { local: string; exported: string }[] = [];
  let body = js
    .replace(reexportRe, "")
    .replace(/^import[\s\S]*?;\s*$/gm, "");
  body = body.replace(
    /^export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][\w$]*)/gm,
    (whole, name: string) => {
      exportNames.push({ local: name, exported: name });
      return whole.replace(/^export\s+/, "");
    },
  );
  body = body.replace(/^export\s*\{([^}]*)\};?\s*$/gm, (_w, inner: string) => {
    for (const part of inner.split(",").map((s) => s.trim()).filter(Boolean)) {
      const [local, exported] = part.split(/\s+as\s+/);
      exportNames.push({
        local: local!.trim(),
        exported: (exported ?? local)!.trim().replace(/^(["'])(.*)\1$/, "$2"),
      });
    }
    return "";
  });
  let hasDefault = false;
  body = body.replace(/^export\s+default\s+/gm, () => {
    hasDefault = true;
    return "const __default = ";
  });
  if (/^export\s+(?:\*|\{|default\b|async\b|function\b|const\b|let\b|var\b|class\b)/m.test(body) ||
      /^import\s+(?:[\w$*{]|["'])/m.test(body))
    throw new CliError(`cannot bundle: unsupported import/export form left in ${relPath}`);
  for (const e of exportNames)
    explicitReturns.push({
      exported: e.exported,
      expr: e.local,
      origin: localOrigins.get(e.local) ?? `${relPath}:${e.local}`,
    });
  if (hasDefault)
    explicitReturns.push({ exported: "default", expr: "__default", origin: `${relPath}:default` });
  // Star merge: explicit exports win, `default` never forwards, and a
  // name provided by two different bindings is ambiguous (excluded,
  // matching ESM) instead of silently taking the last star.
  const explicitNames = new Set(explicitReturns.map((e) => e.exported));
  const starCandidates = new Map<string, { expr: string; origin: string }[]>();
  for (const { depRel, dep } of starDeps) {
    for (const name of dep.exportNames) {
      if (name === "default" || explicitNames.has(name)) continue;
      const origin = dep.exportOrigins.get(name) ?? `${depRel}:${name}`;
      const list = starCandidates.get(name) ?? [];
      if (!list.some((c) => c.origin === origin))
        list.push({ expr: memberExpr(dep.ownNamespace, name), origin });
      starCandidates.set(name, list);
    }
  }
  const returns = [
    ...explicitReturns.map((e) => `${keyExpr(e.exported)}: ${e.expr}`),
    ...[...starCandidates.entries()]
      .filter(([, list]) => list.length === 1)
      .map(([name, list]) => `${keyExpr(name)}: ${list[0]!.expr}`),
  ];
  const exportOrigins = new Map<string, string>();
  for (const e of explicitReturns) exportOrigins.set(e.exported, e.origin);
  for (const [name, list] of starCandidates)
    if (list.length === 1) exportOrigins.set(name, list[0]!.origin);
  const nsName = `__mod_${seen.size}`;
  const code =
    [...depCodes, `const ${nsName} = (() => {\n${prelude.join("\n")}\n${body}\nreturn { ${returns.join(", ")} };\n})();`].join("\n");
  const inlined: InlinedModule = {
    ownNamespace: nsName,
    code,
    exportNames: [...exportOrigins.keys()],
    exportOrigins,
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
  for (const imp of parseImports(emitted.code)) {
    if (imp.specifier === "./validators.js") continue;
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
    for (const b of namedBindings(imp.clause))
      bindings.push(`const ${b.local} = ${memberExpr(inlined.ownNamespace, b.imported)};`);
  }
  const validatorsInner = transpile(emitted.validators)
    .replace(/^import[\s\S]*?;\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?function|const|let|class)/gm, "")
    .replace(/^export\s*\{[^}]*\};?\s*$/gm, "");
  // Namespace-wrapped: validators and worker both define ROUTES etc.
  const validatorsBody =
    `const __validators = (() => {\n${validatorsInner}\nreturn { validateInput };\n})();\n` +
    `const validateInput = __validators.validateInput;`;
  const workerBody = transpile(emitted.code)
    .replace(/^import[\s\S]*?;\s*$/gm, "")
    .replace(/^export\s+default\s+/gm, "const __edgecapWorker = ");
  if (/^import\s/m.test(workerBody) || !workerBody.includes("__edgecapWorker"))
    throw new CliError("cannot bundle: generated worker shape not recognized");
  const bundle = [
    "// Generated by edgecap build — deterministic local bundle. Do not edit.",
    "// LOCAL ONLY: includes the dev auth stub. Deploy path is a separate gate.",
    await loadContractHelpers(),
    ...modules,
    ...bindings,
    validatorsBody,
    workerBody,
    AUTH_STUB,
  ].join("\n");
  if (/^import\s/m.test(bundle))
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
