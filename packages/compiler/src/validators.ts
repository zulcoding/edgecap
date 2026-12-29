/**
 * Inline validator compilation (issue #10).
 *
 * Compiles each route's `s.*` manifest schemas into specialized
 * per-node validator functions in a generated `.edge/validators.ts`
 * module — no schema interpreter table walk at request time, no
 * runtime dependencies. Replaces the issue #9 fail-closed stub.
 *
 * Semantics:
 * - params/query arrive as strings and are coerced strictly
 *   (int/num/bool/enum/str only; arr/obj/file in a string section is
 *   an emit error, never a guess).
 * - body is strict JSON typing: no string-to-number coercion,
 *   unknown object keys rejected, NaN/Infinity impossible in JSON
 *   and rejected for direct callers, depth bounded by schema depth.
 * - `s.opt` accepts missing/undefined and JSON null (normalized to
 *   undefined) so nullable wire values have one spelling in handlers.
 * - `s.file` wire form is `{ name, type, data }` with canonical
 *   base64; decoded bytes are capped at min(max, 256KiB) and magic
 *   bytes must match the declared image type. Handlers receive
 *   `{ name, type, size, bytes: Uint8Array }`.
 * - Failures return structured, machine-readable diagnostics
 *   ({ code, route, path, reason, suggestedFix }) so an AI author
 *   can repair the contract/input in one deterministic loop.
 *
 * Emission is deterministic: routes sorted, shape keys sorted,
 * identical schema nodes deduplicated; shuffled manifests produce
 * byte-identical output. Forged schemas fail closed here even if a
 * manifest bypassed the extractor.
 */
import { createHash } from "node:crypto";
import type { Manifest, ManifestRoute, ManifestSchema } from "./manifest.js";
import { stableStringify } from "./manifest.js";

export interface ValidatorsResult {
  code: string;
  sha256: string;
  routeCount: number;
}

export class ValidatorsError extends Error {
  readonly issues: readonly string[];
  constructor(issues: readonly string[]) {
    super(`cannot emit validators: ${issues.join("; ")}`);
    this.name = "ValidatorsError";
    this.issues = issues;
  }
}

const KINDS = new Set(["str", "int", "num", "bool", "enum", "arr", "obj", "opt", "file"]);
const IMAGE_TYPES = new Set([
  "image/avif", "image/gif", "image/jpeg", "image/png", "image/webp",
]);
export const MAX_FILE_BYTES = 256 * 1024;
const MAX_SCHEMA_DEPTH = 32;
const UNSAFE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

type Mode = "string" | "json";

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** An empty object schema is the only output allowed on a 204 route. */
function isEmptyObjectSchema(schema: unknown): boolean {
  if (!isRecord(schema) || schema.kind !== "obj" || !isRecord(schema.shape)) return false;
  const proto = Object.getPrototypeOf(schema.shape);
  return (proto === Object.prototype || proto === null) && Reflect.ownKeys(schema.shape).length === 0;
}

function boundIssues(
  label: string, schema: ManifestSchema, integer: boolean, nonNegative: boolean,
  issues: string[],
): void {
  for (const field of ["min", "max"] as const) {
    const value = schema[field];
    if (value === undefined) continue;
    if (
      typeof value !== "number" || !Number.isFinite(value) ||
      (integer && !Number.isInteger(value)) || (nonNegative && value < 0)
    ) {
      issues.push(`${label}: ${field} must be a ${nonNegative ? "non-negative " : ""}${integer ? "integer" : "finite number"}`);
    }
  }
  if (schema.min !== undefined && schema.max !== undefined && schema.min > schema.max) {
    issues.push(`${label}: min must not exceed max`);
  }
}

/** Fail-closed structural validation of one manifest schema tree. */
export function schemaIssues(
  schema: ManifestSchema, label: string, mode: Mode, depth = 0,
): string[] {
  const issues: string[] = [];
  if (depth > MAX_SCHEMA_DEPTH) return [`${label}: schema nesting exceeds ${MAX_SCHEMA_DEPTH}`];
  if (!isRecord(schema) || typeof schema.kind !== "string" || !KINDS.has(schema.kind)) {
    return [`${label}: unknown schema kind ${JSON.stringify((schema as ManifestSchema)?.kind)}`];
  }
  const allowedKeys: Record<string, string[]> = {
    str: ["kind", "min", "max"], int: ["kind", "min", "max"], num: ["kind", "min", "max"],
    bool: ["kind"], enum: ["kind", "values"], arr: ["kind", "min", "max", "item"],
    obj: ["kind", "shape"], opt: ["kind", "inner"], file: ["kind", "max", "types"],
  };
  for (const key of Object.keys(schema)) {
    if (!(allowedKeys[schema.kind] as string[]).includes(key)) {
      issues.push(`${label}: unexpected schema field "${key}" for kind ${schema.kind}`);
    }
  }
  if (mode === "string" && (schema.kind === "arr" || schema.kind === "file" ||
      (schema.kind === "obj" && depth > 0))) {
    issues.push(`${label}: s.${schema.kind} cannot be validated from a params/query string`);
  }
  switch (schema.kind) {
    case "str":
      if (schema.max === undefined) issues.push(`${label}: s.str requires max`);
      boundIssues(label, schema, true, true, issues);
      break;
    case "int":
      boundIssues(label, schema, true, false, issues);
      break;
    case "num":
      boundIssues(label, schema, false, false, issues);
      break;
    case "bool":
      break;
    case "enum": {
      const values = schema.values;
      if (!Array.isArray(values) || values.length === 0 ||
          values.some((v) => typeof v !== "string" || v.length === 0 || v.length > 256) ||
          new Set(values).size !== values.length) {
        issues.push(`${label}: s.enum requires unique non-empty values`);
      }
      break;
    }
    case "arr":
      if (schema.max === undefined) issues.push(`${label}: s.arr requires max`);
      boundIssues(label, schema, true, true, issues);
      if (schema.item === undefined) issues.push(`${label}: s.arr requires item`);
      else issues.push(...schemaIssues(schema.item, `${label}[]`, mode, depth + 1));
      break;
    case "obj": {
      if (!isRecord(schema.shape)) {
        issues.push(`${label}: s.obj requires a shape object`);
        break;
      }
      for (const key of Object.keys(schema.shape).sort()) {
        if (key.length === 0 || key.length > 128 || UNSAFE_KEYS.has(key) ||
            /[\u0000-\u001f\u007f]/.test(key)) {
          issues.push(`${label}: unsafe shape key ${JSON.stringify(key)}`);
          continue;
        }
        issues.push(...schemaIssues(
          (schema.shape as Record<string, ManifestSchema>)[key] as ManifestSchema,
          `${label}.${key}`, mode, depth + 1));
      }
      break;
    }
    case "opt":
      if (schema.inner === undefined) issues.push(`${label}: s.opt requires inner`);
      else if (schema.inner?.kind === "opt") issues.push(`${label}: s.opt cannot wrap s.opt`);
      else issues.push(...schemaIssues(schema.inner, label, mode, depth + 1));
      break;
    case "file": {
      if (schema.max === undefined || !Number.isInteger(schema.max) ||
          schema.max < 1 || schema.max > MAX_FILE_BYTES) {
        issues.push(`${label}: s.file max must be 1..${MAX_FILE_BYTES}`);
      }
      const types = schema.types;
      if (!Array.isArray(types) || types.length === 0 ||
          types.some((t) => !IMAGE_TYPES.has(t)) || new Set(types).size !== types.length) {
        issues.push(`${label}: s.file types must be unique image MIME types`);
      }
      break;
    }
  }
  return issues;
}

export function sortedRoutes(manifest: Manifest): ManifestRoute[] {
  return [...manifest.routes].sort((a, b) =>
    a.path === b.path
      ? (a.method < b.method ? -1 : a.method > b.method ? 1 : 0)
      : a.path < b.path ? -1 : 1);
}

export function manifestSchemaIssues(manifest: Manifest): string[] {
  const issues: string[] = [];
  if (!manifest || manifest.version !== 1 || !Array.isArray(manifest.routes) ||
      manifest.routes.length === 0) {
    return ["manifest must be version 1 with at least one route"];
  }
  if (manifest.errorShape !== undefined && manifest.errorShape !== "error" &&
      manifest.errorShape !== "problem") {
    issues.push(`manifest errorShape must be "problem" or "error", got ${JSON.stringify(manifest.errorShape)}`);
  }
  const seen = new Set<string>();
  for (const route of manifest.routes) {
    if (!isRecord(route)) {
      issues.push("manifest route must be an object");
      continue;
    }
    const key = `${route.method} ${route.path}`;
    if (seen.has(key)) issues.push(`${key}: duplicate route`);
    seen.add(key);
    // Expressiveness fields fail closed on a forged manifest too:
    // an unknown status/shape/policy must never reach emission.
    if (route.status !== undefined &&
        route.status !== 200 && route.status !== 201 &&
        route.status !== 202 && route.status !== 204) {
      issues.push(`${key}: status must be one of 200, 201, 202, 204, got ${JSON.stringify(route.status)}`);
    }
    if (route.status === 204 && !isEmptyObjectSchema(route.output)) {
      issues.push(`${key}: status 204 requires output s.obj({}) (no body)`);
    }
    if (route.errorShape !== undefined && route.errorShape !== "problem" &&
        route.errorShape !== "error") {
      issues.push(`${key}: errorShape must be "problem" or "error", got ${JSON.stringify(route.errorShape)}`);
    }
    if (route.csrf !== undefined && route.csrf !== "strict" &&
        route.csrf !== "same-origin-or-absent") {
      issues.push(`${key}: csrf must be "strict" or "same-origin-or-absent", got ${JSON.stringify(route.csrf)}`);
    }
    // input/output are required manifest fields: a forged/JSON manifest
    // omitting either must fail here with a structured issue, never a
    // raw TypeError from client/worker emission dereferencing them.
    if (!isRecord(route.input)) {
      issues.push(`${key}: input is required (object with optional params/query/body)`);
    }
    if (route.output === undefined) {
      issues.push(`${key}: output is required (s.obj({}) for a 204 route)`);
    }
    for (const section of ["params", "query"] as const) {
      const schema = route.input?.[section];
      if (schema !== undefined) {
        if (schema?.kind !== "obj") issues.push(`${key} input.${section} must be s.obj`);
        issues.push(...schemaIssues(schema, `${key} ${section}`, "string"));
      }
    }
    if (route.input?.body !== undefined) {
      issues.push(...schemaIssues(route.input.body, `${key} body`, "json"));
    }
    if (route.output !== undefined) {
      issues.push(...schemaIssues(route.output, `${key} output`, "json"));
    }
  }
  return issues;
}

/** True when a body schema tree contains an s.file anywhere. */
export function schemaHasFile(schema: ManifestSchema | undefined): boolean {
  if (!schema) return false;
  if (schema.kind === "file") return true;
  if (schema.kind === "arr") return schemaHasFile(schema.item);
  if (schema.kind === "opt") return schemaHasFile(schema.inner);
  if (schema.kind === "obj" && schema.shape) {
    return Object.values(schema.shape).some((entry) => schemaHasFile(entry));
  }
  return false;
}

const q = (value: unknown): string => JSON.stringify(value) as string;

class Codegen {
  private readonly nodes = new Map<string, string>();
  private readonly functions: string[] = [];

  fn(schema: ManifestSchema, mode: Mode): string {
    const key = `${mode}:${stableStringify(schema).trim()}`;
    const existing = this.nodes.get(key);
    if (existing) return existing;
    const name = `__edgecap_validators_v${this.nodes.size}`;
    // Register before recursing so shared subtrees dedupe; schema
    // trees are finite (depth-checked), so no cycle can form.
    this.nodes.set(key, name);
    const body = this.body(schema, mode);
    this.functions.push(`function ${name}(v: unknown, p: string, d: __edgecap_validators_Diag): unknown {\n${body}\n}`);
    return name;
  }

  private rangeCheck(
    schema: ManifestSchema, expr: string, label: string, unit: string,
  ): string[] {
    const lines: string[] = [];
    if (schema.min !== undefined) {
      lines.push(
        `  if (${expr} < ${schema.min}) return __edgecap_validators_fail(d, "EC_VAL_TOO_SMALL", p, ` +
        `${q(`${label} must be at least ${schema.min}${unit}`)}, ${q(`send ${label} >= ${schema.min}${unit}`)});`);
    }
    if (schema.max !== undefined) {
      lines.push(
        `  if (${expr} > ${schema.max}) return __edgecap_validators_fail(d, "EC_VAL_TOO_LARGE", p, ` +
        `${q(`${label} must be at most ${schema.max}${unit}`)}, ${q(`send ${label} <= ${schema.max}${unit}`)});`);
    }
    return lines;
  }

  private body(schema: ManifestSchema, mode: Mode): string {
    switch (schema.kind) {
      case "str": {
        const lines = [
          `  if (typeof v !== "string") return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected a string", "send a JSON string");`,
          `  const n = [...v].length;`,
          ...this.rangeCheck(schema, "n", "string length", " characters"),
          `  return v;`,
        ];
        return lines.join("\n");
      }
      case "int": {
        const lines: string[] = [];
        if (mode === "string") {
          lines.push(
            `  if (typeof v !== "string" || !/^-?(0|[1-9][0-9]*)$/.test(v)) ` +
            `return __edgecap_validators_fail(d, "EC_VAL_FORMAT", p, "expected a base-10 integer string", "send an integer like \\"42\\" without decimals or exponent");`,
            `  const n = Number(v);`,
          );
        } else {
          lines.push(
            `  if (typeof v !== "number" || !Number.isSafeInteger(v)) ` +
            `return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected an integer", "send a JSON integer within safe range");`,
            `  const n = v;`,
          );
        }
        lines.push(
          `  if (!Number.isSafeInteger(n)) return __edgecap_validators_fail(d, "EC_VAL_RANGE", p, "integer outside safe range", "send a smaller integer");`,
          ...this.rangeCheck(schema, "n", "integer", ""),
          `  return n;`,
        );
        return lines.join("\n");
      }
      case "num": {
        const lines: string[] = [];
        if (mode === "string") {
          lines.push(
            `  if (typeof v !== "string" || !/^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?$/.test(v)) ` +
            `return __edgecap_validators_fail(d, "EC_VAL_FORMAT", p, "expected a decimal number string", "send a finite decimal like \\"1.5\\"; NaN and Infinity are rejected");`,
            `  const n = Number(v);`,
          );
        } else {
          lines.push(
            `  if (typeof v !== "number") return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected a number", "send a JSON number");`,
            `  const n = v;`,
          );
        }
        lines.push(
          `  if (!Number.isFinite(n)) return __edgecap_validators_fail(d, "EC_VAL_RANGE", p, "number must be finite", "send a finite number; NaN and Infinity are rejected");`,
          ...this.rangeCheck(schema, "n", "number", ""),
          `  return n;`,
        );
        return lines.join("\n");
      }
      case "bool": {
        if (mode === "string") {
          return [
            `  if (v === "true") return true;`,
            `  if (v === "false") return false;`,
            `  return __edgecap_validators_fail(d, "EC_VAL_FORMAT", p, "expected \\"true\\" or \\"false\\"", "send true or false as the query/param value");`,
          ].join("\n");
        }
        return [
          `  if (typeof v !== "boolean") return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected a boolean", "send true or false without quotes");`,
          `  return v;`,
        ].join("\n");
      }
      case "enum": {
        const values = schema.values as string[];
        return [
          `  const allowed = new Set(${q(values)});`,
          `  if (typeof v !== "string" || !allowed.has(v)) return __edgecap_validators_fail(d, "EC_VAL_ENUM", p, ` +
            `${q(`expected one of: ${values.join(", ")}`)}, ${q(`send one of: ${values.join(", ")}`)});`,
          `  return v;`,
        ].join("\n");
      }
      case "arr": {
        const itemFn = this.fn(schema.item as ManifestSchema, mode);
        return [
          `  if (!Array.isArray(v)) return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected an array", "send a JSON array");`,
          ...this.rangeCheck(schema, "v.length", "array length", " items"),
          `  const out: unknown[] = [];`,
          `  let bad = false;`,
          `  for (let i = 0; i < v.length; i++) {`,
          `    const item = ${itemFn}(v[i], p + "[" + i + "]", d);`,
          `    if (item === __edgecap_validators_FAIL) bad = true; else out.push(item);`,
          `  }`,
          `  return bad ? __edgecap_validators_FAIL : out;`,
        ].join("\n");
      }
      case "obj": {
        const shape = schema.shape as Record<string, ManifestSchema>;
        const keys = Object.keys(shape).sort();
        const lines = [
          `  if (!__edgecap_validators_isPlainObject(v)) return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected an object", "send a JSON object");`,
          `  const allowed = new Set(${q(keys)});`,
          `  let bad = false;`,
          `  for (const key of Object.keys(v)) {`,
          `    if (!allowed.has(key)) {`,
          `      __edgecap_validators_fail(d, "EC_VAL_UNKNOWN_KEY", p + "." + key, "unknown key \\"" + key + "\\"", ${q(`remove the key; allowed keys: ${keys.join(", ") || "(none)"}`)});`,
          `      bad = true;`,
          `    }`,
          `  }`,
          `  const out: Record<string, unknown> = {};`,
        ];
        for (const key of keys) {
          const field = shape[key] as ManifestSchema;
          const fieldFn = this.fn(field, mode);
          const path = `p + ${q(`.${key}`)}`;
          if (field.kind === "opt") {
            lines.push(
              `  if (__edgecap_validators_has(v, ${q(key)}) && v[${q(key)}] !== undefined && v[${q(key)}] !== null) {`,
              `    const field = ${fieldFn}(v[${q(key)}], ${path}, d);`,
              `    if (field === __edgecap_validators_FAIL) bad = true; else if (field !== undefined) out[${q(key)}] = field;`,
              `  }`,
            );
          } else {
            lines.push(
              `  if (!__edgecap_validators_has(v, ${q(key)}) || v[${q(key)}] === undefined) {`,
              `    __edgecap_validators_fail(d, "EC_VAL_REQUIRED", ${path}, ${q(`missing required key "${key}"`)}, ${q(`include "${key}" in the object`)});`,
              `    bad = true;`,
              `  } else {`,
              `    const field = ${fieldFn}(v[${q(key)}], ${path}, d);`,
              `    if (field === __edgecap_validators_FAIL) bad = true; else out[${q(key)}] = field;`,
              `  }`,
            );
          }
        }
        lines.push(`  return bad ? __edgecap_validators_FAIL : out;`);
        return lines.join("\n");
      }
      case "opt": {
        const innerFn = this.fn(schema.inner as ManifestSchema, mode);
        return [
          `  if (v === undefined || v === null) return undefined;`,
          `  return ${innerFn}(v, p, d);`,
        ].join("\n");
      }
      case "file": {
        const types = [...(schema.types as string[])].sort();
        return [
          `  if (!__edgecap_validators_isPlainObject(v)) return __edgecap_validators_fail(d, "EC_VAL_TYPE", p, "expected a file object { name, type, data }", "send { name, type, data } with base64 data");`,
          `  let bad = false;`,
          `  for (const key of Object.keys(v)) {`,
          `    if (key !== "name" && key !== "type" && key !== "data") {`,
          `      __edgecap_validators_fail(d, "EC_VAL_UNKNOWN_KEY", p + "." + key, "unknown file key \\"" + key + "\\"", "file objects carry exactly name, type, data");`,
          `      bad = true;`,
          `    }`,
          `  }`,
          `  const name = v["name"];`,
          `  if (typeof name !== "string" || name.length < 1 || name.length > 255 || /[\\u0000-\\u001f\\u007f/\\\\]/.test(name)) {`,
          `    __edgecap_validators_fail(d, "EC_VAL_FILE_NAME", p + ".name", "file name must be 1..255 chars without path separators or controls", "send a bare file name like \\"photo.jpg\\"");`,
          `    bad = true;`,
          `  }`,
          `  const type = v["type"];`,
          `  const allowedTypes = new Set(${q(types)});`,
          `  const typeAllowed = typeof type === "string" && allowedTypes.has(type);`,
          `  if (typeof type !== "string") {`,
          `    __edgecap_validators_fail(d, "EC_VAL_TYPE", p + ".type", "expected a MIME type string", ${q(`set type to one of: ${types.join(", ")}`)});`,
          `    bad = true;`,
          `  } else if (!typeAllowed) {`,
          `    __edgecap_validators_fail(d, "EC_VAL_FILE_TYPE", p + ".type", ${q(`expected one of: ${types.join(", ")}`)}, ${q(`send an image of type: ${types.join(", ")}`)});`,
          `    bad = true;`,
          `  }`,
          `  const data = v["data"];`,
          `  if (typeof data !== "string") {`,
          `    __edgecap_validators_fail(d, "EC_VAL_TYPE", p + ".data", "expected canonical base64 string", "base64-encode the file bytes");`,
          `    return __edgecap_validators_FAIL;`,
          `  }`,
          // Prove canonical encoding and exact decoded length before
          // allocating; malformed data is never a decoded oversize.
          `  const size = __edgecap_validators_base64Size(data);`,
          `  if (size === null) return __edgecap_validators_fail(d, "EC_VAL_FORMAT", p + ".data", "data is not canonical base64", "re-encode with standard base64 including padding");`,
          `  if (size > ${schema.max}) return __edgecap_validators_fail(d, "EC_VAL_FILE_TOO_LARGE", p + ".data", ${q(`file exceeds ${schema.max} bytes`)}, ${q(`send an image of at most ${schema.max} bytes`)});`,
          `  if (size === 0) return __edgecap_validators_fail(d, "EC_VAL_FILE_SIZE", p + ".data", "file must be at least 1 byte", "send a non-empty image file");`,
          `  const bytes = __edgecap_validators_decodeBase64(data);`,
          `  if (bytes === null) return __edgecap_validators_fail(d, "EC_VAL_FORMAT", p + ".data", "data is not canonical base64", "re-encode with standard base64 including padding");`,
          `  if (typeAllowed && !__edgecap_validators_magicMatches(type, bytes)) {`,
          `    __edgecap_validators_fail(d, "EC_VAL_FILE_MAGIC", p + ".data", "file bytes do not match the declared image type", "send real image bytes matching the declared type; renamed or polyglot files are rejected");`,
          `    bad = true;`,
          `  }`,
          `  if (bad) return __edgecap_validators_FAIL;`,
          `  return { name, type, size: bytes.length, bytes };`,
        ].join("\n");
      }
    }
  }

  emit(manifest: Manifest): string {
    const routes = sortedRoutes(manifest);
    const routeEntries: string[] = [];
    for (const route of routes) {
      const key = `${route.method} ${route.path}`;
      const sections: string[] = [];
      for (const section of ["params", "query", "body"] as const) {
        const schema = route.input?.[section];
        if (schema !== undefined) {
          const mode: Mode = section === "body" ? "json" : "string";
          sections.push(`${section}: ${this.fn(schema, mode)}`);
        }
      }
      routeEntries.push(`  ${q(key)}: { ${sections.join(", ")} },`);
    }
    return GENERATED_HEAD + this.functions.join("\n\n") + "\n\n" +
      "const __edgecap_validators_ROUTES: Record<string, __edgecap_validators_RouteValidators> = {\n" +
      routeEntries.join("\n") + "\n};\n" + GENERATED_TAIL;
  }
}

const GENERATED_HEAD = `// Generated by @edgecap/compiler (issue #10). Do not edit.
// Inline compiled validators: zero runtime dependencies. Internal
// top-level identifiers are __edgecap_validators_-prefixed
// (worker uses __edgecap_worker_) so this module can
// be concatenated with the generated worker into one file without
// namespace collisions; validateInput stays the public export.
// Failures carry structured diagnostics for AI repair loops.

export interface ValidationDiagnostic {
  code: string;
  route: string;
  path: string;
  reason: string;
  suggestedFix: string;
}

type __edgecap_validators_Diag = Array<Omit<ValidationDiagnostic, "route">>;
type __edgecap_validators_ValidatorFn = (v: unknown, p: string, d: __edgecap_validators_Diag) => unknown;
interface __edgecap_validators_RouteValidators {
  params?: __edgecap_validators_ValidatorFn;
  query?: __edgecap_validators_ValidatorFn;
  body?: __edgecap_validators_ValidatorFn;
}
export interface ValidateMeta {
  hasParams: boolean;
  hasQuery: boolean;
  hasBody: boolean;
}
export type ValidateResult =
  | { ok: true; value: { params: Record<string, unknown>; query: Record<string, unknown>; body: unknown } }
  | { ok: false; code: "validation_failed"; diagnostics: ValidationDiagnostic[] };

const __edgecap_validators_FAIL: unique symbol = Symbol("edgecap.validation.fail");
const __edgecap_validators_MAX_DIAGNOSTICS = 20;

function __edgecap_validators_fail(d: __edgecap_validators_Diag, code: string, path: string, reason: string, suggestedFix: string): typeof __edgecap_validators_FAIL {
  // File diagnostics carry the wire status (413 over 415 over other
  // file errors over non-file): at the cap a higher-status diagnostic
  // displaces the lowest-status retained one instead of being
  // truncated away, so retention never changes status selection —
  // the highest-status diagnostic seen is always retained.
  const rank = (c: string): number =>
    c === "EC_VAL_FILE_TOO_LARGE" ? 3
    : c === "EC_VAL_FILE_TYPE" || c === "EC_VAL_FILE_MAGIC" ? 2
    : c.startsWith("EC_VAL_FILE_") ? 1 : 0;
  if (d.length < __edgecap_validators_MAX_DIAGNOSTICS) {
    d.push({ code, path, reason, suggestedFix });
  } else if (rank(code) > 0) {
    let lowest = 0;
    for (let i = 1; i < d.length; i++) {
      if (rank(d[i]!.code) <= rank(d[lowest]!.code)) lowest = i;
    }
    if (rank(code) > rank(d[lowest]!.code)) {
      d[lowest] = { code, path, reason, suggestedFix };
    }
  }
  return __edgecap_validators_FAIL;
}

function __edgecap_validators_isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

function __edgecap_validators_has(v: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(v, key);
}

function __edgecap_validators_base64Size(data: string): number | null {
  if (data.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(data)) return null;
  // Canonical form only, checked in O(1) at the tail: with one "="
  // the last meaningful char carries 2 unused bits, with "==" it
  // carries 4; both must be zero or the spelling is non-canonical.
  // (Re-encoding the whole payload to compare cost ~19ms CPU at
  // 256KiB in the 2026-12-26 live spike -- over the 10ms Free
  // limit by itself. Alphabet/padding shape is proven by the regex
  // above.)
  const pad = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
  if (pad > 0) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const lastValue = alphabet.indexOf(data[data.length - pad - 1] as string);
    if (lastValue < 0 || (lastValue & (pad === 1 ? 0b11 : 0b1111)) !== 0) return null;
  }
  return (data.length / 4) * 3 - pad;
}

function __edgecap_validators_decodeBase64(data: string): Uint8Array | null {
  // Native decode where the runtime offers it (workerd does):
  // strict last-chunk handling also rejects non-canonical padding
  // bits. The regex above already rejected whitespace/alternate
  // alphabets that fromBase64 would otherwise forgive. Fallback
  // keeps Node/local test parity.
  const fromBase64 = (Uint8Array as unknown as {
    fromBase64?: (data: string, options: { alphabet: string; lastChunkHandling: string }) => Uint8Array;
  }).fromBase64;
  if (typeof fromBase64 === "function") {
    try {
      return fromBase64(data, { alphabet: "base64", lastChunkHandling: "strict" });
    } catch {
      return null;
    }
  }
  let binary: string;
  try {
    binary = atob(data);
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function __edgecap_validators_startsWith(bytes: Uint8Array, prefix: number[]): boolean {
  return bytes.length >= prefix.length && prefix.every((b, i) => bytes[i] === b);
}

function __edgecap_validators_magicMatches(type: string, bytes: Uint8Array): boolean {
  switch (type) {
    case "image/jpeg":
      return __edgecap_validators_startsWith(bytes, [0xff, 0xd8, 0xff]) &&
        bytes.length >= 4 && bytes[bytes.length - 2] === 0xff && bytes[bytes.length - 1] === 0xd9;
    case "image/png": {
      if (!__edgecap_validators_startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return false;
      const tail = [0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
      return bytes.length >= 8 + tail.length &&
        tail.every((b, i) => bytes[bytes.length - tail.length + i] === b);
    }
    case "image/webp": {
      if (bytes.length < 12 || !__edgecap_validators_startsWith(bytes, [0x52, 0x49, 0x46, 0x46])) return false;
      const riffSize = (bytes[4] as number) | ((bytes[5] as number) << 8) |
        ((bytes[6] as number) << 16) | ((bytes[7] as number) << 24);
      return riffSize === bytes.length - 8 &&
        bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
    }
    case "image/gif":
      return bytes.length >= 7 &&
        (__edgecap_validators_startsWith(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
         __edgecap_validators_startsWith(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])) &&
        bytes[bytes.length - 1] === 0x3b;
    case "image/avif": {
      if (bytes.length < 12) return false;
      const boxSize = ((bytes[0] as number) << 24) | ((bytes[1] as number) << 16) |
        ((bytes[2] as number) << 8) | (bytes[3] as number);
      const brand = String.fromCharCode(bytes[8] as number, bytes[9] as number, bytes[10] as number, bytes[11] as number);
      return boxSize >= 12 && boxSize <= bytes.length &&
        bytes[4] === 0x66 && bytes[5] === 0x74 && bytes[6] === 0x79 && bytes[7] === 0x70 &&
        (brand === "avif" || brand === "avis");
    }
    default:
      return false;
  }
}

`;

const GENERATED_TAIL = `
export function validateInput(
  routeKey: string,
  input: { params?: unknown; query?: unknown; body?: unknown },
  meta: ValidateMeta,
): ValidateResult {
  const route = __edgecap_validators_ROUTES[routeKey];
  const diagnostics: __edgecap_validators_Diag = [];
  if (!route) {
    __edgecap_validators_fail(diagnostics, "EC_VAL_UNKNOWN_ROUTE", "$", "no compiled validator for route \\"" + routeKey + "\\"", "regenerate validators from the current manifest");
  } else {
    const value: { params: Record<string, unknown>; query: Record<string, unknown>; body: unknown } = {
      params: {}, query: {}, body: undefined,
    };
    let bad = false;
    const sections = [
      ["params", route.params, meta.hasParams, input?.params ?? {}],
      ["query", route.query, meta.hasQuery, input?.query ?? {}],
      ["body", route.body, meta.hasBody, input?.body],
    ] as const;
    for (const [section, fn, declared, raw] of sections) {
      if (fn && !declared) {
        __edgecap_validators_fail(diagnostics, "EC_VAL_META_MISMATCH", section, "validator compiled for " + section + " but dispatch declared none", "regenerate worker and validators from the same manifest");
        bad = true;
      } else if (!fn && declared) {
        __edgecap_validators_fail(diagnostics, "EC_VAL_META_MISMATCH", section, "dispatch declared " + section + " schema but no validator was compiled", "regenerate worker and validators from the same manifest");
        bad = true;
      } else if (fn) {
        const validated = fn(raw, section, diagnostics);
        if (validated === __edgecap_validators_FAIL) bad = true;
        else if (section === "body") value.body = validated;
        else value[section] = validated as Record<string, unknown>;
      }
    }
    if (!bad) return { ok: true, value };
  }
  return {
    ok: false,
    code: "validation_failed",
    diagnostics: diagnostics.map((d) => ({ ...d, route: routeKey })),
  };
}
`;

export function emitValidators(manifest: Manifest): ValidatorsResult {
  const issues = manifestSchemaIssues(manifest);
  if (issues.length > 0) throw new ValidatorsError(issues);
  const code = new Codegen().emit(manifest);
  return {
    code,
    sha256: createHash("sha256").update(code).digest("hex"),
    routeCount: manifest.routes.length,
  };
}
