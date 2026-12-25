/**
 * @edgecap/export — deterministic ZIP export + sanitized local DB
 * export/import (issue #18).
 *
 * Anti-lock-in: the archive is plain source + manifest + migrations +
 * assets + sanitized catalog data + sha256 manifest + a README with plain
 * Hono/Wrangler escape instructions. Users, sessions, password hashes,
 * tokens, bootstrap secrets, login attempts and seed/demo credentials are
 * never exported. Remote DB push/pull is DEFERRED beyond the MVP (Dot R4)
 * and intentionally not implemented.
 *
 * Import is fail-closed: zip-slip, symlinks, duplicates, zip64, encryption,
 * oversize entries, hash mismatches and non-allowlisted SQL are rejected.
 */
import { createHash } from "node:crypto";
import { deflateRawSync, inflateRawSync } from "node:zlib";

export const PACKAGE_NAME = "@edgecap/export" as const;
export const EXPORT_FORMAT_VERSION = 1 as const;
export const MANIFEST_PATH = "edgecap-export.json";
export const README_PATH = "README-EXPORT.md";
export const DATA_SQL_PATH = "db/data.sql";

/** Catalog tables that may leave the machine. Everything else is excluded. */
export const EXPORTABLE_TABLES = [
  "categories",
  "products",
  "orders",
  "order_items",
  "inquiries",
  "media_blobs",
  "site_settings",
] as const;
export type ExportableTable = (typeof EXPORTABLE_TABLES)[number];

/** Tables that must never be exported, named for diagnostics/tests. */
export const FORBIDDEN_TABLES = [
  "users",
  "sessions",
  "login_attempts",
  "bootstrap",
  "bootstrap_tokens",
  "password_resets",
  "api_tokens",
] as const;

const SENSITIVE_COLUMN =
  /(password|passwd|pwd|hash|salt|token|secret|credential|session|bootstrap|private[_-]?key|api[_-]?key)/i;

/**
 * site_settings is generic key/value, so column-name filtering is not
 * enough: only these public display keys may be exported/imported.
 */
export const EXPORTABLE_SETTING_KEYS = [
  "site_name", "tagline", "description", "logo_path", "theme", "locale",
  "currency", "address", "opening_hours", "contact_email", "whatsapp_number",
] as const;

/**
 * Credential-bearing content markers. This is a fail-closed rejection net
 * for seed/demo/credential artifacts, NOT a proof that arbitrary text holds
 * no secrets: callers must not pass credential-bearing files at all, and
 * seed-only files are refused by path below.
 */
const CREDENTIAL_CONTENT: readonly RegExp[] = [
  /PRIVATE KEY-----/,
  /\b(?:DEMO|SEED|BOOTSTRAP|DEFAULT)_[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL)[A-Z0-9_]*\s*[:=]/,
  /\b(?:password|passwd|secret|token|api[_-]?key|bootstrap[_-]?secret|credential)\s*[:=]\s*["'`][^"'`]{3,}["'`]/i,
  /admin@local\.test/i,
  /\bseed(?:ed)?[_-]?(?:admin|user|password|credential)/i,
];
const SEED_ONLY_PATH = /(^|\/)(seed|seeds|demo|fixtures?)([._/-]|$)|seed\.[a-z]+$/i;

export const LIMITS = {
  maxEntries: 10_000,
  maxEntryBytes: 32 * 1024 * 1024,
  maxTotalBytes: 64 * 1024 * 1024,
  maxArchiveBytes: 64 * 1024 * 1024,
  maxSqlBytes: 16 * 1024 * 1024,
  maxSqlStatements: 100_000,
  maxCompressionRatio: 200,
} as const;

export class ExportError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ExportError";
    this.code = code;
  }
}
function fail(code: string, message: string): never {
  throw new ExportError(code, message);
}

export type SqlValue = null | number | string | boolean | Uint8Array;
export type SqlRow = Readonly<Record<string, SqlValue>>;

export interface ExportFile {
  path: string;
  data: string | Uint8Array;
}

export interface AppExportInput {
  appName: string;
  /** App source files, e.g. src/app.ts. */
  source: readonly ExportFile[];
  /** App manifest object (canonicalized) or pre-serialized JSON string. */
  manifest: unknown;
  /** SQL migrations, e.g. migrations/0001_init.sql. */
  migrations: readonly ExportFile[];
  /** Static assets, e.g. assets/logo.png or public/index.html. */
  assets?: readonly ExportFile[];
  database?: {
    schemaVersion: number;
    /** Rows per table; non-allowlisted tables are dropped, never dumped. */
    tables: Readonly<Record<string, readonly SqlRow[]>>;
  };
}

export interface ImportedApp {
  appName: string;
  schemaVersion: number | null;
  files: ReadonlyMap<string, Uint8Array>;
  database: Partial<Record<ExportableTable, SqlRow[]>> | null;
}

// ---------------------------------------------------------------- paths

const SECRET_PATH =
  /(^|\/)(\.env(\..*)?|\.git|node_modules|\.wrangler)(\/|$)|(^|\/)[^/]*\.(pem|key|p12|pfx)$|(^|\/)(id_rsa|id_ed25519|credentials[^/]*|secrets?[^/]*)$/i;

export function assertSafeRelativePath(path: string): void {
  if (typeof path !== "string" || path.length === 0 || path.length > 512)
    fail("E_PATH", `invalid path length: ${JSON.stringify(path)}`);
  if (path.includes("\0") || path.includes("\\"))
    fail("E_PATH", `path contains NUL or backslash: ${path}`);
  if (path.startsWith("/") || /^[a-zA-Z]:/.test(path))
    fail("E_PATH", `absolute path rejected: ${path}`);
  for (const seg of path.split("/")) {
    if (seg === "" || seg === "." || seg === "..")
      fail("E_PATH", `path traversal/empty segment rejected: ${path}`);
  }
}

function toBytes(data: string | Uint8Array): Uint8Array {
  return typeof data === "string" ? new TextEncoder().encode(data) : data;
}

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Canonical JSON: sorted keys recursively, no whitespace variance. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    const s = JSON.stringify(value);
    if (s === undefined) fail("E_MANIFEST", "manifest is not JSON-serializable");
    return s;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}

// ---------------------------------------------------------------- SQL dump

function sqlLiteral(value: SqlValue): string {
  if (value === null) return "NULL";
  if (typeof value === "boolean") return value ? "1" : "0";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail("E_SQL_VALUE", `non-finite number cannot be exported: ${value}`);
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (typeof value === "string") {
    if (value.includes("\0")) fail("E_SQL_VALUE", "string contains NUL");
    return `'${value.replace(/'/g, "''")}'`;
  }
  if (value instanceof Uint8Array)
    return `X'${Buffer.from(value).toString("hex")}'`;
  return fail("E_SQL_VALUE", `unsupported SQL value type: ${typeof value}`);
}

const IDENT = /^[a-z_][a-z0-9_]*$/;

/**
 * Sanitized, deterministic SQL dump. Only EXPORTABLE_TABLES are emitted;
 * sensitive columns are dropped even inside allowlisted tables. Rows and
 * columns are canonically sorted so shuffled input yields identical bytes.
 */
export function exportDatabaseSql(
  schemaVersion: number,
  tables: Readonly<Record<string, readonly SqlRow[]>>,
): string {
  if (!Number.isSafeInteger(schemaVersion) || schemaVersion < 0)
    fail("E_SCHEMA_VERSION", `invalid schema version: ${schemaVersion}`);
  const lines: string[] = [
    "-- edgecap local database export (sanitized: catalog tables only;",
    "-- users/sessions/hashes/tokens/bootstrap/login attempts excluded)",
    `-- edgecap-schema-version: ${schemaVersion}`,
  ];
  for (const table of EXPORTABLE_TABLES) {
    const rows = tables[table];
    if (!rows || rows.length === 0) continue;
    const cleaned = rows.map((row) => {
      const out: Record<string, SqlValue> = {};
      for (const [col, val] of Object.entries(row)) {
        if (!IDENT.test(col)) fail("E_SQL_IDENT", `invalid column name: ${col}`);
        if (SENSITIVE_COLUMN.test(col)) continue; // dropped, never dumped
        out[col] = val;
      }
      return out;
    });
    if (table === "site_settings") {
      for (const row of cleaned) {
        const key = row["key"];
        if (typeof key !== "string" ||
            !(EXPORTABLE_SETTING_KEYS as readonly string[]).includes(key))
          fail("E_SETTING_KEY",
            `site_settings key not allowlisted for export: ${JSON.stringify(key)}`);
      }
    }
    const columns = [...new Set(cleaned.flatMap((r) => Object.keys(r)))].sort();
    if (columns.length === 0) continue;
    const rendered = cleaned
      .map((row) => columns.map((c) => sqlLiteral(row[c] ?? null)).join(", "))
      .sort();
    for (const values of rendered)
      lines.push(`INSERT INTO ${table} (${columns.join(", ")}) VALUES (${values});`);
  }
  const sql = lines.join("\n") + "\n";
  if (new TextEncoder().encode(sql).length > LIMITS.maxSqlBytes)
    fail("E_TOO_LARGE", "database dump exceeds size cap");
  return sql;
}

/** Split SQL into statements, respecting single-quoted strings. */
function splitStatements(sql: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inStr = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!;
    if (inStr) {
      cur += ch;
      if (ch === "'") {
        if (sql[i + 1] === "'") cur += sql[++i];
        else inStr = false;
      }
      continue;
    }
    if (ch === "'") { inStr = true; cur += ch; continue; }
    if (ch === "-" && sql[i + 1] === "-") { // line comment outside string
      while (i < sql.length && sql[i] !== "\n") i++;
      cur += "\n";
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*")
      fail("E_SQL_FORBIDDEN", "block comments are not allowed in import SQL");
    if (ch === ";") { out.push(cur); cur = ""; continue; }
    cur += ch;
  }
  if (inStr) fail("E_SQL_PARSE", "unterminated string literal");
  if (cur.trim() !== "") out.push(cur);
  return out.map((s) => s.trim()).filter((s) => s !== "");
}

const INSERT_RE =
  /^INSERT\s+INTO\s+([a-z_][a-z0-9_]*)\s*\(([^)]*)\)\s*VALUES\s*(.+)$/is;

function parseLiteralList(text: string): SqlValue[] {
  const values: SqlValue[] = [];
  let i = 0;
  const skipWs = () => { while (i < text.length && /\s/.test(text[i]!)) i++; };
  skipWs();
  if (text[i] !== "(") fail("E_SQL_PARSE", "expected ( in VALUES");
  i++;
  for (;;) {
    skipWs();
    const rest = text.slice(i);
    let m: RegExpExecArray | null;
    if ((m = /^NULL\b/i.exec(rest))) { values.push(null); i += m[0].length; }
    else if ((m = /^X'([0-9a-fA-F]*)'/.exec(rest))) {
      if (m[1]!.length % 2 !== 0) fail("E_SQL_PARSE", "odd-length blob literal");
      values.push(new Uint8Array(Buffer.from(m[1]!, "hex")));
      i += m[0].length;
    } else if (rest.startsWith("'")) {
      let j = 1; let s = "";
      for (;;) {
        if (j >= rest.length) fail("E_SQL_PARSE", "unterminated string");
        if (rest[j] === "'") {
          if (rest[j + 1] === "'") { s += "'"; j += 2; }
          else { j++; break; }
        } else s += rest[j++];
      }
      if (s.includes("\0")) fail("E_SQL_PARSE", "string contains NUL");
      values.push(s); i += j;
    } else if ((m = /^-?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?/.exec(rest))) {
      const n = Number(m[0]);
      if (!Number.isFinite(n)) fail("E_SQL_PARSE", "non-finite number");
      values.push(n); i += m[0].length;
    } else {
      fail("E_SQL_FORBIDDEN", `only literal values are allowed, got: ${rest.slice(0, 40)}`);
    }
    skipWs();
    if (text[i] === ",") { i++; continue; }
    if (text[i] === ")") { i++; break; }
    fail("E_SQL_PARSE", "expected , or ) in VALUES");
  }
  skipWs();
  if (i !== text.length)
    fail("E_SQL_FORBIDDEN", "trailing content after VALUES tuple (multi-row/subquery rejected)");
  return values;
}

/**
 * Parse an import dump fail-closed: schema-version header required, every
 * statement must be a literal INSERT into an allowlisted catalog table with
 * non-sensitive columns. DROP/ATTACH/PRAGMA/CREATE/UPDATE/DELETE/REPLACE,
 * triggers, subqueries and functions are all rejected.
 */
export function importDatabaseSql(
  sql: string,
  opts: { expectedSchemaVersion?: number } = {},
): { schemaVersion: number; tables: Partial<Record<ExportableTable, SqlRow[]>> } {
  if (new TextEncoder().encode(sql).length > LIMITS.maxSqlBytes)
    fail("E_TOO_LARGE", "database dump exceeds size cap");
  const header = /^-- edgecap-schema-version: (\d+)\s*$/m.exec(sql);
  if (!header) fail("E_SCHEMA_VERSION", "missing edgecap-schema-version header");
  const schemaVersion = Number(header[1]);
  if (!Number.isSafeInteger(schemaVersion))
    fail("E_SCHEMA_VERSION", "invalid schema version");
  if (opts.expectedSchemaVersion !== undefined && schemaVersion !== opts.expectedSchemaVersion)
    fail("E_SCHEMA_VERSION",
      `schema version ${schemaVersion} != expected ${opts.expectedSchemaVersion}; run migrations first`);
  const statements = splitStatements(sql);
  if (statements.length > LIMITS.maxSqlStatements)
    fail("E_TOO_LARGE", "too many SQL statements");
  const tables: Partial<Record<ExportableTable, SqlRow[]>> = {};
  for (const stmt of statements) {
    const m = INSERT_RE.exec(stmt);
    if (!m)
      fail("E_SQL_FORBIDDEN",
        `only INSERT INTO allowlisted tables is allowed, got: ${stmt.slice(0, 60)}`);
    const table = m[1]!.toLowerCase();
    if (!(EXPORTABLE_TABLES as readonly string[]).includes(table))
      fail("E_SQL_FORBIDDEN", `table not allowlisted for import: ${table}`);
    const columns = m[2]!.split(",").map((c) => c.trim().toLowerCase());
    if (columns.length === 0 || new Set(columns).size !== columns.length)
      fail("E_SQL_PARSE", "empty or duplicate column list");
    for (const col of columns) {
      if (!IDENT.test(col)) fail("E_SQL_IDENT", `invalid column name: ${col}`);
      if (SENSITIVE_COLUMN.test(col))
        fail("E_SQL_FORBIDDEN", `sensitive column rejected on import: ${col}`);
    }
    const values = parseLiteralList(m[3]!.trim());
    if (values.length !== columns.length)
      fail("E_SQL_PARSE", "column/value count mismatch");
    const row: Record<string, SqlValue> = {};
    columns.forEach((c, idx) => { row[c] = values[idx]!; });
    if (table === "site_settings") {
      const key = row["key"];
      if (typeof key !== "string" ||
          !(EXPORTABLE_SETTING_KEYS as readonly string[]).includes(key))
        fail("E_SETTING_KEY",
          `site_settings key not allowlisted for import: ${JSON.stringify(key)}`);
    }
    (tables[table as ExportableTable] ??= []).push(row);
  }
  return { schemaVersion, tables };
}

// ---------------------------------------------------------------- ZIP

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Fixed DOS timestamp 1980-01-01 00:00:00 for byte-determinism.
const DOS_TIME = 0;
const DOS_DATE = ((1980 - 1980) << 9) | (1 << 5) | 1;

export interface ZipEntryInput { path: string; data: Uint8Array }

/** Deterministic ZIP: sorted entries, fixed timestamps, no extras/comments. */
export function writeZip(entries: readonly ZipEntryInput[]): Uint8Array {
  if (entries.length > LIMITS.maxEntries) fail("E_TOO_LARGE", "too many entries");
  const sorted = [...entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const seen = new Set<string>();
  let total = 0;
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const entry of sorted) {
    assertSafeRelativePath(entry.path);
    if (seen.has(entry.path)) fail("E_DUPLICATE", `duplicate path: ${entry.path}`);
    seen.add(entry.path);
    if (entry.data.length > LIMITS.maxEntryBytes)
      fail("E_TOO_LARGE", `entry too large: ${entry.path}`);
    total += entry.data.length;
    if (total > LIMITS.maxTotalBytes) fail("E_TOO_LARGE", "archive content too large");
    const name = Buffer.from(entry.path, "utf8");
    const deflated = deflateRawSync(entry.data, { level: 9 });
    const useDeflate = deflated.length < entry.data.length;
    const payload = useDeflate ? deflated : Buffer.from(entry.data);
    const method = useDeflate ? 8 : 0;
    const crc = crc32(entry.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 flag only
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(payload.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, payload);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4); // unix creator, version 20
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(DOS_TIME, 12);
    central.writeUInt16LE(DOS_DATE, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(payload.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    // extra/comment/disk/internal attrs all zero; external attrs: regular 0644
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += local.length + name.length + payload.length;
  }
  const centralSize = centrals.reduce((n, b) => n + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return new Uint8Array(Buffer.concat([...locals, ...centrals, eocd]));
}

/**
 * Fail-closed ZIP reader. Rejects zip64, multi-disk, encryption, data
 * descriptors, unsupported methods, symlinks/non-regular files, traversal,
 * duplicates and oversize/ratio-bomb entries. Verifies CRC32 per entry.
 */
export function readZip(archive: Uint8Array): Map<string, Uint8Array> {
  if (archive.length > LIMITS.maxArchiveBytes) fail("E_TOO_LARGE", "archive too large");
  const buf = Buffer.from(archive.buffer, archive.byteOffset, archive.byteLength);
  if (buf.length < 22) fail("E_ZIP", "archive too small");
  // EOCD is the final 22 bytes in archives we accept (no comment).
  const eocdAt = buf.length - 22;
  if (buf.readUInt32LE(eocdAt) !== 0x06054b50)
    fail("E_ZIP", "missing end-of-central-directory (comments/zip64 rejected)");
  const disk = buf.readUInt16LE(eocdAt + 4);
  const cdDisk = buf.readUInt16LE(eocdAt + 6);
  const countDisk = buf.readUInt16LE(eocdAt + 8);
  const count = buf.readUInt16LE(eocdAt + 10);
  const cdSize = buf.readUInt32LE(eocdAt + 12);
  const cdOffset = buf.readUInt32LE(eocdAt + 16);
  if (disk !== 0 || cdDisk !== 0 || countDisk !== count)
    fail("E_ZIP", "multi-disk archives rejected");
  if (count > LIMITS.maxEntries) fail("E_TOO_LARGE", "too many entries");
  if (cdOffset + cdSize !== eocdAt) fail("E_ZIP", "central directory bounds invalid");
  const out = new Map<string, Uint8Array>();
  let total = 0;
  let p = cdOffset;
  for (let n = 0; n < count; n++) {
    if (p + 46 > eocdAt || buf.readUInt32LE(p) !== 0x02014b50)
      fail("E_ZIP", "corrupt central directory");
    const flags = buf.readUInt16LE(p + 8);
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    const compSize = buf.readUInt32LE(p + 20);
    const size = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const extAttrs = buf.readUInt32LE(p + 38);
    const localAt = buf.readUInt32LE(p + 42);
    if (compSize === 0xffffffff || size === 0xffffffff || localAt === 0xffffffff)
      fail("E_ZIP", "zip64 rejected");
    if (flags & 0x0001) fail("E_ZIP", "encrypted entries rejected");
    if (flags & 0x0008) fail("E_ZIP", "data-descriptor entries rejected");
    if (method !== 0 && method !== 8) fail("E_ZIP", `unsupported method ${method}`);
    const nameStart = p + 46;
    if (nameStart + nameLen + extraLen + commentLen > eocdAt)
      fail("E_ZIP", "central directory entry overruns");
    const name = buf.toString("utf8", nameStart, nameStart + nameLen);
    assertSafeRelativePath(name); // zip-slip / absolute / backslash
    if (out.has(name)) fail("E_DUPLICATE", `duplicate path: ${name}`);
    const unixMode = extAttrs >>> 16;
    if (unixMode !== 0 && (unixMode & 0o170000) !== 0o100000)
      fail("E_ZIP", `non-regular file (symlink/dir/device) rejected: ${name}`);
    if (size > LIMITS.maxEntryBytes) fail("E_TOO_LARGE", `entry too large: ${name}`);
    total += size;
    if (total > LIMITS.maxTotalBytes) fail("E_TOO_LARGE", "archive content too large");
    if (compSize > 0 && size / compSize > LIMITS.maxCompressionRatio && size > 1024 * 1024)
      fail("E_TOO_LARGE", `suspicious compression ratio: ${name}`);
    // Local header must agree with central directory.
    if (localAt + 30 > cdOffset || buf.readUInt32LE(localAt) !== 0x04034b50)
      fail("E_ZIP", `corrupt local header: ${name}`);
    const lNameLen = buf.readUInt16LE(localAt + 26);
    const lExtraLen = buf.readUInt16LE(localAt + 28);
    const lName = buf.toString("utf8", localAt + 30, localAt + 30 + lNameLen);
    if (lName !== name) fail("E_ZIP", `local/central name mismatch: ${name}`);
    if (buf.readUInt32LE(localAt + 18) !== compSize || buf.readUInt32LE(localAt + 22) !== size)
      fail("E_ZIP", `local/central size mismatch: ${name}`);
    const dataAt = localAt + 30 + lNameLen + lExtraLen;
    if (dataAt + compSize > cdOffset) fail("E_ZIP", `entry data overruns: ${name}`);
    const payload = buf.subarray(dataAt, dataAt + compSize);
    let data: Buffer;
    try {
      data = method === 0 ? Buffer.from(payload) : inflateRawSync(payload, { maxOutputLength: LIMITS.maxEntryBytes });
    } catch {
      fail("E_ZIP", `cannot inflate entry: ${name}`);
    }
    if (data!.length !== size) fail("E_ZIP", `size mismatch: ${name}`);
    if (crc32(data!) !== crc) fail("E_ZIP", `CRC mismatch: ${name}`);
    out.set(name, new Uint8Array(data!));
    p = nameStart + nameLen + extraLen + commentLen;
  }
  if (p !== eocdAt) fail("E_ZIP", "central directory size mismatch");
  return out;
}

// ---------------------------------------------------------------- app level

function escapeReadme(appName: string, hasDb: boolean): string {
  return `# ${appName} — edgecap export

This archive is your app, with no lock-in. It contains plain source
(\`src/\`), the app manifest (\`edgecap.manifest.json\`), SQL migrations
(\`migrations/\`), static assets, ${hasDb ? "a sanitized catalog data dump (`db/data.sql`), " : ""}and a
sha256 manifest (\`${MANIFEST_PATH}\`) covering every other file.

Users, sessions, password hashes, tokens, bootstrap secrets, login attempts
and seed/demo credentials are intentionally NOT included. Recreate the admin
account after import; never reuse exported data as credentials.

## Run it again with edgecap (pending CLI slice)

The unified \`edgecap\` CLI (dev + deploy --dry-run from an unzipped export)
is not shipped yet; it lands in the CLI slice (issue #19). Until then this
archive is verified at the ZIP/SQL level only, and the supported runnable
path is the plain Hono + Wrangler escape hatch below. Do not treat
\`edgecap dev\` as available from this export alone.

## Escape hatch: plain Hono + Wrangler (no edgecap)

The contract in \`src/\` is plain TypeScript. To leave edgecap entirely:

1. Create a Hono app: \`npm create hono@latest ${appName}-hono\` and port each
   route from \`edgecap.manifest.json\` to \`app.get/post/put/delete(...)\`,
   keeping the same paths, auth checks and owner-scoped SQL.
2. Create the database: \`wrangler d1 create ${appName}-db\`, bind it as
   \`DB\` in \`wrangler.toml\`, then apply schema and data:
   \`\`\`sh
   wrangler d1 execute ${appName}-db --remote --file migrations/0001_init.sql
   ${hasDb ? `wrangler d1 execute ${appName}-db --remote --file db/data.sql` : "# (no data dump in this export)"}
   \`\`\`
   Apply every file in \`migrations/\` in filename order before \`db/data.sql\`.
3. Serve static assets with Workers Static Assets (\`[assets]\` in
   \`wrangler.toml\`) and deploy with \`wrangler deploy\` on your own
   Cloudflare account (free tier is enough for a small catalog).

Remote database push/pull from edgecap is deferred; this ZIP + SQL dump is
the supported migration path.
`;
}

function collectFiles(
  label: string,
  files: readonly ExportFile[],
  prefixRe: RegExp,
  into: Map<string, Uint8Array>,
): void {
  for (const file of files) {
    assertSafeRelativePath(file.path);
    if (!prefixRe.test(file.path))
      fail("E_PATH", `${label} file outside its directory: ${file.path}`);
    if (SECRET_PATH.test(file.path))
      fail("E_SECRET_PATH", `secret-like path refused in export: ${file.path}`);
    const data = toBytes(file.data);
    if (SEED_ONLY_PATH.test(file.path))
      fail("E_SECRET_PATH", `seed/demo-only file refused in export: ${file.path}`);
    const text = new TextDecoder("utf8", { fatal: false }).decode(data);
    for (const pattern of CREDENTIAL_CONTENT) {
      if (pattern.test(text))
        fail("E_SECRET_CONTENT",
          `credential-bearing content refused in export: ${file.path} (exclude seed/demo/credential files from the export input)`);
    }
    if (into.has(file.path)) fail("E_DUPLICATE", `duplicate path: ${file.path}`);
    into.set(file.path, data);
  }
}

const MANIFEST_TOP_LEVEL_KEYS = new Set([
  "name", "version", "schemaVersion", "routes", "tables", "bindings",
  "assets", "cache", "budgets", "auth", "template", "locale",
]);

/**
 * Explicit safe manifest schema: allowlisted top-level keys only, no
 * sensitive key names at any depth, no credential-bearing string values.
 * An arbitrary manifest object must not smuggle secrets into the archive.
 */
export function assertSafeManifest(value: unknown): void {
  if (!value || typeof value !== "object" || Array.isArray(value))
    fail("E_MANIFEST", "manifest must be a JSON object");
  for (const key of Object.keys(value as Record<string, unknown>)) {
    if (!MANIFEST_TOP_LEVEL_KEYS.has(key))
      fail("E_MANIFEST", `manifest top-level key not allowlisted: ${key}`);
  }
  const walk = (v: unknown, path: string): void => {
    if (typeof v === "string") {
      for (const pattern of CREDENTIAL_CONTENT) {
        if (pattern.test(v))
          fail("E_MANIFEST", `credential-bearing manifest value at ${path}`);
      }
      return;
    }
    if (Array.isArray(v)) { v.forEach((item, i) => walk(item, `${path}[${i}]`)); return; }
    if (v && typeof v === "object") {
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        if (SENSITIVE_COLUMN.test(k) || /^(seed|demo)$/i.test(k))
          fail("E_MANIFEST", `sensitive manifest key at ${path}.${k}`);
        walk(child, `${path}.${k}`);
      }
    }
  };
  walk(value, "manifest");
}

/** Build a deterministic, sanitized app export ZIP. */
export function exportAppZip(input: AppExportInput): Uint8Array {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(input.appName))
    fail("E_APP_NAME", `invalid app name: ${input.appName}`);
  const files = new Map<string, Uint8Array>();
  collectFiles("source", input.source, /^src\/.+/, files);
  collectFiles("migration", input.migrations, /^migrations\/\d{4}_[a-z0-9_]+\.sql$/, files);
  collectFiles("asset", input.assets ?? [], /^(assets|public)\/.+/, files);
  if (input.source.length === 0) fail("E_EMPTY", "export needs at least one source file");
  let manifestValue: unknown;
  if (typeof input.manifest === "string") {
    try {
      manifestValue = JSON.parse(input.manifest) as unknown;
    } catch {
      fail("E_MANIFEST", "manifest string is not valid JSON");
    }
  } else {
    manifestValue = input.manifest;
  }
  assertSafeManifest(manifestValue);
  const manifestJson = canonicalJson(manifestValue);
  files.set("edgecap.manifest.json", toBytes(manifestJson + "\n"));
  let schemaVersion: number | null = null;
  if (input.database) {
    schemaVersion = input.database.schemaVersion;
    files.set(DATA_SQL_PATH,
      toBytes(exportDatabaseSql(schemaVersion, input.database.tables)));
  }
  files.set(README_PATH, toBytes(escapeReadme(input.appName, !!input.database)));
  const manifest = {
    format: "edgecap-export",
    version: EXPORT_FORMAT_VERSION,
    appName: input.appName,
    schemaVersion,
    files: [...files.entries()]
      .map(([path, data]) => ({ path, sha256: sha256Hex(data), size: data.length }))
      .sort((a, b) => (a.path < b.path ? -1 : 1)),
  };
  files.set(MANIFEST_PATH, toBytes(canonicalJson(manifest) + "\n"));
  return writeZip([...files.entries()].map(([path, data]) => ({ path, data })));
}

/**
 * Import an app export ZIP fail-closed: manifest required, every listed
 * file hash-verified, no unlisted files, data.sql parsed through the
 * allowlist importer. Returns in-memory files; writing to disk (and any
 * deploy) is the caller's explicit step.
 */
export function importAppZip(
  archive: Uint8Array,
  opts: { expectedSchemaVersion?: number } = {},
): ImportedApp {
  const files = readZip(archive);
  const manifestBytes = files.get(MANIFEST_PATH);
  if (!manifestBytes) fail("E_MANIFEST", `missing ${MANIFEST_PATH}`);
  let manifest: {
    format?: unknown; version?: unknown; appName?: unknown;
    schemaVersion?: unknown;
    files?: { path: string; sha256: string; size: number }[];
  };
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes)) as typeof manifest;
  } catch {
    fail("E_MANIFEST", "manifest is not valid JSON");
  }
  if (manifest!.format !== "edgecap-export" || manifest!.version !== EXPORT_FORMAT_VERSION)
    fail("E_MANIFEST", "unsupported export format/version");
  if (typeof manifest!.appName !== "string" || !Array.isArray(manifest!.files))
    fail("E_MANIFEST", "manifest missing appName/files");
  const listed = new Set<string>();
  for (const entry of manifest!.files!) {
    if (!entry || typeof entry !== "object" ||
        typeof entry.sha256 !== "string" || typeof entry.size !== "number")
      fail("E_MANIFEST", "malformed manifest file entry");
    assertSafeRelativePath(entry.path);
    if (listed.has(entry.path)) fail("E_MANIFEST", `duplicate manifest entry: ${entry.path}`);
    listed.add(entry.path);
    const data = files.get(entry.path);
    if (!data) fail("E_MANIFEST", `listed file missing from archive: ${entry.path}`);
    if (data.length !== entry.size || sha256Hex(data) !== entry.sha256)
      fail("E_MANIFEST", `hash/size mismatch: ${entry.path}`);
    if (SECRET_PATH.test(entry.path))
      fail("E_SECRET_PATH", `secret-like path refused in import: ${entry.path}`);
  }
  for (const path of files.keys()) {
    if (path !== MANIFEST_PATH && !listed.has(path))
      fail("E_MANIFEST", `unlisted file in archive: ${path}`);
  }
  const schemaVersion = typeof manifest!.schemaVersion === "number"
    ? manifest!.schemaVersion : null;
  let database: ImportedApp["database"] = null;
  const dataSql = files.get(DATA_SQL_PATH);
  if (dataSql) {
    const parsed = importDatabaseSql(new TextDecoder().decode(dataSql),
      opts.expectedSchemaVersion !== undefined
        ? { expectedSchemaVersion: opts.expectedSchemaVersion } : {});
    if (schemaVersion !== null && parsed.schemaVersion !== schemaVersion)
      fail("E_SCHEMA_VERSION", "manifest/data.sql schema version mismatch");
    database = parsed.tables;
  }
  return { appName: manifest!.appName as string, schemaVersion, files, database };
}
