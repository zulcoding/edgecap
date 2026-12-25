/**
 * @edgecap/dev — zero-account local preview on embedded Miniflare.
 *
 * Local-only by construction:
 * - No Cloudflare account id / API token is accepted (options or env).
 * - Production env markers are hard-rejected before Miniflare starts.
 * - Worker outbound fetch is blocked (no internet from the preview).
 * - D1 state is a local SQLite file under `stateDir`; seed credentials are
 *   stored only there, hashed, and never exported.
 *
 * This is a dev tool. It is not a deploy path and must never be pointed at
 * production data.
 */
import { createHash } from "node:crypto";
import { mkdir, readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

export const PACKAGE_NAME = "@edgecap/dev" as const;

export class LocalOnlyError extends Error {
  override readonly name = "LocalOnlyError";
}

export interface Migration {
  /** Sortable unique name, e.g. "0001_init.sql". Applied in name order. */
  name: string;
  sql: string;
}

export interface SeedCredentials {
  username: string;
  password: string;
}

export interface DevOptions {
  /** Worker module source (ES module with a default fetch export). */
  script: string;
  /** Local state root. D1 persists under `<stateDir>/d1`. */
  stateDir: string;
  /** Optional static assets directory, served without invoking the Worker. */
  assetsDir?: string;
  /**
   * Path patterns routed to the Worker when `assetsDir` is set.
   * Everything else is served as a static asset (bypasses the Worker).
   * Default: ["/api/*"].
   */
  workerRoutes?: string[];
  migrations?: Migration[];
  /** Deterministic seed SQL, applied after migrations on create/reset. */
  seedSql?: string;
  /** Local-only seed login, stored SHA-256 hashed in the local DB only. */
  seedCredentials?: SeedCredentials;
  compatibilityDate?: string;
  /** Environment inspected by the local-only guard. Default: process.env. */
  env?: Record<string, string | undefined>;
}

/** Structural subset of D1Database used here (avoids a workers-types dep). */
export interface D1Like {
  prepare(sql: string): {
    bind(...values: unknown[]): {
      first<T = Record<string, unknown>>(): Promise<T | null>;
      all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
      run(): Promise<unknown>;
    };
    first<T = Record<string, unknown>>(): Promise<T | null>;
    all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
    run(): Promise<unknown>;
  };
  exec(sql: string): Promise<unknown>;
}

export interface DevHandle {
  /** Dispatch a request to the local preview (assets + Worker routing). */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /** Local D1 database handle (binding name "DB" inside the Worker). */
  db: D1Like;
  /**
   * Wipe local D1 state, re-apply migrations + seed, return measured ms.
   * The Worker/assets configuration is unchanged.
   */
  reset(): Promise<{ ms: number }>;
  /**
   * Deterministic SQL export of user tables (schema + rows, sorted).
   * Local credential hashes are never exported.
   */
  exportSql(): Promise<string>;
  /** Replace local user tables with an export produced by exportSql(). */
  importSql(sql: string): Promise<void>;
  dispose(): Promise<void>;
  /** Measured create+migrate+seed time of this handle. */
  coldMs: number;
}

const FORBIDDEN_ENV = [
  "CLOUDFLARE_API_TOKEN",
  "CF_API_TOKEN",
  "CLOUDFLARE_ACCOUNT_ID",
  "CF_ACCOUNT_ID",
] as const;

const FORBIDDEN_OPTION_KEYS = [
  "accountId",
  "account_id",
  "apiToken",
  "api_token",
  "authToken",
] as const;

/**
 * Hard local-only guard. Throws LocalOnlyError for production markers or
 * any Cloudflare credential presence. Called before Miniflare starts.
 */
export function assertLocalOnly(
  env: Record<string, string | undefined>,
  options?: object,
): void {
  for (const key of ["NODE_ENV", "EDGECAP_ENV"] as const) {
    const value = env[key]?.toLowerCase();
    if (value === "production" || value === "prod") {
      throw new LocalOnlyError(
        `@edgecap/dev refuses to run with ${key}=${env[key]}: local preview only, never production.`,
      );
    }
  }
  for (const key of FORBIDDEN_ENV) {
    if (env[key]) {
      throw new LocalOnlyError(
        `@edgecap/dev refuses to run while ${key} is set: zero account/token by design. Unset it for local preview.`,
      );
    }
  }
  if (options) {
    for (const key of FORBIDDEN_OPTION_KEYS) {
      if (key in options && (options as Record<string, unknown>)[key]) {
        throw new LocalOnlyError(
          `@edgecap/dev does not accept a "${key}" option: zero account/token by design.`,
        );
      }
    }
  }
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

const MIGRATION_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.sql$/;

export function sortMigrations(migrations: Migration[]): Migration[] {
  const seen = new Set<string>();
  for (const m of migrations) {
    if (!MIGRATION_NAME.test(m.name)) {
      throw new Error(`invalid migration name: ${JSON.stringify(m.name)}`);
    }
    if (seen.has(m.name)) throw new Error(`duplicate migration: ${m.name}`);
    seen.add(m.name);
  }
  return [...migrations].sort((a, b) => (a.name < b.name ? -1 : 1));
}

/** Load `*.sql` migrations from a directory, in deterministic name order. */
export async function loadMigrations(dir: string): Promise<Migration[]> {
  const entries = await readdir(dir);
  const names = entries.filter((n) => n.endsWith(".sql")).sort();
  const migrations: Migration[] = [];
  for (const name of names) {
    migrations.push({ name, sql: await readFile(join(dir, name), "utf8") });
  }
  return sortMigrations(migrations);
}

async function applyMigrationsAndSeed(
  db: D1Like,
  options: DevOptions,
): Promise<void> {
  await db.exec(
    "CREATE TABLE IF NOT EXISTS _edgecap_migrations " +
      "(name TEXT PRIMARY KEY, sha256 TEXT NOT NULL)",
  );
  const applied = await db
    .prepare("SELECT name, sha256 FROM _edgecap_migrations")
    .all<{ name: string; sha256: string }>();
  const appliedByName = new Map(applied.results.map((r) => [r.name, r.sha256]));
  for (const migration of sortMigrations(options.migrations ?? [])) {
    const digest = sha256(migration.sql);
    const prior = appliedByName.get(migration.name);
    if (prior !== undefined) {
      if (prior !== digest) {
        throw new Error(
          `migration ${migration.name} changed after being applied ` +
            `(applied sha256 ${prior}, current ${digest}); ` +
            "add a new migration or reset the local DB",
        );
      }
      continue;
    }
    await db.exec(migration.sql);
    await db
      .prepare("INSERT INTO _edgecap_migrations (name, sha256) VALUES (?, ?)")
      .bind(migration.name, digest)
      .run();
  }
  if (options.seedSql) await db.exec(options.seedSql);
  if (options.seedCredentials) {
    const { username, password } = options.seedCredentials;
    if (!username || !password) {
      throw new Error("seedCredentials requires non-empty username and password");
    }
    await db.exec(
      "CREATE TABLE IF NOT EXISTS _edgecap_local_credentials " +
        "(username TEXT PRIMARY KEY, password_sha256 TEXT NOT NULL)",
    );
    await db
      .prepare(
        "INSERT OR REPLACE INTO _edgecap_local_credentials " +
          "(username, password_sha256) VALUES (?, ?)",
      )
      .bind(username, sha256(password))
      .run();
  }
}

function sqlLiteral(value: unknown): string {
  if (value === null || value === undefined) return "NULL";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("cannot export non-finite number");
    return String(value);
  }
  if (typeof value === "boolean") return value ? "1" : "0";
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    const bytes = new Uint8Array(
      value instanceof ArrayBuffer ? value : value.buffer,
    );
    return `X'${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}'`;
  }
  return `'${String(value).replaceAll("'", "''")}'`;
}

async function exportSql(db: D1Like): Promise<string> {
  const tables = await db
    .prepare(
      "SELECT name, sql FROM sqlite_master WHERE type='table' " +
        "AND name NOT LIKE 'sqlite_%' AND name <> '_edgecap_local_credentials' " +
        "ORDER BY name",
    )
    .all<{ name: string; sql: string }>();
  const lines: string[] = [
    "-- edgecap local D1 export (deterministic; local credentials excluded)",
  ];
  for (const table of tables.results) {
    lines.push(`${table.sql};`);
    const rows = await db
      .prepare(`SELECT * FROM "${table.name.replaceAll('"', '""')}" ORDER BY rowid`)
      .all<Record<string, unknown>>();
    for (const row of rows.results) {
      const columns = Object.keys(row);
      const values = columns.map((c) => sqlLiteral(row[c]));
      lines.push(
        `INSERT INTO "${table.name.replaceAll('"', '""')}" ` +
          `(${columns.map((c) => `"${c.replaceAll('"', '""')}"`).join(", ")}) ` +
          `VALUES (${values.join(", ")});`,
      );
    }
  }
  return `${lines.join("\n")}\n`;
}

async function importSql(db: D1Like, sql: string): Promise<void> {
  if (/\b(ATTACH|DETACH)\b/i.test(sql) || /\bVACUUM\s+INTO\b/i.test(sql)) {
    throw new Error("import refuses ATTACH/DETACH/VACUUM INTO statements");
  }
  const tables = await db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type='table' " +
        "AND name NOT LIKE 'sqlite_%' AND name <> '_edgecap_local_credentials'",
    )
    .all<{ name: string }>();
  for (const table of tables.results) {
    await db.exec(`DROP TABLE IF EXISTS "${table.name.replaceAll('"', '""')}"`);
  }
  await db.exec(sql);
}

export async function createDev(options: DevOptions): Promise<DevHandle> {
  assertLocalOnly(options.env ?? process.env, options);
  await mkdir(options.stateDir, { recursive: true });

  let mf: Miniflare;
  let db: D1Like;

  const start = async (): Promise<void> => {
    mf = new Miniflare(
      convertV4MiniflareOptions({
        modules: true,
        script: options.script,
        compatibilityDate: options.compatibilityDate ?? "2025-01-01",
        // Stable local id so reopening the same stateDir reuses the
        // same SQLite file instead of minting a fresh database.
        d1Databases: { DB: "edgecap-local" },
        // Miniflare persists D1 SQLite under <stateDir>/d1.
        resourcePersistencePath: options.stateDir,
        // Zero internet: any Worker outbound fetch is refused locally.
        outboundService: async () =>
          new Response("edgecap dev: outbound internet is disabled", {
            status: 403,
          }),
        ...(options.assetsDir
          ? {
              assets: {
                directory: options.assetsDir,
                routerConfig: {
                  has_user_worker: true,
                  static_routing: {
                    user_worker: options.workerRoutes ?? ["/api/*"],
                  },
                },
              },
            }
          : {}),
      }),
    );
    db = (await mf.getD1Database("DB")) as unknown as D1Like;
    await applyMigrationsAndSeed(db, options);
  };

  const t0 = performance.now();
  await start();
  const coldMs = performance.now() - t0;

  let disposed = false;
  return {
    coldMs,
    get db() {
      return db;
    },
    fetch: (path, init) =>
      mf.dispatchFetch(
        new URL(path, "http://localhost"),
        // Miniflare's RequestInit (workers-types) vs Node/DOM lib types.
        init as never,
      ) as Promise<Response>,
    async reset() {
      // In-place DB reset: drop every local table (incl. migration and
      // credential bookkeeping), then re-apply migrations + seed. The
      // Miniflare instance stays up, so reset is a SQLite operation,
      // not a runtime restart.
      const startMs = performance.now();
      const tables = await db
        .prepare(
          "SELECT name FROM sqlite_master WHERE type='table' " +
            "AND name NOT LIKE 'sqlite_%'",
        )
        .all<{ name: string }>();
      for (const table of tables.results) {
        await db.exec(
          `DROP TABLE IF EXISTS "${table.name.replaceAll('"', '""')}"`,
        );
      }
      await applyMigrationsAndSeed(db, options);
      return { ms: performance.now() - startMs };
    },
    exportSql: () => exportSql(db),
    importSql: (sql) => importSql(db, sql),
    async dispose() {
      if (disposed) return;
      disposed = true;
      await mf.dispose();
    },
  };
}
