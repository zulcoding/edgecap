/**
 * UMKM repository interface + D1 adapter over the generated-worker's
 * capability `ctx.db` (bound-params `sql` tag only, no raw env).
 *
 * The static app (`umkmApp` in app.ts) declares named exported
 * handlers; each handler resolves its repository from the capability
 * context: an injected `ctx.repo` (the createUmkmApp compatibility
 * wrapper, tests, local tooling) or, in the generated Worker where
 * only `ctx.db` exists, `createD1UmkmRepository(ctx.db)`. One handler
 * logic path serves both — the factory form is no longer a separate
 * inline-handler app the extractor cannot consume (e2e GAP-5).
 *
 * SQL mirrors QUERIES (queries.ts) semantics: bound parameters only,
 * index-backed list/search with bounded LIMIT, owner predicate in
 * WHERE for owner writes (changes=0 is 404, never success).
 */
import { sql } from "../../contract/src/index.js";
import type { MediaMime } from "./media.js";

export interface ProductRow {
  readonly id: string;
  readonly slug: string;
  readonly name: string;
  readonly description: string;
  readonly priceMinor: number;
  readonly stock: number;
  readonly categoryId: string | null;
  readonly mediaId: string | null;
  readonly createdAt: number;
}

export interface ProductWrite {
  readonly name: string;
  readonly nameLower: string;
  readonly description: string;
  readonly priceMinor: number;
  readonly stock: number;
  readonly status: "draft" | "published" | "archived";
  readonly categoryId: string | null;
  readonly mediaId: string | null;
}

export interface UmkmRepository {
  listPublishedProducts(input: {
    readonly categoryId: string | null;
    readonly cursorCreatedAt: number | null;
    readonly cursorId: string | null;
    readonly limit: number;
  }): Promise<readonly ProductRow[]>;
  searchPublishedProducts(input: {
    readonly lo: string;
    readonly hi: string;
    readonly categoryId: string | null;
    readonly limit: number;
  }): Promise<readonly ProductRow[]>;
  getPublishedProductBySlug(slug: string): Promise<ProductRow | null>;
  insertInquiry(input: {
    readonly id: string;
    readonly name: string;
    readonly contact: string;
    readonly message: string;
    readonly createdAt: number;
  }): Promise<void>;
  /** Returns affected rows; 0 = not found or not owned (caller 404s). */
  updateOwnerProduct(ownerId: string, id: string, write: ProductWrite): Promise<number>;
  deleteOwnerProduct(ownerId: string, id: string): Promise<number>;
  /** Insert-or-ignore by sha256; returns the stored media id. */
  putMedia(input: {
    readonly id: string;
    readonly sha256: string;
    readonly mime: MediaMime;
    readonly width: number;
    readonly height: number;
    readonly bytes: Uint8Array;
    readonly createdAt: number;
  }): Promise<string>;
  getUserByEmail(email: string): Promise<{
    readonly id: string;
    readonly role: string;
    readonly passwordHash: string | null;
  } | null>;
  recentLoginFailures(identifierHash: string, sinceMs: number): Promise<readonly number[]>;
  /**
   * Atomically reserve one pre-KDF login attempt (QUERIES.reserveLoginAttempt).
   * Returns the attempt id and the DB-authoritative reservation time,
   * or null when maxFailures failed/reserved attempts already exist
   * in the window — null means locked and the caller must not look up
   * the user or run the KDF. There is deliberately no caller timestamp
   * parameter: per-request capture times are nonmonotonic under
   * scheduling/network delay, so implementations must timestamp and
   * window-count from one authoritative clock (the DB's) in one
   * atomic check-and-insert step; a read-then-insert or
   * caller-timestamp implementation reopens the concurrent bypass.
   */
  reserveLoginAttempt(input: {
    readonly identifierHash: string;
    readonly windowMs: number;
    readonly maxFailures: number;
  }): Promise<{ readonly id: number; readonly atMs: number } | null>;
  /** Mark a reserved attempt succeeded; failures remain counted. */
  completeLoginAttempt(attemptId: number, succeeded: boolean): Promise<void>;
  insertSession(input: {
    readonly tokenHash: string;
    readonly userId: string;
    readonly createdAt: number;
    readonly expiresAt: number;
  }): Promise<void>;
}

/** Structural shape of a contract `sql` descriptor (bound params only). */
export interface UmkmSqlQuery {
  readonly kind: "sql";
  readonly query: string;
  readonly params: readonly unknown[];
}

/**
 * The generated Worker's frozen `ctx.db` capability: bound-params
 * queries with an internal budget, nothing else. No raw D1 binding,
 * env, fetch, or Response escape.
 */
export interface UmkmDbCapability {
  query<T = Record<string, unknown>>(q: UmkmSqlQuery): Promise<T[]>;
  first<T = Record<string, unknown>>(q: UmkmSqlQuery): Promise<T | null>;
  run(q: UmkmSqlQuery): Promise<{ changes: number }>;
}

export interface UmkmHandlerDeps {
  readonly now: () => number;
  readonly newId: () => string;
}

export const defaultUmkmDeps: UmkmHandlerDeps = {
  now: () => Date.now(),
  newId: () => crypto.randomUUID(),
};

/**
 * Capability context the named handlers consume. The generated Worker
 * supplies `user`/`input`/`db`; the compatibility wrapper and tests
 * may inject `repo`/`deps` instead. Handlers fail closed (503) when
 * neither repository source is present — never a silent empty result.
 */
export interface UmkmCapabilityContext<User, Input> {
  readonly user: User;
  readonly input: Input;
  readonly repo?: UmkmRepository;
  readonly db?: UmkmDbCapability;
  readonly deps?: UmkmHandlerDeps;
}

interface ProductDbRow {
  id: string;
  slug: string;
  name: string;
  description: string;
  price_minor: number;
  stock: number;
  category_id: string | null;
  media_id: string | null;
  created_at: number;
}

function toProductRow(row: ProductDbRow): ProductRow {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    priceMinor: row.price_minor,
    stock: row.stock,
    categoryId: row.category_id,
    mediaId: row.media_id,
    createdAt: row.created_at,
  };
}

/**
 * Repository over the capability db. Every statement is a `sql` tagged
 * template: values become bound parameters, never query text.
 */
export function createD1UmkmRepository(db: UmkmDbCapability): UmkmRepository {
  return {
    async listPublishedProducts(input) {
      const rows = await db.query<ProductDbRow>(
        sql`SELECT id, slug, name, description, price_minor, stock, category_id, media_id, created_at
            FROM products
            WHERE status = 'published'
              AND (${input.categoryId} IS NULL OR category_id = ${input.categoryId})
              AND (${input.cursorCreatedAt} IS NULL OR created_at < ${input.cursorCreatedAt}
                   OR (created_at = ${input.cursorCreatedAt} AND id < ${input.cursorId}))
            ORDER BY created_at DESC, id DESC
            LIMIT ${input.limit}`,
      );
      return rows.map(toProductRow);
    },
    async searchPublishedProducts(input) {
      const rows = await db.query<ProductDbRow>(
        sql`SELECT id, slug, name, description, price_minor, stock, category_id, media_id, created_at
            FROM products
            WHERE status = 'published' AND name_lower >= ${input.lo} AND name_lower < ${input.hi}
              AND (${input.categoryId} IS NULL OR category_id = ${input.categoryId})
            ORDER BY name_lower ASC, id ASC
            LIMIT ${input.limit}`,
      );
      return rows.map(toProductRow);
    },
    async getPublishedProductBySlug(slug) {
      const row = await db.first<ProductDbRow>(
        sql`SELECT id, slug, name, description, price_minor, stock, category_id, media_id, created_at
            FROM products
            WHERE slug = ${slug} AND status = 'published'
            LIMIT 1`,
      );
      return row === null ? null : toProductRow(row);
    },
    async insertInquiry(input) {
      await db.run(
        sql`INSERT INTO inquiries (id, name, contact, message, status, created_at)
            VALUES (${input.id}, ${input.name}, ${input.contact}, ${input.message}, 'new', ${input.createdAt})`,
      );
    },
    async updateOwnerProduct(ownerId, id, write) {
      const result = await db.run(
        sql`UPDATE products
            SET name = ${write.name}, name_lower = ${write.nameLower},
                description = ${write.description}, price_minor = ${write.priceMinor},
                stock = ${write.stock}, status = ${write.status},
                category_id = ${write.categoryId}, media_id = ${write.mediaId},
                updated_at = ${Date.now()}
            WHERE id = ${id} AND owner_id = ${ownerId}`,
      );
      return result.changes;
    },
    async deleteOwnerProduct(ownerId, id) {
      const result = await db.run(
        sql`DELETE FROM products WHERE id = ${id} AND owner_id = ${ownerId}`,
      );
      return result.changes;
    },
    async putMedia(input) {
      await db.run(
        sql`INSERT INTO media_blobs (id, sha256, mime, byte_size, width, height, bytes, created_at)
            VALUES (${input.id}, ${input.sha256}, ${input.mime}, ${input.bytes.length},
                    ${input.width}, ${input.height}, ${input.bytes}, ${input.createdAt})
            ON CONFLICT (sha256) DO NOTHING`,
      );
      const stored = await db.first<{ id: string }>(
        sql`SELECT id FROM media_blobs WHERE sha256 = ${input.sha256} LIMIT 1`,
      );
      // Insert-or-ignore then read back by sha: a concurrent identical
      // upload returns the winner's id, never a dangling fresh id.
      return stored === null ? input.id : stored.id;
    },
    async getUserByEmail(email) {
      const row = await db.first<{ id: string; role: string; password_hash: string | null }>(
        sql`SELECT id, role, password_hash FROM users WHERE email = ${email} LIMIT 1`,
      );
      return row === null
        ? null
        : { id: row.id, role: row.role, passwordHash: row.password_hash };
    },
    async recentLoginFailures(identifierHash, sinceMs) {
      const rows = await db.query<{ attempted_at: number }>(
        sql`SELECT attempted_at FROM login_attempts
            WHERE identifier_hash = ${identifierHash} AND succeeded = 0
              AND attempted_at > ${sinceMs}
            ORDER BY attempted_at ASC
            LIMIT 100`,
      );
      return rows.map((row) => row.attempted_at);
    },
    async reserveLoginAttempt(input) {
      // DB-authoritative time, one atomic check-and-insert statement;
      // identical semantics to QUERIES.reserveLoginAttempt.
      const row = await db.first<{ id: number; attempted_at: number }>(
        sql`INSERT INTO login_attempts (identifier_hash, attempted_at, succeeded)
            SELECT ${input.identifierHash},
                   CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER), 0
            WHERE (
              SELECT COUNT(*) FROM login_attempts
              WHERE identifier_hash = ${input.identifierHash} AND succeeded = 0
                AND attempted_at > CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) - ${input.windowMs}
            ) < ${input.maxFailures}
            RETURNING id, attempted_at`,
      );
      return row === null ? null : { id: row.id, atMs: row.attempted_at };
    },
    async completeLoginAttempt(attemptId, succeeded) {
      await db.run(
        sql`UPDATE login_attempts SET succeeded = ${succeeded ? 1 : 0} WHERE id = ${attemptId}`,
      );
    },
    async insertSession(input) {
      await db.run(
        sql`INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
            VALUES (${input.tokenHash}, ${input.userId}, ${input.createdAt}, ${input.expiresAt})`,
      );
    },
  };
}

/**
 * Resolve the repository for one request from the capability context:
 * injected repo wins (wrapper/tests), else the D1 adapter over
 * `ctx.db` (generated Worker), else null — callers fail closed 503.
 */
export function repositoryFromContext(ctx: {
  readonly repo?: UmkmRepository;
  readonly db?: UmkmDbCapability;
}): UmkmRepository | null {
  if (ctx.repo !== undefined) return ctx.repo;
  if (ctx.db !== undefined) return createD1UmkmRepository(ctx.db);
  return null;
}
