/**
 * Every SQL statement the template issues, in one auditable place.
 *
 * Rules (checker EC103/EC104/EC105): bound parameters only, never string
 * interpolation; every list query is index-backed and carries a bounded
 * LIMIT supplied by the caller after clamping to MAX_PAGE_SIZE; writes
 * to owner-scoped rows carry the owner predicate in the WHERE clause so
 * a guessed id cannot cross owners (IDOR), and callers must treat
 * `changes = 0` as 404, not success.
 */

export const MAX_PAGE_SIZE = 50;

export function clampPageSize(requested: number | undefined): number {
  if (requested === undefined || !Number.isFinite(requested)) return 20;
  return Math.min(MAX_PAGE_SIZE, Math.max(1, Math.floor(requested)));
}

export const QUERIES = Object.freeze({
  /** Public catalog page, newest first; cursor = (created_at, id) of last row. */
  listPublishedProducts: `
    SELECT id, slug, name, description, price_minor, stock, category_id, media_id, created_at
    FROM products
    WHERE status = 'published'
      AND (?1 IS NULL OR category_id = ?1)
      AND (?2 IS NULL OR created_at < ?2 OR (created_at = ?2 AND id < ?3))
    ORDER BY created_at DESC, id DESC
    LIMIT ?4`,
  /** Prefix search as an index range on name_lower: [lo, hi). */
  searchPublishedProducts: `
    SELECT id, slug, name, description, price_minor, stock, category_id, media_id, created_at
    FROM products
    WHERE status = 'published' AND name_lower >= ?1 AND name_lower < ?2
      AND (?4 IS NULL OR category_id = ?4)
    ORDER BY name_lower ASC, id ASC
    LIMIT ?3`,
  getPublishedProductBySlug: `
    SELECT id, slug, name, description, price_minor, stock, category_id, media_id, created_at
    FROM products
    WHERE slug = ?1 AND status = 'published'
    LIMIT 1`,
  listCategories: `
    SELECT id, slug, name FROM categories ORDER BY sort_order ASC, name ASC LIMIT 100`,
  insertInquiry: `
    INSERT INTO inquiries (id, name, contact, message, status, created_at)
    VALUES (?1, ?2, ?3, ?4, 'new', ?5)`,
  listOwnerProducts: `
    SELECT id, slug, name, description, price_minor, stock, status, category_id, media_id, created_at, updated_at
    FROM products
    WHERE owner_id = ?1 AND (?2 IS NULL OR status = ?2)
    ORDER BY created_at DESC, id DESC
    LIMIT ?3`,
  /** Owner predicate in WHERE: changes=0 means not found OR not yours. */
  updateOwnerProduct: `
    UPDATE products
    SET name = ?3, name_lower = ?4, description = ?5, price_minor = ?6,
        stock = ?7, status = ?8, category_id = ?9, media_id = ?10, updated_at = ?11
    WHERE id = ?1 AND owner_id = ?2`,
  deleteOwnerProduct: `DELETE FROM products WHERE id = ?1 AND owner_id = ?2`,
  insertProduct: `
    INSERT INTO products
      (id, owner_id, category_id, slug, name, name_lower, description,
       price_minor, stock, status, media_id, created_at, updated_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)`,
  getMediaBySha: `SELECT id FROM media_blobs WHERE sha256 = ?1 LIMIT 1`,
  insertMedia: `
    INSERT INTO media_blobs (id, sha256, mime, byte_size, width, height, bytes, created_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
    ON CONFLICT (sha256) DO NOTHING`,
  getMedia: `
    SELECT mime, byte_size, bytes FROM media_blobs WHERE id = ?1 LIMIT 1`,
  getUserByEmail: `
    SELECT id, email, role, password_hash FROM users WHERE email = ?1 LIMIT 1`,
  insertSession: `
    INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
    VALUES (?1, ?2, ?3, ?4)`,
  getSession: `
    SELECT s.user_id AS user_id, s.expires_at AS expires_at, s.revoked_at AS revoked_at,
           u.role AS role
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?1
    LIMIT 1`,
  revokeSession: `
    UPDATE sessions SET revoked_at = ?2 WHERE token_hash = ?1 AND revoked_at IS NULL`,
  /**
   * Atomic pre-KDF reservation with DB-authoritative time: inserts the
   * attempt (counted as a failure until completed) only while fewer
   * than ?3 failed/reserved attempts exist after DB-now minus ?2 ms.
   * The timestamp comes from the database clock, never the caller:
   * concurrent requests capture nowMs at distinct times and can reach
   * the DB out of order, so a caller-supplied upper bound would let a
   * delayed older request exclude newer reservations and exceed the
   * cap. Counting has no upper bound either — a future-dated row
   * (skewed writer) counts against the bucket, failing closed, until
   * it ages out of the window. One statement, so concurrent attempts
   * cannot all pass a read-then-record check; no RETURNING row means
   * locked — the caller must not run the KDF. Params:
   * identifier_hash, window_ms, max_failures. Returns id + DB time.
   */
  reserveLoginAttempt: `
    INSERT INTO login_attempts (identifier_hash, attempted_at, succeeded)
    SELECT ?1, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER), 0
    WHERE (
      SELECT COUNT(*) FROM login_attempts
      WHERE identifier_hash = ?1 AND succeeded = 0
        AND attempted_at > CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) - ?2
    ) < ?3
    RETURNING id, attempted_at`,
  /** Flip a reserved attempt to succeeded=1; failures stay counted. */
  completeLoginAttempt: `
    UPDATE login_attempts SET succeeded = ?2 WHERE id = ?1`,
  recentLoginFailures: `
    SELECT attempted_at FROM login_attempts
    WHERE identifier_hash = ?1 AND succeeded = 0 AND attempted_at > ?2
    ORDER BY attempted_at ASC
    LIMIT 100`,
  countUsers: `SELECT COUNT(*) AS n FROM users`,
  /**
   * Atomic bootstrap: consume the singleton row and insert the owner in
   * one D1 batch. The UPDATE ... WHERE consumed_at IS NULL returning no
   * row means another setup already won; the batch must be checked and
   * the insert guarded by the same condition via the EXISTS clause.
   */
  consumeBootstrap: `
    UPDATE bootstrap SET consumed_at = ?1, claim_token = ?2
    WHERE id = 1 AND consumed_at IS NULL`,
  insertOwnerIfBootstrapConsumedByMe: `
    INSERT INTO users (id, email, role, password_hash, created_at)
    SELECT ?1, ?2, 'owner', ?3, ?4
    WHERE EXISTS (SELECT 1 FROM bootstrap WHERE id = 1 AND claim_token = ?5)
      AND NOT EXISTS (SELECT 1 FROM users)`,
  getSetting: `SELECT value FROM site_settings WHERE key = ?1 LIMIT 1`,
  upsertSetting: `
    INSERT INTO site_settings (key, value) VALUES (?1, ?2)
    ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
});
