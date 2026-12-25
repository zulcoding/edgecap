/**
 * D1 schema for the UMKM catalog template (migration 0001, locked core).
 *
 * Design constraints from the PRD + Dot R4/R5.1 amendments:
 * - Sessions live in D1, never KV (KV free tier allows only 1k writes/day
 *   and is eventually consistent, so it cannot revoke a session).
 * - Every list/search query the template issues is index-backed with a
 *   bounded LIMIT; prefix search is a range scan on `name_lower`, never
 *   a leading-wildcard LIKE (checker EC104/EC105: zero SCAN).
 * - Media blobs are images only, <= 256 KiB, enforced again by CHECK so a
 *   buggy writer cannot store an oversized or non-image blob.
 * - Money is integer minor units (IDR has no minor unit in practice, but
 *   integers keep arithmetic exact); never floats.
 */

export const MIGRATION_0001 = `
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
  password_hash TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX sessions_user_expires ON sessions (user_id, expires_at);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE login_attempts (
  id INTEGER PRIMARY KEY,
  identifier_hash TEXT NOT NULL,
  attempted_at INTEGER NOT NULL,
  succeeded INTEGER NOT NULL CHECK (succeeded IN (0, 1))
);
CREATE INDEX login_attempts_identifier_time
  ON login_attempts (identifier_hash, attempted_at);

CREATE TABLE bootstrap (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  consumed_at INTEGER,
  claim_token TEXT
);

CREATE TABLE categories (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE media_blobs (
  id TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL UNIQUE,
  mime TEXT NOT NULL CHECK (mime IN ('image/jpeg', 'image/png', 'image/webp')),
  byte_size INTEGER NOT NULL CHECK (byte_size > 0 AND byte_size <= 262144),
  width INTEGER NOT NULL CHECK (width > 0 AND width <= 8192),
  height INTEGER NOT NULL CHECK (height > 0 AND height <= 8192),
  bytes BLOB NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE products (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users (id),
  category_id TEXT REFERENCES categories (id),
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  name_lower TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price_minor INTEGER NOT NULL CHECK (price_minor >= 0),
  stock INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
  status TEXT NOT NULL CHECK (status IN ('draft', 'published', 'archived')),
  media_id TEXT REFERENCES media_blobs (id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX products_status_category_created
  ON products (status, category_id, created_at DESC, id DESC);
CREATE INDEX products_status_name
  ON products (status, name_lower, id);
CREATE INDEX products_owner_status_created
  ON products (owner_id, status, created_at DESC, id DESC);
CREATE INDEX products_status_created
  ON products (status, created_at DESC, id DESC);
CREATE INDEX products_owner_created
  ON products (owner_id, created_at DESC, id DESC);

CREATE TABLE orders (
  id TEXT PRIMARY KEY,
  customer_name TEXT NOT NULL,
  customer_contact TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('new', 'confirmed', 'fulfilled', 'cancelled')
  ),
  total_minor INTEGER NOT NULL CHECK (total_minor >= 0),
  created_at INTEGER NOT NULL
);
CREATE INDEX orders_status_created ON orders (status, created_at DESC, id DESC);

CREATE TABLE order_items (
  order_id TEXT NOT NULL REFERENCES orders (id),
  product_id TEXT NOT NULL REFERENCES products (id),
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  unit_price_minor INTEGER NOT NULL CHECK (unit_price_minor >= 0),
  PRIMARY KEY (order_id, product_id)
);

CREATE TABLE inquiries (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  contact TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('new', 'read', 'archived')),
  created_at INTEGER NOT NULL
);
CREATE INDEX inquiries_status_created
  ON inquiries (status, created_at DESC, id DESC);

CREATE TABLE site_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
` as const;

/** Ordered locked-core migrations; editable template migrations start at 0002. */
export const CORE_MIGRATIONS: readonly { readonly name: string; readonly sql: string }[] =
  Object.freeze([{ name: "0001_umkm_core.sql", sql: MIGRATION_0001 }]);
