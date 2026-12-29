import { Hono } from "hono";
import type { Context } from "hono";

interface D1Statement {
  bind(...values: unknown[]): D1Statement;
  all<T>(): Promise<{ results: T[] }>;
  first<T>(): Promise<T | null>;
  run(): Promise<{ meta: { changes: number } }>;
}
interface D1Database {
  prepare(sql: string): D1Statement;
}
interface Env {
  DB: D1Database;
}
type Ctx = Context<{ Bindings: Env }>;

interface ProductRow {
  id: string;
  slug: string;
  name: string;
  description: string;
  price_minor: number;
  stock: number;
  status: string;
}
interface UserRow {
  id: string;
  email: string;
  role: string;
}
interface MediaRow {
  id: string;
  byte_size: number;
  sha256: string;
}

const PUBLIC_CACHE = "public, max-age=60";
const NO_STORE = "no-store";
const MAX_MEDIA_BYTES = 262144;

function fail(c: Ctx, status: 400 | 401 | 403 | 404 | 413 | 415 | 422, error: string) {
  return c.json({ error }, status);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validString(value: unknown, min: number, max: number): value is string {
  return typeof value === "string" && value.length >= min && value.length <= max && value.trim().length >= 1;
}

function hexOf(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const digits = "0123456789abcdef";
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    hex += (digits[b >> 4] ?? "") + (digits[b & 15] ?? "");
  }
  return hex;
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  return hexOf(await crypto.subtle.digest("SHA-256", data));
}

async function readChunks(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  chunks: Uint8Array[],
  total: number,
  maxBytes: number,
): Promise<Uint8Array[] | null> {
  const part = await reader.read();
  if (part.done) return chunks;
  const value = part.value;
  if (total + value.byteLength > maxBytes) {
    await reader.cancel();
    return null;
  }
  chunks.push(value);
  return readChunks(reader, chunks, total + value.byteLength, maxBytes);
}

type JsonBody = { ok: true; value: unknown } | { ok: false; status: 413 | 422 };

async function readJson(c: Ctx, maxBytes: number, tooLargeStatus: 413 | 422): Promise<JsonBody> {
  const declared = c.req.header("content-length");
  if (declared !== undefined && /^[0-9]+$/.test(declared) && Number(declared) > maxBytes) {
    return { ok: false, status: tooLargeStatus };
  }
  const stream = c.req.raw.body;
  if (stream === null) return { ok: false, status: 422 };
  const chunks = await readChunks(stream.getReader(), [], 0, maxBytes);
  if (chunks === null) return { ok: false, status: tooLargeStatus };
  let total = 0;
  for (let i = 0; i < chunks.length; i++) total += chunks[i]?.byteLength ?? 0;
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < chunks.length; i++) {
    const chunk = chunks[i];
    if (chunk === undefined) continue;
    for (let j = 0; j < chunk.length; j++) bytes[offset + j] = chunk[j] ?? 0;
    offset += chunk.length;
  }
  try {
    return { ok: true, value: JSON.parse(new TextDecoder().decode(bytes)) as unknown };
  } catch {
    return { ok: false, status: 422 };
  }
}

async function sessionUser(c: Ctx): Promise<UserRow | null> {
  const cookie = c.req.header("cookie");
  if (cookie === undefined) return null;
  let token = "";
  for (const part of cookie.split(";")) {
    const piece = part.trim();
    if (piece.startsWith("edgecap_session=")) token = piece.slice("edgecap_session=".length);
  }
  if (token.length === 0 || token.length > 512) return null;
  try {
    token = decodeURIComponent(token);
  } catch {
    return null;
  }
  const tokenHash = await sha256Hex(new TextEncoder().encode(token));
  const now = Math.floor(Date.now() / 1000);
  return c.env.DB.prepare(
    "SELECT u.id AS id, u.email AS email, u.role AS role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND (s.revoked_at IS NULL OR s.revoked_at = 0) AND (s.expires_at IS NULL OR s.expires_at > ?) LIMIT 1",
  )
    .bind(tokenHash, now)
    .first<UserRow>();
}

function originAllowed(c: Ctx): boolean {
  const origin = c.req.header("origin");
  if (origin === undefined) return true;
  try {
    return new URL(origin).host === new URL(c.req.url).host;
  } catch {
    return false;
  }
}

function prefixUpperBound(prefix: string): string | null {
  let i = prefix.length - 1;
  while (i >= 0 && prefix.charCodeAt(i) === 65535) i--;
  if (i < 0) return null;
  return prefix.slice(0, i) + String.fromCharCode(prefix.charCodeAt(i) + 1);
}

const app = new Hono<{ Bindings: Env }>({ strict: false });

app.get("/api/products", async (c) => {
  const rawLimit = c.req.query("limit");
  let limit = 20;
  if (rawLimit !== undefined) {
    if (!/^[0-9]+$/.test(rawLimit)) return fail(c, 422, "invalid_limit");
    limit = Number(rawLimit);
    if (!Number.isSafeInteger(limit) && limit <= 50) return fail(c, 422, "invalid_limit");
    if (limit < 1) return fail(c, 422, "invalid_limit");
    if (limit > 50) limit = 50;
  }
  const rows = await c.env.DB.prepare(
    "SELECT id, slug, name, description, price_minor, stock, status FROM products WHERE status = ? ORDER BY created_at ASC, id ASC LIMIT ?",
  )
    .bind("published", limit)
    .all<ProductRow>();
  c.header("Cache-Control", PUBLIC_CACHE);
  return c.json({
    items: rows.results.map((row) => ({
      id: row.id,
      slug: row.slug,
      name: row.name,
      priceMinor: row.price_minor,
      stock: row.stock,
    })),
  });
});

app.get("/api/products/search", async (c) => {
  const rawQuery = c.req.query("q");
  if (rawQuery === undefined) return fail(c, 422, "invalid_query");
  const query = rawQuery.trim();
  if (query.length < 1 || query.length > 50) return fail(c, 422, "invalid_query");
  const prefix = query.toLowerCase();
  const upper = prefixUpperBound(prefix);
  const rows =
    upper === null
      ? await c.env.DB.prepare(
          "SELECT id, slug, name, description, price_minor, stock, status FROM products WHERE status = ? AND name_lower >= ? AND substr(name_lower, 1, length(?)) = ? ORDER BY created_at ASC, id ASC LIMIT 50",
        )
          .bind("published", prefix, prefix, prefix)
          .all<ProductRow>()
      : await c.env.DB.prepare(
          "SELECT id, slug, name, description, price_minor, stock, status FROM products WHERE status = ? AND name_lower >= ? AND name_lower < ? AND substr(name_lower, 1, length(?)) = ? ORDER BY created_at ASC, id ASC LIMIT 50",
        )
          .bind("published", prefix, upper, prefix, prefix)
          .all<ProductRow>();
  c.header("Cache-Control", PUBLIC_CACHE);
  return c.json({
    items: rows.results.map((row) => ({
      id: row.id,
      slug: row.slug,
      name: row.name,
      priceMinor: row.price_minor,
      stock: row.stock,
    })),
  });
});

app.get("/api/products/:slug", async (c) => {
  const row = await c.env.DB.prepare(
    "SELECT id, slug, name, description, price_minor, stock, status FROM products WHERE slug = ? AND status = ? LIMIT 1",
  )
    .bind(c.req.param("slug"), "published")
    .first<ProductRow>();
  if (row === null) return fail(c, 404, "not_found");
  c.header("Cache-Control", PUBLIC_CACHE);
  return c.json({
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    priceMinor: row.price_minor,
    stock: row.stock,
  });
});

app.post("/api/inquiries", async (c) => {
  const body = await readJson(c, 16384, 413);
  if (!body.ok) return fail(c, body.status, body.status === 413 ? "body_too_large" : "invalid_json");
  if (!isRecord(body.value)) return fail(c, 422, "invalid_body");
  const allowed = ["name", "phone", "message", "website"];
  for (const key of Object.keys(body.value)) {
    if (!allowed.includes(key)) return fail(c, 422, "unknown_field");
  }
  const website = body.value["website"];
  if (website !== undefined && typeof website !== "string") return fail(c, 422, "invalid_website");
  if (typeof website === "string" && website.trim().length > 0) {
    return c.json({ id: "ok" }, 201);
  }
  const name = body.value["name"];
  const phone = body.value["phone"];
  const message = body.value["message"];
  if (!validString(name, 1, 80) || !validString(phone, 5, 20) || !validString(message, 1, 1000)) {
    return fail(c, 422, "invalid_fields");
  }
  const id = crypto.randomUUID();
  await c.env.DB.prepare("INSERT INTO inquiries (id, name, phone, message, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(id, name, phone, message, Math.floor(Date.now() / 1000))
    .run();
  return c.json({ id }, 201);
});

app.get("/api/admin/status", async (c) => {
  c.header("Cache-Control", NO_STORE);
  const user = await sessionUser(c);
  if (user === null) return fail(c, 401, "unauthorized");
  return c.json({ loginMode: "off", email: user.email, role: user.role });
});

app.post("/api/admin/login", async (c) => {
  c.header("Cache-Control", NO_STORE);
  return fail(c, 403, "password_login_disabled");
});

app.put("/api/admin/products/:id", async (c) => {
  c.header("Cache-Control", NO_STORE);
  const user = await sessionUser(c);
  if (user === null) return fail(c, 401, "unauthorized");
  if (!originAllowed(c)) return fail(c, 403, "csrf_origin_mismatch");
  const body = await readJson(c, 16384, 422);
  if (!body.ok) return fail(c, 422, "invalid_body");
  if (!isRecord(body.value)) return fail(c, 422, "invalid_body");
  const name = body.value["name"];
  const priceMinor = body.value["priceMinor"];
  const stock = body.value["stock"];
  const status = body.value["status"];
  if (
    !validString(name, 1, 120) ||
    typeof priceMinor !== "number" ||
    !Number.isInteger(priceMinor) ||
    priceMinor < 0 ||
    typeof stock !== "number" ||
    !Number.isInteger(stock) ||
    stock < 0 ||
    (status !== "draft" && status !== "published" && status !== "archived")
  ) {
    return fail(c, 422, "invalid_fields");
  }
  const id = c.req.param("id");
  const result = await c.env.DB.prepare(
    "UPDATE products SET name = ?, name_lower = ?, price_minor = ?, stock = ?, status = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
  )
    .bind(name, name.toLowerCase(), priceMinor, stock, status, Math.floor(Date.now() / 1000), id, user.id)
    .run();
  if (result.meta.changes === 0) return fail(c, 404, "not_found");
  const row = await c.env.DB.prepare(
    "SELECT id, slug, name, description, price_minor, stock, status FROM products WHERE id = ? AND owner_id = ? LIMIT 1",
  )
    .bind(id, user.id)
    .first<ProductRow>();
  if (row === null) return fail(c, 404, "not_found");
  return c.json({
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    priceMinor: row.price_minor,
    stock: row.stock,
    status: row.status,
  });
});

app.delete("/api/admin/products/:id", async (c) => {
  c.header("Cache-Control", NO_STORE);
  const user = await sessionUser(c);
  if (user === null) return fail(c, 401, "unauthorized");
  if (!originAllowed(c)) return fail(c, 403, "csrf_origin_mismatch");
  const result = await c.env.DB.prepare("DELETE FROM products WHERE id = ? AND owner_id = ?")
    .bind(c.req.param("id"), user.id)
    .run();
  if (result.meta.changes === 0) return fail(c, 404, "not_found");
  return c.body(null, 204);
});

app.post("/api/admin/media", async (c) => {
  c.header("Cache-Control", NO_STORE);
  const user = await sessionUser(c);
  if (user === null) return fail(c, 401, "unauthorized");
  if (!originAllowed(c)) return fail(c, 403, "csrf_origin_mismatch");
  const body = await readJson(c, 524288, 413);
  if (!body.ok) return fail(c, body.status, body.status === 413 ? "body_too_large" : "invalid_json");
  if (!isRecord(body.value)) return fail(c, 422, "invalid_body");
  const name = body.value["name"];
  const type = body.value["type"];
  const data = body.value["data"];
  if (!validString(name, 1, 255) || typeof type !== "string" || typeof data !== "string") {
    return fail(c, 422, "invalid_fields");
  }
  let mime = "";
  if (type === "image/jpeg" || type === "jpeg" || type === "jpg" || type === "image/jpg") mime = "image/jpeg";
  else if (type === "image/png" || type === "png") mime = "image/png";
  else if (type === "image/webp" || type === "webp") mime = "image/webp";
  else return fail(c, 415, "unsupported_media_type");

  let encoded = data.trim();
  const dataUrl = /^data:[^;,]+;base64,(.*)$/s.exec(encoded);
  if (dataUrl !== null) encoded = dataUrl[1] ?? "";
  encoded = encoded.replace(/\s+/g, "");
  if (encoded.length === 0 || encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    return fail(c, 422, "invalid_base64");
  }
  let padding = 0;
  if (encoded.endsWith("==")) padding = 2;
  else if (encoded.endsWith("=")) padding = 1;
  const decodedSize = (encoded.length / 4) * 3 - padding;
  if (decodedSize > MAX_MEDIA_BYTES) return fail(c, 413, "media_too_large");
  let binary = "";
  try {
    binary = atob(encoded);
  } catch {
    return fail(c, 422, "invalid_base64");
  }
  if (binary.length !== decodedSize) return fail(c, 422, "invalid_base64");
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);

  const isJpeg = bytes.length >= 3 && bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255;
  const isPng =
    bytes.length >= 8 &&
    bytes[0] === 137 &&
    bytes[1] === 80 &&
    bytes[2] === 78 &&
    bytes[3] === 71 &&
    bytes[4] === 13 &&
    bytes[5] === 10 &&
    bytes[6] === 26 &&
    bytes[7] === 10;
  const isWebp =
    bytes.length >= 12 &&
    bytes[0] === 82 &&
    bytes[1] === 73 &&
    bytes[2] === 70 &&
    bytes[3] === 70 &&
    bytes[8] === 87 &&
    bytes[9] === 69 &&
    bytes[10] === 66 &&
    bytes[11] === 80;
  const magicMatches =
    (mime === "image/jpeg" && isJpeg) || (mime === "image/png" && isPng) || (mime === "image/webp" && isWebp);
  if (!magicMatches) return fail(c, 415, "media_magic_mismatch");

  const sha256 = await sha256Hex(bytes);
  const id = crypto.randomUUID();
  await c.env.DB.prepare(
    "INSERT INTO media_blobs (id, sha256, mime, byte_size, width, height, bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(sha256) DO NOTHING",
  )
    .bind(id, sha256, mime, bytes.length, 1, 1, bytes, Math.floor(Date.now() / 1000))
    .run();
  const row = await c.env.DB.prepare("SELECT id, byte_size, sha256 FROM media_blobs WHERE sha256 = ? LIMIT 1")
    .bind(sha256)
    .first<MediaRow>();
  if (row === null) return fail(c, 422, "media_store_failed");
  return c.json({ id: row.id, byteSize: row.byte_size, sha256: row.sha256 }, 201);
});

app.notFound((c) => {
  c.header("Cache-Control", NO_STORE);
  return fail(c, 404, "not_found");
});

app.onError((_err, c) => {
  c.header("Cache-Control", NO_STORE);
  return c.json({ error: "internal_error" }, 500);
});

export default app;
