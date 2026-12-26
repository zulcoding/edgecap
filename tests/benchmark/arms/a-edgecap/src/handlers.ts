/**
 * Benchmark arm A handlers: named exported handlers consuming only the
 * frozen capability ctx (validated input, session user, bound-params
 * db via the sql tag). No raw env/fetch/Request/Response.
 */
import { fail, sql } from "@edgecap/contract";

interface Db {
  query<T = Record<string, unknown>>(q: unknown): Promise<T[]>;
  first<T = Record<string, unknown>>(q: unknown): Promise<T | null>;
  run(q: unknown): Promise<{ changes: number }>;
}

interface Ctx<Params, Query, Body> {
  user: { id: string; role: string } | null;
  ownerId: string | null;
  input: { params: Params; query: Query; body: Body };
  db: Db;
}

type NoParams = Record<string, never>;

interface ItemRow {
  id: string;
  slug: string;
  name: string;
  price_minor: number;
  stock: number;
}

interface DetailRow extends ItemRow {
  description: string | null;
  status: string;
}

function toItem(row: ItemRow) {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    priceMinor: row.price_minor,
    stock: row.stock,
  };
}

function charLen(value: string): number {
  return [...value].length;
}

/** Half-open [lo, hi) range matching every string with this prefix. */
function prefixHi(prefix: string): string {
  const chars = [...prefix];
  let end = chars.length;
  while (end > 0 && chars[end - 1] === "\uffff") end--;
  if (end === 0) return prefix + "\uffff";
  const last = chars[end - 1] as string;
  return (
    chars.slice(0, end - 1).join("") +
    String.fromCodePoint((last.codePointAt(0) as number) + 1)
  );
}

export async function listProducts(
  ctx: Ctx<NoParams, { limit?: number }, undefined>,
) {
  const requested = ctx.input.query.limit ?? 20;
  const limit = Math.min(50, requested);
  const rows = await ctx.db.query<ItemRow>(
    sql`SELECT id, slug, name, price_minor, stock FROM products
        WHERE status = 'published'
        ORDER BY created_at ASC, id ASC LIMIT ${limit}`,
  );
  return { items: rows.map(toItem) };
}

export async function searchProducts(
  ctx: Ctx<NoParams, { q: string }, undefined>,
) {
  const q = ctx.input.query.q.trim().toLowerCase();
  if (charLen(q) < 1 || charLen(q) > 50) return fail(422, "invalid_query");
  const rows = await ctx.db.query<ItemRow>(
    sql`SELECT id, slug, name, price_minor, stock FROM products
        WHERE status = 'published' AND name_lower >= ${q}
          AND name_lower < ${prefixHi(q)}
        ORDER BY created_at ASC, id ASC LIMIT ${50}`,
  );
  return { items: rows.map(toItem) };
}

export async function getProduct(
  ctx: Ctx<{ slug: string }, NoParams, undefined>,
) {
  const row = await ctx.db.first<DetailRow>(
    sql`SELECT id, slug, name, description, price_minor, stock, status
        FROM products
        WHERE slug = ${ctx.input.params.slug} AND status = 'published'
        LIMIT 1`,
  );
  if (row === null) return fail(404, "product_not_found");
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description ?? "",
    priceMinor: row.price_minor,
    stock: row.stock,
  };
}

interface InquiryBody {
  name?: string;
  phone?: string;
  message?: string;
  website?: string;
}

export async function createInquiry(ctx: Ctx<NoParams, NoParams, InquiryBody>) {
  const body = ctx.input.body;
  // Honeypot filled: pretend success, store nothing.
  if ((body.website ?? "").trim().length > 0) return { id: "ok" };
  const name = (body.name ?? "").trim();
  const phone = (body.phone ?? "").trim();
  const message = (body.message ?? "").trim();
  if (
    charLen(name) < 1 || charLen(name) > 80 ||
    charLen(phone) < 5 || charLen(phone) > 20 ||
    charLen(message) < 1 || charLen(message) > 1000
  ) {
    return fail(422, "invalid_inquiry");
  }
  const id = crypto.randomUUID();
  await ctx.db.run(
    sql`INSERT INTO inquiries (id, name, phone, message, created_at)
        VALUES (${id}, ${name}, ${phone}, ${message}, ${Date.now()})`,
  );
  return { id };
}

export async function adminStatus(ctx: Ctx<NoParams, NoParams, undefined>) {
  const row = await ctx.db.first<{ email: string; role: string }>(
    sql`SELECT email, role FROM users WHERE id = ${ctx.ownerId ?? ""} LIMIT 1`,
  );
  if (row === null) return fail(401, "unauthorized");
  return { loginMode: "off", email: row.email, role: row.role };
}

export function passwordLoginDisabled() {
  return fail(403, "password_login_disabled");
}

interface UpdateBody {
  name: string;
  priceMinor: number;
  stock: number;
  status: "draft" | "published" | "archived";
}

export async function updateProduct(
  ctx: Ctx<{ id: string }, NoParams, UpdateBody>,
) {
  const name = ctx.input.body.name.trim();
  if (charLen(name) < 1 || charLen(name) > 120) {
    return fail(422, "invalid_product");
  }
  const ownerId = ctx.ownerId ?? "";
  const existing = await ctx.db.first<DetailRow>(
    sql`SELECT id, slug, name, description, price_minor, stock, status
        FROM products
        WHERE id = ${ctx.input.params.id} AND owner_id = ${ownerId}
        LIMIT 1`,
  );
  if (existing === null) return fail(404, "product_not_found");
  const result = await ctx.db.run(
    sql`UPDATE products
        SET name = ${name}, name_lower = ${name.toLowerCase()},
            price_minor = ${ctx.input.body.priceMinor},
            stock = ${ctx.input.body.stock},
            status = ${ctx.input.body.status},
            updated_at = ${Date.now()}
        WHERE id = ${ctx.input.params.id} AND owner_id = ${ownerId}`,
  );
  if (result.changes === 0) return fail(404, "product_not_found");
  return {
    id: existing.id,
    slug: existing.slug,
    name,
    description: existing.description ?? "",
    priceMinor: ctx.input.body.priceMinor,
    stock: ctx.input.body.stock,
    status: ctx.input.body.status,
  };
}

export async function deleteProduct(
  ctx: Ctx<{ id: string }, NoParams, undefined>,
) {
  const result = await ctx.db.run(
    sql`DELETE FROM products
        WHERE id = ${ctx.input.params.id} AND owner_id = ${ctx.ownerId ?? ""}`,
  );
  if (result.changes === 0) return fail(404, "product_not_found");
  return { ok: true };
}

interface MediaBody {
  name: string;
  type: string;
  size: number;
  bytes: Uint8Array;
}

export async function uploadMedia(ctx: Ctx<NoParams, NoParams, MediaBody>) {
  const file = ctx.input.body;
  const digest = await crypto.subtle.digest("SHA-256", file.bytes);
  const sha256 = [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const id = crypto.randomUUID();
  // Dedupe on the sha256 UNIQUE key: a byte-identical re-upload keeps
  // the first row and returns its id.
  await ctx.db.run(
    sql`INSERT OR IGNORE INTO media_blobs
          (id, sha256, mime, byte_size, width, height, bytes, created_at)
        VALUES (${id}, ${sha256}, ${file.type}, ${file.size},
                ${1}, ${1}, ${file.bytes}, ${Date.now()})`,
  );
  const row = await ctx.db.first<{ id: string }>(
    sql`SELECT id FROM media_blobs WHERE sha256 = ${sha256} LIMIT 1`,
  );
  return { id: row?.id ?? id, byteSize: file.size, sha256 };
}
