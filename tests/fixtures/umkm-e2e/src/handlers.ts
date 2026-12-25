/**
 * UMKM e2e fixture handlers (issue #7/#13 context).
 *
 * Named exported handlers are what the compiler emitter can import
 * (issue #9). NOTE known integration gap: checker safe mode currently
 * requires *inline* route handlers (EC110), so no single source form
 * satisfies checker-safe-mode and emitter at once yet. The e2e harness
 * asserts that gap explicitly instead of hiding it.
 *
 * Handlers only use the frozen capability ctx (db bound-params via the
 * sql tag, input, user) — no raw env/fetch/Response.
 */
import { fail, sql } from "../../../../packages/contract/src/index.js";

interface ProductRow {
  id: string;
  slug: string;
  name: string;
  description: string;
  price_minor: number;
  stock: number;
  category_id: string | null;
  created_at: number;
}

interface Db {
  query<T = Record<string, unknown>>(q: unknown): Promise<T[]>;
  first<T = Record<string, unknown>>(q: unknown): Promise<T | null>;
  run(q: unknown): Promise<{ changes: number }>;
}

export interface FixtureCtx {
  user: { id: string; role: string } | null;
  ownerId?: string | null;
  input: {
    params: Record<string, string>;
    query: Record<string, string>;
    body: unknown;
  };
  db?: Db;
}

function toOut(row: ProductRow) {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    priceMinor: row.price_minor,
    stock: row.stock,
    ...(row.category_id === null ? {} : { categoryId: row.category_id }),
    createdAt: row.created_at,
  };
}

export async function listProducts(ctx: FixtureCtx) {
  const rows = await ctx.db!.query<ProductRow>(
    sql`SELECT id, slug, name, description, price_minor, stock, category_id, created_at
        FROM products WHERE status = 'published'
        ORDER BY created_at DESC, id DESC LIMIT ${50}`,
  );
  return { items: rows.map(toOut) };
}

export async function searchProducts(ctx: FixtureCtx) {
  const q = (ctx.input.params.q ?? "").toLowerCase();
  const hi = q + "\ufffd";
  const rows = await ctx.db!.query<ProductRow>(
    sql`SELECT id, slug, name, description, price_minor, stock, category_id, created_at
        FROM products
        WHERE status = 'published' AND name_lower >= ${q} AND name_lower < ${hi}
        ORDER BY name_lower ASC, id ASC LIMIT ${50}`,
  );
  return { items: rows.map(toOut) };
}

export async function getProduct(ctx: FixtureCtx) {
  const row = await ctx.db!.first<ProductRow>(
    sql`SELECT id, slug, name, description, price_minor, stock, category_id, created_at
        FROM products WHERE slug = ${ctx.input.params.slug ?? ""} AND status = 'published'
        LIMIT 1`,
  );
  if (row === null) return fail(404, "product_not_found");
  return toOut(row);
}

export async function createInquiry(ctx: FixtureCtx) {
  const body = (ctx.input.body ?? {}) as Record<string, unknown>;
  const website = typeof body.website === "string" ? body.website.trim() : "";
  if (website.length > 0) {
    // Honeypot filled: pretend success, store nothing.
    return { ok: true };
  }
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const contact = typeof body.contact === "string" ? body.contact.trim() : "";
  const message = typeof body.message === "string" ? body.message.trim() : "";
  if (name.length < 1 || contact.length < 3 || message.length < 1) {
    return fail(422, "invalid_inquiry");
  }
  await ctx.db!.run(
    sql`INSERT INTO inquiries (id, name, contact, message, status, created_at)
        VALUES (${`inq-${name.length}-${contact.length}-${message.length}`},
                ${name}, ${contact}, ${message}, 'new', ${1893456000})`,
  );
  return { ok: true };
}

export function adminStatus() {
  // Password login is OFF by default on Cloudflare Free: PBKDF2-600k
  // measured ~156ms vs the 10ms CPU budget. Passkey/identity or defer.
  return {
    loginMode: "off",
    notice: "Password login disabled on free tier; use passkey or identity provider.",
  };
}

export async function updateProduct(ctx: FixtureCtx) {
  const body = (ctx.input.body ?? {}) as Record<string, unknown>;
  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (name.length < 1) return fail(422, "invalid_product");
  const result = await ctx.db!.run(
    sql`UPDATE products SET name = ${name}, name_lower = ${name.toLowerCase()}
        WHERE id = ${ctx.input.params.id ?? ""} AND owner_id = ${ctx.ownerId ?? ""}`,
  );
  if (result.changes === 0) return fail(404, "product_not_found");
  return { ok: true };
}
