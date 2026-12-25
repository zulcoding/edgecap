/**
 * UMKM named exported route handlers — the static form the compiler
 * extractor/emitter consume (e2e GAP-5). `umkmApp` in app.ts declares
 * routes referencing these handlers by name; the generated Worker
 * imports them and supplies the frozen capability ctx (`user`,
 * validated `input`, `db`). Repository access resolves from that ctx
 * (injected `ctx.repo` from the createUmkmApp wrapper/tests, else the
 * D1 adapter over `ctx.db`); neither present fails closed 503.
 *
 * Pure helpers (page clamp, name normalization, prefix range) are
 * local copies of queries.ts/search.ts semantics so checker safe mode
 * can prove handler delegation from this file's bodies; the static
 * test pins their behavior against the canonical modules.
 */
import { fail } from "../../contract/src/index.js";
import { mediaSha256, validateMedia } from "./media.js";
import {
  defaultUmkmDeps,
  repositoryFromContext,
  type ProductRow,
  type UmkmCapabilityContext,
} from "./repository.js";

type NoParams = Record<string, never>;

export type ListProductsContext = UmkmCapabilityContext<
  null,
  {
    readonly params: NoParams;
    readonly query: {
      readonly q?: string;
      readonly categoryId?: string;
      readonly limit?: number;
    };
    readonly body: undefined;
  }
>;

export type GetProductContext = UmkmCapabilityContext<
  null,
  {
    readonly params: { readonly slug: string };
    readonly query: NoParams;
    readonly body: undefined;
  }
>;

export type CreateInquiryContext = UmkmCapabilityContext<
  null,
  {
    readonly params: NoParams;
    readonly query: NoParams;
    readonly body: {
      readonly name: string;
      readonly contact: string;
      readonly message: string;
      readonly website?: string;
    };
  }
>;

export type UpdateProductContext = UmkmCapabilityContext<
  { readonly id: string; readonly role: "owner" },
  {
    readonly params: { readonly id: string };
    readonly query: NoParams;
    readonly body: {
      readonly name: string;
      readonly description: string;
      readonly priceMinor: number;
      readonly stock: number;
      readonly status: "draft" | "published" | "archived";
      readonly categoryId?: string;
      readonly mediaId?: string;
    };
  }
>;

export type DeleteProductContext = UmkmCapabilityContext<
  { readonly id: string; readonly role: "owner" },
  {
    readonly params: { readonly id: string };
    readonly query: NoParams;
    readonly body: undefined;
  }
>;

export type UploadMediaContext = UmkmCapabilityContext<
  { readonly id: string; readonly role: "owner" },
  {
    readonly params: NoParams;
    readonly query: NoParams;
    readonly body: {
      readonly file: {
        readonly name: string;
        readonly type: string;
        readonly size: number;
        readonly bytes: Uint8Array;
      };
    };
  }
>;

/** Mirror of queries.clampPageSize (MAX_PAGE_SIZE 50, default 20). */
function clampPageSize(requested: number | undefined): number {
  if (requested === undefined || !Number.isFinite(requested)) return 20;
  return Math.min(50, Math.max(1, Math.floor(requested)));
}

/** Mirror of search.normalizeName. */
function normalizeName(value: string): string {
  return value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/\s+/g, " ");
}

/** Mirror of search.prefixRange: half-open [lo, hi) or null. */
function prefixRange(prefix: string): readonly [string, string] | null {
  const lo = normalizeName(prefix);
  if (lo.length === 0) return null;
  const chars = [...lo];
  let end = chars.length;
  while (end > 0 && chars[end - 1] === "\uffff") end--;
  if (end === 0) return null;
  const last = chars[end - 1] as string;
  const hi =
    chars.slice(0, end - 1).join("") + String.fromCodePoint((last.codePointAt(0) as number) + 1);
  return [lo, hi] as const;
}

function toOut(row: ProductRow) {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    priceMinor: row.priceMinor,
    stock: row.stock,
    ...(row.categoryId === null ? {} : { categoryId: row.categoryId }),
    ...(row.mediaId === null ? {} : { mediaId: row.mediaId }),
    createdAt: row.createdAt,
  };
}

export async function listProducts(ctx: ListProductsContext) {
  const repo = repositoryFromContext(ctx);
  if (repo === null) return fail(503, "repository_unavailable");
  const limit = clampPageSize(ctx.input.query.limit);
  const range = ctx.input.query.q === undefined ? null : prefixRange(ctx.input.query.q);
  const rows =
    range !== null
      ? await repo.searchPublishedProducts({
          lo: range[0],
          hi: range[1],
          categoryId: ctx.input.query.categoryId ?? null,
          limit,
        })
      : await repo.listPublishedProducts({
          categoryId: ctx.input.query.categoryId ?? null,
          cursorCreatedAt: null,
          cursorId: null,
          limit,
        });
  return { items: rows.slice(0, limit).map(toOut) };
}

export async function getProduct(ctx: GetProductContext) {
  const repo = repositoryFromContext(ctx);
  if (repo === null) return fail(503, "repository_unavailable");
  const row = await repo.getPublishedProductBySlug(ctx.input.params.slug);
  if (row === null) return fail(404, "product_not_found");
  return toOut(row);
}

export async function createInquiry(ctx: CreateInquiryContext) {
  const repo = repositoryFromContext(ctx);
  if (repo === null) return fail(503, "repository_unavailable");
  const deps = ctx.deps ?? defaultUmkmDeps;
  if (ctx.input.body.website !== undefined && ctx.input.body.website.trim().length > 0) {
    // Honeypot filled: pretend success, store nothing, so the
    // bot learns nothing from the response.
    return { ok: true };
  }
  // Validate the normalized values that will be stored: the
  // schema bounds raw length, so spaces-only input would
  // otherwise pass min-length and persist as empty strings.
  const name = ctx.input.body.name.trim();
  const contact = ctx.input.body.contact.trim();
  const message = ctx.input.body.message.trim();
  if (name.length < 1 || contact.length < 3 || message.length < 1) {
    return fail(422, "invalid_inquiry");
  }
  await repo.insertInquiry({
    id: deps.newId(),
    name,
    contact,
    message,
    createdAt: deps.now(),
  });
  return { ok: true };
}

export async function updateProduct(ctx: UpdateProductContext) {
  const repo = repositoryFromContext(ctx);
  if (repo === null) return fail(503, "repository_unavailable");
  // Same normalized-value rule as inquiries: spaces-only name
  // passes the raw min-length schema but must not persist empty.
  const name = ctx.input.body.name.trim();
  if (name.length < 1) return fail(422, "invalid_product");
  const changed = await repo.updateOwnerProduct(ctx.user.id, ctx.input.params.id, {
    name,
    nameLower: normalizeName(ctx.input.body.name),
    description: ctx.input.body.description,
    priceMinor: ctx.input.body.priceMinor,
    stock: ctx.input.body.stock,
    status: ctx.input.body.status,
    // Optional ids normalize like required text: spaces-only
    // means absent, never a stored blank foreign key.
    categoryId: ctx.input.body.categoryId?.trim() || null,
    mediaId: ctx.input.body.mediaId?.trim() || null,
  });
  // Owner predicate lives in the UPDATE; 0 rows is 404 whether
  // the id is unknown or belongs to someone else.
  if (changed === 0) return fail(404, "product_not_found");
  return { ok: true };
}

export async function deleteProduct(ctx: DeleteProductContext) {
  const repo = repositoryFromContext(ctx);
  if (repo === null) return fail(503, "repository_unavailable");
  const changed = await repo.deleteOwnerProduct(ctx.user.id, ctx.input.params.id);
  if (changed === 0) return fail(404, "product_not_found");
  return { ok: true };
}

export async function uploadMedia(ctx: UploadMediaContext) {
  const repo = repositoryFromContext(ctx);
  if (repo === null) return fail(503, "repository_unavailable");
  const deps = ctx.deps ?? defaultUmkmDeps;
  const file = ctx.input.body.file;
  const validation = validateMedia(file.bytes, file.type);
  if (!validation.ok) {
    // validateMedia carries the true 413/415; the contract
    // problem-status set has no 413/415 yet, so the generated
    // worker maps these codes to 413/415 on the wire and
    // the streaming body cap already rejects >256 KiB as 413
    // before this handler runs.
    return fail(422, validation.code);
  }
  const mediaId = await repo.putMedia({
    id: deps.newId(),
    sha256: await mediaSha256(file.bytes),
    mime: validation.mime,
    width: validation.width,
    height: validation.height,
    bytes: file.bytes,
    createdAt: deps.now(),
  });
  return { mediaId, mime: validation.mime };
}
