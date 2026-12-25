/**
 * Server-rendered template pages (issue #13).
 *
 * Every dynamic value passes through escapeHtml — there is no raw-HTML
 * interpolation path, no inline script, no inline style, and no event
 * handler attributes, so pages are CSP `script-src 'self'` clean with
 * the single external /assets/app.js. Public pages are plain HTML
 * forms/links (search works with JS disabled); the external script only
 * upgrades inquiry/admin forms to JSON calls against the contract API
 * routes from app.ts. Admin markup is rendered only for an owner
 * session by the caller — this module never decides auth, and the API
 * re-checks role + owner predicate on every write (IDOR = 404).
 *
 * Static assets are exported as data (STATIC_ASSETS) for the deploy
 * slice to publish as Cloudflare static assets; served that way they
 * cost zero Worker requests. That serving claim is deploy-slice
 * territory, not proven here.
 */
import type { ProductRow } from "./app.js";
import { translator, type Locale, type MessageKey } from "./i18n.js";
import { clampPageSize } from "./queries.js";

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** Attribute values get the same total escaping; always quote them. */
export const escapeAttr = escapeHtml;

/**
 * priceMinor is rupiah sen (1/100 rupiah), integer only. Formatting is
 * manual (no Intl) so output is byte-identical on Workers/Node/browsers:
 * "Rp1.500.000" and "Rp1.500,50" when sen remain. Non-finite/negative
 * input renders as Rp0 rather than leaking NaN into a page.
 */
export function formatIdr(priceMinor: number): string {
  if (!Number.isFinite(priceMinor) || priceMinor <= 0) return "Rp0";
  const minor = Math.floor(priceMinor);
  const rupiah = Math.floor(minor / 100);
  const sen = minor % 100;
  const grouped = String(rupiah).replace(/\B(?=(\d{3})+(?!\d))/g, ".");
  return sen === 0 ? `Rp${grouped}` : `Rp${grouped},${String(sen).padStart(2, "0")}`;
}

/**
 * Locale suffix for internal links/forms: default "id" stays bare
 * (canonical URLs unchanged), any other locale is carried explicitly
 * or navigation would silently reset the page language to id.
 */
function localeQuery(locale: Locale): string {
  return locale === "id" ? "" : `?lang=${locale}`;
}

/**
 * Exact admin price input value: rupiah with two sen digits, built
 * from integer minor units (never float division) so a no-op save
 * round-trips priceMinor exactly through app.js (round(value*100)).
 * Flooring to whole rupiah here would destroy sen on any save.
 */
function priceInputValue(priceMinor: number): string {
  const minor = Number.isFinite(priceMinor) && priceMinor > 0 ? Math.floor(priceMinor) : 0;
  return `${Math.floor(minor / 100)}.${String(minor % 100).padStart(2, "0")}`;
}

export interface PageRoute {
  readonly method: "GET";
  readonly path: string;
  readonly auth: "public" | "owner";
  readonly cache: "browser" | "none";
}

/** HTML page routes; API routes live in app.ts (see LLMS.md drift test). */
export const PAGE_ROUTES: readonly PageRoute[] = Object.freeze([
  { method: "GET", path: "/", auth: "public", cache: "browser" },
  { method: "GET", path: "/products/:slug", auth: "public", cache: "browser" },
  { method: "GET", path: "/admin", auth: "owner", cache: "none" },
  { method: "GET", path: "/admin/products/:id", auth: "owner", cache: "none" },
]);

export interface CategoryOption {
  readonly id: string;
  readonly name: string;
}

// Meta CSP cannot carry frame-ancestors (ignored there per spec);
// the worker/deploy slice must also emit this policy, including
// frame-ancestors 'none', as an HTTP response header.
const CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; " +
  "base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

function layout(input: {
  readonly locale: Locale;
  readonly title: string;
  readonly shopName: string;
  readonly body: string;
  readonly script?: boolean;
}): string {
  const t = translator(input.locale);
  return [
    "<!doctype html>",
    `<html lang="${input.locale}">`,
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<meta http-equiv="Content-Security-Policy" content="${CSP}">`,
    `<title>${escapeHtml(input.title)} · ${escapeHtml(input.shopName)}</title>`,
    '<link rel="stylesheet" href="/assets/app.css">',
    "</head>",
    "<body>",
    `<a class="skip" href="#main">${escapeHtml(t("skipToContent"))}</a>`,
    "<header>",
    `<nav aria-label="${escapeAttr(input.shopName)}">`,
    `<a class="brand" href="/${localeQuery(input.locale)}">${escapeHtml(input.shopName)}</a>`,
    `<a href="/?lang=id">ID</a> <a href="/?lang=en">EN</a>`,
    "</nav>",
    "</header>",
    '<main id="main">',
    input.body,
    "</main>",
    `<footer><p>${escapeHtml(input.shopName)}</p></footer>`,
    input.script === true ? '<script src="/assets/app.js" defer></script>' : "",
    "</body>",
    "</html>",
  ].join("\n");
}

function productCard(locale: Locale, product: ProductRow): string {
  const t = translator(locale);
  const slug = encodeURIComponent(product.slug);
  const img =
    product.mediaId === null
      ? ""
      : `<img src="/media/${encodeURIComponent(product.mediaId)}" alt="${escapeAttr(product.name)}" loading="lazy">`;
  const stock =
    product.stock > 0
      ? `${escapeHtml(t("stockLabel"))}: ${product.stock} ${escapeHtml(t("stockAvailable"))}`
      : escapeHtml(t("stockOut"));
  return [
    "<li>",
    "<article>",
    img,
    `<h2><a href="/products/${slug}${localeQuery(locale)}">${escapeHtml(product.name)}</a></h2>`,
    `<p class="price">${escapeHtml(t("priceLabel"))}: ${formatIdr(product.priceMinor)}</p>`,
    `<p>${stock}</p>`,
    `<p><a href="/products/${slug}${localeQuery(locale)}">${escapeHtml(t("productDetail"))}: ${escapeHtml(product.name)}</a></p>`,
    "</article>",
    "</li>",
  ].join("\n");
}

/** Cursor is opaque to clients: "<createdAt>:<id>", strictly parsed. */
export function encodeCursor(row: Pick<ProductRow, "createdAt" | "id">): string {
  return `${row.createdAt}:${row.id}`;
}

export function parseCursor(
  raw: string | undefined,
): { readonly cursorCreatedAt: number; readonly cursorId: string } | null {
  if (raw === undefined || raw.length === 0 || raw.length > 96) return null;
  const match = /^([0-9]{1,16}):([A-Za-z0-9_-]{1,64})$/.exec(raw);
  if (match === null) return null;
  const createdAt = Number(match[1]);
  if (!Number.isSafeInteger(createdAt)) return null;
  return { cursorCreatedAt: createdAt, cursorId: match[2] as string };
}

/**
 * Bounded page slice. Callers fetch `limit + 1` rows; the extra row is
 * proof of a next page and is never rendered. Limit is clamped to
 * [1, MAX_PAGE_SIZE] by clampPageSize whatever the client asked for.
 */
export function pageSlice<T extends Pick<ProductRow, "createdAt" | "id">>(
  rows: readonly T[],
  requestedLimit: number | undefined,
): { readonly items: readonly T[]; readonly limit: number; readonly nextCursor: string | null } {
  const limit = clampPageSize(requestedLimit);
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  return {
    items,
    limit,
    nextCursor: rows.length > limit && last !== undefined ? encodeCursor(last) : null,
  };
}

export function renderCatalog(input: {
  readonly locale: Locale;
  readonly shopName: string;
  readonly products: readonly ProductRow[];
  readonly categories?: readonly CategoryOption[];
  readonly query?: string;
  readonly categoryId?: string;
  readonly nextCursor?: string | null;
}): string {
  const t = translator(input.locale);
  const categories = input.categories ?? [];
  const options = [
    `<option value="">${escapeHtml(t("allCategories"))}</option>`,
    ...categories.map(
      (c) =>
        `<option value="${escapeAttr(c.id)}"${c.id === input.categoryId ? " selected" : ""}>${escapeHtml(c.name)}</option>`,
    ),
  ].join("\n");
  const list =
    input.products.length === 0
      ? `<p>${escapeHtml(t("noResults"))}</p>`
      : `<ul class="grid">\n${input.products.map((p) => productCard(input.locale, p)).join("\n")}\n</ul>`;
  // Next-page link preserves the active search/filter/locale, or
  // page 2 would silently paginate the unfiltered catalog in id.
  const nextParams = new URLSearchParams();
  if (input.query !== undefined && input.query.length > 0) nextParams.set("q", input.query);
  if (input.categoryId !== undefined && input.categoryId.length > 0) {
    nextParams.set("categoryId", input.categoryId);
  }
  if (input.locale !== "id") nextParams.set("lang", input.locale);
  if (input.nextCursor !== null && input.nextCursor !== undefined) {
    nextParams.set("cursor", input.nextCursor);
  }
  const next =
    input.nextCursor === null || input.nextCursor === undefined
      ? ""
      : `<nav aria-label="${escapeAttr(t("pageLabel"))}"><a rel="next" href="/?${escapeAttr(nextParams.toString())}">${escapeHtml(t("nextPage"))}</a></nav>`;
  const body = [
    `<h1>${escapeHtml(t("catalogHeading"))}</h1>`,
    '<form method="get" action="/" role="search">',
    // GET submit rebuilds the query from fields only; without this
    // hidden field an en search would land back on the id catalog.
    ...(input.locale === "id"
      ? []
      : [`<input type="hidden" name="lang" value="${input.locale}">`]),
    `<label for="q">${escapeHtml(t("searchLabel"))}</label>`,
    `<input id="q" name="q" type="search" maxlength="80" value="${escapeAttr(input.query ?? "")}" placeholder="${escapeAttr(t("searchPlaceholder"))}">`,
    `<label for="categoryId">${escapeHtml(t("categoryLabel"))}</label>`,
    `<select id="categoryId" name="categoryId">${options}</select>`,
    `<button type="submit">${escapeHtml(t("searchButton"))}</button>`,
    "</form>",
    list,
    next,
    renderInquiryForm(input.locale),
  ].join("\n");
  return layout({ locale: input.locale, title: t("catalogTitle"), shopName: input.shopName, body, script: true });
}

export function renderProduct(input: {
  readonly locale: Locale;
  readonly shopName: string;
  readonly product: ProductRow;
}): string {
  const t = translator(input.locale);
  const p = input.product;
  const img =
    p.mediaId === null
      ? ""
      : `<img src="/media/${encodeURIComponent(p.mediaId)}" alt="${escapeAttr(p.name)}">`;
  const body = [
    `<p><a href="/${localeQuery(input.locale)}">${escapeHtml(t("backToCatalog"))}</a></p>`,
    `<h1>${escapeHtml(p.name)}</h1>`,
    img,
    `<p class="price">${escapeHtml(t("priceLabel"))}: ${formatIdr(p.priceMinor)}</p>`,
    `<p>${escapeHtml(t("stockLabel"))}: ${p.stock > 0 ? `${p.stock} ${escapeHtml(t("stockAvailable"))}` : escapeHtml(t("stockOut"))}</p>`,
    `<p>${escapeHtml(p.description)}</p>`,
    renderInquiryForm(input.locale),
  ].join("\n");
  return layout({ locale: input.locale, title: p.name, shopName: input.shopName, body, script: true });
}

/**
 * Inquiry form posts JSON to POST /api/inquiries via /assets/app.js.
 * The honeypot `website` field is hidden from humans (aria-hidden,
 * tabindex -1, autocomplete off); the API fake-oks filled honeypots.
 * Without JS the form cannot submit — the API is JSON-only by design;
 * the shop contact fallback belongs in site_settings, not fake HTML
 * form encoding the contract would reject.
 */
export function renderInquiryForm(locale: Locale): string {
  const t = translator(locale);
  return [
    `<section aria-labelledby="inquiry-heading">`,
    `<h2 id="inquiry-heading">${escapeHtml(t("inquiryHeading"))}</h2>`,
    '<form data-edgecap-method="POST" data-edgecap-action="/api/inquiries">',
    `<label for="inquiry-name">${escapeHtml(t("inquiryName"))}</label>`,
    '<input id="inquiry-name" name="name" type="text" required maxlength="80" autocomplete="name">',
    `<label for="inquiry-contact">${escapeHtml(t("inquiryContact"))}</label>`,
    '<input id="inquiry-contact" name="contact" type="text" required minlength="3" maxlength="120" autocomplete="email">',
    `<label for="inquiry-message">${escapeHtml(t("inquiryMessage"))}</label>`,
    '<textarea id="inquiry-message" name="message" required maxlength="1000" rows="4"></textarea>',
    '<div class="honeypot" aria-hidden="true">',
    '<label for="inquiry-website">Website</label>',
    '<input id="inquiry-website" name="website" type="text" tabindex="-1" autocomplete="off">',
    "</div>",
    `<button type="submit">${escapeHtml(t("inquirySubmit"))}</button>`,
    '<p data-edgecap-status role="status"></p>',
    "</form>",
    "</section>",
  ].join("\n");
}

export interface AdminProduct extends ProductRow {
  readonly status: "draft" | "published" | "archived";
}

const STATUS_KEYS: Readonly<Record<AdminProduct["status"], MessageKey>> = {
  draft: "statusDraft",
  published: "statusPublished",
  archived: "statusArchived",
};

/**
 * Owner admin edit form. Submits JSON PUT /api/admin/products/:id and
 * DELETE on the same path via /assets/app.js; the API enforces role +
 * owner predicate, so a guessed id is 404, never another owner's row.
 * Price input is rupiah with sen (step 0.01, exact minor value);
 * app.js converts to priceMinor sen. Existing mediaId rides as a
 * hidden field: the PUT treats omitted mediaId as null, so leaving
 * it out would clear the product image on any unrelated save.
 * Password login stays OFF by default (core auth): the notice is
 * rendered when the caller says login is disabled, never a password
 * form that would imply otherwise.
 */
export function renderAdminProduct(input: {
  readonly locale: Locale;
  readonly shopName: string;
  readonly product: AdminProduct;
  readonly categories?: readonly CategoryOption[];
  readonly passwordLoginEnabled?: boolean;
}): string {
  const t = translator(input.locale);
  const p = input.product;
  const action = `/api/admin/products/${encodeURIComponent(p.id)}`;
  const categoryOptions = [
    `<option value="">${escapeHtml(t("allCategories"))}</option>`,
    ...(input.categories ?? []).map(
      (c) =>
        `<option value="${escapeAttr(c.id)}"${c.id === p.categoryId ? " selected" : ""}>${escapeHtml(c.name)}</option>`,
    ),
  ].join("\n");
  const statusOptions = (Object.keys(STATUS_KEYS) as AdminProduct["status"][])
    .map(
      (status) =>
        `<option value="${status}"${status === p.status ? " selected" : ""}>${escapeHtml(t(STATUS_KEYS[status]))}</option>`,
    )
    .join("\n");
  const loginNotice =
    input.passwordLoginEnabled === true
      ? ""
      : `<p role="note">${escapeHtml(t("adminLoginDisabled"))}</p>`;
  const body = [
    `<h1>${escapeHtml(t("adminHeading"))}: ${escapeHtml(p.name)}</h1>`,
    loginNotice,
    `<form data-edgecap-method="PUT" data-edgecap-action="${escapeAttr(action)}">`,
    `<label for="admin-name">${escapeHtml(t("adminName"))}</label>`,
    `<input id="admin-name" name="name" type="text" required maxlength="160" value="${escapeAttr(p.name)}">`,
    `<label for="admin-description">${escapeHtml(t("adminDescription"))}</label>`,
    `<textarea id="admin-description" name="description" maxlength="2000" rows="4">${escapeHtml(p.description)}</textarea>`,
    `<label for="admin-price">${escapeHtml(t("adminPrice"))}</label>`,
    `<input id="admin-price" name="priceRupiah" type="number" required min="0" step="0.01" value="${priceInputValue(p.priceMinor)}">`,
    `<label for="admin-stock">${escapeHtml(t("adminStock"))}</label>`,
    `<input id="admin-stock" name="stock" type="number" required min="0" step="1" value="${p.stock}">`,
    `<label for="admin-status">${escapeHtml(t("adminStatus"))}</label>`,
    `<select id="admin-status" name="status">${statusOptions}</select>`,
    `<label for="admin-category">${escapeHtml(t("adminCategory"))}</label>`,
    `<select id="admin-category" name="categoryId">${categoryOptions}</select>`,
    ...(p.mediaId === null
      ? []
      : [`<input type="hidden" name="mediaId" value="${escapeAttr(p.mediaId)}">`]),
    `<button type="submit">${escapeHtml(t("adminSave"))}</button>`,
    '<p data-edgecap-status role="status"></p>',
    "</form>",
    `<form data-edgecap-method="DELETE" data-edgecap-action="${escapeAttr(action)}" data-edgecap-redirect="/admin${localeQuery(input.locale)}">`,
    `<button type="submit">${escapeHtml(t("adminDelete"))}</button>`,
    '<p data-edgecap-status role="status"></p>',
    "</form>",
  ].join("\n");
  return layout({ locale: input.locale, title: t("adminHeading"), shopName: input.shopName, body, script: true });
}

export function renderNotFound(input: { readonly locale: Locale; readonly shopName: string }): string {
  const t = translator(input.locale);
  const body = [
    `<h1>${escapeHtml(t("notFoundTitle"))}</h1>`,
    `<p>${escapeHtml(t("notFoundBody"))}</p>`,
    `<p><a href="/${localeQuery(input.locale)}">${escapeHtml(t("backToCatalog"))}</a></p>`,
  ].join("\n");
  return layout({ locale: input.locale, title: t("notFoundTitle"), shopName: input.shopName, body });
}
