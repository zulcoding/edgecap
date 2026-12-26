/**
 * LLMS.md generation: the AI-editing contract for this template,
 * generated from the route tables so it cannot silently drift.
 * UMKM_API_ROUTES mirrors the static umkmApp in app.ts; the drift test
 * asserts equality with the real descriptor, and LLMS.md in the
 * package root must equal generateLlmsMd() byte for byte.
 * Budget: <1500 estimated tokens (chars/4, conservative for prose).
 */
import { PAGE_ROUTES } from "./ui.js";

export interface ApiRouteSummary {
  readonly method: string;
  readonly path: string;
  readonly auth: string;
  readonly cache: string;
  /** Declared success status (200 unless the route declares otherwise). */
  readonly status: number;
}

export const UMKM_API_ROUTES: readonly ApiRouteSummary[] = Object.freeze([
  { method: "GET", path: "/api/products", auth: "public", cache: "browser", status: 200 },
  { method: "GET", path: "/api/products/:slug", auth: "public", cache: "browser", status: 200 },
  { method: "POST", path: "/api/inquiries", auth: "public", cache: "none", status: 201 },
  { method: "PUT", path: "/api/admin/products/:id", auth: "owner", cache: "none", status: 200 },
  { method: "DELETE", path: "/api/admin/products/:id", auth: "owner", cache: "none", status: 204 },
  { method: "POST", path: "/api/admin/media", auth: "owner", cache: "none", status: 201 },
]);

export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

export function generateLlmsMd(apiRoutes: readonly ApiRouteSummary[] = UMKM_API_ROUTES): string {
  const api = apiRoutes
    .map((r) => `- ${r.method} ${r.path} auth=${r.auth} cache=${r.cache} status=${r.status}`)
    .join("\n");
  const pages = PAGE_ROUTES.map(
    (r) => `- ${r.method} ${r.path} auth=${r.auth} cache=${r.cache}`,
  ).join("\n");
  return `# edgecap template-umkm — AI editing contract

UMKM catalog on Cloudflare Free: D1 only (no KV/R2), zero-runtime
contract, server-rendered pages, one CSS + one JS static asset, no CDN.

## Rules (checker-enforced, do not work around)
- Routes only via the static defineApp/route/s umkmApp in src/app.ts,
  referencing named exported handlers in src/handlers.ts (the form the
  extractor/emitter consume). Every route declares auth, cache, budget,
  bounded input/output schemas. Handlers resolve the repository from
  the capability ctx (injected ctx.repo, else D1 adapter over ctx.db);
  createUmkmApp(repo, deps) in src/factory.ts is only a wrapper.
- Authenticated or mutating routes: cache "none" always (EC101).
  Public GET catalog may browser-cache. Never cache auth/cookie.
- Success status is declared per route (status: 201 creates, 204
  delete with output s.obj({}) and no body; omitted = 200). Errors
  keep the defaults: RFC 9457 problem+json and strict CSRF; do not
  add errorShape:"error" or csrf:"same-origin-or-absent" (EC206)
  without an explicit decision. fail() may use 413/415 for media.
- SQL: bound params only, index-backed, LIMIT <= 50, owner predicate
  in WHERE for owner writes; changes=0 is 404 (IDOR-safe).
- Search is prefix range on name_lower. No leading-wildcard LIKE.
- Bodies are streaming-capped by budget.maxBytes; never read raw
  unbounded JSON. Media: JPEG/PNG/WebP magic-sniffed, <=256KiB, no SVG.
- Money: priceMinor integer sen (1/100 rupiah). Stock integer >= 0.
- Sessions: hashed token in D1, never KV. Password login OFF by
  default (PBKDF2 600k ~156ms vs 10ms CPU); never weaken the KDF.
  Passkey/vetted identity is the free-tier owner-auth path.
- UI: escape every dynamic value (escapeHtml), no inline script/style
  or handlers, labels for every field, alt text, id/en strings only
  via src/i18n.ts (default id). Honeypot field name is "website".
- Inquiry/admin forms submit JSON via /assets/app.js to the API below.

## API routes (src/app.ts)
${api}

## Page routes (src/ui.ts)
${pages}

## Files
- src/app.ts static umkmApp routes · src/handlers.ts named handlers
- src/repository.ts repository interface + D1 adapter over ctx.db
- src/factory.ts createUmkmApp wrapper · src/login.ts login service
- src/schema.ts migration 0001 (locked) · src/queries.ts all SQL
- src/auth.ts KDF/session/throttle · src/media.ts image validation
- src/search.ts prefix ranges + page clamp · src/i18n.ts id/en strings
- src/ui.ts escaped SSR pages · src/assets.ts CSS/JS as data
- src/llms.ts this file's generator; regenerate LLMS.md after edits

## Repair loop
Run checker + typecheck + tests. Fix diagnostics by rule id at the
file:line given; never suppress EC101, never add any/ts-ignore, never
raise a budget or page size to make a test pass.
`;
}
