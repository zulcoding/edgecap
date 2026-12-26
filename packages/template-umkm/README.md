# @edgecap/template-umkm

UMKM catalog template: D1 schema, admin auth core, media validation,
index-backed queries, contract routes (issue #12), plus server-rendered
pages/UI, id/en i18n, static assets as data, and generated LLMS.md
(issue #13). The D1 repository adapter and session-cookie wiring land
with the generated worker; page rendering here never decides auth —
the API re-checks role + owner predicate on every write.

## Pages/UI (issue #13)

Public catalog/product pages and owner admin form are escaped SSR
HTML: no inline script/style/handlers, CSP `script-src 'self'`, one
external `/assets/app.js` + `/assets/app.css` (STATIC_ASSETS, zero
CDN). Search is a plain GET form (prefix search, bounded pagination
with opaque cursors, limit clamped to 50); inquiry/admin forms submit
JSON to the contract API via app.js, inquiry carries the `website`
honeypot. Strings live in `src/i18n.ts`, Indonesian default, English
complete by type. `priceMinor` is integer sen; `formatIdr` renders
grouped rupiah deterministically. LLMS.md is generated from the route
tables (`src/llms.ts`) and drift-tested against the real contract
descriptor; regenerate it after route edits. Publishing STATIC_ASSETS
as Cloudflare static assets (zero Worker hits) is deploy-slice wiring,
not yet live-proven.

## Auth: secure floor vs Cloudflare Free CPU (measured)

PBKDF2-HMAC-SHA256 at the OWASP floor of 600,000 iterations is never
weakened to fit a CPU budget; stored hashes below the floor fail closed.

Measured 2026-12-25, Node v24.22.1 x64, 7 runs each:

| KDF | median | min | max |
| --- | --- | --- | --- |
| PBKDF2-HMAC-SHA256 600k (WebCrypto `deriveBits`) | ~156 ms | 152 ms | 191 ms |
| PBKDF2-HMAC-SHA256 600k (`node:crypto`) | ~150 ms | 145 ms | 209 ms |
| PBKDF2-HMAC-SHA512 220k (WebCrypto) | ~201 ms | 152 ms | 231 ms |

A Cloudflare Free Worker invocation has a 10 ms CPU budget, so password
login at the secure floor **cannot fit the free tier** (~15x over).
Password login is therefore OFF by default (`resolveAuthMode`): it runs
only when the operator sets `passwordLoginEnabled: true` **and**
`acknowledgePasswordCpuCost: true` (paid plan or local dev). The
recommended free-tier path is passkey/vetted identity owner-auth, or
deferring login. Session verification (SHA-256 + one indexed D1 lookup)
fits the budget; sessions are stored hashed in D1, never KV.

Login throttling (5 failures / 15 min per hashed identifier, 15 min
lock) is checked **before** the KDF so lockout saves the CPU it exists
to save. Unknown email and wrong password return the same 401 code; no
dummy KDF runs for unknown emails (at ~150 ms that is a self-DoS on a
10 ms budget), so a timing side channel exists and is documented in
`loginWithPassword` rather than hidden.

Seed credentials (`admin@local.test`) are local-only: `assertSeedAllowed`
refuses non-local environments and `assertNotSeedCredential` refuses the
seed identity/password as a real admin credential. Bootstrap requires a
>= 32-char one-time secret, zero existing users, and an unconsumed
bootstrap row; the consume + owner insert must run in one D1 batch
(`QUERIES.consumeBootstrap` + `insertOwnerIfBootstrapConsumedByMe`).

## Media

Images only, <= 256 KiB: JPEG/PNG/WebP sniffed from magic bytes (declared
MIME must match), header-parsed dimensions capped at 8192px per side and
16.7M pixels, trailing-data polyglots rejected (PNG ends at IEND, JPEG
at EOI, WebP RIFF size exact). No SVG/PDF/GIF/AVIF in v1. Oversize is
413 and unsupported/corrupt is 415 on the wire at every layer: the
generated file validator maps decoded oversize to 413 and
unsupported/mismatched type or magic to 415 before the handler (zero
length/malformed base64 stays 422, auth still runs before the body),
the handler returns `fail(validation.status, validation.code)` for
deeper media checks, and the streaming body cap may reject an
oversized wire body as 413 before validation.
Inquiry creation and media upload declare `status: 201`; product
deletion declares `status: 204` with `output: s.obj({})` and no body.
Error shape and CSRF keep the defaults (RFC 9457 problem, strict). This is header validation,
not a full decode; blobs are served with the sniffed type, `nosniff`,
and a sandbox CSP, never inline on the platform origin.

## Data

Migration `0001` (locked core): users, sessions, login_attempts,
bootstrap, categories, products, orders, order_items, inquiries,
media_blobs, site_settings. Prefix search is a range scan on
`name_lower` (no leading-wildcard LIKE); every list query is
index-backed with a bounded LIMIT (max 50) — verified with
`EXPLAIN QUERY PLAN`: SEARCH via index, no SCAN, no temp B-tree sort.
Owner-scoped writes carry the owner predicate in `WHERE`; `changes = 0`
is 404. Money is integer minor units.
