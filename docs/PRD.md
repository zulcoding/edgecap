# edgecap PRD

Zero-runtime TypeScript contract, compiler, quota simulator, and local-first
dev stack for Cloudflare Free.

## Design status (honest)

- Product direction: **conditional 96/100** (Dot R3) — conditional on the
  PR16 benchmark gate and PR22/23 live-CPU + 5-user pilot evidence. Not a
  shipped-product claim.
- Design / PR plan: Dot R4 scored 82/82 HOLD; amendments incorporated;
  Dot R5 re-scored **design 100/100, plan 98/100** (2026-12-25 design review) with one P3 sequencing clarification, closed by the R5.1
  superseding acceptance criteria below. Gemini final on the R5.1 delta was
  still pending when this bootstrap landed; no Gemini pass is claimed here.
- This repository is **pre-alpha**: local-first contract, checker,
  compiler, dev, template, export, and CLI slices are implemented with
  tests, but there is no authorized live deploy path and no npm publish.
  Nothing here authorizes a live Cloudflare deploy, domain, OAuth, spend,
  or publish; each needs separate owner approval.

## Problem

Non-developer builders (and the AI agents authoring for them) hit Cloudflare
Free traps only after deploy: Workers Cache billing static hits,
`run_worker_first` collisions, D1 table SCANs, KV write limits, unbounded
`req.json()` memory, and CPU overruns. `wrangler` offers no quota simulation
and no fail-closed checker for these failure classes.

## Users

- Non-developer builders (ID/EN) who want a $0 app live in under 5 minutes
  with no CLI.
- AI agents as the primary code author, needing file:line + rule +
  replacement diagnostics.
- Solo OSS developers using the CLI directly.

## Product shape

1. **Contract** (`@edgecap/contract`): five zero-runtime exports
   `defineApp` / `route` / `s` / `fail` / `sql`, with a generated zero-dep
   typed client. Errors are RFC 9457 `problem+json`, `no-store` by
   default; `errorShape: "error"` (app/route) selects the compact
   `{ error: code }` envelope for every generated error consistently.
   Routes may declare `status: 201/202/204` (204 = `s.obj({})`, no
   body; redirects inexpressible without `Location`), a CSRF policy
   (`csrf: "same-origin-or-absent"` relaxes the strict cookie-mutation
   default only for absent `Origin` with absent/`same-origin`/`none`
   `Sec-Fetch-Site`, cross-site still rejected, checker EC206 warning),
   and `fail()` covers 413/415 plus audited standard statuses. These
   close the four expressiveness gaps the 3-arm benchmark measured
   (success status, error envelope, CSRF knob, fail 413/415); the
   benchmark must be re-run before any score claim changes.
2. **Checker** (`@edgecap/checker`): standalone diagnostics (also usable on
   Hono/raw projects) for auth+cache, unbounded bodies, SQL interpolation,
   EXPLAIN SCAN / leading-LIKE, missing LIMIT, N+1, Workers Cache + assets,
   `run_worker_first` collisions, KV-in-GET, suppressions, byte budgets,
   invalid status/errorShape/csrf declarations (EC115), and relaxed-CSRF
   warnings (EC206).
   Sound vs unproven findings are labeled; auth+cache is non-suppressible.
3. **Compiler** (`@edgecap/compiler`): fail-closed manifest extraction
   (EC001-009), deterministic Worker emission with auth-before-body, CSRF
   policy, declared success status, declared error envelope, streaming
   byte caps, allowlist validators, canonical cache keys. A manifest
   declaring none of the expressiveness fields is byte-identical to the
   pre-expressiveness manifest.
4. **Dev** (`@edgecap/dev`): zero-account local preview on embedded
   Miniflare + local D1/SQLite, deterministic migrations/seed/reset, hot
   reload with last-good + stale banner, quota HUD (estimates, not billing).
5. **Template UMKM** (`@edgecap/template-umkm`): catalog/profile/inquiry/
   booking/admin CRUD, locked auth/media core, ID/EN i18n, zero CDN.
6. **Deploy** (`@edgecap/deploy`): Temporary Accounts, OAuth, and token
   fallback adapters behind a mocked-first state machine. The state
   machine is implemented and tested against mocks only; live use of every
   adapter is approval-gated (HOLD) per adapter (see sequencing). Deploy
   does not own ZIP export.
7. **Export** (`@edgecap/export`): separate local-only package for
   deterministic app ZIP + sanitized database SQL export/import
   (allowlisted tables only; sessions, hashes, tokens, and demo
   credentials never exported). No remote push/pull.
8. **CLI** (`@edgecap/cli`): thin unified commands + SDK surface; its
   export/import commands wrap `@edgecap/export`, not `@edgecap/deploy`.

## Non-goals (v1)

R2, KV, custom domains, FTS5, OpenAPI generation, GitHub push deploys,
realtime/WebSockets, video, heavy CPU workloads, SMTP, uploads above the
media cap. Routing rule of thumb: Cloudflare Free only when $0, small
uploads, no WebSockets, no heavy CPU, no SMTP; otherwise recommend a
conventional host and say why.

## Kill criteria (measured, not estimated)

- Local loop: edit-to-correct-response p95 >800ms or worse than the
  Hono+Wrangler baseline; cold p95 >2.5s.
- Framework: 3-arm benchmark <90% first-or-one-repair success or <+10pp over
  the best baseline; unresolved critical fuzz divergence
  (auth/private-data/validator).
- Cloudflare stack: 5-user pilot median >5min or >30% drop-off; live CPU
  p95 >5ms on ordinary routes (secure login measured separately against
  the 10ms Free budget, never by weakening auth).

## Sequencing

20 issues / 23 PRs. Offline S0/S1 first (bootstrap, contract, checker, dev),
then compiler/template/fuzz, a pre-PR14 feasibility checkpoint, the PR16
benchmark Go/Kill gate, then mocked deploy state machine and separately
approved adapter qualification, local ZIP/CLI, and only then live CPU +
5-user pilot. Tag/publish/domain/spend/live deploy each need separate owner
approval.

## Superseding acceptance criteria (R5.1 — wins over older text)

- **Media:** images **<=256KiB only**, magic-byte + decoder/pixel limits,
  unique IDs, list/aggregate caps, actual D1 row accounting. **No PDF, no
  SVG in v1.** No inline user content on the platform origin.
- **Auth:** weak PBKDF2 settings (30/60/100k iterations, "<5ms auth") are
  rejected. Secure floor: OWASP PBKDF2-HMAC-SHA256 **600k** / SHA512 **220k**,
  never downshifted to fit CPU. If secure verification cannot fit the
  Cloudflare Free 10ms CPU budget, use a vetted identity/passkey owner-auth
  or defer login — never weaken hashing. Seed credentials are local-only and
  hard-rejected in production builds/deploys. Preview origins are separate
  registrable domains / strict sandboxes with no shared platform cookies.
- **Data:** **never** automatic DB restore, remote push/import, or
  destructive schema in any ordinary flow or retry. Forward-compatible
  expand migrations + Worker rollback only. Remote DB push/pull is deferred
  beyond MVP; local export/ZIP only, excluding sessions, hashes, tokens, and
  demo credentials.
- **Sequencing P3:** a pre-PR14 feasibility checkpoint (read-only API/doc
  capability probe first; disposable synthetic exercise only if still needed
  and separately owner-authorized) is distinct from full adapter
  qualification PR17-19 after the PR16 benchmark gate. The checkpoint proves
  feasibility only.
- **Security boundary:** static AST checks cannot prove arbitrary TypeScript
  handlers safe. Supported subset + transitive import restrictions +
  approved capabilities only; no raw env/SQL/fetch/cache/Response bypass in
  generated route paths; unknown/unproven = reject (fail closed). AI
  artifacts are untrusted: isolated bounded build/dev, no platform
  credentials or network by default. The deployer is a trusted REST client
  over a verified immutable manifest and never builds app code.
