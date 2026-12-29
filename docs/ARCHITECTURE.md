# edgecap Architecture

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

## Package boundaries

| Package | Responsibility | Must never |
| --- | --- | --- |
| `@edgecap/contract` | 5 zero-runtime exports + types | import Node/wrangler/miniflare |
| `@edgecap/checker` | static diagnostics (incl. EC115 expressiveness, EC206 relaxed CSRF) | call Cloudflare network APIs |
| `@edgecap/compiler` | manifest extraction + Worker/client emission | serve runtime HTTP |
| `@edgecap/dev` | embedded Miniflare, local D1, quota HUD | hold credentials or require internet |
| `@edgecap/template-umkm` | catalog/inquiry/admin template | depend on proprietary services |
| `@edgecap/deploy` | Temporary/OAuth/token adapters (deploy HOLD) | write secrets to disk or logs |
| `@edgecap/export` | app ZIP + database SQL export/import | leak secret columns or accept unsafe paths |
| `@edgecap/cli` | thin command surface | contain business logic |

Trust model: AI-authored artifacts are untrusted and built/run isolated with
restricted egress; credentials exist only inside the deployer envelope;
claim URLs are bearer secrets (never logged); the deployer never executes
untrusted JS — it ships a verified immutable bundle + SQL over REST.

## System architecture

```mermaid
flowchart LR
  AI[AI author / builder] --> Contract[contract: defineApp route s fail sql]
  Contract --> Checker[checker: EC diagnostics]
  Contract --> Compiler[compiler: manifest + worker + client]
  Compiler --> Dev[dev: Miniflare + local D1 + quota HUD]
  Compiler --> Deploy[deploy: state machine]
  Deploy --> CF[Cloudflare Free: Worker + D1 + assets]
  Template[template-umkm] --> Contract
  CLI[cli] --> Checker
  CLI --> Dev
  CLI --> Deploy
```

## User flow

```mermaid
flowchart TD
  A[Describe app] --> B[AI writes contract routes]
  B --> C{checker clean?}
  C -- diagnostics --> B
  C -- clean --> D[Local preview, zero account]
  D --> E{looks right?}
  E -- edit --> B
  E -- yes --> F[Try Live 60 min, synthetic data]
  F --> G[Claim + OAuth publish, owner-approved]
  G --> H[Live app + ZIP export anytime]
```

## Deploy sequence

```mermaid
sequenceDiagram
  participant U as Owner
  participant D as Deployer (isolated)
  participant CF as Cloudflare API
  U->>D: approve pinned bundle digest + account
  D->>CF: ensure subdomain + D1 (actual IDs, tenant-fenced)
  D->>CF: forward-compatible migrations
  D->>CF: upload assets + worker (inactive version)
  D->>CF: health check
  D->>U: activation approval
  U->>D: activate
  D->>CF: activate version
  Note over D,CF: rollback = previous Worker version only;<br/>never automatic DB restore
```

## Local dev loop

```mermaid
flowchart LR
  Edit[File edit] --> Watch[Watcher]
  Watch --> Check[Checker + manifest]
  Check -- error --> Stale[Last-good preview + stale banner<br/>deploy blocked]
  Check -- ok --> Swap[Hot-swap Miniflare]
  Swap --> HUD[Quota HUD: rows, subrequests, ms]
  HUD --> Edit
```

## Quota / budget flow

```mermaid
flowchart TD
  Req[Request] --> Auth{auth route?}
  Auth -- yes --> NoStore[no-store, auth before body]
  Auth -- no --> Cache{cacheable public GET?}
  Cache -- yes --> Canonical[Canonical key: host/app/tenant/version<br/>+ allowlisted query]
  Cache -- no --> Handler[Handler with streaming byte cap]
  NoStore --> Handler
  Canonical --> Handler
  Handler --> Budget{rows/subrequests within budget?}
  Budget -- no --> Diag[Diagnostic EC1xx/EC2xx with fix]
  Budget -- yes --> Resp[declared status + RFC 9457 / {error} envelope]
```

## Template ERD

```mermaid
erDiagram
  USERS ||--o{ SESSIONS : has
  CATEGORIES ||--o{ PRODUCTS : contains
  USERS ||--o{ INQUIRIES : receives
  PRODUCTS ||--o{ MEDIA_BLOBS : illustrates
  USERS {
    int id PK
    text email UK
    text password_hash
    text role
  }
  SESSIONS {
    text token_hash PK
    int user_id FK
    int expires_at
  }
  CATEGORIES {
    int id PK
    text slug UK
    text name
  }
  PRODUCTS {
    int id PK
    int category_id FK
    text name_lower
    text status
    int created_at
  }
  INQUIRIES {
    int id PK
    text status
    int created_at
  }
  MEDIA_BLOBS {
    text sha256 PK
    int bytes
    text content_type
  }
  SITE_SETTINGS {
    text key PK
    text value
  }
```

Indexes are designed so template queries avoid table SCANs (sessions by
user/expiry, products by status/category/created and name prefix, inquiries
by status/created, media by hash). Media is images <=256KiB only, no
PDF/SVG (see PRD superseding criteria).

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
