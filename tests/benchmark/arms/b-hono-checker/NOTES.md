# ARM B — b-hono-checker

Hono app (single source file `src/index.ts`, 421 LOC) + edgecap checker
(`packages/checker` `checkSourceFiles`) + guide. No edgecap
contract/compiler/template code used. Bundle: `bundle.js`, 59,484 bytes,
single-file ESM, default export is the Hono app (`{ fetch }`), only
binding `env.DB` (D1). No KV, no outbound fetch, no secrets.

The Hono 4.6.14 MIT license is in the [root NOTICE](../../../../NOTICE).
Keep it with any redistributed bundle; the notice is external so the
pinned bundle bytes and hash remain unchanged.

## Build (exact commands, from repo root)

```sh
npm install --no-save --no-package-lock --ignore-scripts hono@4.6.14 esbuild@0.24.2 typescript@5.7.2
./node_modules/.bin/esbuild tests/benchmark/arms/b-hono-checker/src/index.ts --bundle --format=esm --platform=neutral --target=es2022 --outfile=tests/benchmark/arms/b-hono-checker/bundle.js
```

## Checker

Ran `checkSourceFiles` from `packages/checker/src/index.ts` on the arm
source with `framework: "hono"` (runner bundled with esbuild
`--format=cjs --platform=node`, executed with node):

```ts
import { readFileSync } from "node:fs";
import { checkSourceFiles } from "./packages/checker/src/index.ts";
const path = "tests/benchmark/arms/b-hono-checker/src/index.ts";
const source = readFileSync(path, "utf8");
console.log(JSON.stringify(checkSourceFiles({ files: [{ path, source }], framework: "hono" }), null, 2));
```

Final diagnostics (after fixes; first run was already clean):

```json
{ "ok": true, "diagnostics": [] }
```

Checker-driven shape: inline Hono handlers only, explicit
`Cache-Control` literal in every GET handler (public catalog
`public, max-age=60`; admin `no-store`), no raw unbounded body reads
(bounded streaming reader with byte cap instead of `c.req.json()`),
bound-parameter SQL only, no KV/session writes, no `any`.

## Guide implementation notes

- Sessions: cookie `edgecap_session`, sha256 hex looked up in D1
  `sessions` joined to `users`, revoked/expired rejected. Never KV.
- Owner predicate inside `UPDATE`/`DELETE ... WHERE id = ? AND
  owner_id = ?`; `meta.changes === 0` → 404 (other owner == missing).
- Prefix search: range on `name_lower` (`>= prefix AND < successor`)
  plus exact `substr` prefix guard, `LIMIT 50`; list `LIMIT ?`
  (default 20, clamp 50, non-positive-integer → 422).
- CSRF: cookie mutations (PUT/DELETE/media) with an `Origin` header
  whose host differs from the request URL host → 403, no change.
- Password login always `403 {error:"password_login_disabled"}`.
- Inquiries: unknown fields → 422; honeypot `website` filled →
  `201 {id:"ok"}` with no insert; body cap 16 KiB (streaming),
  invalid JSON → 422, oversized → 413.
- Media: jpeg/png/webp only, magic bytes must match `type` (else
  415), strict base64 (else 422), decoded cap 262,144 bytes (else
  413), sha256 dedupe via `ON CONFLICT(sha256) DO NOTHING` + select
  (repeat upload returns the same id, one row).
- All errors JSON, no stack/SQL leakage; unknown routes JSON 404.

## Self-test

- Fake-D1 harness (node:sqlite behind a D1-shaped
  prepare/bind/all/first/run wrapper, seeded owner-1/owner-2,
  sessions incl. expired/revoked, published+draft products):
  69 checks, 69 pass — list/limit/search-prefix/slug, inquiries +
  honeypot + caps, status/login, PUT/DELETE owner+CSRF+validation,
  media magic/dedupe/cap (262,144 ok, 262,145 → 413).
- Miniflare 3.20250718.3 (workerd, `env.DB` D1 only): list 200 with
  `cache-control: public, max-age=60`, admin status 200 `no-store`,
  media upload twice → same id, exactly 1 `media_blobs` row,
  inquiry 201.
