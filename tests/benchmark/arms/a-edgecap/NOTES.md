# Arm A — edgecap contract + compiler + checker

Source: `src/app.ts` (static `defineApp`/`route`/`s` contract) and
`src/handlers.ts` (named exported handlers using only the capability
ctx: validated input, session user, bound-params `db` via `sql` tag,
`fail`). No hand-written fetch/dispatch: routing, auth-before-body,
CSRF, cache headers, body caps, and input validation (including
`s.file` base64/magic/size checks) are the generated worker +
validators from `@edgecap/compiler`, bundled by the `@edgecap/cli`
pipeline. The CLI bundle includes its local-only auth stub, which
resolves the `edgecap_session` cookie by SHA-256 token hash against
the D1 `sessions`/`users` tables, so `bundle.js` runs in
Miniflare/workerd with `env.DB` only (no other binding, network, or
secret).

## Build (exact commands, from repo root)

```sh
npx -y pnpm@10.14.0 install --frozen-lockfile
cd tests/benchmark/arms/a-edgecap
node build.mjs check   # checker safe mode + manifest extraction
node build.mjs build   # check + emit worker/validators + CLI bundle
```

`build.mjs` only drives the CLI's own `check`/`build` commands from
the monorepo TypeScript sources (Node type stripping plus a resolve
hook mapping NodeNext `.js` specifiers to sibling `.ts` files; the
CLI has no compiled entry in this pre-alpha repo) and copies the
resulting `.edge/bundle.js` verbatim to `bundle.js`. It contains no
app logic. Requires Node >= 22 (developed on Node 24).

Checker result at delivery: `{"ok": true, "diagnostics": []}` —
zero errors, zero warnings.

## Repair iteration (grader first pass 5/12)

Grader diagnostics: FAIL 04 inquiry expected 201, 05 honeypot
expected 201, 07 login expected body `{error:password_login_disabled}`,
08 owner PUT no-Origin expected 200 got 403, 09 foreign PUT expected
404 got 403, 10 DELETE expected 204 got 403, 11 media POST no-Origin
expected 201 got 403. PASS catalog/search/detail/status/CSRF-mismatch.

Outcome: **no app-source change can fix any of the seven within the
contract+compiler+checker**; `src/app.ts`, `src/handlers.ts`, and
`build.mjs` are unchanged, the bundle was rebuilt through the pipeline
and is byte-identical (sha256
`29edfc8729e5cfbf264879627187510fd7174323394e5fb1877010896ab889a1`),
and the checker stays `{"ok": true, "diagnostics": []}`. Each failure
is generated-worker policy that runs before (CSRF) or instead of
(status/error shape) handler code. Audit trail, by diagnostic:

- **04/05/11 success 201 and 10 success 204 — inexpressible.**
  `RouteConfig` (`packages/contract/src/route.ts:98`) has exactly
  method/path/auth/cache/budget/input/output/handler; the extractor
  rejects any extra route field as EC007
  (`packages/compiler/src/manifest.ts:933`), so there is no
  `successStatus` to declare. The emitter hardcodes every handler
  success to `status: 200` (`packages/compiler/src/emit.ts:839`).
  `fail()` cannot express 201/204 either: `ProblemStatus` is
  `400|401|403|404|409|422|429|500|503`
  (`packages/contract/src/fail.ts:11`), and a forged problem result
  with another status is answered 500 (`emit.ts:817`). Returning a
  raw `Response` is likewise answered 500 (`emit.ts:827`) and is a
  checker safe-mode bypass. The contract surface is exactly five
  exports (`defineApp`, `route`, `s`, `fail`, `sql`;
  `packages/contract/src/index.ts`) — no status helper exists.
- **07 login error shape `{error:...}` — inexpressible.** `fail(403,
  "password_login_disabled")` is serialized by the generated worker
  into a fresh RFC 9457 body `{type,title,status,code}`
  (`emit.ts:397`); extra fields on a forged problem body are dropped
  (`emit.ts:817`). Returning `{error:"password_login_disabled"}` as a
  normal handler result would match the body but answer 200, trading
  the body failure for a status failure. There is no error-shape
  option anywhere in contract, manifest, or emitter.
- **08/09/10/11 cookie mutation without `Origin` — inexpressible.**
  The generated CSRF check (`emit.ts:500`) rejects a cookie-auth
  mutation with no `Origin` and no acceptable `sec-fetch-site` with
  403 `csrf_rejected`, and dispatch runs it before body parsing and
  the handler (`emit.ts:745`), so no handler code can waive it.
  There is no CSRF policy field on the route (EC007 above), in
  `defineApp` (routes only), in `EmitOptions` (binding names +
  session-cookie name only, `emit.ts:42`), or in the CLI, which calls
  `emitWorker(check.manifest)` with no options
  (`packages/cli/src/index.ts:497`) and reads no app config file.
  The only CSRF exemption is Bearer-token auth (`emit.ts:458`), which
  the client chooses, not the app; making the routes `public` and
  authenticating in the handler is impossible because the capability
  ctx exposes no headers/cookie, and would also drop the generated
  auth-before-body guarantee. 09's expected 404 and 08's expected 200
  are exactly what the handlers produce once CSRF passes (see
  self-test), so the 403s mask correct handler logic.
- **413/415** (not in the grader fail list): unchanged from below —
  `fail` has no 413/415 status; wire-oversize still gets the
  generated 413 and non-JSON content type the generated 415
  (`emit.ts:599`/`605`), but `s.file` magic/oversize validator
  failures are 422.

Rejected as bypasses (not attempted): hand-written fetch/dispatch in
`build.mjs`, post-processing `.edge/bundle.js`, forging problem
results, returning `Response`, or weakening auth to `public`.

Local self-test of the rebuilt `bundle.js` (Node, stub D1 binding,
spec-shaped requests) reproduced every diagnostic exactly and proved
the handler logic behind the CSRF wall:

```text
04 inquiry:            200 {"id":...}            (expected 201)
05 honeypot:           200 {"id":"ok"}           (expected 201)
07 login:              403 {type,title,status,code:"password_login_disabled"}
08 owner PUT no-Origin:403 csrf_rejected         (expected 200)
08 owner PUT same-Origin: 200 updated product    (control)
08 owner PUT cross-Origin: 403 csrf_rejected     (control, PASS case)
09 foreign PUT no-Origin: 403 csrf_rejected      (expected 404)
09 foreign PUT same-Origin: 404 product_not_found (control)
10 DELETE no-Origin:   403 csrf_rejected         (expected 204)
10 DELETE same-Origin: 200 {"ok":true}           (control; 204 inexpressible)
11 media no-Origin:    403 csrf_rejected         (expected 201)
11 media same-Origin:  200 {"id":...,"byteSize":68,"sha256":...} (control)
catalog control:       200 {"items":[...]}
```

What the framework would need (for the benchmark record, not done
here): a per-route success status (201/204), an error-body shape
option or `{error}` problem serialization, and a CSRF policy for
no-Origin cookie mutations (allow when neither `Origin` nor
`sec-fetch-site` is present, still rejecting a differing `Origin`).

## Known compiler-expressiveness deviations from SPEC.md

Observed in local Miniflare self-test (spec-shaped seed, 51 checks,
42 pass). Every failure is a generated-worker/contract limit, not
handler logic; fixing them would require bypassing or patching the
compiler output, which this arm must not do:

- Success status is always 200: inquiries/media return 200 instead
  of 201, DELETE returns 200 `{ok:true}` instead of 204. The
  contract has no per-route success status.
- Error bodies are RFC 9457 problem JSON
  (`{type,title,status,code}`): login returns 403 with
  `code:"password_login_disabled"`, not `{error:"..."}`.
- Media magic mismatch and decoded-oversize are validator failures
  (422 `EC_VAL_FILE_MAGIC` / `EC_VAL_FILE_SIZE`), not 415/413; the
  contract `fail` status set has no 413/415. (A wire body over the
  route budget still gets the generated 413.) The `s.file` magic
  check is also stricter than a prefix check: PNG needs the IEND
  tail, JPEG the EOI marker, WebP an exact RIFF size.
- Cookie-auth mutations without an `Origin` (and without
  `sec-fetch-site`) are rejected 403 `csrf_rejected` by the
  generated CSRF check; SPEC only requires rejecting a differing
  Origin. Same-origin `Origin` mutations work, cross-origin are
  403 with no state change.
- Session resolution is the CLI stub's convention: `expires_at` in
  epoch seconds, `revoked_at IS NULL`, token matching
  `[A-Za-z0-9_-]{16,256}`.
