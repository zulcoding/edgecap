# UMKM e2e fixture

Static `defineApp` fixture mirroring the template-umkm routes, used by
`tests/e2e/umkm-vertical-slice.test.ts` for the local-only vertical
slice: checker -> extractor -> emitter -> embedded Miniflare (local
D1, template migrations + seed) -> HTTP -> quota/HUD -> sanitized ZIP
export -> import into a fresh local DB. No live Cloudflare, deploy,
publish, or OAuth anywhere in this path.

## Known integration gaps (asserted in the harness, not hidden)

1. **Checker vs emitter handler form — CLOSED (PR #37)** — checker
   safe mode accepts named exported handlers with supplied bodies,
   the form the emitter requires; this fixture checks error-free.
2. **Validators (issue #10) — CLOSED** — compiled validators serve
   real validated search/detail/inquiry responses.
3. **Dev single-script** — `createDev` takes one script string; the
   CLI (#19) owns bundling in packages/cli, and this harness keeps
   its own assembly as an independent check.
4. **Auth binding — CLOSED locally** by the CLI dev auth stub (#19,
   seeded-owner smoke in tests/cli.test.ts); this harness still
   exercises unauthenticated 401.
5. **Template factory** — template-umkm exports `createUmkmApp(repo)`
   with inline handlers, not a static app the extractor can consume;
   this fixture mirrors its routes/schema in static form.
6. **Export manifest guard** — `assertSafeManifest` rejects any key
   matching `/password/i`, including a schema field named
   `passwordLogin`; the fixture field is `loginMode`.
