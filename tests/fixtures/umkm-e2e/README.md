# UMKM e2e fixture

Static `defineApp` fixture mirroring the template-umkm routes, used by
`tests/e2e/umkm-vertical-slice.test.ts` for the local-only vertical
slice: checker -> extractor -> emitter -> embedded Miniflare (local
D1, template migrations + seed) -> HTTP -> quota/HUD -> sanitized ZIP
export -> import into a fresh local DB. No live Cloudflare, deploy,
publish, or OAuth anywhere in this path.

## Known integration gaps (asserted in the harness, not hidden)

1. **Checker vs emitter handler form** — checker safe mode requires
   inline route handlers (EC110); the emitter requires named exported
   handlers. This fixture uses the emitter form, so checker safe mode
   reports EC110 per route and nothing else.
2. **Validators stub (issue #10)** — routes carrying input schemas
   answer `422 validation_failed` until compiled validators replace
   the emitter stub. Search/detail/inquiry therefore 422 over HTTP;
   only schema-less catalog/admin-status serve.
3. **Dev single-script** — `createDev` takes one script string; the
   generated worker imports sibling modules. The harness assembles a
   single-file bundle, which is the bundling a CLI (#19) must own.
4. **Auth binding** — dev cannot provide `env.EDGECAP_AUTH`, so no
   authenticated session path is exercisable locally (unauthenticated
   owner requests still 401).
5. **Template factory** — template-umkm exports `createUmkmApp(repo)`
   with inline handlers, not a static app the extractor can consume;
   this fixture mirrors its routes/schema in static form.
6. **Export manifest guard** — `assertSafeManifest` rejects any key
   matching `/password/i`, including a schema field named
   `passwordLogin`; the fixture field is `loginMode`.
