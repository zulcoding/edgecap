# edgecap

Zero-runtime TypeScript contract, compiler, quota simulator, and local-first
dev stack for Cloudflare Free.

> **Status: pre-alpha, local-first slices implemented.** Contract,
> checker, compiler, dev quota simulation, UMKM template, export, and CLI
> slices exist with tests; see `docs/PRD.md` for scope and gates. There is
> no authorized live deploy path and no npm publish yet: deploy, live
> Cloudflare use, OAuth, spend, and publish each need separate owner
> approval. Product direction stays conditional on benchmark + pilot
> gates described in `docs/PRD.md`.

## Why

AI-authored apps on Cloudflare Free fail after deploy on predictable traps:
Workers Cache billing, `run_worker_first` collisions, D1 SCANs, KV limits,
unbounded request bodies, CPU overruns. edgecap aims to catch those at
authoring time with a fail-closed checker, a zero-runtime contract, a
deterministic compiler, and a zero-account local preview with quota
simulation.

## Contract expressiveness

Defaults are the safe historical behavior; every relaxation is an
explicit, checker-visible declaration:

- `status: 201 | 202 | 204` on a route declares the success status
  (omitted = 200). 204 requires `output: s.obj({})`, sends no body,
  and the generated client resolves `undefined`. Redirects are not
  expressible yet (no `Location` in the contract).
- `errorShape: "error"` (per app in `defineApp`, overridable per
  route) emits `{ error: code, detail?, diagnostics? }` as JSON for
  handler `fail()`, validation, auth, and CSRF errors alike. The
  default remains RFC 9457 `application/problem+json`. The generated
  client's `EdgecapProblemError` parses both envelopes.
- `csrf: "same-origin-or-absent"` (per app/route) relaxes the strict
  cookie-mutation CSRF default: an absent `Origin` is allowed only
  when `Sec-Fetch-Site` is absent/`same-origin`/`none`; cross-site
  `Origin`/`Sec-Fetch-Site` is still rejected. With both headers
  absent a forged cross-site form post is indistinguishable from a
  non-browser client — that is the documented trade-off, and the
  checker warns (EC206) wherever the relaxed policy is declared.
- `fail()` accepts an audited status allowlist including 413/415
  (plus 405/406/408/410/412/428/431/502/504), so media handlers
  report the true status instead of collapsing to 422. Generated
  file validation does the same on the wire: decoded oversize is
  413 (`payload_too_large`), unsupported/mismatched media type is
  415 (`unsupported_media_type`), other validation stays 422, and
  a warm edge-cache entry whose status differs from the route's
  declared status is treated as a miss, never served.

## Layout

```
packages/
  contract/       defineApp / route / s / fail / sql (zero runtime)
  checker/        EC diagnostics for edgecap, Hono, and raw projects
  compiler/       manifest extraction + Worker/client emission
  dev/            embedded Miniflare + local D1 + quota HUD
  template-umkm/  catalog / inquiry / admin template (ID/EN)
  deploy/         Temporary / OAuth / token adapters (deploy HOLD)
  export/         app ZIP + database SQL export/import
  cli/            thin command surface
docs/
  PRD.md
  ARCHITECTURE.md
```

## Development

Node.js 22+, pnpm 10.

```sh
pnpm install
pnpm typecheck
pnpm test
```

No Cloudflare account or token is needed (or accepted) for local work.

## Contributing / Security

See [CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off required) and
[SECURITY.md](SECURITY.md) (private vulnerability reporting).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
