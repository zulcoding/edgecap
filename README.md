# edgecap

Zero-runtime TypeScript contract, compiler, quota simulator, and local-first
dev stack for Cloudflare Free.

> **Status: pre-alpha.** The `@edgecap/contract` package implements the
> five declarative exports (`defineApp` / `route` / `s` / `fail` / `sql`)
> with compile-time policy checks; the remaining packages are still stubs.
> There is no checker/compiler/dev runtime, no deploy path, and no npm
> packages yet. Product direction is conditional on benchmark + pilot
> gates described in `docs/PRD.md`.

## Why

AI-authored apps on Cloudflare Free fail after deploy on predictable traps:
Workers Cache billing, `run_worker_first` collisions, D1 SCANs, KV limits,
unbounded request bodies, CPU overruns. edgecap aims to catch those at
authoring time with a fail-closed checker, a zero-runtime contract, a
deterministic compiler, and a zero-account local preview with quota
simulation.

## Layout

```
packages/
  contract/       defineApp / route / s / fail / sql (zero runtime)
  checker/        EC diagnostics for edgecap, Hono, and raw projects
  compiler/       manifest extraction + Worker/client emission
  dev/            embedded Miniflare + local D1 + quota HUD
  template-umkm/  catalog / inquiry / admin template (ID/EN)
  deploy/         Temporary / OAuth / token adapters + ZIP export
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
