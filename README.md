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
