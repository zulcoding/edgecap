# @edgecap/dev

Zero-account local preview: embedded Miniflare (programmatic) + local
D1/SQLite with deterministic migrations/seed/reset and a DB CLI.

## Guarantees

- **Zero account/token/internet.** `createDev` hard-rejects production env
  markers (`NODE_ENV`/`EDGECAP_ENV=production`), any
  `CLOUDFLARE_API_TOKEN`/`CF_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID`/
  `CF_ACCOUNT_ID` in env, and any `accountId`/`apiToken` option. Worker
  outbound `fetch` is refused locally (403), so the preview cannot reach
  the internet.
- **Local D1.** State persists as SQLite under `<stateDir>/d1`, bound as
  `DB` in the Worker. Migrations apply in name order, are checksum-pinned
  in `_edgecap_migrations`, and a changed applied migration is an error
  (add a new migration or reset).
- **Deterministic seed/reset.** Seed SQL runs after migrations on
  create/reset; `reset()` wipes local D1 state and re-applies both,
  returning measured milliseconds.
- **Seed credentials are local-only.** Stored SHA-256 hashed in
  `_edgecap_local_credentials` inside the local DB, never exported, and
  the production guard above applies before anything starts.
- **Static assets bypass the Worker.** With `assetsDir`, only
  `workerRoutes` (default `/api/*`) invoke the Worker; other paths are
  served as assets.
- **Export/import.** `exportSql()` is a deterministic SQL dump (tables and
  rows sorted, credentials excluded). `importSql()` replaces user tables
  and refuses `ATTACH`/`DETACH`/`VACUUM INTO`.

## Usage

```ts
import { createDev, loadMigrations } from "@edgecap/dev";

const dev = await createDev({
  script: workerSource, // ES module, default fetch export, env.DB bound
  stateDir: ".edgecap",
  assetsDir: "public",
  migrations: await loadMigrations("migrations"),
  seedSql: "INSERT OR REPLACE INTO items (id, name) VALUES (1, 'demo');",
  seedCredentials: { username: "admin", password: "local-only" },
});

const res = await dev.fetch("/api/items");
const { ms } = await dev.reset();
const sql = await dev.exportSql();
await dev.dispose();
```

## DB CLI

```sh
edgecap-dev-db reset  --state-dir .edgecap --migrations migrations --seed seed.sql
edgecap-dev-db export --state-dir .edgecap --out dump.sql
edgecap-dev-db import --state-dir .edgecap --in dump.sql
```

## Measured day-1 feasibility (2026-12-25, shared VM, indicative only)

Same trivial D1 count route + 2 seeded rows, local only:

| Metric | edgecap embedded Miniflare | Hono + Wrangler 4.177 `dev --local` |
| --- | --- | --- |
| Cold start to ready (create+migrate+seed / spawn to first 200) | 509–1716ms (3 runs) | 3007ms, 3264ms (2 runs) |
| First fetch after ready | 11–71ms | included above |
| Dispatch p50 (20 fetches) | 3.8–6.9ms | not measured |
| DB reset (drop+migrate+seed, in-place) | 54–163ms | n/a (separate CLI) |
| Edit-to-reload | not implemented yet | 679–802ms |

Caveats: shared/virtualized host, small sample, warm caches after first
run, and edgecap has no hot reload yet — the reload row is the baseline
to beat in the hot-reload slice, not a claim. Kill criteria in
`docs/PRD.md` (edit-to-correct p95, cold p95) need a dedicated benchmark
before any product claim.

## Non-goals (this slice)

Hot reload / last-good banner, quota HUD, remote bindings, and any deploy
path are separate slices. Nothing here talks to Cloudflare.
