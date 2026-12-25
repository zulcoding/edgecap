# @edgecap/dev

Zero-account local preview: embedded Miniflare (programmatic) + local
D1/SQLite with deterministic migrations/seed/reset and a DB CLI.

## Guarantees

- **Zero account/token/internet.** `createDev` hard-rejects production env
  markers (`NODE_ENV`/`EDGECAP_ENV=production`), any
  `CLOUDFLARE_API_TOKEN`/`CF_API_TOKEN`/`CLOUDFLARE_ACCOUNT_ID`/
  `CF_ACCOUNT_ID` in env, and any `accountId`/`apiToken` option. The real
  process environment is always checked; an injected `env` option can
  only add restrictions, never loosen the guard. Worker outbound `fetch`
  is refused locally (403), so the preview cannot reach the internet.
- **Local D1.** State persists as SQLite under `<stateDir>/d1`, bound as
  `DB` in the Worker. Migrations apply in name order, are checksum-pinned
  in `_edgecap_migrations`, and a changed applied migration is an error
  (add a new migration or reset).
- **Deterministic seed/reset.** Migrations apply atomically with their
  ledger row (D1 batch). Seed SQL/credentials run only on first
  initialization and on `reset()` — never on reopen, so local edits to
  seeded rows survive restarts and plain `INSERT` seeds are safe.
  Completion is an explicit `_edgecap_meta` marker committed atomically
  with seed/credentials: a failed first migration or seed retries
  seeding on next start instead of skipping it forever. `reset()` drops all local schema objects
  (views/triggers/tables) and re-applies migrations + seed, returning
  measured milliseconds.
- **Seed credentials are local-only.** Stored SHA-256 hashed in
  `_edgecap_local_credentials` inside the local DB, never exported, and
  the production guard above applies before anything starts.
- **Static assets bypass the Worker.** With `assetsDir`, only
  `workerRoutes` (default `/api/*`) invoke the Worker; other paths are
  served as assets.
- **Export/import.** `exportSql()` is a deterministic SQL dump in a
  verified envelope (`edgecap-export v1` header/footer with SHA-256 +
  byte length of the body; tables, rows incl. BLOB bytes, indexes,
  views, triggers; `WITHOUT ROWID` and generated columns handled;
  credentials excluded; virtual tables explicitly refused).
  `importSql()` accepts only complete envelope dumps — truncation at a
  statement boundary or tampering fails hash/length verification with
  existing data untouched, arbitrary SQL is not a backup format — then
  proves the candidate on a disposable empty D1 and replaces schema
  atomically in one batch (failure rolls back, original preserved).
  `ATTACH`/`DETACH`/`VACUUM INTO`, credential-table, virtual-table, and
  empty imports are refused.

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
| Edit-to-reload (handler, alternating v1/v2, correct response verified, n=10) | p50 324ms, p95 399ms — **above the 300ms p95 gate on this shared VM, verdict fail** (reload-only 262–391ms; quota on/off similar) | 679–802ms (earlier, not same-session alternating) |

Caveats: shared/virtualized host (1.5 CPU), warm caches after first
run. Handler reload beats the earlier Wrangler baseline range but
misses the 300ms p95 gate here; Miniflare `setOptions` workerd reload
dominates (~260–390ms) and quota instrumentation is not the cause.
Kill criteria in `docs/PRD.md` (edit-to-correct p95, cold p95) need a
dedicated benchmark on a quiet host with the generated 30-route
fixture before any product claim — the timing harness below refuses
a pass verdict under 10 runs so this cannot be papered over.

## Quota proxy/telemetry (issue #7 part 1)

By default the user Worker runs behind an instrumentation wrapper inside
Miniflare that proxies `env.DB`, `env.KV` (opt-in via `kv: true`), global
`fetch`, and the Cache API, counting per request: D1 queries and rows
read/written from result `meta` (rows scanned, as D1 free quota charges;
`first()`/`raw()` expose no meta and set `rowsReadPartial` instead of
guessing), internal subrequests (D1+KV, free 1,000/request) vs external
(fetch + 2 per Cache API call, free 50/request), KV writes tracked
cumulatively against 1,000/day, and repeated identical SQL fingerprints
(N+1 suspicion at >= 3). Static assets bypass the Worker and record as
`static_free` with zero Worker quota. Counts return host-side in a header
that `fetch()` strips; `dev.quota()` and `GET /__edgecap/quota` expose
JSON diagnostics (totals, free limits, last-20 ring buffer, flags,
per-route `quotaBudgets` exceeded entries) for the future HUD. This is a
local estimate, not Cloudflare billing.

Exactness contract: quota-enabled `fetch()` dispatch is sequential, so
overlapping public calls cannot install/restore global fetch/cache
wrappers in reverse order or leak a stale request context into the next
call. Tracked `ctx.waitUntil()` work (including nested registrations)
is awaited before `fetch()` returns and counted in the originating
request; this intentionally trades production response timing for exact
local telemetry. Global instrumentation install/restore is transactional
(exact original descriptors, rollback on partial install). If install or
restore fails, or tracked background work rejects, the record sets
`counts.telemetryPartial` and the `telemetry_partial` flag — never treat
it as an exact budget conclusion. Floating promises that bypass
`ctx.waitUntil()` cannot be tracked. `quota: false` runs the script
completely unwrapped and concurrently; its Worker records are
`telemetryPartial`, and a user-supplied `x-edgecap-quota` header is
neither trusted nor stripped.

## Watcher, hot-swap, quota HUD (issue #7 part 2)

`dev.reload(script, { migrations })` hot-swaps the Worker in place
(Miniflare `setOptions`, same stateDir): local D1/KV rows survive, new
migrations apply before the swap, a changed applied migration errors,
and a failed swap (including the bindings refresh after `setOptions`)
restores the last-good script — a broken save never takes the preview
down; if that restore also fails, the error/HUD say the preview may
be down instead of claiming last-good. Concurrent `fetch()` waits out
the swap. `reset()` re-applies the *current* (possibly hot-swapped)
migrations.

Migrations applied to existing local data (hot-swap, or reopen with a
new migration) must pass expand-only admission before any migration
write: `CREATE TABLE/INDEX/VIEW`, `ALTER TABLE ... ADD COLUMN`
(nullable or `NOT NULL` with `DEFAULT`) are allowed — schema-only
additive DDL, no DML. `DROP`/`DELETE`/`UPDATE`/`INSERT` (even plain:
an existing `ON CONFLICT REPLACE` policy or INSERT trigger can
replace/delete pre-existing rows)/destructive `ALTER`/triggers/
unknown statements are rejected with diagnostics, because restoring
the old script cannot restore deleted rows. Data backfill is an
explicit separate/snapshot step; destructive schema changes require
an explicit `reset()` of the local DB.

`dev.watch({ paths, build })` debounces filesystem changes (ignoring
`node_modules`/`.git`/state dirs), runs the injected `build` callback
— wire `@edgecap/checker` + `@edgecap/compiler` there; dev takes no
dependency on them — and swaps only on a clean build. Error
diagnostics (structural checker shape: code/file/line/column/fix) or
a throwing build keep the last-good Worker and surface in the HUD
overlay. A save landing mid-build discards the stale result and
rebuilds with the discarded batch merged into the pending paths
(edit A, then B during A's build, rebuilds A+B); builds are
serialized.

`GET /__edgecap/hud` serves an escaped HTML HUD (session totals vs
Free limits, last-20 requests with rows/subrequests/KV writes/flags,
diagnostics overlay, reload timings); `?format=json` (or
`Accept: application/json`) returns the same as JSON. It is labeled
a local estimate, not Cloudflare billing, and HUD/quota requests are
not recorded as Worker requests.

Timing: `runTimingScenario` / `runAlternatingTiming` (candidate vs
baseline interleaved A,B,A,B) measure change-to-correct-response —
the callback must verify the new response — and `summarizeTiming`
applies the PRD gates to those verified-scenario samples only (cold
p95<2.5s stretch<2s, handler p95<300ms, schema p95<500ms, kill
p95>800ms). Under 10 runs the verdict is always `insufficient-data`;
reports carry a shared-machine label by default. HUD/`reload()`
timings are reload-only samples (reload start to
`setOptions`/bindings, excluding FS watch, debounce, build, and the
verified fetch): labeled `reload-only`, verdict always `not-a-gate`,
never a PRD gate result.

## Non-goals (this slice)

Remote bindings and any deploy path are separate slices. Nothing
here talks to Cloudflare.
