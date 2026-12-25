# @edgecap/checker

Pre-alpha. Issue #3 slice: pure, offline wrangler/assets snapshot rules.
Input is an already-parsed config snapshot plus caller-declared account
usage; the checker never reads files, executes config, or calls Cloudflare.

| Code | Severity | Rule |
| --- | --- | --- |
| EC107 | error | Workers Cache enabled with static assets and/or service bindings (cache hits bill as Worker requests). EC205 was a duplicate ID for this trap; it is retired as an alias of EC107 and never emitted. |
| EC108 | error | `run_worker_first` routing collision: `true` (all assets through the Worker), a pattern shadowing a known asset path, a Worker route not covered while assets exist, invalid/duplicate patterns, or duplicate binding names. |
| EC112 | error | Projected D1 usage over the Free account limit: current account total (all apps) + planned new databases > 10, or existing declared apps + planned > 10 (one database per app). Exactly 10 with reuse of the same app's DB is allowed; contradictory mode/count (`create`+0, `reuse`+positive, unknown mode) is rejected; repair never suggests sharing another app's DB. |
| EC113 | error | Paid-plan configuration refused: paid account plan, or `limits.cpu_ms` above the Free 10ms. edgecap targets $0 Free only and never suggests an upgrade. |

| EC114 | warning | Snapshot incomplete (unknown plan, or creating a D1 without known account total): Free qualification is UNVERIFIED, never presumed. |

`run_worker_first` modeling is a supported subset: exact paths or one trailing `/*` prefix, max 100 patterns. Other Cloudflare glob syntax (e.g. `/api*`, negative patterns) fails closed with EC108. A bare exact route `/api` needs an exact pattern; `/api/*` does not cover it.

AST/source rules (EC101-EC106, EC109-EC111, EC201-EC204) and the EXPLAIN
gate are later slices (#4/#5). EC207 route collision stays with the compiler.
