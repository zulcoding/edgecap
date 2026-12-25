# @edgecap/checker

Pre-alpha. Pure, offline snapshot/evidence rules (issues #3 and #5).
Input is an already-parsed config snapshot, caller-declared account
usage, or caller-collected EXPLAIN QUERY PLAN rows plus D1 meta; the
checker never reads files, executes config/SQL, or calls Cloudflare.

| Code | Severity | Rule |
| --- | --- | --- |
| EC104 | error/warning | EXPLAIN gate: full table `SCAN` on an unbounded table (error, with a suggested `CREATE INDEX` from declared filter/order columns), missing/malformed plan = UNVERIFIED error. `SCAN` on a caller-declared tiny table (<=100 rows), full covering-index scan, `AUTOMATIC` index, temp B-tree, and unrecognized plan steps are warnings — surfaced, not auto-failed, never presumed indexed. |
| EC105 | error | Unbounded query: SELECT without integer `LIMIT` 1..50, UPDATE/DELETE without a proven owner predicate, leading-wildcard `LIKE` (`%`/`_`), unsupported statement (fail closed), actual D1 `meta.rowsRead` over the per-query budget (default 1000, explicit override only), or supplied malformed evidence (`meta`/`likePatterns` of the wrong shape fail closed; omitted `meta` = no local run yet, allowed). Non-array filter/order column evidence never crashes the EC104 diagnostic and never yields a guessed `CREATE INDEX`. |
| EC107 | error | Workers Cache enabled with static assets and/or service bindings (cache hits bill as Worker requests). EC205 was a duplicate ID for this trap; it is retired as an alias of EC107 and never emitted. |
| EC108 | error | `run_worker_first` routing collision: `true` (all assets through the Worker), a pattern shadowing a known asset path, a Worker route not covered while assets exist, invalid/duplicate patterns, or duplicate binding names. |
| EC112 | error | Projected D1 usage over the Free account limit: current account total (all apps) + planned new databases > 10, or existing declared apps + planned > 10 (one database per app). Exactly 10 with reuse of the same app's DB is allowed; contradictory mode/count (`create`+0, `reuse`+positive, unknown mode) is rejected; repair never suggests sharing another app's DB. |
| EC113 | error | Paid-plan configuration refused: paid account plan, or `limits.cpu_ms` above the Free 10ms. edgecap targets $0 Free only and never suggests an upgrade. |

| EC114 | warning | Snapshot incomplete (unknown plan, or creating a D1 without known account total): Free qualification is UNVERIFIED, never presumed. |

`run_worker_first` modeling is a supported subset: exact paths or one trailing `/*` prefix, max 100 patterns. Other Cloudflare glob syntax (e.g. `/api*`, negative patterns) fails closed with EC108. A bare exact route `/api` needs an exact pattern; `/api/*` does not cover it.

AST/source rules (EC101-EC103, EC106, EC109-EC111, EC201-EC204) are a
later slice (#4); extracting queries from TypeScript source will feed
this EXPLAIN analyzer, which is usable standalone on Hono/raw projects
that can print a query plan. EC207 route collision stays with the compiler.
