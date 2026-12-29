# @edgecap/checker

Pre-alpha. Pure, offline snapshot/evidence/source rules (issues #3, #4, #5).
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
| EC115 | error | Invalid contract expressiveness declaration: route `status` outside 200/201/202/204, 204 without an empty `s.obj({})` output schema (inline or a static const), unknown `errorShape`/`csrf` value, or an unknown route/`defineApp` field (a typo that would silently drop policy). Non-literal values are EC110 in safe mode. |
| EC206 | warning | Relaxed CSRF declared (`csrf: "same-origin-or-absent"` on a route or app): cookie mutations with absent `Origin` and absent `Sec-Fetch-Site` are allowed, so a forged cross-site form post is indistinguishable from a non-browser client. Cross-site `Origin`/`Sec-Fetch-Site` is still rejected. The diagnostic carries a suggested fix (prefer strict). |

`run_worker_first` modeling is a supported subset: exact paths or one trailing `/*` prefix, max 100 patterns. Other Cloudflare glob syntax (e.g. `/api*`, negative patterns) fails closed with EC108. A bare exact route `/api` needs an exact pattern; `/api/*` does not cover it.

AST/source rules (#4, `checkSourceFiles`): EC101 auth/mutating + public
cache (error, nonsuppressible), EC102 raw unbounded body, EC103 SQL
interpolation, EC106 N+1 I/O in loop/map incl. 2-hop helper, EC109 KV
session/GET/auth writes, EC110 safe-mode reject (`any`, suppressions,
dynamic import/eval, unsupplied transitive imports, unapproved packages,
raw env/cache/Response/fetch bypass in edgecap handlers, non-literal
route policy), EC111 body >64KiB / upload >256KiB aggregate wire >1MiB caps (a bounded `s.file` route may declare a wire budget up to the base64 ceiling of its file maxima + 4096-byte envelope per file, and no more); warnings EC201
public GET no cache, EC202 external fetch unproven vs 50 subrequests,
EC203 KV write vs 1,000/day, EC204 declared budget over Free limits,
EC206 relaxed CSRF policy; EC115 invalid status/errorShape/csrf or
204-with-body declarations.
Diagnostics carry file:line:column + concrete fix. Static AST cannot
prove arbitrary TypeScript safe, so safe mode fails closed on unproven
constructs; Hono/raw fixtures catch the same quota traps standalone.
Route config qualification is inline-only: `route(config)` with a named
config object or an aliased `route` is EC110, never silently
unassessed. The edgecap handler may be inline or a named exported
reference (identifier, imported named/default, namespace member, incl.
barrel re-export chains) whose body resolves in the supplied sources —
the form the compiler extractor/emitter require; the resolved body is
visited with the route's auth/cache/budget context under the same
capability/delegation rules as an inline handler. An unsupplied,
unresolvable, mutated, ambiguous, aliased-through-a-variable, or
computed handler reference is EC110 fail-closed, as is any named Hono
handler. Handler delegation is proven from supplied bodies, never by
name: a local or imported helper whose resolved body transitively
touches no raw capability passes, while a raw-touching, unsupplied,
mutated, ambiguous, or shadowed helper and any unproven member call
(`service.load()`, namespace/imported/aliased/element-access/call-result
methods) are rejected; only approved contract/schema receivers,
bounded pure receivers/data methods, and local object/class methods with
raw-capability-free bodies are proven member delegation. The governed
repository capability is the one structured exception:
`repositoryFromContext(ctx)` verifies only with the exact shape
(injected `ctx.repo`, else a factory over `ctx.db`, else null) and a
factory object whose every method uses only the bound-params db
capability (`query`/`first`/`run` + `sql` tag) and proven helpers;
a handler binding from that call (or `ctx.repo`, anchored by the
imported governed declaration) may call only verified method names,
aliases/shadows/mutation are EC110, and a repository call in a loop
is EC106. `ctx.deps` is governed likewise through a verified
`defaultUmkmDeps` literal (exactly `now`/`newId`). Barrel `export ... from` re-exports are checked like
imports against the exact canonical resolved supplied path (or its
`/index`): a same-named file in another directory does not satisfy an
import, root-escaping imports and duplicate canonical supplied paths
are EC110, and directory `/index` resolution applies only to
extensionless specifiers (an explicit `./helper.js` is not satisfied
by a supplied `helper/index.ts`). Iteration callbacks follow the same proof rule: inline
callbacks are checked as loop bodies, a named local callback is proven
from its body (I/O body = EC106, pure body passes), and an
imported/member/unresolved callback or per-item imported helper call
is EC110.
EC207 route collision stays with the compiler.
