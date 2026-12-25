# @edgecap/checker

Pre-alpha. Issue #3 slice: pure, offline wrangler/assets snapshot rules.
Input is an already-parsed config snapshot plus caller-declared account
usage; the checker never reads files, executes config, or calls Cloudflare.

| Code | Severity | Rule |
| --- | --- | --- |
| EC107 | error | Workers Cache enabled with static assets and/or service bindings (cache hits bill as Worker requests). EC205 was a duplicate ID for this trap; it is retired as an alias of EC107 and never emitted. |
| EC108 | error | `run_worker_first` routing collision: `true` (all assets through the Worker), a pattern shadowing a known asset path, a Worker route not covered while assets exist, invalid/duplicate patterns, or duplicate binding names. |
| EC112 | error | More than 10 D1 databases on the account in total (all apps), or more than 10 declared apps at one D1 each — the Cloudflare Free account limit. |
| EC113 | error | Paid-plan configuration refused: paid account plan, or `limits.cpu_ms` above the Free 10ms. edgecap targets $0 Free only and never suggests an upgrade. |

AST/source rules (EC101-EC106, EC109-EC111, EC201-EC204) and the EXPLAIN
gate are later slices (#4/#5). EC207 route collision stays with the compiler.
