# Fuzz / differential suite (issue #11)

Seeded deterministic corpus, 15,000 cases, local only — no live
Cloudflare, no network, no timing assertions. Default runtime is
well under the 60s CI budget (~10s on a shared VM).

| Family    | Cases | Oracle / expectation |
|-----------|------:|----------------------|
| router    | 4,000 | generated-worker dispatch vs independent routing oracle (malformed paths, encoded segments, HEAD/OPTIONS/405, query allowlist, param/query validation) |
| validator | 4,000 | compiled validators vs schema oracle (random schema trees, valid + mutated values) |
| extractor | 1,500 | manifest JSON + sha256 identical under shuffled route/handler/file order |
| checker   | 2,500 | safe-mode mutation templates must fail EC110 / EC101 (raw fetch/env/cache/Response, delegation, factory, element access, alias, eval, dynamic import, auth+cache, mutating+cache) |
| emitter   | 1,500 | malformed JSON bodies: duplicate keys (incl. unicode-escaped), nesting depth, oversize cap, invalid UTF-8, wrong content type, wrong shape |
| export    | 1,500 | zip-slip/symlink/duplicate/bad-CRC/truncated archives throw; SQL injection mutations throw, tricky-but-valid strings import; secret markers never reach the dump |

## Seed and repro

Default seed `20261226`, printed with per-family counts and runtime.
Override with `EDGECAP_FUZZ_SEED=<n>`; the same seed reproduces the
exact corpus. On mismatch the suite writes a JSON repro artifact
(seed, family, case index, minimized input, expected vs actual) to
`EDGECAP_FUZZ_ARTIFACT` or `<tmpdir>/edgecap-fuzz-failure.json` and
fails with the path in the message.

## Known gaps found by this corpus (asserted, not hidden)

Checker safe mode does **not** flag EC110 for, inside a handler:

- `ctx.env.DB.prepare(...)` — runtime ctx is frozen without `env`
  and the contract ctx type has no `env` field, so this is a
  checker-coverage gap, not a live escape.
- `process.env.<NAME>` reads — under `nodejs_compat`, `process.env`
  can carry vars/secrets, so this needs a checker rule.

Both are asserted as current behavior (`GAP_NO_EC110`) so a checker
fix flips the assertion and forces this file to be updated.
