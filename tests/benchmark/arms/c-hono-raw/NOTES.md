# ARM C — c-hono-raw

Hono app (guide only, no edgecap contract/compiler/checker/template).
Single-file ESM bundle, `export default { fetch }`, Miniflare binding
`env.DB` (D1) only.

The Hono 4.6.14 MIT license is in the [root NOTICE](../../../../NOTICE).
Keep it with any redistributed bundle; the notice is external so the
pinned bundle bytes and hash remain unchanged.

## Reproduce the pinned bundle (run from repo root)

```sh
pnpm install --frozen-lockfile --ignore-scripts
out=$(mktemp -d)
pnpm dlx --allow-build=esbuild esbuild@0.24.2 tests/benchmark/arms/c-hono-raw/src/index.js --bundle --format=esm --platform=neutral --target=es2022 --outfile="$out/bundle.js"
cmp tests/benchmark/arms/c-hono-raw/bundle.js "$out/bundle.js"
```

Use the root pnpm layout (Hono 4.6.14) and run esbuild from the root:
the emitted path comments include both `node_modules/.pnpm/...` and
`tests/benchmark/arms/c-hono-raw/src/index.js`. An arm-local build
changes those comments and cannot reproduce the pinned bytes.

## Design notes

- Sessions: cookie `edgecap_session`, sha256 hex looked up in D1
  `sessions` (never KV); revoked/expired rejected (expiry compared in
  the unit the stored value uses: seconds or milliseconds).
- Owner predicate inside `UPDATE`/`DELETE ... WHERE id = ? AND
  owner_id = ?`; `meta.changes === 0` → 404 (not 403).
- Prefix search: range on `name_lower` (`>= q AND < prefixUpper(q)`)
  with `LIMIT`, published only; list also `LIMIT`-bounded, bound params.
- Public GET: `cache-control: public, max-age=60`; admin: `no-store`.
- CSRF: cookie mutations with an `Origin` whose host differs from the
  request URL host → 403 before any write.
- Password login always 403 `password_login_disabled`.
- Media: jpeg/png/webp magic bytes must match `type`, decoded cap
  262144 bytes (413), bad base64 422, magic mismatch 415,
  `INSERT OR IGNORE` + select by sha256 for dedupe.
