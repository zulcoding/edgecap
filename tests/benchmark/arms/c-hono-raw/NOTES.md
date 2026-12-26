# ARM C — c-hono-raw

Hono app (guide only, no edgecap contract/compiler/checker/template).
Single-file ESM bundle, `export default { fetch }`, Miniflare binding
`env.DB` (D1) only.

## Build (exact commands, run from repo root)

```sh
cd tests/benchmark/arms/c-hono-raw
npm install --no-save --no-package-lock hono@4.6.14 esbuild@0.24.2
./node_modules/.bin/esbuild src/index.js --bundle --format=esm --platform=neutral --target=es2022 --outfile=bundle.js
```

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
