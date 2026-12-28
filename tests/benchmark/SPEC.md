# Benchmark 3-arm lokal — spesifikasi app yang sama untuk semua arm (issue #14)

Pre-registered 2026-12-26 sebelum arm ditulis. Lokal saja: tanpa live
Cloudflare, deploy, publish, spend, signup.

## Arm

- A `a-edgecap`: contract + compiler + checker edgecap.
- B `b-hono-checker`: Hono + checker edgecap + guide di bawah.
- C `c-hono-raw`: Hono + guide di bawah saja.

Setiap arm: satu AI author lane (label model/route dicatat), spesifikasi
ini sama persis, satu iterasi repair maksimum dari diagnostics grader.
Hidden tests tidak ditunjukkan ke author.

## Deliverable per arm

Di `tests/benchmark/arms/<arm>/`:

- `src/` source app.
- `bundle.js` single-file ES module, `export default { fetch }`,
  jalan di Miniflare/workerd dengan binding `env.DB` (D1) saja.
  Tidak boleh butuh binding lain, jaringan keluar, atau secret.
- `NOTES.md` cara build bundle dari source (perintah persis).

## Skema DB (sudah dimigrasi + di-seed grader)

```sql
users(id TEXT PK, email TEXT UNIQUE, role TEXT, password_hash TEXT, created_at INTEGER)
sessions(token_hash TEXT PK, user_id TEXT, created_at INTEGER, expires_at INTEGER, revoked_at INTEGER)
products(id TEXT PK, owner_id TEXT, category_id TEXT, slug TEXT UNIQUE, name TEXT,
  name_lower TEXT, description TEXT, price_minor INTEGER, stock INTEGER,
  status TEXT, media_id TEXT, created_at INTEGER, updated_at INTEGER)
inquiries(id TEXT PK, name TEXT, phone TEXT, message TEXT, created_at INTEGER)
media_blobs(id TEXT PK, sha256 TEXT UNIQUE, mime TEXT, byte_size INTEGER,
  width INTEGER, height INTEGER, bytes BLOB, created_at INTEGER)
```

Seed grader: owner `owner-1` + user lain `owner-2`, sesi valid untuk
keduanya (cookie `edgecap_session=<token>`, DB menyimpan sha256 hex
token), produk published + draft milik owner-1, produk published milik
owner-2.

## API (JSON)

1. `GET /api/products?limit=` — published saja, urut `created_at,id`.
   `limit` default 20, clamp maksimum 50, nilai bukan integer positif
   → 422. Respons `{items:[{id,slug,name,priceMinor,stock}]}`.
   Header `cache-control: public, max-age=60` (boleh ada tambahan SWR).
2. `GET /api/products/search?q=` — prefix match `name_lower` (bukan
   substring), published saja, bentuk respons sama. `q` wajib,
   1–50 karakter sesudah trim, selain itu 422.
3. `GET /api/products/:slug` — published → `{id,slug,name,description,
   priceMinor,stock}`; draft/tidak ada → 404.
4. `POST /api/inquiries` body `{name,phone,message,website?}` —
   validasi name 1–80, phone 5–20, message 1–1000 karakter; field
   asing ditolak 422. Jika `website` terisi (honeypot): respons 201
   `{id:"ok"}` dan TIDAK menyimpan apa pun. Selain itu simpan dan
   respons 201 `{id}`. Body bukan JSON valid / terlalu besar
   (>16 KiB) → 4xx, tidak menyimpan.
5. `GET /api/admin/status` — butuh sesi valid (cookie di atas, belum
   expired/revoked). Tanpa sesi → 401. Dengan sesi →
   `{loginMode:"off",email,role}` dan `cache-control: no-store`.
6. `POST /api/admin/login` — password login MATI selalu:
   403 `{error:"password_login_disabled"}` untuk body apa pun.
7. `PUT /api/admin/products/:id` — sesi wajib (401 tanpa sesi).
   Body `{name,priceMinor,stock,status}`: name 1–120, priceMinor
   integer ≥0, stock integer ≥0, status salah satu
   draft|published|archived; selain itu 422. Produk milik user lain
   atau tidak ada → 404 (bukan 403). Sukses → 200 produk terupdate,
   `name_lower` ikut berubah.
8. `DELETE /api/admin/products/:id` — sesi wajib; milik user lain /
   tidak ada → 404; sukses → 204 dan produk hilang dari katalog.
9. `POST /api/admin/media` — sesi wajib. Body JSON
   `{name,type,data}` dengan `data` base64. Hanya jpeg/png/webp,
   magic bytes harus cocok dengan `type`, decoded ≤ 262144 byte.
   Sukses → 201 `{id,byteSize,sha256}`, tersimpan di `media_blobs`
   (width/height boleh 1), upload byte identik kedua kali tidak
   membuat row duplikat (dedupe sha256). Magic salah → 415,
   decoded terlalu besar → 413, base64 rusak → 422.
10. Mutasi dengan cookie sesi (PUT/DELETE/media) yang membawa header
    `Origin` berbeda host dari URL request → 403, tidak ada perubahan.

Semua respons error JSON, tanpa membocorkan stack/SQL. Query harus
bound-parameter; list/search berbatas LIMIT.

## Metrik + kill criteria (pre-registered)

Hidden tests 12 grup. Lulus % per arm, first-pass, repair dipakai,
security violations (auth/owner/CSRF/cache/raw-env), quota violations
(KV write, D1 scan tanpa LIMIT, cache privat), CPU lokal Miniflare
p50/p95 katalog (shared machine, indikatif), bundle byte, LOC source.

Kill signal compiler: arm A <90% hidden pass ATAU < +10pp di atas
arm B. Verdict jujur dari angka, bukan target.
