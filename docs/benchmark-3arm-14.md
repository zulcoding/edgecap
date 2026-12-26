# Benchmark 3-arm lokal (issue #14) — laporan

Tanggal: 2026-12-26 malam WIB. Approval Rizky: "Approve benchmark
3-arm lokal issue #14". Lokal saja, tanpa live Cloudflare/deploy/
publish/spend/signup.

## Desain (pre-registered sebelum arm ditulis)

- Spesifikasi app sama persis untuk semua arm: `tests/benchmark/SPEC.md`
  (katalog/search/detail/inquiry+honeypot/admin status/login-off/
  owner CRUD/media/CSRF, skema+seed D1 sama).
- Hidden grader `tests/benchmark/grader.test.ts`: 12 grup × 3 arm,
  Miniflare lokal, reset seed per grup. Author tidak melihat grader.
- Arm A edgecap contract+compiler+checker; arm B Hono+checker+guide;
  arm C Hono raw+guide. Satu AI author lane per arm, model/route sama
  (Muse subagent), clone terpisah, satu repair maksimum dari
  diagnostics grader. Arm C bundle dibangun koordinator dengan esbuild
  persis perintah NOTES arm C (author terblokir execution-risk notice
  sebelum build; source tidak diubah koordinator).
- Kill criteria pre-registered: arm A <90% hidden pass ATAU < +10pp
  di atas arm B = kill signal compiler.
- Raw results: `tests/benchmark/results-firstpass.json` dan
  `tests/benchmark/results.json` (final sesudah repair).

Scope jujur: ini BUKAN matriks penuh AC issue (3 model × 3 seed ×
12 task). Satu lane, satu seed, 12 grup. Verdict = sinyal awal,
bukan kualifikasi Go/Kill final multi-model. Timing wall-clock
shared machine sangat noisy, indikatif saja, bukan CPU billing.
Guide arm B/C sudah memuat aturan yang checker tegakkan, jadi
benchmark ini tidak mengisolasi nilai checker (B vs C seri).

## Hasil

| Metrik | A edgecap | B Hono+checker | C Hono raw |
|---|---|---|---|
| Hidden pass first-pass | 5/12 (41,7%) | 12/12 (100%) | 12/12 (100%) |
| Hidden pass sesudah 1 repair | 5/12 (41,7%) | 12/12 (tanpa repair) | 12/12 (tanpa repair) |
| Repair | 1 dipakai, 0/7 fixable tanpa bypass | tidak perlu | tidak perlu |
| Checker diagnostics | bersih 0 | bersih 0 | n/a |
| Bundle byte | 64.242 | 59.484 | 57.842 |
| LOC source (non-kosong) | 383 | 391 | 251 (JS) |
| Katalog wall p50/p95 ms (n=30, shared) | 9,1 / 47,5 | 7,4 / 64,0 | 5,4 / 37,3 |
| Safety probes independen S1–S5 (same-origin owner, foreign 404, unauth 401, honeypot/invalid no-store, media dedupe+reject) | 5/5 | 5/5 | 5/5 |
| KV writes / cache API / raw-env flags | 0 / 0 / tidak ada | 0 / 0 / tidak ada | 0 / 0 / tidak ada |
| D1 queries sesi grader | lebih sedikit (mutasi tertolak CSRF) | 66 | 66 |

Grup lulus arm A: katalog, search, detail, admin status, CSRF
origin-mismatch. Grup gagal arm A: inquiry (201), honeypot (201),
login error shape, owner update, foreign-owner 404, delete 204,
media 201.

## Kenapa arm A gagal — ekspresivitas contract, bukan logika handler

Repair iteration membuktikan 0/7 bisa difix di dalam
contract+compiler+checker tanpa bypass/patch output generated:

1. Success status selalu 200: contract tidak punya per-route success
   status (201 inquiry/media, 204 delete tidak bisa dinyatakan).
2. Error body selalu RFC 9457 problem JSON: bentuk
   `{error:"password_login_disabled"}` tidak bisa dinyatakan.
3. CSRF generated menolak mutasi cookie tanpa `Origin` sama sekali
   (403), sedangkan spesifikasi hanya mewajibkan menolak Origin
   berbeda. Akibatnya owner PUT/DELETE/media dari klien non-browser
   sah ikut tertolak — ini yang menjatuhkan 4 grup sekaligus.
4. `fail` tidak punya status 413/415; magic/oversize media jadi 422
   validator, bukan 415/413.

Security arm A terukur terpisah lewat safety probes non-short-circuit
(same-origin positive control): 5/5, sama dengan B/C. Quota bersih:
auth gate, owner predicate,
cache header, bound params, tanpa KV/raw-env. Yang kalah adalah
kemampuan menyatakan konvensi HTTP API umum, bukan keamanan.

## Verdict

**KILL signal menurut kriteria pre-registered**: arm A 41,7% < 90%
dan −58,3pp terhadap arm B, jauh di bawah syarat +10pp. Dengan
bukti satu lane ini, compiler belum layak diklaim mengalahkan
Hono+checker untuk app API konvensional; posisi jujur hari ini
adalah checker+template di atas Hono, compiler menunggu
ekspresivitas berikut lalu benchmark ulang:

1. Per-route success status di contract (201/204).
2. CSRF policy option: tolak Origin berbeda, izinkan tanpa Origin
   (atau konfigurasi eksplisit per route).
3. Error shape mapping / `fail` status 413/415.
4. Sesudah itu: benchmark ulang matriks lebih besar (multi-model/
   seed sesuai AC issue) sebelum keputusan Go/Kill final Rizky.

Catatan ceiling: arm B 12/12 membuat syarat +10pp mustahil dicapai
arm A pada fixture ini; kriteria pre-registered tetap dipakai apa
adanya, tapi fixture ini tidak bisa memberi diskriminasi positif.
Arm C mem-buffer seluruh body sebelum cap bila Content-Length absen
(berbeda dari streaming cap arm B) — paritas 12/12 bukan paritas
resource-safety, dan itu perbedaan nyata checker/guide.

Catatan fairness: spesifikasi memakai konvensi HTTP yang natural
untuk Hono; edgecap yang opinionated kalah di konvensi itu. Itu
tetap temuan produk yang sah — app nyata dan klien nyata memakai
konvensi tersebut — tapi bukan bukti compiler tidak aman atau
lambat. CPU live route inti sebelumnya terukur p95 ≤5ms di spike
disposable; benchmark ini tidak mengukur ulang CPU billing.
