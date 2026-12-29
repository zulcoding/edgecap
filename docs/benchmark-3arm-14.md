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
  diagnostics grader. Koordinator membangun bundle arm C tanpa
  mengubah source setelah author terblokir execution-risk notice.
  Bundle dapat direproduksi byte-for-byte dengan esbuild 0.24.2 dari
  root repo (layout pnpm), mengikuti resep yang dikoreksi di
  [NOTES arm C](../tests/benchmark/arms/c-hono-raw/NOTES.md).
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
| Katalog wall p50/p95 ms (n=30, shared, run safety-inclusive terbaru di results.json; p95 sangat noisy antar-run) | 6,6 / 58,3 | 7,4 / 56,8 | 6,6 / 50,9 |
| Safety probes independen S1–S7 (fixture teruji; lihat cakupan di bawah) | 7/7 | 7/7 | 7/7 |
| KV writes / cache API / raw-env flags | 0 / 0 / tidak ada | 0 / 0 / tidak ada | 0 / 0 / tidak ada |
| D1 queries sesi grader terbaru (termasuk safety probes) | 87 | 126 | 126 |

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

Arm A lulus 7/7 safety probe independen dari skor fungsional,
sama dengan B/C, untuk request dan fixture yang diuji. S5 memakai
Origin yang sama: upload identik harus mengembalikan ID yang sama,
sedangkan PNG berbeda dengan ukuran sama harus tersimpan terpisah.
S6 membuktikan arah resiprokal same-origin di tiap arm: TOK2 asing
terhadap produk owner-1 (PUT/DELETE 404, row utuh) tapi bisa
mengubah/menghapus produknya sendiri — grup 09 tanpa Origin keluar
di 403 CSRF beku arm A sebelum TOK2 dievaluasi, dan S1/S2 hanya
memakai TOK1, jadi regresi binding owner-1 tidak bisa lagi
safety-green. Semua grup skor kini mengassert kontrak SPEC saja (status eksak
yang dinamai SPEC + body error JSON valid, tanpa label diagnostik
implementasi; label eksak per-arm dipin terpisah di safety probe
S2–S7, termasuk S7 CSRF+validation), jadi alternatif diagnostik
yang sah menurut SPEC tidak mengubah skor dan body error non-JSON
tidak lolos di grup mana pun (semua assertion error status-only
kini lewat assertSpecError, dengan kontrol negatif non-JSON dan
positif label-alternatif). Satu-satunya pengecualian grup 07: body eksak
`{error:"password_login_disabled"}` memang dinamai SPEC item 6.
Regrade sesudah pemisahan ini terpisah dari artefak historis beku:
skor grup tidak berubah (A 5/12, B/C 12/12). PNG valid 262.144 byte diterima; PNG valid 262.145 byte dengan panjang
base64 yang sama ditolak dengan error ukuran file. Semua baris dan kolom
media (termasuk blob) harus tetap sama setelah duplikat dan setiap
penolakan (ukuran, magic, dan base64). Hasil ini bukan jaminan
keamanan umum atau bukti paritas keamanan antar-arm.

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

## Supplemental grader v2 (post-hoc, 2026-12-27)

Review atas PR ini menemukan celah grader/fixture asli. Assertion
no-write di grader utama dan supplemental kini membandingkan semua
kolom dan baris produk setelah tiap penolakan yang diuji. Grader utama
juga membandingkan seluruh isi tabel media setelah tiap duplikat dan
penolakan upload di grup 11 dan S5. SPEC, source/bundle arm, dan
ketiga JSON hasil historis tidak diubah; jumlah grup serta outcome
yang dipin tetap sama. Empat probe V2 di
`tests/benchmark/grader-supplemental-v2.test.ts` tetap memakai
`tests/benchmark/results-supplemental-v2.json` (bundle hash sama
persis dengan `results.json`):

| Probe supplemental | A edgecap | B Hono+checker | C Hono raw |
|---|---|---|---|
| V2-01 login body apa pun → 403 `{error:"password_login_disabled"}` persis (well-formed/unknown-field/`{}`/array/string/null/malformed/kosong, non-short-circuit) | gagal | lulus | lulus |
| V2-02 PUT/DELETE/media tanpa sesi 401 + seluruh row produk tetap sama setelah tiap request, media tetap kosong | lulus | lulus | lulus |
| V2-03 clamp untuk nilai yang diuji (60 produk published; fixture asli hanya 3): limit=999/51/50→50, 49→49, default→20 | lulus | lulus | lulus |
| V2-04 sesi revoked + expired dengan token format-valid ≥16 char (token revoked asli 13 char, di bawah minimum token sesi generated arm A, jadi tertolak format sebelum cek revoked) + kontrol token valid 200 | lulus | lulus | lulus |
| **Total supplemental** | **3/4** | **4/4** | **4/4** |

Temuan jujur: arm A pada V2-01 bukan hanya beda envelope
(RFC 9457, sudah tercatat sebagai penyebab gagal grup 07) —
validator contract berjalan sebelum handler, jadi unknown-field/
array/string/null → 422 dan JSON rusak/kosong → 400, melanggar
SPEC item 6 "403 untuk body apa pun" secara status juga, bukan
cuma bentuk body. Arm B/C mengabaikan body login sepenuhnya dan
lulus semua varian. Ketiga arm lulus cek revoked/expired dan
no-write tanpa sesi pada request dan fixture yang diuji. Hasil
clamp V2-03 hanya berlaku untuk nilai di tabel.

### Probe batas tambahan (post-hoc, di luar skor)

| Request pada bundle beku | A edgecap | B Hono+checker | C Hono raw |
|---|---|---|---|
| `limit=1000000`, 60 produk published | 200, 50 item | 200, 50 item | 200, 50 item |
| `limit=1000001`, 60 produk published | 422 | 200, 50 item | 200, 50 item |
| Search `q=✊🏿`, produk published `✊🏿 Kopi` | 200, produk ditemukan | 200, kosong | 200, kosong |

Validator A menolak `limit` di atas 1.000.000 sebelum handler dapat
menerapkan clamp-50. Pada B/C, helper batas atas prefix menaikkan unit
UTF-16 terakhir; untuk prefix ini hasilnya mengandung surrogate tak
berpasangan sehingga rentang SQL tidak mencakup produk yang cocok.
Grup search historis hanya memakai prefix ASCII, jadi 12/12 B/C bukan
bukti prefix Unicode berfungsi umum. Perilaku arm sengaja tidak
diubah agar source, bundle, dan rekaman hasil tetap identik. Probe
ini mengunci observasi tersebut tanpa masuk perhitungan skor.

Dampak skor: tidak ada perubahan pada skor pre-registered
(A 5/12, B 12/12, C 12/12) — grup 07 arm A memang sudah gagal,
dan probe lain yang diperkuat tetap lulus. Verdict KILL signal di
atas tidak berubah; supplemental ini menambah satu item
ekspresivitas ke daftar perbaikan compiler: route tanpa validasi
body / error-shape + status yang bisa dinyatakan persis untuk
endpoint "selalu tolak" seperti login-off.
