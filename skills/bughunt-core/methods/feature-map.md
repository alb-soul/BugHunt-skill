# feature-map — peta fitur ter-render (kontrol manusia + endpoint anonim)

**Kapan dipakai.** Setiap menyentuh app/halaman baru, sebelum `MODEL:` dan sebelum lantai
kelas. Ini lensa pertama, bukan pelengkap: manusia melihat tombol/form/nav, bukan view-source.
Analisis JS tetap wajib sebagai lensa kedua, tetapi tidak boleh menggantikan peta kontrol.

**Unit kerja.** `app → halaman → kontrol → request yang ditembak kontrol → kartu uji`.
Bukan host, bukan URL hasil crawl, bukan "cek XSS".

## 1. Dua lensa, satu ledger

| Lensa | Sumber | Yang dihasilkan |
|---|---|---|
| `rendered` | DOM setelah JS (`feature_harvest.py`, a11y tree, Playwright `page.content()`) | tombol, nav, form, file input, menu, modal, pagination, hidden input |
| `js` | JS bundle, source map, OpenAPI/GraphQL spec, route table | endpoint/verb/field yang UI tidak tampilkan, route tersembunyi, parameter |

`html-only` = hasil fallback HTML tanpa JS. Boleh dicatat, **tidak** dihitung sebagai
`rendered` oleh gate; halaman SPA wajib diharvest ulang setelah render.

**Harvest read-only.** Hanya membuka navigasi same-origin. Form tidak disubmit. Tombol
hapus/bayar/logout tidak diklik. Jangan menulis apa pun ke target pada fase ini.

## 2. Ledger `FEATURES.md`

Satu baris = satu kontrol atau satu endpoint. Format canonical: `templates/FEATURES.md`.

```
| id | host | page | lens | kind | label | target | interest | status | evidence |
```

- `kind`: `link` · `button` · `form` · `input` · `select` · `textarea` · `upload` ·
  `hidden` · `nav` · `endpoint` · `modal`.
- `target`: href, `METHOD action`, nama field untuk hidden input, atau `js` bila request
  hanya diketahui dari network/JS.
- `interest`: `high` (uang, identitas, file, share, admin, pesan, export) · `medium`
  (state change) · `normal` · `nav`.
- `status`: `new` · `tested` · `nav-only` · `AUTH-GATED` · `dead`.

`AUTH-GATED` berarti request kontrol menabrak login sungguhan. Catat, jangan uji, jangan
jadikan alasan registrasi. Kontrol yang tampak butuh login tetapi endpoint-nya menjawab
tanpa cookie adalah surface anonim: probe sekali tanpa sesi, lalu pindahkan ke lensa `js`.

## 3. Alur

1. **Harvest halaman publik** → `python3 feature_harvest.py --target <dir> --html dump.html
   --base-url https://app.target.com --append`.
2. **Ikat ke request.** Kontrol yang tidak punya href/action: cari request-nya di network
   log/JS. Bila tidak ketemu, tulis `js` dan buat HYP dari bundle.
3. **Filter nilai.** `high`/`medium` yang mengubah state atau membawa ID → kartu
   `FEATURE-CARD.md`. `nav`/`normal` tanpa state → `nav-only`, tetap dicatat.
4. **Uji kartu** pada batch yang sama (`restricted-bypass.md` untuk batas).
5. **Update status + evidence** (`E-<n>`), lalu lanjut halaman berikut.

`FEATURES.md` lengkap ≠ surface selesai: gate juga menuntut tiap batas berdisposisi dan
tiap endpoint JS diprobe sekali tanpa cookie.

## 4. Hidden parameter (bukan fuzz host)

Selisihkan **field yang UI kirim** dengan **field yang ada di JS/spec/GraphQL**. Baru
tambahkan wordlist kecil pada endpoint fitur itu: `role`, `tenant`, `tenant_id`, `price`,
`amount`, `debug`, `admin`, `redirect`, `url`, `file`, `id`, `expand`, `include`, `version`.
Jangan jalankan wordlist besar ke seluruh host; itu bukan hidden-parameter discovery dan
melanggar batas keras fuzzing.

## 5. Gate yang memeriksa

- `probe_audit.py --features` → `FEATURE-GAP` bila host LIVE P1/P2 yang punya halaman
  (title terisi) sudah disentuh di `PROBES.md` tetapi `FEATURES.md` tidak punya satu pun
  baris lensa `rendered` untuk host itu.
- Baris `AUTH-GATED` tidak dihitung sebagai fitur teruji; ia residual.
- `FEATURE-CARD.md` diperiksa P2: slot `HAPPY`/`BATAS` tanpa `E-<n>` yang cocok = kartu
  belum selesai.

## 6. Anti-pola

- "Sudah baca bundle, jadi tahu semua fitur" tanpa satu baris `rendered`.
- Menghitung URL crawl sebagai fitur.
- Menjalankan 12 sumbu × 40 mutasi pada setiap link footer.
- Mengklik tombol destruktif untuk "melihat request".
- Menandai `AUTH-GATED` hanya karena ada teks "Login" di halaman.

**Rujukan.** `explore-first.md` (MODEL/HYP) · `restricted-bypass.md` (batas) ·
`templates/FEATURES.md` · `templates/FEATURE-CARD.md` · `scripts/feature_harvest.py` ·
skill `hunt-spa-api` (endpoint dari bundle) · `web2-recon` (crawl sebagai penambah halaman).
