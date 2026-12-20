# explore-first — pahami dulu, HYP dari pengamatan

**Kapan dipakai.** Setiap menyentuh unit surface baru (host/app/fitur) dan setiap kali
HIT/ANOM mengubah pemahaman. Dijalankan **sebelum** baris kelas apa pun.

**Langkah.** Siklus inline (bukan fase):
`OBSERVE → MODEL → HYP (≥3, dari observasi) → TEST → ANOM? → RE-MODEL → lantai kelas`.

1. **OBSERVE** — kumpulkan fakta mentah target ini (tabel sumber di bawah). Urutan lensa:
   **DOM ter-render dulu** (kontrol yang dilihat manusia), baru view-source/JS/spec. Tujuannya
   pertanyaan, bukan centang. Hasil harvest kontrol masuk `FEATURES.md` (`feature-map.md`);
   halaman yang hanya dianalisis dari bundle belum dianggap dipahami.
2. **MODEL** — tulis 1 baris di `PROBES.md`, ≥80 karakter, tanpa `|`:
   `MODEL: app.acme.com — SPA React; aktor guest/user/merchant/admin (role dari JWT claim r);
   data: invoice, payout; trust: merchant_id dari body, harga dihitung client;
   state: draft→submitted→paid via webhook; output: email + PDF;
   asumsi dev: admin route cukup disembunyikan di bundle.`
   Isi minimum: fungsi, aktor/role, data sensitif, **nilai yang dikontrol client tapi
   dipercaya server**, state & transisi, konsumen output, asumsi developer, dan **≥1
   fitur/kontrol ter-render** (atau alasan eksplisit halaman tidak punya kontrol).
3. **HYP** — turunkan ≥3 hipotesis **spesifik target**, sebutkan asal observasi:
   `- [HYP-01] app.acme.com POST /api/v2/payouts menerima merchant_id dari body → payout ke
   merchant lain (dari: main.8f2.js fetch payout + MODEL trust) | OPEN | <tanggal>`
   Uji kegenerikan: kalimat yang bisa ditempel ke target lain tanpa diubah ("cek XSS di
   search") bukan HYP — itu baris lantai.
   Dua arah menurunkan HYP: **maju** dari observasi, dan **mundur dari crown jewel** — pilih
   aksi bernilai (transfer, ubah email/login, panel admin, API key), daftar tiap penghalang
   (auth, role, OTP, CSRF, allowlist, filter), lalu satu HYP per penghalang. Penghalang yang
   bisa dilewati primitif Low (open redirect, self-XSS, CSS injection) → catat sebagai bahan
   chain, bukan N/A (`/hunt-chain`).
   Pasangan **cek vs pakai** (kernel THINK (d); validator dan konsumen nilai yang sama) selalu
   layak jadi HYP:
   param duplikat (cek pertama, pakai terakhir), resolve DNS dua kali, sanitasi sebelum
   normalisasi Unicode/pemotongan panjang, `startsWith`/`includes` pada URL/array, header
   yang dipercaya (`Date`, `X-Forwarded-*`).
4. **TEST** — buktikan/patahkan tiap HYP dengan request nyata + kontrol negatif.
5. **ANOM** — setiap respons menyimpang dari baseline/ekspektasi (header aneh, timing,
   error baru, panjang beda, field tak dikenal, redirect, perilaku beda per
   method/encoding/role) **wajib** jadi baris:
   `- [ANOM-01] app.acme.com /api/v2/users?id=1e0 → 200 + 2 objek (normal 1) | OPEN | <tanggal>`
   Selidiki sampai HIT/DEAD/N-A. ANOM `OPEN` menahan gate.
6. **RE-MODEL** — HIT, ANOM, atau observasi baru → perbarui `MODEL:` + HYP baru. Ini
   sumber chain.
7. **Lantai kelas** — setelah HYP habis, tutup sisa dengan `floor-matrix.md`.

**Sumber pengamatan.** Ambil yang relevan; targetnya menemukan hal yang tidak ada di
daftar mana pun.

| Sumber | Pertanyaan yang dikejar |
|---|---|
| **DOM ter-render** (`feature_harvest.py`, dump aksesibilitas/HTML setelah JS) | Kontrol yang dilihat manusia: tombol, nav, form, input file, menu, modal, pagination, settings. Apa yang bisa dilakukan aktor sekarang? mana yang mengubah state? mana yang membawa ID/objek? mana yang menabrak login (`AUTH-GATED`)? |
| View-source HTML | Komentar dev? hidden input? config inline (`__INITIAL_STATE__`, `__NEXT_DATA__`, `apiBase`)? data-attribute ID/role? CSP/host lain? template engine? |
| JS bundle (`jsluice`, `js-beautify`, `synchrony`) | Tabel route (termasuk yang disembunyikan UI)? cek role/flag di client? API base/versi/host internal? GraphQL/WS? listener `postMessage`? sink DOM? key/token? fitur beta? |
| Source map (`sourcemapper`) | Source asli → `source-audit`: middleware auth, validator, field model, endpoint admin, TODO/hack (komentar `TODO: is this secure?` sering menunjuk bug-nya). Baca **seluruh modul** (mis. account settings): operasi saudara yang tak minta password (`addLogin`/`link`) sering ada di sebelah yang minta. |
| Endpoint & spec | Spec OpenAPI/GraphQL vs pemakaian client (field ada di schema tapi tak dipakai UI)? versi API lain? verb lain? field dibaca server tapi tak dikirim UI (`debug`, `role`, `tenant_id`, `expand`)? |
| Sink → `INJECTION-MAP.md` | Ke mana input mengalir (DB, template, email/PDF, log viewer, webhook, cache key, file path, header downstream)? sanitizer terbukti atau diasumsikan? |
| GTM / tag manager | Tag Custom HTML/JS yang membaca URL/referrer/cookie/dataLayer lalu menulis DOM? variabel URL tanpa sanitasi? script pihak ketiga yang bisa diambil alih? container sGTM proxy request? |
| Flow & state (FLOW-MAP) | Guard di server atau hanya UI? nilai apa dari client? langkah mana bisa dilompati/diulang/dibalik? state yatim? |
| Integrasi | OAuth/SSO, payment callback, webhook, storage upload, CDN, email provider — siapa memverifikasi siapa? URL apa yang disimpan dan ditampilkan ke pihak lain? |
| Error & header | Stack trace, nama service internal, framework/versi, header debug, cookie yang mengungkap stack/LB, perbedaan error per input. **Path prefix yang menjawab dengan header/backend berbeda** dari root host (mis. `/fb/` = App Engine lain) = unit baru dengan `MODEL:` sendiri. **Ukuran tak wajar** (cookie 1.2 KB untuk "CSRF + return URL", token panjang) → decode isinya (signed ≠ encrypted). |
| CSP & integrasi lintas host | `connect-src`/`form-action`/`frame-src` host lain menunjuk endpoint pihak ketiga milik program (form, upload, analytics) — host itu sering kurang diuji. |
| i18n / string / asset | Kunci teks fitur tersembunyi (`impersonate`, `export_all`, `admin_override`), halaman tak terlink, nama role/plan. |
| Mobile / extension / desktop | Config, endpoint, key, deeplink, cert pinning, host yang tidak dipakai web (ekstraksi penuh). |
| Konteks bisnis | Apa yang berharga bagi program (uang, identitas, data tenant, reputasi)? di mana kerugian terbesar? |

**Anti-pola.** Baris lantai sebelum ada `MODEL:` · HYP generik tanpa nama route/field/flag/
role · menutup respons aneh tanpa `ANOM-xx` · "sudah lihat JS" tanpa artefak (route/flag/sink
masuk `surface.txt`/`INJECTION-MAP.md`/HYP) · membaca source/JS hanya untuk mencari secret ·
menyimpulkan daftar fitur dari bundle tanpa pernah mengharvest kontrol ter-render.

**Yang dicatat di ledger.** `MODEL:` + `[HYP-xx]`/`[ANOM-xx]` di `PROBES.md`; kontrol
ter-render + endpoint tanpa cookie di `FEATURES.md`; `sink` di `INJECTION-MAP.md`;
host/endpoint baru di `surface.txt` + provenance.

**Gate yang memeriksa.** `probe_audit.py --understand` (bagian `--all`): tiap host LIVE
representatif P1/P2 yang tersentuh wajib punya `MODEL:` ≥80 karakter dan ≥3 HYP yang
menyebut host itu + `(dari: …)`; HYP tanpa `dari:` dihitung generik. `--features` menandai
`FEATURE-GAP` bila app P1/P2 tersentuh tidak punya satu pun baris lensa `rendered`.
`[ANOM-xx]`/`[HYP-xx]` `OPEN` sudah menahan gate sebagai baris `OPEN`. Laporan audit mencetak
`HIT-ORIGIN` (HIT dari HYP/ANOM/NOV vs baris lantai) sebagai sinyal kekakuan.

**Rujukan skill.** `floor-matrix.md` · `surface.md` · `resources/tech-playbooks.md` ·
skill `hunt-spa-api` / `hunt-source-leak` / `source-audit` (analisis JS mendalam).
