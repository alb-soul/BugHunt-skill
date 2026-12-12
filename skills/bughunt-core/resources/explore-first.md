# explore-first — pahami dulu, hipotesis dari pengamatan, baru uji (v1.8)

> **Kenapa ada:** daftar kelas di skill (INJ-CLIENT, INJ-SERVER, IV-12, U1–U8,
> M1–M17, playbook) diam-diam menjadi **batas eksplorasi**. Agent mengisi
> baris status untuk tiap kelas lalu merasa selesai — padahal temuan bernilai
> hampir selalu datang dari hal yang *spesifik target*: route admin yang hanya
> dijaga di client, feature flag yang lupa dimatikan, tag GTM yang membaca
> parameter URL, field yang dibaca server tapi tidak pernah dikirim UI.
>
> **Aturan inti: daftar kelas = LANTAI minimum, bukan batas.** Gate hanya
> mengukur cakupan minimum. Pekerjaan utamanya adalah memahami target lalu
> menurunkan hipotesis dari apa yang benar-benar diamati.

## Siklus per unit surface (host / app / fitur) — inline, bukan fase

```
OBSERVE → MODEL → HYP (≥3, dari observasi) → TEST → ANOM? → RE-MODEL → … → lantai kelas
```

1. **OBSERVE** — kumpulkan fakta mentah dari target ini (lihat "Sumber
   pengamatan"). Tujuannya pertanyaan, bukan centang.
2. **MODEL** — tulis 1 baris `MODEL:` per unit di `PROBES.md` (≥80 karakter,
   tanpa `|`):
   `MODEL: app.acme.com — SPA React; aktor guest/user/merchant/admin (role dari JWT claim `r`); data: invoice, payout; trust: `merchant_id` dari body, harga dihitung client; state: draft→submitted→paid via webhook; output dipakai email + PDF; asumsi dev: admin route cukup disembunyikan di bundle.`
   Isi minimum: fungsi, aktor/role, data sensitif, **nilai yang dikontrol
   client tapi dipercaya server**, state & transisi, konsumen output, asumsi
   developer yang terlihat.
3. **HYP** — turunkan ≥3 hipotesis **spesifik target** dari model, masing-masing
   menyebut asal observasinya:
   `- [HYP-01] app.acme.com POST /api/v2/payouts menerima merchant_id dari body → payout ke merchant lain (dari: main.8f2.js fetch payout + MODEL trust) | OPEN | 2026-12-12`
   Uji kegenerikan: kalau kalimat hipotesis bisa ditempel ke target lain tanpa
   diubah ("cek XSS di search"), itu bukan HYP — itu baris lantai kelas.
4. **TEST** — buktikan/patahkan tiap HYP dengan request nyata + kontrol negatif.
5. **ANOM** — setiap respons yang menyimpang dari baseline/ekspektasi (header
   aneh, timing beda, error baru, panjang beda, field tak dikenal, redirect tak
   terduga, perilaku beda per method/encoding/role) **wajib** jadi baris:
   `- [ANOM-01] app.acme.com /api/v2/users?id=1e0 → 200 + 2 objek (normal 1) | OPEN | 2026-12-12`
   lalu diselidiki sampai HIT/DEAD/N-A. ANOM `OPEN` menahan gate.
6. **RE-MODEL** — HIT, ANOM, atau observasi baru yang mengubah pemahaman →
   perbarui `MODEL:` dan turunkan HYP baru. Ini sumber chain.
7. **Lantai kelas** — setelah HYP habis, matriks kelas (`PROBES.md` §lantai,
   hunt-core §0B-3, `hunt-checklist`) menutup sisa yang belum tersentuh.

## Sumber pengamatan (pertanyaan, bukan checklist)

Ambil yang relevan untuk unit itu; tujuannya menemukan hal yang **tidak ada di
daftar mana pun**.

| Sumber | Pertanyaan yang dikejar |
|---|---|
| **View-source HTML** | Komentar dev? hidden input/form? config inline (`window.__INITIAL_STATE__`, `__NEXT_DATA__`, `env`, `apiBase`)? data-attribute berisi ID/role? meta/CSP mengungkap host lain? template engine terlihat? |
| **JS bundle** (`jsluice`, `js-beautify`, `synchrony`) | Tabel route (termasuk yang disembunyikan di UI)? cek role/flag di client? base URL API, versi lama, host internal? operation GraphQL/WS? listener `postMessage`? sink DOM (`innerHTML`, `eval`, `location`, `document.write`)? key/token? nama fitur beta? |
| **Source map** (`sourcemapper`) | Source asli → `source-audit`: middleware auth, validator, field model, endpoint admin, komentar TODO/hack. |
| **Endpoint & spec** | Spec OpenAPI/GraphQL vs pemakaian client (field ada di schema tapi tak dipakai UI)? versi API lain? verb lain di route sama? field yang dibaca server tapi tak dikirim UI (`debug`, `role`, `tenant_id`, `expand`)? |
| **Sink → INJECTION-MAP** | Ke mana input mengalir (DB, template, email/PDF, log viewer, webhook, cache key, file path, header downstream)? sanitizer terbukti atau diasumsikan? |
| **GTM / tag manager** (`gtm.js?id=`, `dataLayer`, sGTM) | Tag Custom HTML/JS yang membaca URL/referrer/cookie/dataLayer lalu menulis ke DOM? variabel URL tanpa sanitasi? third-party script dari domain yang bisa diambil alih? container sGTM yang mem-proxy request? |
| **Flow & state** (FLOW-MAP) | Guard ada di server atau hanya di UI? nilai apa dari client? langkah mana bisa dilompati/diulang/dibalik? state yatim? |
| **Integrasi** | OAuth/SSO, payment callback, webhook, storage upload, CDN, email provider — siapa memverifikasi siapa? URL apa yang disimpan dan ditampilkan ke pihak lain? |
| **Error & header** | Stack trace, nama service internal, framework/versi, header debug, cookie yang mengungkap stack/LB, perbedaan error per input. |
| **i18n / string / asset** | Kunci teks fitur tersembunyi (`impersonate`, `export_all`, `admin_override`), halaman yang tidak dilink, nama role/plan. |
| **Mobile / extension / desktop** | Config, endpoint, key, deeplink, cert pinning, host lain yang tidak dipakai web (kontrak §22: ekstraksi penuh). |
| **Konteks bisnis** | Apa yang berharga bagi program ini (uang, identitas, data tenant, reputasi)? di mana kerugiannya paling besar? |

## Contoh pola "di luar daftar" (yang hanya muncul dari pemahaman)

- Bundle berisi `if (user.role === 'admin') route('/internal/export')` → API
  `/internal/export` tanpa cek server (BFLA) — tidak ada baris kelas yang
  menyuruh membaca kondisi role di client.
- Tag GTM Custom HTML: `document.write(getParam('utm_content'))` → DOM XSS
  di semua halaman yang memuat container.
- `__NEXT_DATA__` memuat `featureFlags.betaPayout=false` → endpoint beta tetap
  hidup dan tanpa validasi limit.
- Source map memperlihatkan validator hanya di `v2`, `v1` masih terdaftar.
- Error berbeda untuk `email` terdaftar vs tidak *hanya* di endpoint mobile →
  enumerasi yang di-chain ke reset flow.
- Field `callback_url` disimpan dan ditampilkan ke tim lain → stored redirect /
  webhook hijack (escalation pass, kontrak §23).

## Anti-pola

- Menjalankan baris lantai kelas pada unit yang belum punya `MODEL:`.
- HYP generik (tanpa nama route/field/flag/role spesifik target).
- Menutup respons aneh tanpa baris `ANOM-xx`.
- "Sudah lihat JS" tanpa artefak (route/flag/sink yang diekstrak masuk
  `surface.txt`, `INJECTION-MAP.md`, atau HYP).
- Membaca source/JS hanya untuk mencari secret, bukan untuk memahami logika.

## Gate (probe_audit `--understand`, bagian dari `--all`)

Untuk tiap host LIVE representatif tier P1/P2 di `hosts.tsv` yang sudah
disentuh di `PROBES.md`:
- wajib ada baris `MODEL: <host> …` (≥80 karakter) → kalau tidak: `UNDERSTAND`;
- wajib ≥3 baris `[HYP-xx]` yang menyebut host itu **dan** memuat `(dari: …)`
  → kalau kurang: `UNDERSTAND`;
- HYP tanpa `dari:` dihitung generik dan tidak masuk hitungan.

Baris `[ANOM-xx]` dan `[HYP-xx]` berstatus `OPEN` sudah menahan gate sebagai
baris OPEN biasa. Laporan audit juga mencetak `HIT-ORIGIN` (HIT dari
HYP/ANOM/NOV vs baris lantai) sebagai sinyal apakah hunt terlalu kaku.
