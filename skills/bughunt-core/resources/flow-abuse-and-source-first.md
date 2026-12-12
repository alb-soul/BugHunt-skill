# Flow Abuse & Source-First — menutup celah "cuma ikut alur"

Overlay ini menutup tiga mode kegagalan yang paling sering bikin AI hunting luput:

1. **Follow the flow** — menguji endpoint sesuai alur UI, tidak pernah keluar dari alur itu.
2. **Surface-only** — hanya menguji input yang terlihat di form/endpoint, tidak menurunkan injeksi dari source.
3. **Presence check** — memeriksa "ada filter/tidak ada error", bukan "kontrol mana yang seharusnya ada tapi tidak ada".

> Didahului `explore-first.md` (v1.8): pahami unit (`MODEL:` + HYP berasal-observasi)
> sebelum memicu BTF/INJECTION-MAP — FLOW-MAP dan sink yang ditemukan saat OBSERVE
> langsung jadi HYP, bukan menunggu baris checklist.

Bukan pengganti skill lain: bypass 401/403 tetap `hunt-core §0I-2` + M12 + `/bypass-403`; taint dataflow tetap `source-audit`. Overlay ini yang memaksa **dua hal itu dieksekusi sebagai bagian dari pipeline**, bukan opsional.

Port ke OpenCode 2026-11-14 dari overlay DeepAI Code (isi BTF-12 / INJECTION-MAP / negative space). Path di sini memakai tree OpenCode.

## §0 Kapan dipakai — inline, bukan fase

**BTF dan INJECTION-MAP tidak boleh dijalankan sebagai fase terpisah di awal.** Bentuk itu jadi upacara yang mudah dilewati, atau dikerjakan dangkal lalu ditinggalkan. Yang dipakai di sini: **pemicu per endpoint**.

Begitu sebuah endpoint disentuh dan memenuhi salah satu kondisi di bawah, sertakan mutasi yang berlaku **dalam batch request yang sama** (bounded, maks ~10 request per endpoint), lalu catat statusnya:

- endpoint menyentuh uang, identitas, role/approval, kuota, upload, refund, MFA, atau transisi state;
- sebuah sink ditemukan (di kode, JS bundle, source map, spec, stack trace) dan reachable;
- sebuah 401/403 muncul di jalan (→ gate M12 / hunt-core §0I-2, bukan BTF).

FLOW-MAP yang dimaksud di §1 adalah **catatan kerja 5–8 baris** saat pertama menyentuh flow, bukan deliverable. Gunanya hanya untuk mengetahui mutasi mana yang masuk akal di endpoint itu.

## §1 FLOW-MAP — catatan kerja 5–8 baris (bukan dokumen)

Saat pertama menyentuh flow, tulis ringkas dari UI + request log (dan kode bila ada), supaya tahu mutasi mana yang masuk akal di endpoint itu:

| # | State | Transisi (request) | Guard di server? | Guard hanya di client? | Side effect | Trust boundary |
|---|---|---|---|---|---|---|
| 1 | `cart` | `POST /cart/add` | qty divalidasi? | tombol disable | stok hold | harga dari client |
| 2 | `pending_payment` | `POST /checkout` | total dihitung server? | — | order dibuat | `total` dari body |
| 3 | `paid` | webhook `/pay/cb` | signature? | — | akses terbuka | callback publik |

Kolom **"Guard hanya di client?"** dan **"nilai dari client?"** adalah dua kolom yang paling sering menghasilkan temuan.

## §2 BTF — 12 mutasi break-the-flow (wajib per flow bernilai)

Uji tiap mutasi sebagai request nyata, bukan sebagai ide — dan kirimkan **inline**, menyertai probe fungsi utama endpoint, bukan sebagai sesi terpisah. Catat status `HIT`/`DEAD`/`N-A` + bukti, dan simpan counter `BTF x/12` per flow di `PROBES.md`.

1. **BTF-1 Skip step** — lompat langsung ke endpoint state akhir (`/checkout/success`, `/onboarding/step3`, `/verify/complete`). Guard sering hanya ada di step sebelumnya.
2. **BTF-2 Reorder** — tukar urutan (bayar sebelum pilih alamat, verifikasi sebelum kirim OTP, klaim sebelum selesai).
3. **BTF-3 Replay** — kirim ulang request sukses identik (2–3x, bukan flood): double credit, poin ganda, kupon dipakai berkali-kali, refund dobel.
4. **BTF-4 Parallel/race** — 2–10 request serentak pada batas saldo/kuota/stok/undangan (bounded, sesuai `hunt-core §0J`).
5. **BTF-5 Out-of-order async** — callback webhook/polling/OTP/queue dipicu sebelum state siap, atau dua callback berturut dengan `id` sama.
6. **BTF-6 Forged terminal state** — kirim `status=completed`, `paid=true`, `role=admin`, `verified:true`, `plan=pro` yang seharusnya ditetapkan server.
7. **BTF-7 Cross-account state** — token `state`/`nonce`/`flow_id`/`order_id` milik akun A dipakai di sesi B (dan sebaliknya), termasuk OAuth `state` dan reset token.
8. **BTF-8 Partial completion** — tinggalkan flow di tengah, lalu lanjutkan dari sesi/akun/device lain; state yatim yang tidak dibersihkan sering melewati guard.
9. **BTF-9 Numeric abuse** — negatif, nol, desimal, sangat besar, overflow, pembulatan, `qty > stok`, `diskon > harga`, `total < 0`, unit mismatch (sen vs dolar).
10. **BTF-10 Downgrade/upgrade path** — cancel/refund/downgrade setelah benefit terpakai; upgrade tanpa bayar; sisa kuota terbawa.
11. **BTF-11 Stale/expired state** — token/OTP/link/session kedaluwarsa atau sudah dipakai, diuji ulang setelah logout/ganti password.
12. **BTF-12 Unauthenticated transition** — endpoint transisi yang "dipanggil setelah login" tapi tidak memeriksa auth sendiri (hapus cookie, pakai akun lain, panggil tanpa sesi).

> Aturan: satu flow dianggap **belum diuji** kalau minimal 6 dari 12 mutasi belum punya status. Flow dengan uang/identitas/role: semua 12 wajib.

### Pemicu per tipe endpoint (minimum di atas BTF-6/7/12)

| Tipe | Mutasi tambahan yang hampir selalu relevan |
|---|---|
| Login / OTP / MFA | BTF-1 skip 2FA, BTF-11 stale OTP, BTF-3 replay |
| Checkout / uang | BTF-3 replay, BTF-4 race, BTF-9 numeric |
| Langganan / plan | BTF-10 down/upgrade, BTF-8 partial |
| Invite / role | BTF-7 cross-account, BTF-4 race kapasitas |
| Upload | BTF-9 size/type + negative space MIME |
| OAuth / OIDC | BTF-7 `state`, BTF-11 stale code |
| CRUD ber-ID | BTF-7 ID akun lain, BTF-6 field forged |
| JWT / session | BTF-11 expired, BTF-12 tanpa cookie |

Kalau tipe tidak ada di tabel: minimal **BTF-6 (forged state), BTF-7 (state akun lain), BTF-12 (tanpa auth), dan 1 probe negative space** — empat ini berlaku hampir universal pada endpoint ber-state.

## §3 SSG — Source-first injection map

Bangun `INJECTION-MAP.md` di direktori target. File ini **alias** `SOURCE-MAP.md` (`source-audit` §10) — **satu file**, jangan duplikasi. Prefer nama `INJECTION-MAP.md`. Tiap baris = satu hipotesis injeksi, bukan satu file.

| # | Entrypoint | Param | Sink | Sanitizer | Reachability | Runtime endpoint | Status |
|---|---|---|---|---|---|---|---|
| 1 | `POST /api/v2/reports/:id/export` | `format` | `fs.readFile(dir+format)` | **TIDAK** | auth | `POST /api/v2/reports/17/export` | UNTESTED |
| 2 | `POST /api/search` | `q` | `db.query(str)` | prepared? | unauth | `POST /api/search` | UNTESTED |

Aturan keras:

- Setiap baris `Sanitizer = TIDAK` atau `TAK-YAKIN` **wajib** jadi probe runtime. Baris `UNTESTED` = gate belum lolos.
- `Sanitizer = ADA` hanya boleh jadi `DEAD` kalau efektivitasnya dibuktikan (baca kodenya: allowlist? parameterized? encoding sesuai konteks output?), bukan karena "framework biasanya aman".
- Entrypoint tak reachable dari UI tetap masuk peta (worker, cron, queue consumer, admin route, internal API) — ini justru yang sering luput.

Sumber lead yang paling sering terlewat:

- **Param tersembunyi**: field JSON yang dibaca kode tapi tidak dikirim UI; `debug`, `dry_run`, `internal`, `fields`, `include`, `expand`, `sort`, `limit`, `page`, `locale`, `redirect`.
- **Diff validasi**: path param divalidasi, query param tidak (atau sebaliknya); endpoint v2 divalidasi, v1 tidak (`hunt-shadow-api`).
- **Header ke sink**: `User-Agent`, `Referer`, `X-Forwarded-*`, `Accept-Language` masuk ke log viewer, template, atau header downstream.
- **Sink non-route**: template email/PDF, log injection, filenames, webhook URL, cache key, SSRF target, deserialization di cache/session.
- **Spec drift**: parameter ada di OpenAPI/GraphQL schema tapi tidak di UI (dan sebaliknya); introspection field yang tidak dipakai client.

Percepatan: `source-audit` §3 (`code_map.py`, grep entrypoint × sink) → `INJECTION-MAP.md` → probe.

## §4 Negative space — kontrol yang seharusnya ada tapi tidak

Untuk tiap sink/flow utama, isi tabel ini. Yang dicari adalah **absennya** kontrol, bukan pesan error.

| Sink / aksi | Kontrol yang diharapkan | Ada? | Probe pembuktian |
|---|---|---|---|
| `POST /orders` | hitung `total` di server | ? | kirim `total=1`, cek order tersimpan |
| `GET /invoices/:id` | ownership check | ? | ID akun B dengan sesi A |
| `PATCH /user` | allowlist field (bukan mass assignment) | ? | tambah `role`, `is_admin`, `tenant_id` |
| `POST /invite` | rate limit + kapasitas | ? | 3x berurutan, cek batas |
| `GET /search?q=` | parameterized query | ? | `'`/`"`/`\` + boolean diff |
| output HTML | encoding sesuai konteks | ? | `<img src=x onerror=…>` di tiap konteks |
| multi-tenant | `tenant_id` dari sesi, bukan body | ? | kirim `tenant_id` lain |

## §5 Cara eksekusi — nempel di probe, bukan blok kerja sendiri

1. Sedang menguji endpoint (`POST /checkout`) → langsung batch: request fungsi utama + 2–4 mutasi BTF yang relevan (`total=1`, replay 2x, `paid:true`, lompat ke `/success`) + 1 probe negative space (mis. `total` dihitung server?).
2. Selesai batch → catat hasil + `BTF x/12` di `PROBES.md`, lalu lanjut endpoint berikutnya. Tidak ada "nanti di akhir saya BTF semua".
3. Saat menemukan sink di kode/JS/spec → tambah 1 baris `INJECTION-MAP` + probe kalau reachable, detik itu juga.
4. 401/403 yang muncul → gate M12 / hunt-core §0I-2 sebelum lanjut.
5. Dead-end masuk `DEADENDS.md` dengan alasan teknis.

## §6 Anti-pattern yang dilarang

- "Sudah dicoba di UI" — UI bukan batas validasi.
- "403, berarti aman" — tanpa gate 7 kategori, statusnya `NOT TESTED`.
- "Tidak ada kolom input, jadi tidak ada injeksi" — header, filename, webhook, cache key juga sink.
- "Hanya GET" — method lain pada route yang sama sering lupa diotorisasi.
- "Tombolnya disabled" — itu kontrol client.
- "Framework aman" — buktikan sanitizer-nya, jangan asumsikan.
- "Ikuti alur dulu, nanti kalau ada waktu baru aneh-aneh" — BTF dikerjakan sebelum menyimpulkan flow bersih.

## §7 Gate penutup (murah, di akhir — bukan fase kerja)

Gate ini hanya **membaca** yang sudah dicatat selama hunting; tidak ada pekerjaan baru yang ditunda ke sini.

- [ ] Tiap flow yang disentuh punya `BTF x/12`; selisihnya `N-A` beralasan, bukan kosong.
- [ ] Tiap mutasi `HIT`/`DEAD` punya bukti request di `PROBES.md`.
- [ ] Bila artefak source ada: **0 baris** `INJECTION-MAP` berstatus `UNTESTED` untuk baris `Sanitizer TIDAK`/`TAK-YAKIN`.
- [ ] Tiap endpoint ber-state sudah dapat minimal BTF-6/7/12 + 1 probe negative space.
- [ ] Tiap 401/403 punya status M12 (`BYPASSED`/`FAILED`), bukan `NOT TESTED`.
- [ ] Dead-end punya ≥2 teknik/famili terbukti gagal, bukan asumsi.

## §8 Routing

| Kebutuhan | Ke |
|---|---|
| Taint dalam, monorepo, bundle, APK | `source-audit` |
| Bypass 401/403 | `resources/hunt-core.md` §0I-2, `hunt-checklist` M12, `/bypass-403` |
| Payload & tabel bypass | `security-arsenal` |
| 12 sumbu input (tipe, batas, array, parser diff) | `input-validation` |
| Business logic per kelas | `web2-vuln-classes` |
| Versioning/shadow API | `hunt-shadow-api` |
| Bukti & redaksi | `evidence-hygiene` |
| Triage sebelum lapor | `triage-validation` |
