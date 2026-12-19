---
name: account-provisioning
description: Provisioning akun test lewat MCP email-bridge untuk hunting ter-autentikasi — registrasi, verifikasi email/OTP, multi-akun (attacker/victim/admin), penangkapan sesi, dan pembuktian IDOR/BAC lintas akun dengan diff respons. Wajib dipakai hanya setelah gate gate akses anonim lulus; menangani target dengan verifikasi email, magic link, OTP, phone/SSO/invite-only, domain disposable diblokir, serta session injection ke curl/ffuf/nuclei/Burp. Bukan untuk spam registrasi atau membuat akun di luar scope.
---

# Account Provisioning — akun test, sesi, dan bukti lintas akun

Kemampuan yang dibangun: **berhenti menunggu user mengisi OTP**. Registrasi,
verifikasi, login, dan penyimpanan sesi dilakukan otomatis, sehingga hunt
ter-autentikasi tidak terputus.

## §0 Gate wajib (jangan dilanggar)

Registrasi adalah **last resort**, bukan langkah recon. Sebelum memanggil tool
apa pun:

1. `NEXT.md` memuat `gate akses anonim: ya — bukti U1..U8` (skills/bughunt-core/methods/access.md).
2. `NEXT.md` memuat `AKUN_DIBUTUHKAN_KARENA: <alasan spesifik>` — bukan
   "biar lengkap".
3. Target ada di scope program (§0A), dan program tidak melarang pembuatan akun.
4. Kamu sudah mencatat apa yang **tidak bisa** diuji tanpa akun (endpoint yang
   hanya 401/403, fitur yang disembunyikan, IDOR yang butuh dua identitas).

Kalau salah satu belum, **STOP** — kembali ke unauth hunt. Menguji flow
signup/login sebagai attack surface tetap boleh tanpa membuat akun.

Detail tool & batasan: `../bughunt-core/resources/email-bridge.md`.

## §1 Pre-flight (3 panggilan, jangan skip)

```
email_ready()                                  -> harus ok:true
email_list()                                   -> cek akun existing untuk target ini
email_new_address({label, target, targetDir})  -> hanya kalau belum ada yang cocok
```

- **Reuse dulu**: kalau `email_list` sudah punya akun untuk target + peran yang
  sama, pakai itu. Jangan bikin akun baru setiap sesi.
- **Selalu isi `label`** dengan peran: `attacker`, `victim`, `user-a`,
  `user-b`, `admin`, `tester`.
- **Selalu isi `target`** dengan domain dan **`targetDir`** dengan direktori hunt
  (berisi `scope.json`, `PROGRAM-RULES.md`, dan marker `gate akses anonim`).
- Multi-akun **boleh** selama program tidak melarang: default sampai 3 peran per
  target (`attacker` + `victim` untuk IDOR, peran ke-3 untuk RBAC/privilege;
  `MAX_TEST_ACCOUNTS` di `PROGRAM-RULES.md` bisa menaikkan). Hanya
  `MULTI_ACCOUNT_ALLOWED: tidak` yang berasal dari **larangan eksplisit** program
  membatasi ke satu akun. Gate `email_new_address` menghitung peran (label), bukan
  alamat: alamat pengganti untuk peran yang sama tidak menambah hitungan.

## §2 Pilih jalur registrasi (deteksi dulu, jangan asal isi form)

| Yang terlihat | Jalur | Catatan |
|---|---|---|
| Form email + password | standar | §3 |
| Email verification link | standar | `email_wait` → `email_extract` |
| OTP 4–8 digit | standar | `email_extract` mengembalikan kandidat OTP |
| Magic link (tanpa password) | standar | link dari email = sesi |
| Phone/SMS verification | **blocked** | butuh nomor; catat `needs-manual`, pivot |
| Invite-only / waitlist | **blocked** | jangan paksa; cari endpoint lain |
| SSO-only (Google/Okta/Entra) | **blocked** | tidak bisa self-service; pivot |
| Captcha saat register | `solver Cloudflare` (lihat `../bughunt-core/resources/flaresolverr.md`) | jangan bypass captcha dengan cara merusak |
| Domain email disposable diblokir | `email_report_blocked` → `email_new_address` (fallback ke domain lain); bila semua disposable ditolak: provider alias/IMAP | `email-bridge.md` §Setup provider ber-key / IMAP |

Deteksi cepat: buka halaman register/login, lihat field + JS bundle
(`hunt-spa-api`), cek `POST /auth/register` di network. Jangan menebak endpoint
registrasi tanpa bukti.

## §3 Alur standar (happy path)

1. **Ambil address**
   ```
   email_new_address({label: "attacker", target: "<domain>", targetDir: "<dir-target>"})
   ```
2. **Buka/inspeksi flow register** (Burp/curl). Catat field wajib, aturan
   password, dan apakah ada `confirmPassword`, `terms`, `inviteCode`.
3. **Isi form** dengan penanda write-guard (skills/bughunt-core/methods/validation.md):
   - display name: penanda bermakna, mis. `poc-<handle>-<epoch>` atau `hunter-test-<epoch>`
     (field yang menolak tanda hubung → `POC Test <epoch>`)
   - email: address dari langkah 1
   - password: generated (simpan di state; jangan pakai password pribadi)
4. **Submit** → catat status + body. Kalau 4xx, baca error: field apa yang
   ditolak (password policy, domain email, phone required).
5. **Tunggu email**
   ```
   email_wait({address: "<addr>", subject: "verify", timeoutSec: 120})
   ```
   Filter seminimal mungkin. Kalau timeout: kirim ulang verifikasi **sekali**,
   lalu `email_wait` lagi (timeout 120s).
6. **Ekstrak**
   ```
   email_extract({text: "<body email>"})
   ```
   → `verification_link` dan/atau `otp`. Buka link **sekali** (hindari
   double-consume), atau submit OTP.
7. **Login** → simpan sesi (cookie/token) ke file privat (lihat §5).
8. **Verifikasi sesi hidup**: panggil endpoint identitas (`/me`, `/profile`,
   `/api/v1/account`) dan pastikan 200 + identity milik akun itu.
9. **Catat** di `ACCOUNTS.md` (lihat §9), lalu lanjut ke endpoint yang butuh
   auth.

## §4 Matriks akun (pilih sesuai hipotesis)

| Hipotesis | Akun minimum | Label |
|---|---|---|
| IDOR/BOLA horizontal | 2 | `attacker` + `victim` |
| Cross-tenant | 2 (tenant berbeda) | `user-a`, `user-b` |
| Privilege escalation vertikal | 2 (role berbeda) | `user` + `admin` (kalau admin bisa dibuat) |
| RBAC / role matrix (owner–member–viewer) | 3 | `owner`, `member`, `viewer` (via undangan bila ada) |
| Business logic berulang | 1–2 | `tester` (+ `tester-2` untuk replay) |
| Rate limit / OTP abuse | 1 | `tester` |
| Session fixation / invalidation | 2 | `attacker` + `victim` |

Aturan:
- **Satu email = satu akun = satu peran**. Jangan pakai satu akun untuk dua peran.
- Jangan membuat akun `admin` kalau target tidak menyediakan self-service admin —
  eskalasi role diuji dengan role yang memang bisa dicapai.
- Untuk uji "dua sesi", pastikan kedua sesi hidup **bersamaan** (bukan login
  bergantian yang saling invalidate).

## §5 Penangkapan & injeksi sesi

Simpan di luar repo target, di folder privat:

```
<target-dir>/.private/
  accounts.json          # label -> {email, password, address, created_at}
  A.cookies              # cookie jar attacker
  B.cookies              # cookie jar victim
  A.headers              # Authorization: Bearer ... (bila token-based)
  B.headers
```

Cara menangkap:
- **Browser**: DevTools → Network → request ber-auth → copy `Cookie` /
  `Authorization` (redact saat menempel ke laporan).
- **curl**: `-c A.cookies` saat login, `-b A.cookies` saat request.
- **Burp**: Repeater → "Copy as curl" → simpan header.

Contoh command siap pakai (curl/ffuf/nuclei/sqlmap/katana/hunt.py) ada di
`references/session-injection.md`.

Aturan sesi:
- Jangan pernah menempel cookie asli ke chat publik/laporan; lihat
  `evidence-hygiene`.
- Jangan mengirim cookie akun test ke host di luar scope.
- Sesi kedaluwarsa → login ulang otomatis, bukan bikin akun baru.
- Setelah selesai, logout/rotate token bila target menyediakan.

## §6 Pola bukti IDOR/BAC (dua akun, diff, bukan status code)

1. Sebagai **A**, buat resource sendiri (atau pakai resource A yang sudah ada).
   Catat ID/URL-nya.
2. Sebagai **A**, akses resource **B** (ID milik B):
   - `200 + data B` → kandidat kuat (bandingkan field: email, nama, nomor,
     tenant, saldo).
   - `200 + data A` (server mengabaikan ID) → bukan IDOR, cek logika lain.
   - `403/404` → coba varian ID/verb/header (hunt-checklist M3).
3. Sebagai **B**, akses resource A (dua arah) untuk memastikan bukan kebetulan
   data publik.
4. **Diff body**: jangan hanya lihat status. Gunakan
   `scripts/session_probe.py` (lihat referensi) untuk membandingkan
   status/length/hash/body antar sesi.
5. **Second-order impact** (wajib): apa yang bisa dilakukan dengan data itu —
   ATO, mutasi data, eskalasi role, akses tenant lain? Tulis di `RADAR.md`.

Aturan write: write lintas akun **hanya** pada objek milik akun test sendiri.
Jangan mengubah/menghapus data user nyata (read-only untuk data orang lain).

## §7 Troubleshooting

| Gejala | Sebab umum | Aksi |
|---|---|---|
| Email tidak pernah masuk | domain disposable difilter, filter terlalu ketat | longgarkan filter `email_wait`, cek `email_inbox`; lalu `email_report_blocked` + alamat baru (fallback) |
| `email_new_address` / `email_wait` error provider | layanan email down / rate-limit | otomatis: provider di-cooldown & berikutnya dipakai; cek `email_providers`; buat alamat baru dengan `exclude:["<provider>"]` |
| `email_wait` timeout | email telat / verifikasi tidak terkirim | resend **sekali** di target, tunggu 120s, lalu `needs-auth-manual` |
| OTP tidak terdeteksi | format email beda | ambil body mentah, cari 4–8 digit manual, lalu `email_extract` |
| Link verifikasi 400/expired | link di-consume dua kali / waktu habis | minta link baru (sekali), buka sekali saja |
| Register 4xx "email not allowed" | domain diblokir | `email_report_blocked({target, address})` → `email_new_address`; tetap ditolak → provider alias (addy.io/SimpleLogin/Firefox Relay) atau IMAP plus-tagging |
| Register 429 | rate limit | backoff eksponensial, jangan bikin akun lagi hari itu |
| Register butuh captcha | proteksi | `solver Cloudflare`; kalau tetap gagal, catat blocker & pivot |
| Login butuh phone/2FA | verifikasi tambahan | catat `needs-manual`, jangan brute |
| Akun terkunci | salah password berulang | berhenti, jangan retry; cek lockout policy |
| Sesi langsung invalid | cookie tidak lengkap / butuh CSRF header | ambil full header set dari browser, cek CSRF token |

## §8 Kepatuhan & batas

- Hanya untuk target dalam scope + aturan program (§0A).
- **Jangan spam registrasi.** Satu akun per peran per target (default ≤3 peran);
  resend verifikasi maksimal sekali.
- **Jangan** memakai email pribadi user lain, atau mendaftarkan orang lain.
- **Jangan** brute-force OTP/password (lihat `credential-attack` untuk aturan
  spray yang berbeda dan gate-nya).
- Hormati rate limit (§1B hunt-core): jeda antar request, backoff saat 429/503.
- Jangan menghapus akun/data yang bukan milik akun test.
- Jangan menjual/membagikan kredensial akun test.

## §9 State & artefak

`ACCOUNTS.md` di direktori target:

```markdown
# ACCOUNTS — <target>

| Label | Email | Peran | Dibuat | Sesi | Status | Catatan |
|---|---|---|---|---|---|---|
| attacker | hunt123@uberip.com | user | 2026-11-12 | .private/A.cookies | aktif | verified via link |
| victim | hunt456@uberip.com | user | 2026-11-12 | .private/B.cookies | aktif | tenant B |
```

- Jangan simpan password plaintext di `ACCOUNTS.md` — taruh di `.private/accounts.json`
  (di luar repo/laporan).
- Update `NEXT.md`: `ACCESS_MODE: RICH` setelah sesi hidup.
- Catat di `HUNT_LOG.md`: endpoint yang sekarang bisa diuji, akun mana yang dipakai.
- Hapus artefak sesi sementara setelah sesi hunt selesai (kecuali perlu resume).

## §10 Routing

| Situasi | Lanjut ke |
|---|---|
| Endpoint auth sudah hidup | `web2-vuln-classes` (IDOR/BAC/ATO), `input-validation` |
| Butuh banyak sesi & diff | `scripts/session_probe.py` + `hunt-checklist` M3 |
| Login/JWT/OAuth rusak | `web2-vuln-classes`, `security-arsenal` |
| OTP/rate-limit abuse | `web2-vuln-classes`, `credential-attack` |
| Captcha | `../bughunt-core/resources/flaresolverr.md` |
| Bukti mau dilaporkan | `evidence-hygiene` → `triage-validation` → `report-writing` |
| Target SPA/API tersembunyi | `hunt-spa-api`, `hunt-shadow-api` |

## §11 Larangan

- Registrasi sebelum gate lulus.
- Membuat akun di luar scope, atau memakai identitas orang lain.
- Menyimpan cookie/token di file yang akan di-commit/upload.
- Mengklaim IDOR dari status code saja tanpa diff data.
- Menguji write ke objek user nyata.
- Melanjutkan setelah 429/lockout tanpa backoff.
