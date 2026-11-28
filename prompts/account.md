---
description: Akun test last-resort via email-bridge. Prasyarat hunt-core §0B-3 (UNAUTH_EXHAUSTED). Buat alamat disposable, daftarkan di target, ambil verifikasi/OTP via MCP email-bridge (mailtm / IMAP).
---

# /account — Akun Test Last Resort (bug hunting)

Ikuti & baca: `../skills/bughunt-core/resources/email-bridge.md`

Alur lengkap (multi-akun, verifikasi/OTP, session injection, diff IDOR): skill
`account-provisioning`.

$ARGUMENTS

## Tujuan
Alat **last resort**. Dipakai hanya ketika surface anonim sudah habis dan sebuah fitur/kelas
benar-benar tidak bisa diuji tanpa sesi (IDOR lintas-akun, dashboard employer, workflow ber-state).

## Prasyarat (WAJIB — hunt-core §0B-3)
Jalankan pembuatan akun HANYA jika `NEXT.md` target memuat:
- `UNAUTH_EXHAUSTED: ya — bukti U1..U8`
- `AKUN_DIBUTUHKAN_KARENA: <alasan struktural>`

Jika belum ada: **TOLAK** pembuatan akun dan kembali ke unauth hunt (surface/JS/restricted
bypass/misconfig/leak/PII). Menguji flow signup/login secara anonim sebagai attack surface
tetap boleh — itu bukan pembuatan akun untuk hunting.

## Alur wajib (jika prasyarat terpenuhi)
1. **Prasyarat gate §0B-3 lulus** (lihat atas) + target dalam scope program bounty §0A → baru boleh buat akun test.
2. Cek `email_list` dulu — reuse akun yang sudah ada untuk target ini; kalau tidak ada, panggil `email_new_address`.
   Untuk IDOR/BAC, buat **>1 akun** dengan `label` berbeda: `attacker`, `victim`, `user-a`, `user-b`, `admin`.
3. Register/daftar di target memakai alamat itu (isi form target, bukan email pribadi user).
4. Panggil `email_wait` dengan `address`, filter `subject`/`from`/`contains` sesuai target; blocking sampai verifikasi masuk.
5. Panggil `email_extract` pada text hasil `email_wait` → ambil link/OTP.
6. Selesaikan verifikasi (klik link / masukkan OTP via curl/Burp), lanjut hunting ter-autentikasi.
7. Catat ke sesi notes: akun test yang dibuat (address + label + target), supaya tidak duplikat.

## Constraint (sama dengan hunt-core)
- **Terbatas**: hanya untuk membuat akun test pada target dalam scope. Jangan spam registrasi.
- Hormati rate limit §1B (jangan kirim ulang verifikasi berkali-kali).
- Backend default `mailtm` (disposable, langsung jalan). Untuk IMAP (email khusus/app-password),
  isi `~/.config/opencode/mcp-email/config.json` lalu restart opencode.

## Test cepat
`email_ready` → `{ok:true, backend:...}` berarti siap. Jika `ok:false`, baca `error` dan isi config.