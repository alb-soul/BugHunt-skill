---
description: Akun test last-resort via email-bridge. Prasyarat skills/bughunt-core/methods/access.md (gate akses anonim). Buat alamat disposable (fallback otomatis antar-provider), daftarkan di target, ambil verifikasi/OTP via MCP email-bridge.
---

# /account — Akun Test Last Resort (bug hunting)

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

Ikuti & baca: `../skills/bughunt-core/resources/email-bridge.md`

Alur lengkap (multi-akun, verifikasi/OTP, session injection, diff IDOR): skill
`account-provisioning`.

$ARGUMENTS

## Tujuan
Alat **last resort**. Dipakai hanya ketika surface anonim sudah habis dan sebuah fitur/kelas
benar-benar tidak bisa diuji tanpa sesi (IDOR lintas-akun, dashboard employer, workflow ber-state).

## Prasyarat (WAJIB — skills/bughunt-core/methods/access.md)
Jalankan pembuatan akun HANYA jika `NEXT.md` target memuat:
- `gate akses anonim: ya — bukti U1..U8`
- `AKUN_DIBUTUHKAN_KARENA: <alasan struktural>`

Jika belum ada: **TOLAK** pembuatan akun dan kembali ke unauth hunt (surface/JS/restricted
bypass/misconfig/leak/PII). Menguji flow signup/login secara anonim sebagai attack surface
tetap boleh — itu bukan pembuatan akun untuk hunting.

## Alur wajib (jika prasyarat terpenuhi)
1. **Prasyarat gate §0B-3 lulus** (lihat atas) + target dalam scope program bounty §0A → baru boleh buat akun test.
2. Cek `email_list` dulu — reuse akun yang sudah ada untuk target ini; kalau tidak ada, panggil `email_new_address({label, target, targetDir})`.
   Untuk IDOR/BAC, buat **>1 akun** dengan `label` berbeda: `attacker`, `victim`, `user-a`, `user-b`, `admin`.
3. Register/daftar di target memakai alamat itu (isi form target, bukan email pribadi user).
   Target menolak domain email → `email_report_blocked({target, address})`, lalu `email_new_address({label, target, targetDir})`
   lagi (provider/domain lain dipilih otomatis). Satu kali saja per penolakan.
4. Panggil `email_wait` dengan `address`, filter `subject`/`from`/`contains` sesuai target; blocking sampai verifikasi masuk.
5. Panggil `email_extract` pada text hasil `email_wait` → ambil link/OTP.
6. Selesaikan verifikasi (klik link / masukkan OTP via curl/Burp), lanjut hunting ter-autentikasi.
7. Catat ke sesi notes: akun test yang dibuat (address + label + target), supaya tidak duplikat.

## Constraint (sama dengan hunt-core)
- **Terbatas**: hanya untuk membuat akun test pada target dalam scope. Jangan spam registrasi.
- Hormati rate limit §1B (jangan kirim ulang verifikasi berkali-kali).
- Provider dipilih otomatis dengan fallback (Mail.tm → Mail.gw → Temp-Mail.io → Guerrilla →
  Maildrop → Mailinator; provider ber-key/alias/IMAP didahulukan bila dikonfigurasi). Provider
  yang error di-cooldown. Inbox publik (Guerrilla/Maildrop/Mailinator) → `preferPrivate:true`
  untuk akun yang menyimpan data. Config & key: `mcp/README.md`.
- Provider ber-captcha (YOPmail, EmailOnDeck, 10 Minute Mail, dll.) tidak di-bypass: kerjakan di
  browser, catat alamatnya dengan `email_manual_add`.

## Test cepat
`email_ready` → `ok:true` + `readyInOrder` berarti siap. `email_providers` untuk tabel lengkap
(cooldown, error terakhir, provider yang butuh key).
