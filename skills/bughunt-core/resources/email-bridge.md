# Email Bridge — Akun Test (LAST RESORT)

> **Prasyarat normatif (hunt-core §0B-3).** Jangan pakai bridge ini saat setup/recon.
> Pembuatan akun hanya boleh setelah `NEXT.md` memuat `UNAUTH_EXHAUSTED: ya — bukti U1..U8`
> dan `AKUN_DIBUTUHKAN_KARENA: <alasan>`. Menguji flow signup/login sebagai attack surface
> anonim tetap boleh tanpa membuat akun.

MCP server `email-bridge` memberi kemampuan AI membuat alamat email test dan membaca email
verifikasi/OTP secara otomatis, supaya alur hunting ter-autentikasi **tidak terjeda** menunggu input manual.

## Cara kerja

MCP `email-bridge` didaftarkan di config MCP harness (contoh: `mcp.opencode.json`, `mcp.hermes.yaml`). Server: `<config-dir>/mcp-email/server.mjs`.

### Tools yang tersedia
| Tool | Fungsi |
|---|---|
| `email_ready` | Cek backend siap (kredensial terisi) |
| `email_new_address` | Buat alamat test baru (burner). Opsi `label` + `target`. Bisa dipanggil BERKALI-KALI. |
| `email_list` | Daftar akun test yang pernah dibuat (address, label, target) — untuk reuse & bedakan peran |
| `email_wait` | Polling sampai email verifikasi masuk (filter subject/from/contains, timeout default 120s) |
| `email_extract` | Ekstrak link verifikasi + kandidat kode OTP dari text email |

### Multi-akun (untuk IDOR / Broken Access Control)
- `email_new_address` secara teknis bisa dipanggil berkali-kali, **tetapi** hanya
  gunakan multi-akun jika `PROGRAM-RULES.md` menyatakan akun test/multi-akun
  diizinkan atau tidak melarang. Banyak program membatasi jumlah akun.
- **Selalu isi `label`** peran akun: `attacker` / `victim` / `user-a` / `user-b` / `admin`.
  Contoh: `email_new_address({label:"attacker", target:"<target-domain>"})` lalu `{label:"victim"}`.
- `email_wait(address)` menargetkan **satu** address → tidak tercampur antar-akun.
- **State persisten** di `mcp-email/state.json` → address + password tersimpan. Server restart pun
  `email_list` masih ada & `email_wait` address lama tetap bisa (auto re-login).
  Batasi permission file (600) dan jangan commit ke repo.

### Dua backend
1. **mailtm (default)** — `https://api.mail.tm`, tanpa kredensial, langsung jalan.
   - Alamat format `hunt<random>@uberip.com`.
   - Cocok untuk verifikasi email umum; sebagian target memblokir domain disposable.
2. **imap** — inbox khusus/burner via **app-password** (Gmail/Outlook/Yahoo/dll).
   - **Akses terbatas, read-only**: hanya SEARCH + FETCH INBOX. Tidak ada send, tidak ada delete,
     tidak menyentuh folder lain. Dipakai cuma untuk membaca email verifikasi akun test.
   - Butuh isi `config.json`: host/port/user/password + `baseAddress` untuk address plus-tagging.
   - Cara pakai: buka `https://myaccount.google.com/apppasswords` (2FA harus aktif) → buat
     app-password khusus hanya untuk bridge ini → isi di config. JANGAN pakai password login utama.

## Alur penggunaan (agent)
1. `email_ready` → pastikan `ok:true`.
2. **Cek gate §0B-3 di `NEXT.md`.** Belum lulus → STOP, kembali ke unauth hunt.
3. Butuh akun test → cek `email_list` dulu (reuse?); kalau perlu baru → `email_new_address({label, target})`.
4. Register di target dengan address itu.
5. `email_wait` (filter seminimal mungkin: `contains:"verification"` atau `subject:"verify"`).
6. `email_extract` → ambil link/OTP → selesaikan verifikasi → lanjut.
7. Untuk IDOR/BAC: ulangi 3–6 dengan `label` berbeda (attacker/victim), lalu uji lintas-akun.

## Aturan (wajib)
- Hanya untuk membuat akun test di target dalam scope program (§0A hunt-core).
- Jangan spam registrasi / kirim ulang verifikasi; hormati rate-limit (§1B).
- Email pribadi user tidak pernah dipakai untuk mendaftar di target.
- Jika `email_wait` timeout (120s): kirim ulang verifikasi di target SEKALI saja, panggil `email_wait` lagi.
  Masih gagal → tandai `needs-auth-manual` di state, lanjut permukaan lain (§0C).
- IMAP hanya untuk verifikasi akun test → jangan upload/del/move.

## Setup IMAP (opsional, bila bundle mailtm diblokir target)
1. Buka `~/.config/opencode/mcp-email/config.json`.
2. Ubah `"backend": "imap"`, isi `imap.host` (mis. `imap.gmail.com`), `imap.user`
   (mis. `hunt.test@gmail.com`), `imap.password` (app-password), `imap.baseAddress`
   (mis. `hunt.test+` → address jadi `hunt.test+<token>@gmail.com`).
3. Restart opencode (MCP dimuat saat start). Verifikasi via `/account`.