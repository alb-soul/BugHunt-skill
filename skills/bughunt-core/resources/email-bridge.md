# Email Bridge — Akun Test (LAST RESORT)

> **Prasyarat normatif (skills/bughunt-core/methods/access.md).** Jangan pakai bridge ini saat setup/recon.
> Pembuatan akun hanya boleh setelah `NEXT.md` memuat `gate akses anonim: ya — bukti U1..U8`
> dan `AKUN_DIBUTUHKAN_KARENA: <alasan>`. Menguji flow signup/login sebagai attack surface
> anonim tetap boleh tanpa membuat akun.

MCP server `email-bridge` (v2) membuat alamat email test dan membaca email verifikasi/OTP
secara otomatis, dengan **fallback multi-provider**: bila satu layanan down, kena rate-limit,
atau domainnya ditolak target, alamat berikutnya otomatis dibuat di layanan lain.

## Cara kerja

Server dipasang installer ke `<agent-dir>/mcp/email-bridge/` dan didaftarkan sebagai MCP
`email-bridge` (snippet siap-tempel: `<agent-dir>/mcp/mcp.generated.json`). Detail teknis,
config, dan env: `mcp/README.md` di root repo.

### Tools
| Tool | Fungsi |
|---|---|
| `email_ready` | Provider mana yang siap / cooldown / butuh key |
| `email_providers` | Tabel lengkap provider: urutan fallback, jenis, inbox publik?, error terakhir |
| `email_new_address` | Buat alamat burner dengan fallback otomatis. Wajib: `targetDir`, `target`. Opsi: `label`, `provider` (paksa), `fallback`, `exclude` (provider id / domain), `preferPrivate` (default `true`) |
| `email_list` | Akun test yang pernah dibuat (address, provider, label, target) — reuse & bedakan peran |
| `email_inbox` / `email_read` | Lihat isi inbox sekarang / baca satu pesan |
| `email_wait` | Tunggu email verifikasi yang cocok (filter subject/from/contains, default 120s). Ikut memeriksa pesan yang **sudah** masuk; `onlyNew:true` untuk mengabaikannya |
| `email_extract` | Link verifikasi (diurutkan: verify/confirm/token dulu) + kandidat OTP |
| `email_report_blocked` | Catat domain yang ditolak target → alamat berikutnya menghindari domain itu |
| `email_manual_add` | Catat alamat dari provider manual (browser) agar ikut `email_list` |

### Provider & urutan fallback default
| # | Provider | Jenis | Catatan |
|---|---|---|---|
| 1–3 | FreeCustom.Email, Boomlify, Temp-Mail.org (RapidAPI) | API ber-key | dilewati bila key kosong |
| 4–6 | Addy.io, SimpleLogin, Firefox Relay | alias → dibaca via IMAP | domain relay jarang diblokir; butuh key + IMAP |
| 7 | IMAP plus-addressing | mailbox sendiri | app-password, read-only |
| 8–10 | Mail.tm, Mail.gw, Temp-Mail.io | API publik, inbox privat | jalan tanpa config |
| 11–13 | Guerrilla Mail, Maildrop, Mailinator | **inbox publik** | siapa pun bisa membaca inbox → hanya untuk akun throwaway |
| — | YOPmail, Tmailor, Tempinbox.xyz, EmailOnDeck, Emailnator, TempMailSpot, One-off.email, Mohmal, 10 Minute Mail, Temp-Mail.org (web) | **manual** | CAPTCHA/Cloudflare atau tanpa API: tidak ikut fallback, dikerjakan lewat browser |

- Provider yang gagal di-**cooldown** (5 menit, naik eksponensial s.d. 1 jam) lalu dilewati;
  hasil `email_new_address` memuat `attempts` (provider mana dicoba, kenapa dilewati/gagal).
- **Inbox publik**: OTP/link bisa dibaca orang lain. Untuk akun yang akan menyimpan data
  (profil, pembayaran uji, dsb.) pakai `preferPrivate: true`.
- **Captcha tidak di-bypass.** Provider manual: buka situsnya di browser, salin alamat,
  daftarkan dengan `email_manual_add`, baca inbox di browser, lalu `email_extract` pada teksnya.

### Multi-akun (untuk IDOR / Broken Access Control)
- Multi-akun boleh selama program tidak melarang: default sampai **3 peran** per target
  (2 untuk IDOR, ke-3 untuk RBAC/privilege; naikkan dengan `MAX_TEST_ACCOUNTS`). Akun
  pertama selalu boleh setelah gate; peran ke-2 dst. ditolak hanya bila
  `MULTI_ACCOUNT_ALLOWED: tidak` (larangan eksplisit program). Yang dihitung peran
  (`label`), bukan alamat. Bridge menolak tanpa `targetDir`, scope yang mencakup
  `target`, policy lengkap, dan marker `gate akses anonim` di ledger.
- **Selalu isi `label`** peran akun: `attacker` / `victim` / `user-a` / `user-b` / `admin`,
  `target` (dipakai juga untuk daftar domain yang diblokir per target), dan
  `targetDir` (direktori hunt).
- `email_wait(address)` menargetkan **satu** address → tidak tercampur antar-akun.
- **State persisten** (`state.json`): address + kredensial inbox + kesehatan provider +
  domain yang diblokir. Server restart pun `email_list` tetap ada & `email_wait` address lama
  tetap jalan. Permission 600; jangan commit.

## Alur penggunaan (agent)
1. `email_ready` → minimal satu provider di `readyInOrder`.
2. **Cek gate §0B-3 di `NEXT.md`.** Belum lulus → STOP, kembali ke unauth hunt.
3. Butuh akun test → cek `email_list` dulu (reuse?); kalau perlu baru → `email_new_address({label, target, targetDir})`.
4. Register di target dengan address itu.
   - Target menolak email ("email not allowed", "disposable", "invalid domain") →
     `email_report_blocked({target, address})` lalu `email_new_address({label, target, targetDir})` lagi (domain lain otomatis).
5. `email_wait` (filter seminimal mungkin: `contains:"verif"` atau `subject:"verify"`).
6. `email_extract` → ambil link/OTP → selesaikan verifikasi → lanjut.
7. Untuk IDOR/BAC: ulangi 3–6 dengan `label` berbeda (attacker/victim), lalu uji lintas-akun.

## Aturan (wajib)
- Hanya untuk membuat akun test di target dalam scope program (§0A hunt-core).
- Jangan spam registrasi / kirim ulang verifikasi; hormati rate-limit (§1B).
  Fallback provider **bukan** izin membuat akun berulang di target.
- Email pribadi user tidak pernah dipakai untuk mendaftar di target.
- `email_wait` hasil `kind:"timeout"`: kirim ulang verifikasi di target SEKALI saja, panggil
  `email_wait` lagi. Masih gagal → kemungkinan domain difilter: `email_report_blocked`, satu
  alamat baru, satu percobaan. Tetap gagal → tandai `needs-auth-manual`, lanjut permukaan lain (§0C).
- `email_wait` hasil `kind:"provider-error"`: provider alamat itu sedang bermasalah → buat
  alamat baru (`exclude:["<provider>"]`) bila program mengizinkan akun tambahan.
- IMAP hanya untuk verifikasi akun test: mailbox dibuka read-only (SEARCH + FETCH), tanpa
  send/delete/move dan tanpa mengubah flag baca.

## Setup provider ber-key / IMAP (opsional)
Isi `config.json` di direktori state (lihat `mcp/README.md` §Config & state; contoh di
`mcp/email-bridge/config.example.json`) atau set env, lalu restart harness (MCP dimuat saat start):
- `FREECUSTOM_API_KEY`, `BOOMLIFY_API_KEY`, `RAPIDAPI_KEY` (Temp-Mail.org).
- Alias: `ADDY_API_KEY` / `SIMPLELOGIN_API_KEY` / `FIREFOX_RELAY_API_KEY` **+ IMAP** mailbox tujuan forward.
- IMAP: `imap.host` (mis. `imap.gmail.com`), `imap.user`, `imap.password` (**app-password**, bukan
  password login; Gmail: `https://myaccount.google.com/apppasswords`, 2FA wajib aktif),
  `imap.baseAddress` (mis. `qa.test@gmail.com` → alamat `qa.test+<token>@gmail.com`).
Verifikasi lewat `/account` atau `email_ready`.
