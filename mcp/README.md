# MCP servers bawaan paket

Empat server MCP (stdio): tiga Node.js ≥ 18.17 + satu Python stdlib (`hackerone`), dipasang otomatis oleh `install.sh`
ke `<agent-dir>/mcp/` (nonaktifkan dengan `--no-mcp`):

| Server | Nama MCP | Fungsi | Dependency |
|---|---|---|---|
| `email-bridge/` | `email-bridge` | Alamat email test + baca verifikasi/OTP, **fallback multi-provider** | `npm ci --omit=dev` |
| `burp-bridge/` | `burp` | Jembatan ke ekstensi **MCP Server** Burp Suite, deteksi platform + reconnect otomatis | tidak ada |
| `captcha-bridge/` | `captcha-bridge` | Solver token reCAPTCHA/hCaptcha/Turnstile/image (multi-provider) + Cloudflare via FlareSolverr | tidak ada (Node `fetch`) |
| `hackerone/` | `hackerone` | Data HackerOne read-only: Hacktivity (dedupe), program, scope, report; tool akun opsional via token | Python ≥ 3.9 stdlib (lihat [`hackerone/README.md`](hackerone/README.md)) |

> `hackerone` adalah server **Python** (diadopsi dari Claude-BugHunter, MIT) dan bergantung pada
> `skills/offensive-osint/scripts/h1_reference.py` — salin `mcp/` dan `skills/` ke folder
> bersaudara (mis. `~/.claude/mcp` + `~/.claude/skills`).

Installer menulis snippet config siap-tempel (`mcp.generated.json` / `.yaml`)
dengan path ter-resolve. Untuk Claude Code ia juga mencetak perintah
`claude mcp add --scope user ...`.

Untuk instalasi manual atau lewat prompt AI, contoh format per harness ada di
[`examples/`](examples/) (`pi.json`, `claude.json`, `opencode.json`, `hermes.yaml`);
ganti `{{HOME}}` dengan path home yang nyata. Contoh ini referensi format, bukan
config yang dipakai runtime.

---

## captcha-bridge

Solver token CAPTCHA multi-provider dan jembatan FlareSolverr:

- Tipe: `recaptcha_v2`, `recaptcha_v3`, `hcaptcha`, `turnstile`, `image`,
  `cloudflare`.
- Provider: CapSolver, 2Captcha, Anti-Captcha, CapMonster Cloud, YesCaptcha,
  NopeCHA (butuh API key) + FlareSolverr lokal.
- Tanpa API key bridge tetap jalan; `captcha_ready` melaporkan yang siap.
- Config: `~/.config/bughunt/captcha-bridge/config.json` (contoh:
  [`captcha-bridge/config.example.json`](captcha-bridge/config.example.json)),
  API key bisa lewat env (`CAPSOLVER_API_KEY`, `TWOCAPTCHA_API_KEY`, dst).
- Tool: `captcha_ready` · `captcha_providers` · `captcha_solve` ·
  `captcha_task` · `captcha_balance`.
- Sejak v1.7.0 `captcha_solve` wajib menerima `targetDir` (berisi `scope.json`)
  dan `url` non-image harus cocok dengan `in_scope`/`out_of_scope` (scheme, host,
  port, path). Ini juga menjadi gate egress untuk FlareSolverr.
- Detail, batasan, dan contoh: [`captcha-bridge/README.md`](captcha-bridge/README.md).

---

## burp-bridge

Masalah yang diselesaikan:

1. **Path/transport berubah.** Ekstensi MCP Server Burp versi baru melayani
   *Streamable HTTP* di `/mcp` dan SSE lama di `/` (bukan `/sse`). Bridge mencoba
   `/mcp` dulu lalu SSE, otomatis.
2. **Burp dibuka setelah sesi agent mulai.** Harness biasanya hanya menyambung MCP
   saat start. Bridge selalu "hidup" untuk harness: bila Burp tertutup ia hanya
   menampilkan tool `burp_status`, lalu memantau port (default tiap 10 detik) dan
   mengirim `notifications/tools/list_changed` begitu Burp siap — tool Burp muncul
   tanpa restart sesi. Bila Burp ditutup/restart, bridge memutus rapi dan
   menyambung ulang (sesi kedaluwarsa ditangani transparan).
3. **Burp di Windows, agent di WSL.** Burp bind ke `127.0.0.1` Windows. Pada WSL
   mode NAT (default), `127.0.0.1` di WSL adalah loopback WSL sendiri, jadi Burp
   tidak terjangkau. Bridge mendeteksi ini dan **menjalankan dirinya sendiri lewat
   `node.exe` Windows via interop** (stdio tetap diteruskan) — tanpa mengubah
   setting jaringan atau membuka Burp ke `0.0.0.0`.

### Perilaku per platform

| Bridge dijalankan dari | Deteksi | Jalur ke Burp |
|---|---|---|
| Windows | `process.platform` | langsung `127.0.0.1:9876` |
| Linux desktop / macOS | `process.platform` | langsung `127.0.0.1:9876` |
| WSL, networking `mirrored` | `wslinfo --networking-mode` | langsung (loopback dibagi) |
| WSL NAT, Burp di Windows | `127.0.0.1:9876` WSL tertutup | relay `node.exe` Windows → `127.0.0.1:9876` Windows |
| WSL NAT, Burp di dalam WSL | `127.0.0.1:9876` WSL terbuka | langsung |
| WSL NAT tanpa Node Windows | `node.exe` tidak ditemukan | coba IP host Windows (hanya bila Burp MCP listen `0.0.0.0`); `burp_status` memberi langkah perbaikan |

### Env

| Variabel | Default | Arti |
|---|---|---|
| `BURP_MCP_URL` | — | URL eksplisit (pisah koma), mis. `http://127.0.0.1:9876/mcp`. Menonaktifkan auto-discovery & relay |
| `BURP_MCP_PORT` | `9876` | Port ekstensi MCP Server |
| `BURP_PROXY_PORT` | `8080` | Port proxy listener Burp (untuk diagnosa) |
| `BURP_BRIDGE_MODE` | `auto` | `auto` · `native` (jangan relay) · `windows` (WSL: selalu relay) |
| `BURP_BRIDGE_POLL_SEC` | `10` | Interval pantau Burp hidup/mati |
| `BURP_BRIDGE_WIN_NODE` | auto | Path `node.exe` Windows bila tidak di `C:\Program Files\nodejs` / PATH |
| `BURP_BRIDGE_DEBUG` | — | `1` = log ke stderr |

### Diagnosa

```bash
node <agent-dir>/mcp/burp-bridge/server.mjs --doctor   # exit 0 = tersambung
```

Atau dari agent: panggil tool `burp_status` (opsi `reconnect: true`). Output memuat
platform, relay, endpoint/transport, port yang listen, status proxy listener 8080,
dan langkah perbaikan.

**Proxy 8080 dari shell WSL (NAT):** MCP tersambung lewat relay, tetapi traffic
`curl` dari shell WSL ke `127.0.0.1:8080` tetap tidak sampai ke Burp Windows.
Pakai curl Windows via interop — `curl.exe -x http://127.0.0.1:8080 -k <url>` —
atau aktifkan `networkingMode=mirrored` di `%USERPROFILE%\.wslconfig` lalu
`wsl --shutdown`.

---

## email-bridge

Detail alur & aturan pemakaian (gate `UNAUTH_EXHAUSTED`, multi-akun, dsb.) ada di
[`email-bridge.md`](../skills/bughunt-core/resources/email-bridge.md). Ringkasan teknis:

Sejak v1.7.0 `email_new_address` mewajibkan `targetDir` + `target`. Bridge menolak
membuat akun bila `scope.json` tidak mencakup target, `PROGRAM-RULES.md` belum
mengeksplisitkan semua keputusan, atau marker `UNAUTH_EXHAUSTED` tidak ditemukan di
ledger. Akun pertama selalu boleh; peran ke-2 dst. ditolak hanya bila
`MULTI_ACCOUNT_ALLOWED: tidak`, dan jumlah peran per target dibatasi
`MAX_TEST_ACCOUNTS` (default 3). `preferPrivate` default `true`;
isi `false` hanya untuk opt-in inbox publik.

### Provider

| Jenis | Provider (id) | Butuh |
|---|---|---|
| auto, inbox privat | Mail.tm (`mailtm`), Mail.gw (`mailgw`), Temp-Mail.io (`tempmailio`) | — |
| auto, **inbox publik** | Guerrilla Mail (`guerrilla`), Maildrop (`maildrop`), Mailinator (`mailinator`) | — |
| API ber-key | FreeCustom.Email (`freecustom`), Boomlify (`boomlify`), Temp-Mail.org via RapidAPI (`tempmailorg`) | API key |
| relay alias → IMAP | Addy.io (`addy`), SimpleLogin (`simplelogin`), Firefox Relay (`firefoxrelay`) | API key + IMAP |
| mailbox sendiri | IMAP plus-addressing (`imap`) | app-password |
| manual (browser) | YOPmail, Tmailor, Tempinbox.xyz, EmailOnDeck, Emailnator, TempMailSpot, One-off.email, Mohmal, 10 Minute Mail, Temp-Mail.org web | — |

Provider **manual** dilindungi CAPTCHA/Cloudflare atau tidak punya API publik.
Bridge tidak mem-bypass captcha; provider ini tidak ikut fallback otomatis dan
dikerjakan lewat browser (YOPmail bisa dibuat langsung karena nama inbox bebas).

### Fallback

- Urutan default: provider ber-key/privat → API publik → inbox publik. Atur
  dengan `providerOrder`, matikan dengan `disabled`.
- Provider yang error (timeout, 5xx, 429, respons challenge) masuk **cooldown**
  eksponensial (`cooldownSec` × 2^(gagal−1), maks `maxCooldownSec`) dan dilewati
  sampai pulih; sukses mereset hitungan. Status tersimpan di `state.json`.
- Target menolak domain → `email_report_blocked({target, address})`; alamat
  berikutnya untuk target itu otomatis memakai domain lain.

### Config & state

Lokasi (urutan): `EMAIL_CONFIG`/`EMAIL_STATE` → `EMAIL_BRIDGE_HOME` → lokasi lama
`~/.config/opencode/mcp-email/` (bila sudah berisi config/state, dipakai apa
adanya — state v1 dimigrasi otomatis) → `~/.config/bughunt/email-bridge/`.

Contoh: [`email-bridge/config.example.json`](email-bridge/config.example.json).
API key juga bisa lewat env: `FREECUSTOM_API_KEY`, `BOOMLIFY_API_KEY`,
`RAPIDAPI_KEY`, `ADDY_API_KEY`, `SIMPLELOGIN_API_KEY`, `FIREFOX_RELAY_API_KEY`,
`IMAP_HOST`/`IMAP_USER`/`IMAP_PASSWORD`, serta `EMAIL_PROVIDER_ORDER`.
`state.json` berisi password/token inbox burner — permission 600, jangan commit.

### Test

```bash
cd mcp/email-bridge && npm ci && npm test     # unit test offline (fallback, cooldown, blocked domain, wait)
cd mcp/burp-bridge  && npm test               # Burp palsu: buka/tutup/restart, sesi kedaluwarsa, SSE
node mcp/email-bridge/scripts/smoke.mjs mailtm   # LIVE: buat inbox burner sungguhan per provider (opt-in)
```
