# Environment — tool, shell, MCP per mesin (L3, non-normatif)

> Rujukan operasional. Aturan yang mengikat tetap di `AGENTS.md` + `methods/`.
> Jangan hardcode path mesin ini ke file normatif; sesuaikan dengan `command -v`
> dan shell yang benar-benar tersedia.

## Shell & pemanggilan tool

- Ikuti harness host: Linux/macOS → tool langsung dari PATH; Windows + WSL →
  `wsl -d <distro> -- <tool> [args]` (contoh `wsl -d Arch -- subfinder -d target.com -silent`).
- Jangan install ulang tool yang sudah ada di WSL; jangan mencampur `C:\...` ke shell Linux
  tanpa konversi (`wslpath`). Untuk file Windows dari WSL, `/mnt/c/...` valid.
- Path umum: `~/.pdtm/go/bin`, `~/go/bin`, `/usr/local/bin`, `~/.local/bin`.
- `command -v <tool>` sebelum dipakai. Bila langkah butuh tool yang tidak ada, sebut gap-nya
  ke user — jangan mengarang output.
- Logika >3 baris (loop/parse/retry/diff) → file `.py` + `python3`, bukan inline shell
  (detail: `scripting-conventions.md`).

## Tool recon & scan (bila terpasang)

`subfinder`, `httpx`, `dnsx`, `nuclei`, `katana`, `gau`, `alterx`, `tlsx`, `naabu`,
`puredns`, `massdns`, `dalfox`, `notify`, `ffuf`, `semgrep`, `gitleaks`, `trufflehog`,
`jq`, `curl`, `python3`, `git`, `gh`, `node`/`npm`.
Tool lokal (bila ada): `endpoint-hunter2`, `secrethunter2`, `secretverify`,
`ipreal-hunter`, `reconin3`, `scantarget3`, `ratelimit-probe`.
Belum tentu terpasang: `feroxbuster`, `sqlmap`, `hydra`, `waybackurls`, `pandoc`.

## Fingerprint, browser, JS/source

- Fingerprint/browser: `curl-impersonate` (wrapper `curl_chrome*`/`curl_firefox*`/
  `curl_safari*`), `curl-cffi` (CLI TLS profile), `patchright`, `camoufox`, `nodriver`,
  `hc` (hcaptcha-challenger).
- JS/source (lokal): `jsluice` (URL + secret), `sourcemapper` (recover source dari `.map`),
  `synchrony` (deobfuscate), `js-beautify`; plus `semgrep`, `gitleaks`, `trufflehog`.
- Cloudflare challenge / `cf-mitigated` / "Just a moment..." → `flaresolverr.md`
  (default `http://127.0.0.1:8191`; clearance IP-bound, tanpa token AWS WAF).
  Bot-management lain (DataDome/Akamai/Kasada/PerimeterX/Imperva/AWS WAF) → skill `hunt-antibot`.

## Wordlist

- `/usr/share/seclists/`: `Discovery/Web-Content/` (`common.txt`, `raft-small-*`,
  `directory-list-*`, `api/api-endpoints.txt`), `Discovery/DNS/`, `Fuzzing/`,
  `Passwords/`, `Usernames/`, `Payloads/`.
- Tambahan: `/usr/share/mywordlists/resolvers/` (`resolvers*.txt` untuk puredns/massdns).
- `jwt-secrets/`, `jwks/`, `permutation/`, `tlds.txt` tidak selalu ada; sebut gap sebelum fuzzing.
- Wordlist besar (ratusan/ribuan) minta konfirmasi dulu; rate rendah + backoff pada 429/503.

## Burp / MCP (opsional — jangan diasumsikan)

- **burp** — bila Burp + ekstensi MCP Server aktif, pakai `burp_status` untuk diagnosa.
  Bila tidak terjangkau: validasi/replay dengan `curl` + script Python. Jangan menunggu Burp.
  Bridge ada di `<agent-dir>/mcp/burp-bridge/` (detail `mcp/README.md`).
- **email-bridge** — akun test **last resort**: hanya setelah gate akses anonim lulus
  (`methods/access.md`, `email-bridge.md`). Butuh `targetDir`, scope, dan policy lengkap;
  default ≤3 peran per target, satu akun hanya bila `MULTI_ACCOUNT_ALLOWED: tidak`.
  Read-only INBOX (tanpa send/delete).
- **captcha-bridge** — solver token (reCAPTCHA v2/v3, hCaptcha, Turnstile, image; Cloudflare
  via `type:"cloudflare"`). Selalu cek `captcha_ready`; tanpa API key hanya Cloudflare siap.
- **jsmon** — opsional; alternatif lokal: `jsluice`, `sourcemapper`, `synchrony`, `js-beautify`.
- MCP yang tidak terpasang: jangan mengaku memakainya. Pakai jalur manual atau minta user
  memasang MCP lebih dulu.

## Catatan sesi & bukti

- Pilih satu lokasi konsisten per sesi (mis. `/tmp/<tool>/bughunting/`), simpan
  `<target>-notes.md` (temuan, endpoint, artefak).
- Jangan simpan cookie/kredensial mentah di notes; redact (`evidence-hygiene`).
- Perekam evidence: plugin OpenCode `adapters/opencode/hunt-evidence.ts`; Claude Code
  `adapters/claude/hunt-evidence.py` (hook `PostToolUse`) — keduanya menulis
  `evidence.jsonl` di direktori hunt yang punya `scope.json`. Cara pasang: `README.md`.
