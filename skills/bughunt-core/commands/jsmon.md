---
description: JSMON MCP — advanced JS analysis (secrets, auth tokens, dependency confusion, attack surface monitoring) via remote MCP https://mcp.jsmon.sh/mcp. Usage: /jsmon target.com or natural language prompts. Requires `npx opencode-ai mcp auth jsmon` once.
---

# /jsmon — Jsmon Exposure Intelligence via MCP

Remote MCP URL: `https://mcp.jsmon.sh/mcp` — sudah terpasang di `opencode.jsonc` sebagai `jsmon` (`type: remote`).

> Semua capability dashboard Jsmon bisa diakses via percakapan natural language tanpa nulis script.

## Setup (sekali saja)

Config sudah ditambahkan otomatis ke konfigurasi MCP harness-mu:
```json
"jsmon": { "type": "remote", "url": "https://mcp.jsmon.sh/mcp" }
```

Cek status:
```bash
npx --yes opencode-ai mcp list
# harus muncul: jsmon needs authentication -> setelah auth jadi connected
```

Auth OAuth (wajib pakai akun Jsmon):
```bash
npx --yes opencode-ai mcp auth jsmon
```
Ini akan buka browser → login Jsmon → Authorize → token disimpan di `~/.local/share/opencode/mcp-auth.json` (auto handle Dynamic Client Registration RFC7591). Verifikasi:
```bash
npx --yes opencode-ai mcp debug jsmon   # harus tidak 401 lagi
npx --yes opencode-ai mcp list          # jsmon -> connected
```

Logout / re-auth:
```bash
npx --yes opencode-ai mcp logout jsmon
npx --yes opencode-ai mcp auth jsmon
```

Restart OpenCode setelah edit `opencode.jsonc` agar MCP reload (TUI/Desktop: tutup → buka lagi).

## Capability (dari email Jsmon)

| Prompt natural | Apa yang dilakukan Jsmon |
|---|---|
| `Scan example.com and show me exposed secrets.` | crawl JS bundles, extract secrets (API keys, tokens) — lebih lengkap dari trufflehog/gitleaks lokal |
| `List all API endpoints leaking auth tokens in my workspace.` | deteksi endpoint JS yang bocor `Authorization: Bearer`, `api_key`, `access_token` di response/JS |
| `Find dependency confusion risks across my assets.` | scan package.json / imports JS untuk internal package name yang belum claim di npm/pypi |
| `What changed in my attack surface since last week?` | diff attack surface monitoring (new subdomains, new JS, new endpoints) |

Semua via MCP tools — cukup tulis prompt natural, agent akan pilih tool `jsmon_*` otomatis.

## Usage — 3 mode

### 1. Natural language (langsung di chat hunting)
```
Scan target.com and show me exposed secrets. use jsmon
List all API endpoints leaking auth tokens for target.com. use jsmon
Find dependency confusion risks across my assets. use jsmon
What changed in my attack surface since last week? use jsmon
```

Tambahkan `use jsmon` di prompt agar agent pakai MCP jsmon (sesuai `docs/mcp-servers/`).

### 2. Via /jsmon command (wrapper hunting auto)
```bash
# scan single target:
Scan target.com dengan jsmon dan tampilkan secrets + endpoints bocor

# setelah recon lokal, enrich dengan jsmon:
# 1. recon lokal dulu: bash tools/recon_engine.sh target.com
# 2. lalu: jsmon scan untuk delta secrets
```

### 3. Auto-hunt integration (recommended)

**Hunting flow ideal (hunt-core §2 + jsmon):**

1. **Base recon ingest (§0E)** → `surface.txt` dari recon lokal (`subfinder/dnsx/httpx/katana/gau/nuclei`, native Linux)
2. **Jsmon enrich** → `Scan target.com and show me exposed secrets + leaking auth tokens + dependency confusion` → catat ke `findings/jsmon/<target>/`
3. **Gabung** → cross-check: secret dari jsmon vs `secrets-hunt --js-bundle recon/<target>` (lokal trufflehog). Jsmon sering nemu token yang trufflehog miss karena JS obfuscated/minified.
4. **Validate** → verifikasi manual via `streaak/keyhacks` curl, jangan pivot berlebihan.
5. **Chain** → bila jsmon nemu S3 bucket / token bocor → lanjut `chain-builder` (S3→bundle→secret→OAuth)

Template untuk `HUNT_LOG.md`:
```
[jsmon] scan target.com | secrets: 3 hits (Stripe sk_live_..., Slack xoxp-...) | endpoints leaking auth: 2 | dep-confusion: 1 (internal-pkg @target/utils)
```

## Kenapa ini high-impact vs lokal

- Lokal `secrets-hunt` pakai regex/trufflehog di file JS yang sudah di-download — miss jika JS di-load dinamis / chunkhash berubah.
- Jsmon monitoring kontinu: tau JS baru yang muncul minggu ini tanpa crawl ulang full.
- Dependency confusion: butuh view global workspace, bukan 1 repo.
- Jsmon fokus **high/medium/critical** (bukan low noise) — sejalan priority hunting (§0).

## Troubleshooting

- `jsmon needs authentication` → `npx opencode-ai mcp auth jsmon` belum dijalankan atau token expired. Re-auth.
- `401 Unauthorized` di `mcp debug` → OAuth belum selesai. Cek `~/.local/share/opencode/mcp-auth.json` ada entry `jsmon`.
- Tool tidak muncul di prompt → pastikan `opencode.jsonc` reload (restart OpenCode) + pakai `use jsmon` di prompt.
- Rate limit / 429 → jsmon dashboard punya quota; cek di dashboard jsmon.
- Ingin disable sementara tanpa hapus config: di `opencode.jsonc` set `"enabled": false` di blok `jsmon`.

## Contoh prompt siap pakai (copy-paste saat hunting)

```
use jsmon to scan target.com and show me exposed secrets, prioritize verified high-severity ones.

use jsmon to list all API endpoints leaking authentication tokens for target.com.

use jsmon to find dependency confusion risks across my assets.

use jsmon to show what changed in my attack surface since last week for target.com and highlight new JS bundles.
```

> Tips: gabung dengan Burp MCP — setelah jsmon kasih endpoint bocor, replay di Burp Repeater (`mcp.burp`) untuk PoC.
