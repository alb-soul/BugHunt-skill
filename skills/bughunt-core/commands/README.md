# Commands — Toolkit Agentic-Bug-Hunter (LEGACY, script-based)

> **Keputusan desain:** tetap di `skills/bughunt-core/commands/` sebagai
> referensi in-tree, **bukan** dipindah ke `docs/legacy/`. Installer **tidak**
> menyalin folder ini ke slash-command harness (OpenCode/Claude memakai
> `prompts/`; Hermes memakai wrapper dari `prompts/`). Jangan dipanggil sebagai
> entry hunt session.

**38 slash command** dari toolkit [Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter).
Status: **legacy/pendukung** — semua memanggil script di
`~/Tools/Agentic-Bug-Hunter/` (atau clone upstream di path lain) dan butuh:

```bash
cd ~/Tools/Agentic-Bug-Hunter
bash tools/install_tools.sh     # sekali, untuk tool yang belum ada
python3 tools/hunt.py --target <t> --scan-only    # contoh pola
```

**Untuk hunt session AI-driven (auto/otomatis) gunakan command canonical di
`prompts/`** (`/hunt-full` ≡ `/hunt-all auto`, dsb) —
`/hunt` jangan dipakai sebagai entry utama hunt session. Peta & alias lengkap:
`resources/bughunting-map.md`.

## Core Workflow
| Command | What It Does |
|:---|:---|
| `/recon` | Full recon pipeline — subdomain enum (subfinder+amass+crt.sh+wayback), httpx live host + tech, nmap port, gau URL, JS analysis, ffuf dir fuzz, param discovery, config exposure, CI/CD scan → `recon/<target>/` |
| `/hunt` | Invoke `tools/hunt.py` — XSS (dalfox), SQLi verifier, SSTI canary, race, RCE PoC, MFA/SAML checks. `--quick` / `--scan-only` / `--graphql` / `--cve-hunt` |
| `/validate` | 7-Question Gate + 4 pre-submission gates on the current finding |
| `/triage` | Quick 7-Question Gate saja — go/no-go cepat sebelum `/validate` |
| `/report` | Submission-ready report H1 · Bugcrowd · Intigriti · Immunefi + CVSS 3.1 |
| `/autopilot` | Autonomous loop: scope → recon → rank → hunt → validate → report (`--paranoid/--normal/--yolo`) |
| `/chain` | Build exploit chain — bug A → cari B+C untuk severity/payout naik |
| `/surface` | Ranked attack surface dari recon + hunt memory (invokes recon-ranker) |
| `/pickup` | Resume hunt lama — history, untested endpoint, saran memory-informed |
| `/remember` | Log finding/pattern sukses ke hunt memory |
| `/memory-gc` | Inspect/rotate file hunt-memory JSONL (audit/patterns/journal) |
| `/scope` | Cek aset in-scope/out-scope untuk program sebelum testing/submission |
| `/scope-aggregate` | Pull semua aset in-scope program (H1/BC/Intigriti/YWH/Immunefi) via bbscope → feed `/recon` |
| `/intel` | On-demand intel target — CVE, disclosed report, fitur baru (`learn.py`) |
| `/arsenal` | Daftar tool external terinstall + hint install untuk yang belum ada |

## Recon & Enumeration
| Command | What It Does |
|:---|:---|
| `/cloud-recon` | Sweep bucket S3/Azure/GCP (S3Scanner, cloud_enum) + origin IP behind Cloudflare (CloudFail/DNS-history) |
| `/param-discover` | Hidden HTTP param via Arjun/x8 — emas untuk IDOR/SSRF/LFI/authz bypass |
| `/secrets-hunt` | Cari kredensial bocor: filesystem, git history, JS bundle recon, GitHub org (trufflehog/noseyparker/gitleaks, fallback regex) |
| `/takeover` | Scan subdomain takeover candidate (dangling CNAME) — dnsReaper/subjack/fingerprint grep |
| `/scan-cves` | Nuclei CVE sweep fokus per host/recon-dir, filter tahun; log4j-scan parallel bila ada |
| `/sast` | Semgrep ruleset security atas source JS/apa pun → model severity+confidence toolkit |
| `/portscan` | Port open + flag service NON-HTTP (SSH, DB, Redis, Docker API, RDP) yang tak terlihat pipeline HTTP-only |
| `/screenshot` | Screenshot live host untuk triage visual + galeri HTML bukti PoC |
| `/bypass-403` | Probe 403/401 dengan bypass berbayar paling sering jalan (header, encoding, method swap, WAF fingerprint) — byp4xx atau matrix 38+ teknik |

## Vulnerability Scanners
| Command | What It Does |
|:---|:---|
| `/cors` | CORS misconfig — origin reflection, null-origin, credentialed read, suffix/prefix regex bypass, scheme downgrade |
| `/crlf` | CRLF / response-splitting + host-header injection (Set-Cookie canary, cache/reset poisoning) |
| `/nosqli` | NoSQL injection — operator auth-bypass (`$ne`/`$gt`), bracket syntax, `$where` time-based blind |
| `/jwt-scan` | JWT offline — alg:none, RS256→HS256 confusion, weak-secret crack, static claim analysis |
| `/oob` | Out-of-band confirm blind SSRF/XXE/SQLi/RCE/Log4Shell via interactsh (fire → correlate) |
| `/domxss` | Konfirmasi DOM XSS di headless browser nyata (canary execution + screenshot) |
| `/llm-redteam` | LLM red-team corpus — prompt injection, jailbreak, system prompt leak, exfil, indirect injection |
| `/jsmon` | JSMON MCP — advanced JS analysis (secrets, token, dependency confusion, attack-surface diff). Auth sekali: `npx opencode-ai mcp auth jsmon` |

## Smart Contract
| Command | What It Does |
|:---|:---|
| `/web3-audit` | Audit kontrak Solidity — 10 kelas bug + kill signals + template Foundry PoC |
| `/token-scan` | Scan token/rug pull — hidden mint, honeypot, fee manipulation, LP bypass, bonding curve, authority retention (Solana chain opt.) |

## Credential Attack (butuh go/no-go manusia untuk `/spray`)
| Command | What It Does |
|:---|:---|
| `/wordlist-gen` | Wordlist password khusus perusahaan — crawl (cewler) + hashcat rules → `recon/<t>/wordlists/` |
| `/osint-employees` | Nama karyawan + pola email (theHarvester → username-anarchy) untuk persiapan spray |
| `/breach-check` | HIBP k-anonymity cek password wordlist → ranking by breach count |
| `/spray` | Password spray dengan guard keras (hostname confirmation, lockout warning, audit log) — mode http-form/oauth/o365/okta |
