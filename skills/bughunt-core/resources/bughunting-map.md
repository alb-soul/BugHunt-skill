# Peta Stack Bug Hunting — lintas harness

> **Non-normative overview.** Aturan normatif tetap di `resources/hunt-core.md`
> (§0A–§0M, §1–§1D, §2–§4) dan kontrak `../contract.md`. **Anti-drift:** ubah
> routing di hunt-core §0G dulu, lalu sinkronkan file ini. Jangan sebaliknya.

## Layer diagram

```
AGENTS.md          kontrak (auto-load bila harness mendukung; Hermes: tulis
   │               .hermes.md/AGENTS.md di direktori target lewat /hunt-init)
   ▼
prompts/ (11)      entry point Indonesia, canonical — /bughunting, /hunt-clientside,
   │               /hunt-serverside, /hunt-all, /hunt-full, /hunt-init,
   │               /hunt-resume, /hunt-verify, /account, /mapping,
   │               /update-bughunting-skills
   │               (Hermes: wrapper skill di-generate install.sh)
   ▼
bughunt-core/      skill kontrak + resources/ + templates/ + scripts/ + commands/
   │
   ▼
hunt-core.md       fondasi normative (§0 legal · §0B mode · §0D anti-berhenti ·
   │               §0E recon-ingest · §0F radar+baseline · §0G routing · §0H severity ·
   │               §0I principal-engineer overlay · §0L flow-abuse/BTF · §0M ARTEX)
   ▼
principal-engineer.md  overlay Phase 0–5 (inventory, 401/403 gate, chain,
   │                   coverage + residual risk) — additive, bukan pengganti
   ▼
skills/ (44)       spesialis — dimuat on-demand per fase (tool `skill`)
   │
   ▼
agents/ (11, opsional)  agent harness — TIDAK di-bundle; kontrak tetap jalan tanpa mereka
   │
   ▼
commands/ (38)     LEGACY script toolkit (Agentic-Bug-Hunter) — butuh CWD
                   ~/Tools/Agentic-Bug-Hunter + tools terinstall (bash install_tools.sh)
```

Sumber daya pendukung: `resources/` (hunt-core · principal-engineer ·
flow-abuse-and-source-first · email-bridge · flaresolverr · scripting-conventions ·
hunt-news), `templates/` (file state hunt + `PHASE0-INVENTORY.md` + PROBES BTF), MCP
(`email-bridge` + `captcha-bridge` aktif; `burp`/`jsmon` belum terdaftar), shell Linux native
(subfinder/httpx/nuclei/katana/gau/dll — jalankan langsung dari bash agent).

## Alias registry

| Alias / nama | Identik dengan | Catatan |
|---|---|---|
| `/hunt-full <t>` | `/hunt-all auto <t>` | Entry point utama hunting auto |
| `/hunt-all auto <t>` | clientside fase 1–14 + serverside 1–14 + Radar A–G, auto penuh | Tanpa `auto` = interaktif |
| `/bughunting` | persona bootstrap (cek Burp, wordlist, konteks) | Interactive by default |
| `/hunt <t>` | `python3 tools/hunt.py` (toolkit) | **CWD = ~/Tools/Agentic-Bug-Hunter** — bukan entry hunt session |
| `/validate` | skill `triage-validation` (+ `/hunt-verify`) | Gate Q1–Q8 |
| `/triage` | quick Gate Q1–Q8 (tanpa 4 pre-submit gate) | Go/no-go cepat |
| `/report` | skill `report-writing` | Format H1/BC/Intigriti/Immunefi |
| `/chain` | skill `bug-bounty` §Known A→B→C Chains + `triage-validation` | Bug A → B → C untuk severity naik |
| `/autopilot` | prompt `/hunt-full` + `scripts/hunt_runner.py` (di repo, dijalankan user) | Loop otonom lintas-sesi (tanpa agent eksternal) |
| `/account` | skill `account-provisioning` + hunt-core §0B-3/§1C | Akun test manual — hanya setelah `UNAUTH_EXHAUSTED` |
| `/pickup` + `/remember` | hunt memory (journal/patterns JSONL) | Resume + log sesi |
| `/surface` | skill `bb-methodology` + `hunt-checklist` M1 | Ranking attack surface |
| `fokus <kelas>` (di `/hunt-full`) | pin 1 vuln class + satelit rule (lihat bawah) | Surface completion boleh dipinjam |
| `lanjut dari <path>` (di `/hunt-full`) | resume dari file state (NEXT/RADAR/DEADENDS) | Lanjut sesi lama |

## Skills (45) — ringkasan 1 baris

> 19 di antaranya ditambahkan 2026-11-12: 17 diport dari Claude-BugHunter
> (commit `4a2d93e`) + 2 original (`source-audit`, `account-provisioning`).
> Atribusi & routing map: `skills/bughunt-core/THIRD-PARTY-NOTICE.md`.

| Skill | Fungsi singkat |
|---|---|
| `bughunt-core` ★ | Kontrak + resource bersama (hunt-core, PE overlay, BTF, SAST, templates, scripts); muat pertama |
| `hunt-idor-bac` ★ | IDOR/BOLA/BFLA: enumerasi objek, dua sesi, read vs write, tenant, GraphQL/batch |
| `hunt-ssrf` ★ | Sink fetch server, localhost/private/metadata, bypass allowlist, OOB |
| `hunt-business-logic` ★ | Harga/kuantitas/kupon/refund, state machine, race/limit, idempotency |
| `hunt-oauth-oidc` ★ | redirect_uri, state/PKCE, code replay, audience/issuer, account linking, SAML ringkas |
| `bb-methodology` | Master orchestrator 5-phase + critical thinking + Principal Engineer Phase 0–5 overlay — "what next?" |
| `bug-bounty` | Reference umum: workflow, bypass tables, gating, template laporan |
| `web2-recon` | Subdomain/live-host/crawl/JS-harvest/monitoring pipeline |
| `web2-vuln-classes` | 27 kelas web2: IDOR, SSRF, XSS, LLM/ASI01-10, SSTI, LFI→RCE, deserialisasi, dependency confusion |
| `security-arsenal` | Payload, bypass table, wordlist, always-rejected list |
| `input-validation` | 12 sumbu uji input (type/coercion/boundary/encoding/…) — WAJIB tiap uji nilai |
| `hunt-checklist` | Matriks probe anti-miss M1–M17 (HowToHunt) + gate bypass 401/403 + flow abuse BTF + coverage matrix → PROBES.md |
| `hunt-ssti` ★ | SSTI recon→RCE: high-value sink, polyglot/fingerprint, blind OOB, RCE matrix, Jinja2 WAF bypass |
| `hunt-parser-bypass` ★ | Parser/normalization differential: static-extension 401, `/.&./`, command WAF obfuscation, OTP email normalization, prototype pollution polyglot |
| `triage-validation` | Gate Q1–Q8 + 4 pre-submit gate + intent research |
| `report-writing` | Laporan H1/Bugcrowd/Intigriti/Immunefi, CVSS 3.1, human tone |
| `argus` | Scanner JSON API: CORS, CRLF, NoSQLi, JWT, blind OOB, LLM red-team |
| `graphql-audit` | Introspection, clairvoyance, batching, aliasing-IDOR, depth bomb |
| `client-reverse` | Request signing/anti-bot reversal (sign/sig/hmac/X-Sensor) |
| `credential-attack` | Pipeline spray: wordlist-gen → breach-check → osint → spray (go/no-go) |
| `mobile-pentest` | APK/IPA: proxy, decompile, deeplink, pinning bypass |
| `cicd-security` | GitHub Actions injection, runner poisoning, supply chain |
| `web3-audit` | Smart contract: 10 kelas DeFi + kill signals + Foundry PoC |
| `meme-coin-audit` | Rug pull: hidden mint, honeypot, fee manipulation, LP bypass |
| `source-audit` ★ | Source → sink dataflow (Semgrep taint/Joern/CodeQL) + reachability + PoC; `code_map.py` |
| `account-provisioning` ★ | Registrasi akun test via email-bridge, multi-akun, session injection, diff IDOR |
| `hunt-source-leak` | Source map, `.env`/`.git`, swagger, asset-manifest, `.DS_Store` |
| `hunt-spa-api` | Backend API dari JS bundle SPA → uji missing auth/BOLA |
| `hunt-shadow-api` | Inventaris versi API + diff perilaku versi lama vs baru |
| `hunt-session` | Fixation, invalidation, cookie flag, refresh-token rotation |
| `hunt-dom` | DOM clobbering, postMessage, service worker, CSS exfil |
| `hunt-host-header` | Reset poisoning → ATO, cache poisoning, routing SSRF |
| `hunt-websocket` | CSWSH, origin check, per-message auth, socket.io/room |
| `hunt-exceptional-conditions` | Error/stack-trace/fail-open → internal disclosure |
| `hunt-antibot` | **Tambahan DeepAI Code** — bypass DataDome/Akamai/Kasada/PerimeterX/Imperva/AWS WAF/CAPTCHA + TLS/JA3 fingerprint (Cloudflare → `flaresolverr.md`) |
| `hunt-nextjs` | Server Actions, middleware bypass, image SSRF, RSC leak |
| `hunt-nodejs` | Prototype pollution → RCE, trust proxy, SSTI, require injection |
| `hunt-springboot` | Actuator, SpEL, H2, Jolokia, Spring4Shell |
| `hunt-laravel` | Debug/Ignition, Telescope/Horizon, signed URL, mass assignment |
| `hunt-aspnet` | ViewState/machineKey, request validator, ELMAH/trace.axd |
| `hunt-python-web` ★ | Django template → context traversal → eval RCE; Flask signed cookie → pickle RCE; Werkzeug; XML importer XXE |
| `m365-entra-attack` | Enum, spray, CA bypass, ROPC/SAML flow M365/Entra |
| `okta-attack` | Tenant discovery, factor enum, spray discipline, redirect_uri |
| `cloud-iam-deep` | AWS/Azure/GCP credential → privilege escalation + Cognito |
| `evidence-hygiene` | Redaksi cookie/PII, sanitasi HAR, screenshot hygiene |

## Agents (11, opsional) — ringkasan 1 baris

> **Tidak di-bundle.** Hanya tersedia jika harness/opencode-mu mendefinisikannya.
> Jika tidak ada, gunakan skill padanan: validasi → `triage-validation`; chain →
> `bug-bounty`; laporan → `report-writing`; ranking → `hunt-checklist` M1;
> loop → `/hunt-full` + `scripts/hunt_runner.py`.

| Agent | Fungsi singkat |
|---|---|
| `autopilot` | Loop otonom scope→recon→rank→hunt→validate→report (checkpoint configurable) |
| `recon-agent` | Spesialis enum: subfinder/httpx/katana/nuclei → attack surface |
| `recon-ranker` | Ranking surface pasca-recon (P1/P2/kill-list) |
| `validator` | Gate Q1–Q8 + 4 gate pada satu finding |
| `chain-builder` | Cari B+C untuk menaikkan severity bug A |
| `report-writer` | Draft laporan submission-ready |
| `credential-hunter` | Pipeline kredensial, HARD STOP sebelum spray |
| `token-auditor` | 8 kelas token/SPL audit otomatis |
| `web3-auditor` | Audit kontrak Solidity/Rust, 10 kelas |
| `explore` | Explore codebase cepat |
| `general` | Tugas umum multi-langkah |

## Commands canonical (`command/`, 11) — Indonesia

| Command | Fungsi singkat |
|---|---|
| `/bughunting` | Persona + bootstrap mode hunting (Burp check, wordlist, konteks) |
| `/hunt-clientside [t] [auto]` | 14 fase sisi client (XSS→HTMLi→CSPP→redirect→cache→chatbot→…) |
| `/hunt-serverside [t] [auto]` | 14 fase sisi server (SSRF→unauth→IDOR→SQLi→smuggling→race→…) |
| `/hunt-all [auto] [t]` | Kedua sisi sekaligus; `auto` = penuh otonom |
| `/hunt-full [t]` | ≡ `/hunt-all auto` — **entry point utama** |
| `/hunt-init <dir>` | Scaffold ledger hunt (NEXT/PROBES/INJECTION-MAP/RADAR) |
| `/hunt-resume <dir>` | Lanjut sesi lama dari file state |
| `/hunt-verify <path>` | Verifikasi temuan + 4-rung proof |
| `/account [t]` | Akun test (last resort) via email-bridge + skill `account-provisioning`; prasyarat gate §0B-3 |
| `/mapping <path>` | AI mapping hasil recon-wild (INDEX.md + secrets/tech playbook) |
| `/update-bughunting-skills` | Update knowledge: HowToHunt + nuclei-templates + teknik/CVE terbaru → `resources/hunt-news.md` |

## Commands legacy (`commands/`, 38) — script toolkit

> **Status: legacy.** Semua butuh CWD `~/Tools/Agentic-Bug-Hunter` + tool
> terinstall (`bash tools/install_tools.sh`). Untuk hunt session AI-driven
> gunakan `command/` di atas — jangan `/hunt` sebagai entry utama.

**Core workflow:** `/recon` · `/hunt` · `/validate` · `/report` · `/autopilot` · `/pickup` · `/remember` · `/memory-gc`

**Recon & enumeration:** `/surface` · `/scope-aggregate` · `/scope` · `/cloud-recon` · `/param-discover` · `/secrets-hunt` · `/takeover` · `/scan-cves` · `/sast` · `/portscan` · `/screenshot` · `/intel` · `/bypass-403`

**Vuln scanner per kelas:** `/cors` · `/crlf` · `/nosqli` · `/jwt-scan` · `/oob` · `/domxss` · `/llm-redteam` · `/jsmon`

**Chain & smart contract:** `/chain` · `/web3-audit` · `/token-scan`

**Credential attack:** `/wordlist-gen` · `/osint-employees` · `/breach-check` · `/spray`

**Utility:** `/arsenal` · `/triage`

(Deskripsi lengkap per command: baca frontmatter masing-masing file di `commands/`.)

## Resources & templates

| Path | Isi |
|---|---|
| `resources/hunt-core.md` | Normative core §0A–§4 (WAJIB dibaca tiap hunt) |
| `resources/email-bridge.md` | Akun test last-resort (MCP email-bridge) — prasyarat §0B-3 |
| `resources/flaresolverr.md` | Solver Cloudflare challenge (Docker :8191) |
| `resources/scripting-conventions.md` | Bakuan python-first + pola shell rusak yang dilarang |
| `resources/hunt-news.md` | Feed knowledge update (diisi `/update-bughunting-skills`) |
| `resources/field-tips-2026-11.md` | Tips lapangan X 2026-11 + peta fase + sitasi |
| `resources/field-tips-2026-12.md` | Write-up 2026-12: URL parser XSS→ATO, payload splitting, Django/Flask RCE, RSC DoS, n8n PP, h3 TE, XXE |
| `resources/mdpsec-field-lessons.md` | 4-rung proof, So-What, gate rate-limit/SSRF, M17 |
| `templates/` | `surface.txt` · `NEXT.md` · `DEADENDS.md` · `RADAR.md` · `HUNT_LOG.md` · `PROBES.md` |

## Decision table — "saya mau X → pakai apa"

| Situasi | Pakai |
|---|---|
| Mulai hunt auto target baru | `/hunt-full <t>` atau prompt baku di AGENTS.md |
| Lanjut hunt lama | `/hunt-full <t> lanjut dari <path-state>` |
| Fokus satu kelas (mis. IDOR) | `/hunt-full <t> fokus idor` (+ satelit rule) |
| Interactive, banyak tanya | `/bughunting <t>` |
| Hanya sisi client / server | `/hunt-clientside|serverside [auto] <t>` |
| Surface anonim habis & butuh sesi | luluskan gate §0B-3 dulu, lalu §1C / `/account <t>` |
| Mapping hasil recon-wild | `/mapping <path>` |
| Scanner spesifik 1 kelas (CORS/JWT/NoSQL/OOB) | `/cors` `/jwt-scan` `/nosqli` `/oob` (toolkit) |
| Validasi finding sebelum lapor | `triage-validation` (+ `/hunt-verify`) |
| Naikkan severity via chain | `bug-bounty` §Known A→B→C Chains + `triage-validation` |
| Tulis laporan akhir | `report-writing` |
| Update knowledge internet | `/update-bughunting-skills` |
| Buntu metodologi | `bb-methodology` |
| SSTI di email/PDF/webhook/AI template | `hunt-ssti` |
| 401/403, WAF block, OTP lock, parser differential | `hunt-parser-bypass` |

## Fokus kelas & satelit rule (anti-tunnel-vision)

Mode `fokus <kelas>` mem-pin satu vuln class dan boleh meminjam Surface
Completion Gate — TAPI setiap unit surface yang disentuh tetap wajib dapat
**probe silang singkat** yang dicatat di `PROBES.md` sebagai baris `SATELIT`:

1. Endpoint dengan ID/objek → 1× cek IDOR + route oracle (verb Allow).
2. Input apa pun → 1 sumbu inti `input-validation` (type/coercion minimum).
3. Param URL/redirect → quick check SSRF + open redirect.

Baris satelit berstatus HIT/DEAD/N-A. Fokus ≠ buta lintas kelas.

## Update knowledge

`/update-bughunting-skills` (manual on-demand) menarik: HowToHunt gitbook
(halaman baru), rilis `nuclei-templates`, dan ~20 item teknik/CVE terbaru
dengan pola payload — semua masuk `resources/hunt-news.md` ber-tanggal.

## ARTEX bridge (non-normative pointer)

`artex-method.md` — ARTEX methodology distilled into local
flow terms; acts as a **supplement** for: `web2-recon` (dual-graph + ScopeSentry
merge), `hunt-spa-api` (static-harvest → auth-gates → runtime-hook phases),
`source-audit` (3-gate codeaudit + shared-defense catalog),
`evidence-hygiene` (evidence manifest, binding roles, retester),
`report-writing` (proof-strength block), and `cicd-security`
(N-day patch-diff). Superseded notes live in the pointer file itself.
