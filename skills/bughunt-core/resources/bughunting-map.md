# Peta Stack Bug Hunting — otomatis dari frontmatter

> **Non-normatif.** Dihasilkan oleh `python3 scripts/gen_map.py`; jangan edit manual.
> Routing resmi: `methods/routing.md`. Kernel: `AGENTS.md` (`contract.md`).
> **Anti-drift:** ubah routing di `methods/routing.md` dulu, lalu jalankan generator.

## Layer

```
AGENTS.md        L0 kernel — aktivasi/mode, Operating Loop, batas keras, gate mesin
methods/ (15)    L1 metode — satu pemilik per topik (dibaca saat dipicu)
skills/ (47)     L2 pengetahuan spesialis — dimuat on-demand per kelas/framework
resources/       L3 referensi (environment, playbook, field-tips, news, indeks)
templates/       state hunt (PROBES, NEXT, RADAR, PRIMITIVES, finding, ...)
archive/         legacy 38 command — tidak terpasang
```

## Metode (L1)

| File | Isi | Layer |
|---|---|---|
| `methods/access.md` | access — akses, UNAUTH-first, registrasi akun | L1 |
| `methods/closeout.md` | closeout — STOP, completion gate, open-set pass, handoff | L1 |
| `methods/exploit-completion.md` | exploit-completion — tuntaskan satu percobaan sampai ada bukti | L1 |
| `methods/explore-first.md` | explore-first — pahami dulu, HYP dari pengamatan | L1 |
| `methods/feature-map.md` | feature-map — peta fitur ter-render (kontrol manusia + endpoint anonim) | L1 |
| `methods/floor-matrix.md` | floor-matrix — lantai kelas per unit surface | L1 |
| `methods/flow-abuse.md` | flow-abuse — BTF, INJECTION-MAP, negative space (inline) | L1 |
| `methods/input-and-dos.md` | input-and-dos — 12 sumbu input & app-layer DoS (bounded) | L1 |
| `methods/radar.md` | radar — Non-Classic Radar A–G, skip-list, error/flag | L1 |
| `methods/regression.md` | regression — hunt ulang berbasis diff ("apa yang berubah?") | L1 |
| `methods/restricted-bypass.md` | restricted-bypass — uji batas 401/403/404 (inline, bounded) | L1 |
| `methods/routing.md` | routing — situasi → skill/metode | L1 |
| `methods/source-sast.md` | source-sast — source, JS, APK, CI/CD (scanner = lead) | L1 |
| `methods/surface.md` | surface — recon, ingest, host sweep, baseline, pemetaan route | L1 |
| `methods/validation.md` | validation — validasi temuan v2 (pemilik tunggal) | L1 |

## Skill (47 skill)

| Skill | Ringkasan | Judul |
|---|---|---|
| `account-provisioning` | Provisioning akun test lewat MCP email-bridge untuk hunting ter-autentikasi — registrasi, verifikasi email/OTP, multi-a… | Account Provisioning — akun test, sesi, dan bukti lintas akun |
| `argus` | Argus — the all-seeing scanner suite | ARGUS — THE ALL-SEEING SCANNER SUITE |
| `bb-methodology` | Hunting mindset & prioritization — how to think, not what to run: critical/multi-perspective/tactical/strategic domains… | Bug Bounty Mindset — How to Think |
| `bug-bounty` | Catatan alur bounty yang tidak dimiliki metode inti | Bug bounty — indeks |
| `bughunt-core` | Kernel + metode BugHunt-skill: kontrak (AGENTS.md/contract.md), Operating Loop, tabel gate mesin, dan metode (explore-f… | BugHunt Core — kernel + metode |
| `cicd-security` | CI/CD pipeline security hunting — GitHub Actions workflow injection, secret exfiltration, self-hosted runner poisoning,… | CI/CD SECURITY — Pipeline Attack Surface |
| `client-reverse` | 'Client-side request-signing and anti-bot token reversal for bug bounty — when a request carries a sign/sig/hmac/token/… | CLIENT-SIDE REQUEST-SIGNING / ANTI-BOT TOKEN REVERSAL |
| `cloud-iam-deep` | Cloud IAM red-team attack chain across AWS, Azure, GCP — focused on EXTERNAL exploitation paths and post-credential-dis… | AWS access key patterns |
| `credential-attack` | Password spray methodology for bug bounty — when to do it vs web-vuln hunting, the wordlist-gen + breach-check + osint-… | CREDENTIAL ATTACK PIPELINE |
| `evidence-hygiene` | Evidence-capture and PoC-redaction discipline for bug-bounty submissions: cookie redaction protocol (which fields to ma… | EVIDENCE HYGIENE — PoC Capture & Redaction Discipline |
| `graphql-audit` | GraphQL security hunting — introspection abuse, field suggestion enumeration (clairvoyance), batching DoS, IDOR via ali… | GRAPHQL SECURITY AUDIT |
| `hunt-antibot` | Bypass anti-bot / bot-management selain Cloudflare — DataDome, Akamai Bot Manager, Kasada, PerimeterX/HUMAN, Imperva/In… | hunt-antibot — Anti-bot & Fingerprint Bypass (selain Cloudflare) |
| `hunt-aspnet` | Hunt ASP.NET-specific surface — ViewState deserialization (signed-only vs encrypted), machineKey recovery, dual-parser… | Inspect body for: |
| `hunt-business-logic` | Business logic & workflow abuse — price/quantity/coupon manipulation, refunds, currency/rounding, trial and referral ab… | HUNT-BUSINESS-LOGIC — uang, state, dan batas |
| `hunt-checklist` | Alias tipis ke lantai kelas v2 | Hunt Checklist — alias lantai kelas |
| `hunt-dom` | Hunt client-side DOM vulnerabilities — DOM Clobbering (overwrite JS globals via HTML injection), PostMessage hijacking… | HUNT-DOM — DOM Clobbering / PostMessage / Service Worker / CSS Exfil |
| `hunt-exceptional-conditions` | Hunt mishandling of exceptional conditions — feed an endpoint malformed/unexpected input (wrong type, broken JSON, over… | HUNT-EXCEPTIONAL-CONDITIONS — Verbose Errors / Fail-Open (A10:2025) |
| `hunt-host-header` | Hunt Host Header Injection — password reset poisoning → ATO, web cache poisoning via unkeyed Host/X-Forwarded-Host, rou… | HUNT-HOST-HEADER — Host Header Injection |
| `hunt-idor-bac` | IDOR / Broken Access Control / BOLA-BFLA — enumerate object IDs, compare two sessions, test read vs write, nested/batch… | HUNT-IDOR-BAC — object-level & function-level authorization |
| `hunt-laravel` | Hunt Laravel specific vulnerabilities — Debug mode leakage (APP_DEBUG=true exposes full stack trace + env vars), Larave… | HUNT-LARAVEL — Laravel Specific Vulnerabilities |
| `hunt-nextjs` | Hunt Next.js specific vulnerabilities — Server Actions arbitrary function execution, Middleware auth bypass via static… | HUNT-NEXTJS — Next.js / SSR Framework Vulnerabilities |
| `hunt-nodejs` | Hunt Node.js specific vulnerabilities — Prototype Pollution → RCE chains (lodash/merge/assign), Express trust proxy mis… | HUNT-NODEJS — Node.js Specific Vulnerabilities |
| `hunt-oauth-oidc` | OAuth 2.0 / OIDC flaw hunting — redirect_uri bypass, state/CSRF, PKCE downgrade, code replay, mix-up, token audience/is… | HUNT-OAUTH-OIDC — authorization code, token, dan identitas |
| `hunt-parser-bypass` | Parser & normalization differential bypasses — path-segment percent-encoding (/%61pi/ws/kunden), static-extension 401 b… | HUNT-PARSER-BYPASS — Parser & Normalization Differentials |
| `hunt-python-web` | Python web framework hunting (Django / Flask / Werkzeug) — Django template compilation of user input → context traversa… | HUNT-PYTHON-WEB — Django / Flask / Werkzeug |
| `hunt-session` | Hunt Session Management vulnerabilities — session fixation (no regeneration on login), insufficient invalidation on log… | HUNT-SESSION — Session Management |
| `hunt-shadow-api` | Hunt shadow / zombie / undocumented API surface (OWASP API9 Improper Inventory Management) — enumerate the full API ver… | Path-based versioning |
| `hunt-source-leak` | Hunt source code and build artifact leakage — JavaScript source maps (.js.map) reconstructing TypeScript/ES6 source, Sw… | HUNT-SOURCE-LEAK — Source Code & Build Artifact Leakage |
| `hunt-spa-api` | Discover a single-page-app's hidden backend API from its public JS bundle, then test that API for broken access control… | React/CRA: |
| `hunt-springboot` | Hunt Spring Boot specific vulnerabilities — Actuator endpoints (heapdump, env, loggers, mappings, shutdown), Spring Exp… | HUNT-SPRINGBOOT — Spring Boot Specific Vulnerabilities |
| `hunt-ssrf` | Server-Side Request Forgery hunting — find URL-fetch sinks (webhook, import, image/PDF, preview, OAuth callback, AI too… | HUNT-SSRF — server-side fetch, from recon to proof |
| `hunt-ssti` | Server-Side Template Injection (SSTI) hunting from recon to RCE — high-value sinks (email/notification builders, PDF/in… | HUNT-SSTI — Server-Side Template Injection: Recon → RCE |
| `hunt-websocket` | Hunt WebSocket vulnerabilities — Cross-Site WebSocket Hijacking (CSWSH), missing/weak Origin validation on the WS hands… | HUNT-WEBSOCKET — WebSocket Security |
| `input-validation` | Systematic improper input validation hunter — test every input axis (type confusion/coercion, numeric boundary & overfl… | INPUT VALIDATION HUNTER |
| `m365-entra-attack` | Microsoft 365 / Entra ID red-team attack chain — current 2026 reality | For each owned domain |
| `meme-coin-audit` | Meme coin and token security audit — rug pull detection (honeypot, hidden mint, fee manipulation, LP lock bypass), Sola… | MEME COIN & TOKEN SECURITY AUDIT |
| `mobile-pentest` | 'Mobile app pentest for bug bounty (Android APK + iOS IPA) — runtime-first workflow: install app, proxy through Burp/mi… | MOBILE APP PENTEST (ANDROID / iOS) |
| `offensive-osint` | 'OSINT ofensif & recon permukaan eksternal (diadopsi dari Claude-BugHunter): subdomain/CT, identity fabric, dork, secre… | Offensive OSINT — External Red-Team Arsenal |
| `okta-attack` | Okta-as-IdP red-team attack chain — tenant discovery, user enumeration (multiple vectors), authentication flow analysis… | Tenant subdomains often match the brand |
| `redteam-enterprise` | Lapisan red team enterprise eksternal (diadopsi dari Claude-BugHunter) — mindset operator, deteksi IR di tengah engagem… | redteam-enterprise — router |
| `report-writing` | Bug bounty report writing for H1/Bugcrowd/Intigriti/Immunefi — report templates, human tone guidelines, impact-first wr… | REPORT WRITING |
| `security-arsenal` | Indeks payload, tabel bypass, dan tabel triage | Security arsenal — indeks |
| `source-audit` | Audit source code sampai level dataflow — petakan entrypoint/route, source input user, propagasi, sanitizer, sink berba… | Source Audit — dari kode ke aliran taint, dari taint ke PoC |
| `triage-validation` | Pengetahuan triage temuan: Gate Q1–Q8, 4-rung proof, So-What, kill-signal/N-A, NEVER SUBMIT, chain-required, CVSS 3.1,… | TRIAGE & VALIDATION |
| `web2-recon` | Web2 recon pipeline — subdomain enumeration (subfinder, Chaos API, assetfinder), live host discovery (dnsx, httpx), URL… | WEB2 RECON PIPELINE |
| `web2-vuln-classes` | Indeks kelas bug web2 — 6 ringkasan grup (27 kelas) + 41 playbook per-kelas dan 49 pustaka pola laporan publik (diadops… | Kelas bug web2 — indeks |
| `web3-audit` | Smart contract security audit — 10 DeFi bug classes (accounting desync, access control, incomplete path, off-by-one, or… | WEB3 SMART CONTRACT AUDIT |

## Referensi (L3)

| File | Isi | Layer |
|---|---|---|
| `resources/artex-method.md` | ARTEX methodology (distilled bridge resource) | L3 |
| `resources/email-bridge.md` | Email Bridge — Akun Test (LAST RESORT) | L3 |
| `resources/environment.md` | Environment — tool, shell, MCP per mesin (L3, non-normatif) | L3 |
| `resources/exploit-completion.md` | EXPLOIT-COMPLETION — land the proof, don't quit one step early | L3 |
| `resources/explore-first.md` | explore-first — DIPINDAH (stub v2.0.0) | L3 |
| `resources/field-tips-2026-11.md` | FIELD TIPS — 2026-11 (X / bug-hunter write-ups) | L3 |
| `resources/field-tips-2026-12.md` | FIELD TIPS — 2026-12 (write-up pilihan) | L3 |
| `resources/flaresolverr.md` | FlareSolverr — Solver Cloudflare Challenge untuk Bug Hunting | L3 |
| `resources/flow-abuse-and-source-first.md` | flow-abuse-and-source-first — DIPINDAH (stub v2.0.0) | L3 |
| `resources/hunt-core.md` | hunt-core — DIPINDAH ke kernel + methods (stub v2.0.0) | L3 |
| `resources/hunt-news.md` | hunt-news — Feed Knowledge Bug Hunting | L3 |
| `resources/indeks-howtohunt.md` | Indeks HowToHunt per kelas (rujukan cepat) | L3 |
| `resources/intake-grill.md` | GRILL-ME — specify the work before you touch the target | L3 |
| `resources/mdpsec-field-lessons.md` | mdpsec-field-lessons — DIPINDAH (stub v2.0.0) | L3 |
| `resources/principal-engineer.md` | principal-engineer — DIPINDAH ke methods (stub v2.0.0) | L3 |
| `resources/regression-hunting.md` | Regression Hunting: Diff-Based Re-Testing | L3 |
| `resources/sast.md` | sast — DIPINDAH (stub v2.0.0) | L3 |
| `resources/scripting-conventions.md` | Konvensi Scripting — Anti Error Terminal (WAJIB) | L3 |
| `resources/tech-playbooks.md` | tech-playbooks — set probe minimal per produk (v1.6) | L3 |

## Template state

`DEADENDS.md`, `FEATURE-CARD.md`, `FEATURES.md`, `HUNT_LOG.md`, `INJECTION-MAP.md`, `NEXT.md`, `PHASE0-INVENTORY.md`, `PRIMITIVES.md`, `PROBES.md`, `PROGRAM-RULES.md`, `RADAR.md`, `README.md`, `RECON-NOTES.md`, `RESIDUALS.md`, `finding.md`, `scope.json`, `surface.txt`

## Prompt

`/account`, `/bughunting`, `/hunt-all`, `/hunt-chain`, `/hunt-clientside`, `/hunt-diff`, `/hunt-full`, `/hunt-init`, `/hunt-intake`, `/hunt-intel`, `/hunt-pickup`, `/hunt-report`, `/hunt-resume`, `/hunt-scope-import`, `/hunt-serverside`, `/hunt-verify`, `/mapping`, `/update-bughunting-skills`

## Atribusi

`skills/bughunt-core/THIRD-PARTY-NOTICE.md` (HowToHunt, mdp_sec, ARTEX, dan
upstream lain). Peta ini hanya indeks, bukan sumber aturan.
