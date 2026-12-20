# routing — situasi → skill/metode

**Kapan dipakai.** Sebelum memulai fase/kelas, saat bingung langkah berikutnya, dan sebelum
menulis laporan. Muat **satu** pemilik yang paling dekat; skill dedicated menang atas
generalis.

**Langkah.**
1. Tentukan situasi (tabel). Muat file metode/skill yang tertulis — bukan semua sekaligus.
2. Bila dua skill generalis terasa perlu, pilih yang paling dekat dengan fase; referensi
   silang hanya bila benar-benar perlu.
3. Skill besar dibaca **per section** (indeks section di `web2-vuln-classes`,
   `security-arsenal`, `bug-bounty`).
4. Sebelum lapor: `validation.md` → (chain: `bug-bounty` §A→B→C bila perlu) → re-triage →
   verifikasi independen (`prompt hunt-verify`) → `report-writing`.

| Situasi | Muat |
|---|---|
| Recon/ingest, host sweep, baseline, pemetaan route | `methods/surface.md` + `web2-recon` |
| Paham unit, MODEL/HYP/ANOM | `methods/explore-first.md` |
| Akses/registrasi/akun, ACCESS MODE | `methods/access.md` + `account-provisioning` (bila akun) |
| 401/403/404, path normalization, 404→200 | `methods/restricted-bypass.md` + `hunt-parser-bypass` + `security-arsenal` |
| Validator vs konsumen berbeda (HPP, array/`includes`, `startsWith`, sanitasi→NFKC/potong, prefix reverse proxy) | `hunt-parser-bypass` §6c–6e |
| Endpoint ber-state (uang/identitas/role/kuota/upload/MFA) | `methods/flow-abuse.md` + `hunt-business-logic` (OTP/2FA: `web2-vuln-classes` `mfa-bypass`) |
| Parameter/ID/body/header (12 sumbu) | `methods/input-and-dos.md` + `input-validation` |
| App-layer DoS | `methods/input-and-dos.md` + `web2-vuln-classes` §27 |
| Source/JS/source map/APK/CI-CD | `methods/source-sast.md` + `source-audit` (+ `mobile-pentest`/`cicd-security`/`web2-recon`) |
| Radar non-classic, error/flag/hidden | `methods/radar.md` + `hunt-exceptional-conditions` |
| Lantai kelas per unit | `methods/floor-matrix.md` (+ alias `hunt-checklist`) |
| Closeout, open-set pass, coverage, handoff | `methods/closeout.md` |
| Payload benar tapi belum terbukti mendarat / redirect / loop request sama | `methods/exploit-completion.md` |
| Target pernah di-hunt / continuous scope / "apa yang berubah?" | `methods/regression.md` + `/hunt-diff` |
| Intake engagement sebelum probe pertama | `/hunt-intake` (+ `/hunt-scope-import`) |
| CVE/advisory/laporan publik untuk tech target | `/hunt-intel` |
| Validasi/triage/severity/chain/verify | `methods/validation.md` + `triage-validation` (pengetahuan) + `/hunt-chain` + `report-writing` (laporan, `/hunt-report`) |
| Kelas tanpa skill dedicated (CORS, CSRF, XXE, SQLi, JWT, SAML, smuggling, k8s, gRPC, …) | `web2-vuln-classes` §playbook per-kelas (`references/classes-index.md`) |
| Recon OSINT eksternal (CT, dork, identity fabric, SaaS publik, breach) | `offensive-osint` |
| VPN/edge appliance, vCenter, SharePoint on-prem, header NTLM anonim, CVE per versi produk | `redteam-enterprise` lapis 1 (`redteam-enterprise:vpn`/`vcenter`/`sharepoint`/`ntlm-info`/`exploit-research`) — gate kernel biasa |
| Engagement red team bertanda tangan (RoE) | `redteam-enterprise` lapis 2 (wajib `hunt_policy.py --require-redteam`) |
| IDOR/BOLA/BFLA | `hunt-idor-bac` |
| SSRF / URL fetch, renderer HTML→PDF | `hunt-ssrf` (§3b sink internal: `urllib data:`, pdfkit) + `argus` (OOB) |
| OAuth/OIDC/SSO/token | `hunt-oauth-oidc` + `hunt-session` |
| Session/cookie/JWT-as-session | `hunt-session` |
| DOM/postMessage/prototype pollution, CSS injection, XSS di bawah CSP, self-XSS | `hunt-dom` (Phase 4/8/9) |
| WebSocket | `hunt-websocket` |
| Host header / cache poison | `hunt-host-header` + `web2-vuln-classes` |
| SSTI / template → RCE | `hunt-ssti` (+ `hunt-python-web` untuk Django/Flask) |
| File upload / XML importer | `hunt-python-web` + `security-arsenal` (nama file: `hunt-parser-bypass` §6d) |
| SPA/JS bundle, shadow/zombie API | `hunt-spa-api` + `hunt-shadow-api` |
| Source map/.env/.git/secret | `hunt-source-leak` |
| Framework: Next/Node/Spring/Laravel/ASP.NET | skill `hunt-nextjs`/`hunt-nodejs`/`hunt-springboot`/`hunt-laravel`/`hunt-aspnet` |
| GraphQL | `graphql-audit` |
| Bot-management/WAF/CAPTCHA/TLS fingerprint | `hunt-antibot` (+ `resources/flaresolverr.md` untuk Cloudflare) |
| Request bertanda tangan/anti-bot | `client-reverse` |
| M365/Entra, Okta, cloud IAM | `m365-entra-attack` · `okta-attack` · `cloud-iam-deep` |
| Mobile APK/IPA | `mobile-pentest` (+ `redteam-enterprise:apk-pipeline`/`ios-pipeline`) |
| CI/CD, repo publik, dependency confusion | `cicd-security` (+ `redteam-enterprise:supply-chain-recon`) |
| Web3/DeFi | `web3-audit` (+ `meme-coin-audit` untuk token) |
| Kredensial/spray (hanya bila diminta) | `credential-attack` |
| Payload/bypass table/wordlist | `security-arsenal` |
| Bukti/screenshot/HAR ber-PII | `evidence-hygiene` |
| Laporan akhir | `report-writing` (Bugcrowd: `references/bugcrowd.md`) |
| Toolkit lokal/offline (wordlist, tool CLI tanpa API berbayar) | `bug-bounty` (`references/local-toolkit.md`) |
| Pola pikir, prioritisasi, anti-pattern, rotasi | `bb-methodology` |
| Playbook produk (ADFS/Citrix/Exchange/Jenkins/GitLab/…) | `resources/tech-playbooks.md` |
| Peta global & alias (non-normatif) | `resources/bughunting-map.md` |
| Teknik/bypass terbaru saat stuck | `resources/hunt-news.md` |

**Aturan.** Muat sebelum fase (bukan setelah stuck) · satu skill per kebutuhan · jangan dump
skill besar · agent harness opsional (semua gate bisa lewat skill/command) · konflik aturan:
kernel + metode menang.

**Gate yang memeriksa.** Tidak ada gate mesin khusus; kepatuhan routing terlihat dari
`HIT-ORIGIN`/`UNDERSTAND` dan kualitas baris `PROBES.md`.

**Rujukan.** `resources/bughunting-map.md` (peta global + alias) · `THIRD-PARTY-NOTICE.md`
(atribusi) · indeks section tiga skill besar.
