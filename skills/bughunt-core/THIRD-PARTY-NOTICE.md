# Third-Party Notice — skill di direktori ini

File ini memenuhi kewajiban atribusi lisensi untuk skill pihak ketiga yang
dipakai di `../`. Jangan dihapus.

## 1. Claude-BugHunter (upstream utama)

- Repo: https://github.com/elementalsouls/Claude-BugHunter
- Author: Sachin Sharma (ElementalSoul)
- Commit yang dipakai: `4a2d93e887fa4dfdc91da78bd614418b5837b535` (2026-11-11)
- Lisensi: kode (`.py`, `.sh`) = MIT (`LICENSE`); konten skill, wordlist,
  regex, rubrik (`.md`) = **CC BY 4.0** (`LICENSE-CONTENT`).
- Perubahan yang dilakukan saat dipasang di sini: isi skill **tidak diubah**;
  hanya ditambahkan satu baris catatan routing lokal di bawah frontmatter.
  Tidak ada klaim kepemilikan atas konten upstream.

### 1a. Skill yang diport apa adanya (17)

| Skill lokal | Upstream (path) | Baris |
|---|---|---|
| `hunt-shadow-api` | `skills/hunt-shadow-api/SKILL.md` | 153 |
| `hunt-spa-api` | `skills/hunt-spa-api/SKILL.md` | 123 |
| `hunt-source-leak` | `skills/hunt-source-leak/SKILL.md` | 301 |
| `hunt-exceptional-conditions` | `skills/hunt-exceptional-conditions/SKILL.md` | 67 |
| `hunt-session` | `skills/hunt-session/SKILL.md` | 298 |
| `hunt-dom` | `skills/hunt-dom/SKILL.md` | 279 |
| `hunt-host-header` | `skills/hunt-host-header/SKILL.md` | 265 |
| `hunt-websocket` | `skills/hunt-websocket/SKILL.md` | 285 |
| `hunt-nextjs` | `skills/hunt-nextjs/SKILL.md` | 255 |
| `hunt-nodejs` | `skills/hunt-nodejs/SKILL.md` | 219 |
| `hunt-springboot` | `skills/hunt-springboot/SKILL.md` | 241 |
| `hunt-laravel` | `skills/hunt-laravel/SKILL.md` | 211 |
| `hunt-aspnet` | `skills/hunt-aspnet/SKILL.md` | 277 |
| `m365-entra-attack` | `skills/m365-entra-attack/SKILL.md` | 384 |
| `okta-attack` | `skills/okta-attack/SKILL.md` | 397 |
| `cloud-iam-deep` | `skills/cloud-iam-deep/SKILL.md` | 521 |
| `evidence-hygiene` | `skills/evidence-hygiene/SKILL.md` | 376 |

### 1b. Skill lokal turunan (sudah ada sebelum port ini)

Skill berikut juga diturunkan dari upstream yang sama (sebagian besar isinya
identik), lalu disesuaikan dengan kontrak lokal. Atribusi ini berlaku surut:

`bb-methodology` · `bug-bounty` · `web2-recon` · `web2-vuln-classes` ·
`security-arsenal` · `triage-validation` · `report-writing` ·
`meme-coin-audit` · `web3-audit`

### 1c. Adopsi v2.3.0 (commit upstream `54a615a`)

Konten `.md` = **CC BY 4.0** (Sachin Sharma / elementalsouls); kode = **MIT**. Setiap file
konten yang diadopsi membawa header `> Diadopsi dari Claude-BugHunter …` yang menyebut sumber
dan bahwa rujukan skill/command disesuaikan. Perubahan: rujukan nama skill/command diganti ke
padanan pack ini, header kontrak/atribusi ditambahkan, path layout disesuaikan; isi teknis
tidak diubah kecuali disebut.

| Lokal | Upstream |
|---|---|
| `web2-vuln-classes/references/classes/<kelas>.md` (41) | `skills/hunt-<kelas>/SKILL.md` |
| `web2-vuln-classes/references/patterns/<kelas>.md` (49) | `docs/disclosed-reports/*.md` |
| `redteam-enterprise/references/*.md` (12) + `SKILL.md` router (baru, ditulis lokal) | `redteam-mindset`, `mid-engagement-ir-detection`, `enterprise-vpn-attack`, `vmware-vcenter-attack`, `hunt-sharepoint`, `hunt-ntlm-info`, `apk-redteam-pipeline`, `ios-redteam-pipeline`, `supply-chain-attack-recon`, `exploit-research`, `redteam-report-template`, `hunt-dispatch` |
| `offensive-osint/` (+ `references/osint-methodology.md`, `references/scope-triage.md`; skrip MIT) | `skills/offensive-osint/`, `osint-methodology`, `recon-scope-triage` |
| `report-writing/references/bugcrowd.md` | `bugcrowd-reporting` |
| `bug-bounty/references/local-toolkit.md` | `bb-local-toolkit` |
| `bughunt-core/resources/{exploit-completion,intake-grill,regression-hunting}.md` | `exploit-completion`, `grill-me`, `regression-hunting` |
| `bughunt-core/scripts/scope_check.py` (hardening, ditulis ulang) | `engine/scope.py` |
| `bughunt-core/scripts/scope_import.py` | `cbh/scope_import.py` (parser apa adanya; output → `scope.json`) |
| `bughunt-core/scripts/surface_map.py` | `engine/recon.py` (classify) + `engine/skill_map.py` |
| `bughunt-core/scripts/hunt_diff.py` | `engine/diff.py` |
| `bughunt-core/scripts/corroborate.py` | `engine/verifier.py` |
| `bughunt-core/scripts/hunt_memory.py` (ditulis ulang, konsep) | `engine/memory.py`, `engine/attack_metrics.py` |
| `mcp/hackerone/server.py` | `mcp/hackerone/server.py` |
| `eval/` | `eval/` |
| `scripts/lint_skills.py`, `scripts/scan_identifiers.py`, `scripts/refresh_cve_index.py`, `.githooks/pre-commit`, `scripts/tests/test_{hackerone_mcp,h1_reference,dashboard_h1,scan_identifiers}.py` | file sejenis di `scripts/`, `.githooks/`, `tests/` |

Tidak diadopsi (alasan): engine agent `engine/agent.py`/`engine.py` (pack ini memakai harness
agent sendiri + gate), installer & workflow publish/star-history/sponsor, `research/`,
verification lab docs, `docs/` situs, dan 26 skill sefondasi yang versi lokalnya lebih baru.

## 2. BugBountySkills

- Repo: https://github.com/0xN0RMXL/BugBountySkills (MIT)
- Status: **tidak dipasang** sebagai skill. Repo ini bukan format Agent Skills
  (tidak ada `SKILL.md`/frontmatter) dan tidak punya mekanisme auto-load.
  Dipakai hanya sebagai bahan rujukan bila diperlukan.

## 3. Routing map — nama upstream → skill lokal

Skill upstream sering menyebut skill lain yang tidak dipasang di sini (karena
kelasnya sudah dikonsolidasikan). Saat sebuah skill menulis "load `hunt-x`",
pakai padanan lokal berikut.

**Aturan precedence:** jika nama yang disebut juga ada sebagai skill lokal,
**skill lokal itu yang dipakai** — tabel ini hanya untuk nama yang benar-benar
tidak terpasang. Contoh: `hunt-session` ada di lokal, jadi tetap
`hunt-session`, bukan `web2-vuln-classes`.

| Disebut upstream | Padanan lokal |
|---|---|
| **Sejak v2.3.0:** `hunt-<kelas>` apa pun yang tidak ada sebagai skill lokal | `web2-vuln-classes:<kelas>` = `web2-vuln-classes/references/classes/<kelas>.md` (indeks `references/classes-index.md`); red team → `redteam-enterprise:<ref>`. Baris di bawah = padanan lama, tetap berlaku sebagai pelengkap. |
| `hunt-idor`, `hunt-auth-bypass`, `hunt-ato`, `hunt-mfa-bypass` | `hunt-idor-bac`; `web2-vuln-classes` (§IDOR, §Broken Auth/Access Control, §ATO, §MFA) |
| `hunt-session` | `hunt-session` (lokal); fallback `web2-vuln-classes` §Broken Auth/Access Control |
| `hunt-xss`, `hunt-html-injection`, `hunt-clickjacking`, `hunt-csrf`, `hunt-cors`, `hunt-open-redirect` | `web2-vuln-classes`, `security-arsenal` |
| `hunt-dom` | `hunt-dom` (lokal); fallback `web2-vuln-classes` §3 (XSS) / §22 (CSS) |
| `hunt-sqli`, `hunt-nosqli`, `hunt-ssti`, `hunt-xxe`, `hunt-lfi`, `hunt-rce`, `hunt-deserialization` | `web2-vuln-classes`, `security-arsenal`, `argus` (blind/OOB) |
| `hunt-ssrf`, `hunt-cloud-misconfig` | `web2-vuln-classes`, `security-arsenal`, `cloud-iam-deep` |
| `hunt-host-header` | `hunt-host-header` (lokal); fallback `web2-vuln-classes` §18 (cache poisoning) |
| `hunt-api-misconfig`, `hunt-grpc` | `web2-vuln-classes` (§API misconfig), `input-validation` |
| `hunt-shadow-api`, `hunt-spa-api` | `hunt-shadow-api` (lokal), `hunt-spa-api` (lokal); fallback `web2-vuln-classes` §12 |
| `hunt-graphql`, `hunt-fintech-graphql` | `graphql-audit` |
| `hunt-jwt-crypto`, `hunt-oauth`, `hunt-saml` | `web2-vuln-classes`, `security-arsenal` |
| `hunt-llm-ai`, `hunt-rag-vector` | `web2-vuln-classes` (§LLM/AI ASI01–ASI10), `argus` |
| `hunt-business-logic`, `hunt-race-condition` | `web2-vuln-classes`, `input-validation` |
| `hunt-file-upload` | `web2-vuln-classes` (§File Upload) |
| `hunt-source-leak` | `hunt-source-leak` (lokal), `source-audit` |
| `hunt-cicd`, `supply-chain-attack-recon` | `cicd-security` |
| `hunt-subdomain`, `recon-scope-triage`, `offensive-osint`, `osint-methodology` | `web2-recon` |
| `hunt-k8s`, `hunt-tls-network`, `hunt-ntlm-info`, `hunt-sharepoint` | `web2-vuln-classes` (cloud/infra), `cloud-iam-deep` |
| `google-workspace-attack` | `m365-entra-attack`, `cloud-iam-deep` |
| `hunt-cache-poison`, `hunt-http-smuggling`, `hunt-brute-force`, `hunt-captcha-bypass`, `hunt-forgot-password` | `web2-vuln-classes`, `credential-attack` |
| `hunt-dispatch`, `hunt-misc`, `bb-local-toolkit`, `redteam-mindset` | `bb-methodology`, `hunt-checklist` |
| `bugcrowd-reporting`, `redteam-report-template` | `report-writing`, `evidence-hygiene` |
| `hunt-exceptional-conditions` | `hunt-exceptional-conditions` (lokal) |
| `triage-validation`, `report-writing`, `web2-recon`, `security-arsenal`, `bug-bounty` | skill lokal dengan nama sama |

Catatan: skill lokal adalah **satu-satunya sumber kebenaran** untuk aturan
operasional (gate `gate akses anonim`, write-guard `poc-`, state file, severity
filter). Skill ported tidak boleh menimpa aturan itu — lihat
`contract.md` dan `contract.md`.

## 4. Field tips 2026-11 (thread X)

`skills/bughunt-core/resources/field-tips-2026-11.md` merangkum tips/teknik dari
thread publik X. Ringkasan faktual + sitasi per sumber; bukan reproduksi penuh.

| Penulis | Topik | URL |
|---|---|---|
| Mehul Panchal (@CyberMehul) | SSTI recon -> RCE | https://x.com/CyberMehul/status/2123749699052327394 |
| A_Wa3r (@A_Wa3r) | WAF evasion (backslash / IFS / hex / wildcard) | https://x.com/A_Wa3r/status/2123600884080980257 |
| aacle_ (@aacle_) | WAF detection-side normalization | https://x.com/aacle_/status/2123409665841418568 |
| Intigriti (@intigriti) | OTP lockout via email normalization | https://x.com/intigriti/status/2123357627925094670 |
| taylorjacqhawk (@taylorjacqhawk) | Static-extension 401 bypass | https://x.com/taylorjacqhawk/status/2122884620316475827 |
| BRuteLogic (@BRuteLogic) | Server-side prototype pollution polyglot | https://x.com/BRuteLogic/status/2122692483754979435 |
| SirBagoza (@SirBagoza) | Dot-ampersand path traversal | https://x.com/SirBagoza/status/2122866976183710164 |
| darkshadow2bd (@darkshadow2bd) | RCE via PDF metadata | https://x.com/darkshadow2bd/status/2122229634125426943 |
| Bugcrowd / bsysop (@Bugcrowd) | Google Tag Manager recon | https://x.com/Bugcrowd/status/2121578654031380504 |
| Web Security Academy (@WebSecAcademy) | SSRF localhost encodings | https://x.com/WebSecAcademy/status/2119162980579344420 |
| Luke Stephens (@hakluke) | nip.io wildcard DNS for SSRF | https://x.com/hakluke/status/2118664555114951019 |
| p0psec (@p0psec) | Indirect prompt injection to XSS | https://x.com/p0psec/status/2118458397729473017 |
| Godfather Orwa (@GodfatherOrwa) | Google API key impact (Identity Toolkit) | https://x.com/GodfatherOrwa/status/2107789534251438481 |

Konten asli milik penulis masing-masing; dipakai sebagai rujukan teknis dengan
atribusi. Tidak ada klaim kepemilikan.

## 5. Write-up 2026-12

`skills/bughunt-core/resources/field-tips-2026-12.md` merangkum write-up publik.
Ringkasan faktual + sitasi; bukan reproduksi penuh.

| Penulis / sumber | Topik | URL |
|---|---|---|
| mushroom.cat | URL parser quirk → DOM XSS → ATO | https://mushroom.cat/bugbounty/one-link-account-takeover-url-parser-xss |
| Shady Farouk | XSS payload splitting | https://medium.com/@shadyfarouk1986/advanced-xss-filter-bypass-methods-using-payload-splitting-c8e32497461a |
| Simon Koeck | Django template → RCE (Formbox) | https://simonkoeck.com/writeups/google-formbox-django-template-rce |
| Simon Koeck | Flask signed cookie → pickle RCE (DevSite) | https://simonkoeck.com/writeups/google-devsite-flask-session-pickle-rce |
| Simon Koeck | React RSC quadratic DoS | https://simonkoeck.com/writeups/react-rsc-formdata-event-loop-dos |
| Simon Koeck | n8n prototype pollution → RCE | https://simonkoeck.com/writeups/n8n-gsuiteadmin-prototype-pollution-rce |
| Simon Koeck | h3 TE case-sensitivity smuggling | https://simonkoeck.com/writeups/h3-transfer-encoding-request-smuggling |
| Simon Koeck | Tolgee XXE via translation import | https://simonkoeck.com/writeups/tolgee-xxe-translation-import |

Konten asli milik penulis masing-masing; dipakai sebagai rujukan teknis dengan
atribusi. Tidak ada klaim kepemilikan.
