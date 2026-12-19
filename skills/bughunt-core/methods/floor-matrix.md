# floor-matrix — lantai kelas per unit surface

**Kapan dipakai.** Setelah `MODEL:` + HYP per unit (`explore-first.md`), untuk menutup sisa
yang belum tersentuh. Juga saat pindah unit/kelas. **Daftar ini lantai, bukan batas** —
temuan bernilai biasanya spesifik target dan tidak ada di baris mana pun.

**Pre-probe gates (berlaku semua baris).**
`ACCESS_MODE` tercatat · gate akses anonim (`access.md`) · baseline + pemetaan route
(`surface.md`) · scope check per host · severity medium+ (low hanya impact nyata/chain) ·
write mengikuti write-guard kernel (3 tingkat + penanda `poc-`/`hunter-test-`) · tiap kandidat HIT butuh PoC + `validation.md`.
Header program (mis. `X-Bug-Bounty`) dan UA/IP mengikuti `PROGRAM-RULES.md`.

**Cara pakai.** Pilih unit → salin baris applicable ke `PROBES.md` → eksekusi (muat skill di
kolom kanan) → catat `HIT/DEAD/N-A` + bukti. Unit exhausted hanya bila semua baris applicable
berstatus; matriks penuh tanpa HYP/ANOM = hunt kaku.

| Unit | Lantai kelas | Skill / pemilik |
|---|---|---|
| **Per target** (M1) | enum subdomain multi-sumber; live host/tech/port; crawl+wayback+JS; GTM; OSINT/dorks; API recon (swagger, versi, method); GraphQL fingerprint; S3/takeover/origin; CI/CD | `surface.md` · `web2-recon` · `hunt-source-leak` · `graphql-audit` · `cicd-security` |
| **Signup/login/session** (M2) | duplikat registrasi/case email; username terlarang; XSS nama/email; verifikasi email bypass; OTP default/reuse/brute; lockout normalization (`victim+1@`, `VICTIM@`); 2FA skip; reset token leak/array email; session flags/fixation; sibling credential-attach; rate-limit login/OTP/reset | `access.md` · `web2-vuln-classes` · `hunt-session` · `hunt-python-web` · `hunt-parser-bypass` |
| **Per ID/objek** (M3) | IDOR horizontal/vertikal; tambah param ID; rename param + pollution; verb/Content-Type swap; ekstensi + ID numerik/GUID/array/wildcard; write pada objek read-only; 401/403 klasik & modern; mass assignment 20–40 field | `hunt-idor-bac` · `hunt-parser-bypass` · `input-validation` · `restricted-bypass.md` |
| **Per parameter/input** (M4) | XSS reflected/stored/blind/DOM + WAF bypass; URL parser/redirect sink; SQLi error/boolean/time/union/second-order; SSTI polyglot→RCE; XXE (SVG/office/XML); CMDi obfuscation; LDAP/XPath/NoSQL operator; 12 sumbu; smuggling bila ada sinyal | `security-arsenal` · `input-validation` · `hunt-ssti` · `hunt-dom` · `hunt-parser-bypass` · `argus` |
| **Per param URL** (M5) | skema enum; OOB confirm dulu; localhost bypass ladder (desimal/oktal/hex/packed/IPv6/userinfo/rebinding/nip.io); cloud metadata; file/dict/gopher; open redirect bypass; upload-dari-URL | `hunt-ssrf` · `argus` · `security-arsenal` |
| **Per API** (M6) | hidden API/versi; JWT (alg-none, RS→HS, kid, jku/jwk/x5u, exp/aud); OAuth (code vs implicit, state, redirect_uri, scope); SAML; GraphQL (introspection, batching, alias IDOR, depth bounded); API key scope; Google `AIza` | `argus` · `hunt-oauth-oidc` · `graphql-audit` · `hunt-spa-api` · `hunt-shadow-api` |
| **Per upload** (M7) | extension ladder; Content-Type/magic/EXIF polyglot; `.htaccess`/zip-slip; SVG-stored-XSS/XXE; SSRF xlink; CSV injection; filename SQLi/LFI/XSS; XML importer XXE; metadata/PDF engine; akses webroot/AV/limit | `security-arsenal` · `hunt-python-web` · `hunt-parser-bypass` |
| **Per flow sensitif** (M8) | alur skip; coupon/poin/refund kombinasi; race limit-overrun (bounded); integritas harga/qty/saldo; trust relationship; chain A→B→C | `hunt-business-logic` · `flow-abuse.md` · `bug-bounty` §A→B→C |
| **Per app client** (M9) | postMessage origin/replay; DOM XSS sink; open redirect client; CSP bypass; CORS (credentialed); CSRF (state GET/SameSite/token); clickjacking/tabnabbing; request signing/anti-bot | `hunt-dom` · `web2-vuln-classes` · `argus` · `client-reverse` |
| **Per host** (M10) | header injection (Host/XFH/X-Original-URL); cache poison/deception; cloud (S3/takeover/origin/debug/.git/backup/version/EXIF); WAF bypass header; Transfer-Encoding case oracle; CMS/Jira | `web2-vuln-classes` · `web2-recon` · `argus` · `hunt-antibot` |
| **Kondisional** (M11) | secret di JS/docs (uji relevansi); mobile APK/IPA → decompile/deeplink/pinning; LLM prompt injection/system leak/generated-file XSS; kredensial via pipeline breach-check | `web2-recon` · `mobile-pentest` · `argus` · `credential-attack` |
| **Restricted route** (M12) | uji batas inline, bounded, `[WALL-xx]` ber-`E-<n>`; sweep 40 hanya bila diferensial | `restricted-bypass.md` |
| **Error/flag/hidden** (M13) | paksa error, bandingkan auth/unauth, cari flag/beta/debug | `radar.md` |
| **App-layer DoS** (M14) | ReDoS/width/depth/type/decompress/queue — bounded, policy | `input-and-dos.md` |
| **Source/SAST** (M15) | Semgrep + gitleaks/trufflehog; sink→source→endpoint→PoC | `source-sast.md` |
| **Flow abuse** (M16) | mutasi BTF minimum + NS; 12/12 untuk flow bernilai | `flow-abuse.md` |
| **Closeout** (M17) | gate coverage + residual + handoff; open-set pass adalah sinyal, bukan syarat PASS | `closeout.md` |

**Mode `fokus <kelas>`.** Kelas dipin, tetapi tiap unit surface yang disentuh tetap dapat
**probe silang singkat** (baris `SATELIT` di `PROBES.md`): endpoint ber-ID → 1× IDOR +
pemetaan route; input apa pun → minimal 1 sumbu input; param URL/redirect → quick SSRF +
open redirect. Fokus ≠ buta lintas kelas.

**Yang dicatat di ledger.** `PROBES.md` per unit: baris applicable + status + bukti;
`SATELIT` untuk probe silang.

**Gate yang memeriksa.** `probe_audit.py --all` (`OPEN`, `COVERAGE-GAP`, `QUEUE-STARVED`) dan
gate closeout `methods/closeout.md`.

**Rujukan.** Indeks HowToHunt per kelas: `resources/indeks-howtohunt.md`; peta skill:
`routing.md`; matriks lama (M1–M17) tetap tersedia sebagai alias `hunt-checklist`.
