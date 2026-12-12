---
name: hunt-checklist
description: "Probe-exhaustion checklist untuk bug bounty hunting — matriks ceklis per endpoint/host/fitur agar tidak ada metode uji yang kelewat, termasuk gate bypass 401/403/404 (M12), error handling/feature flag/hidden functionality (M13), app-layer DoS bounded (M14), source/SAST analysis (M15), flow abuse/BTF-12 + negative space (M16), closeout/coverage audit (M17), dan coverage matrix + residual risk. Muat di awal hunt tiap target (setelah recon), saat pindah kelas vuln, dan sebelum mengklaim surface exhausted. Sumber metodologi: HowToHunt (KathanP19), dilengkapi overlay Principal Engineer. Terintegrasi dengan state file hunt (PROBES.md) dan me-routing tiap baris ke skill spesialis yang tepat."
---

# Hunt Checklist — matriks probe anti-miss (berbasis HowToHunt)

Skill pendamping seluruh workflow hunting. Tugasnya: memastikan **lantai minimum** — setiap unit surface (endpoint/host/fitur) sudah tersentuh metode umum yang relevan sebelum dinyatakan exhausted. Bukan pengganti skill spesialis — skill ini yang memanggil mereka per baris.

> **Matriks ini LANTAI, bukan batas (kontrak §25).** Ia hanya menjawab "apakah
> metode umum sudah dicoba?", bukan "apakah target sudah dipahami?". Temuan
> bernilai biasanya spesifik target (route yang hanya dijaga di client, flag
> beta, tag GTM, field tersembunyi) dan tidak ada di baris mana pun. Jalankan
> **explore-first** dulu per unit (`../bughunt-core/methods/explore-first.md`:
> OBSERVE → `MODEL:` → ≥3 `[HYP-xx] (dari: …)` → `[ANOM-xx]`), baru matriks ini
> untuk menutup sisa. Matriks penuh tanpa HYP/ANOM = hunt kaku.

Sumber metodologi: [HowToHunt](https://kathan19.gitbook.io/howtohunt) (KathanP19, CC/community). Indeks lengkap ada di §7. Tiap baris matriks mencantumkan panduan asal + skill yang di-load untuk eksekusi.

## §0 Cara pakai (wajib)

1. **Pilih unit surface**: satu endpoint, satu host, atau satu fitur (mis. `POST /api/search`, `oauth.<provider>.<target>`, flow signup).
1b. **Pahami dulu**: OBSERVE (view-source, JS/source map, spec, sink, GTM, flow, error) → `MODEL:` → ≥3 HYP berasal-observasi, diuji sebelum matriks. Gate `UNDERSTAND` menahan host P1/P2 yang dilewati langkah ini.
2. **Salin matriks yang relevan** dari §2 ke `PROBES.md` di direktori target (satu seksi per unit).
3. **Eksekusi per baris**: jalankan probe-nya (load skill di kolom Route bila perlu), catat hasil dengan kode status §3 + bukti.
4. **Gate**: unit dinyatakan exhausted HANYA bila semua baris applicable berstatus HIT/DEAD/N-A. Klaim "tidak ada bug" tanpa matriks lengkap = dilarang.
5. **Sinkron state**: tiap 5 siklus update `PROBES.md` + `NEXT.md` + `DEADENDS.md` seperti file state lain.
6. **Mode fokus (`fokus <kelas>`)** — kelas dipin, surface completion boleh dipinjam, TAPI tiap unit surface yang disentuh tetap wajib dapat **probe silang singkat** (baris `SATELIT` di `PROBES.md`): (a) endpoint ber-ID/objek → 1× IDOR + route oracle; (b) input apa pun → minimal 1 sumbu `input-validation`; (c) param URL/redirect → quick SSRF + open redirect. Fokus ≠ buta lintas kelas.
7. **No voluntary stop** — selama masih ada baris `OPEN` yang feasible, jangan menutup turn dengan ringkasan; jalankan probe berikutnya di turn yang sama. Berhenti hanya di Surface Completion Gate atau blocker valid (§0B hunt-core).

## §1 Pre-probe gates (berlaku untuk SEMUA baris)

- [ ] ACCESS MODE tercatat (RICH/PARTIAL/UNAUTH) — tanpa ini jangan mulai.
- [ ] **UNAUTH-FIRST gate**: belum ada akun → sweep anonim dulu. Registrasi/pembuatan akun HANYA setelah checklist U1–U8 (skills/bughunt-core/methods/access.md) lulus dan dicatat `UNAUTH_EXHAUSTED: ya` di `NEXT.md`. Menguji flow signup/login sebagai attack surface tetap boleh tanpa akun.
- [ ] **FASE U = hunt aktif**: selama gate terbuka, tiap unit surface tetap menjalankan matriks applicable dari M1–M17 — termasuk injeksi (XSS/DOM/postMessage, SQLi/NoSQLi/SSTi/CMDi/XXE/SSRF/LFI, ReDoS), app-layer DoS bounded (M14), source/SAST bila source/JS/APK tersedia (M15), flow abuse BTF inline (M16) pada flow anonim ber-state, 12 sumbu `input-validation`, dan business logic pada flow anonim. Endpoint terdaftar saja ≠ exhausted.
- [ ] Baseline calibration: probe 1 path random per host SEBELUM sweep; status tanpa baseline = noise.
- [ ] Route oracle: sweep GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD; `405` + `Allow:` = route ADA, uji tiap verb.
- [ ] Header `X-Bug-Bounty: <username>` di semua traffic (catat IP/UA/username untuk testing details).
- [ ] Severity filter: medium/high/critical; low hanya bila impact nyata/chainable (cek skip-list program dulu).
- [ ] Write-guard: write HANYA di akun test sendiri + penanda `poc-`; data user lain read-only; payment/webhook/STS-token endpoint jangan disentuh destruktif.
- [ ] Setiap kandidat HIT wajib PoC + `triage-validation` sebelum ditulis jadi laporan. "Could potentially" dilarang.

## §2 Matriks probe

Legenda kolom Route: skill yang di-load sebelum eksekusi baris itu. `HTH:` = panduan HowToHunt.

### M1 — Recon & attack-surface (per target)

- [ ] Enum subdomain multi-sumber (subfinder, Chaos, cert/CT, brute terkurasi) → Route: `web2-recon` → HTH: [subdomain_enum](https://kathan19.gitbook.io/howtohunt/recon/subdomain_enumeration.md), [workflow](https://kathan19.gitbook.io/howtohunt/recon/workflow.md)
- [ ] Live host + tech fingerprint + port service non-HTTP (httpx/dnsx/naabu) → Route: `web2-recon`
- [ ] Crawl + wayback/gau + JS harvesting (`jsluice`/`sourcemapper`) → Route: `web2-recon`
- [ ] JS bundle mining: endpoint, API key, hidden param, komentar TODO → Route: `client-reverse` (bila signed) → HTH: [code-review](https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md)
- [ ] GTM: temukan `GTM-XXXXXXX` di HTML → fetch `https://www.googletagmanager.com/gtm.js?id=...` → hidden subdomain/URL/secret → Route: `web2-recon`, `hunt-source-leak` Phase 8
- [ ] OSINT: GitHub dorks, Google dorks, Shodan/Censys, Pastebin, mobile app (APK/IPA) → Route: `web2-recon`, `mobile-pentest` → HTH: [github-dorks](https://kathan19.gitbook.io/howtohunt/sensitive-info-leaks/github_dorks_all.md), [google-dorks](https://kathan19.gitbook.io/howtohunt/sensitive-info-leaks/google_dorks.md)
- [ ] API recon: swagger/openapi, `.well-known`, versi v1/v2/v3, metode POST/PUT/DELETE tiap rute → Route: `web2-recon` → HTH: [hidden-api](https://kathan19.gitbook.io/howtohunt/api-testing/hidden_api_functionality_exposure.md), [reverse-api](https://kathan19.gitbook.io/howtohunt/api-testing/reverse_engineer_an_api.md)
- [ ] GraphQL fingerprint (graphw00f) + introspection + clairvoyance → Route: `graphql-audit` → HTH: [graphql](https://kathan19.gitbook.io/howtohunt/graphql/graphql.md)
- [ ] S3/bucket + takeover/dangling CNAME + origin IP → Route: `web2-recon` → HTH: [s3](https://kathan19.gitbook.io/howtohunt/misconfigurations/s3-bucket_misconfig.md), [takeover-easy](https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md), [takeover-detail](https://kathan19.gitbook.io/howtohunt/subdomain-takeover/subdomain_takeover.md), [find-origin](https://kathan19.gitbook.io/howtohunt/find-origin-ip/findorigin.md)
- [ ] CI/CD: workflow injection, pull_request_target, self-hosted runner, secret di log → Route: `cicd-security`

### M2 — Signup / login / session (uji flow anonim; membuat akun = last resort)

- [ ] Duplicate registration + case-variant email (abc@ vs Abc@) → Route: `web2-vuln-classes` → HTH: [signup](https://kathan19.gitbook.io/howtohunt/sign-up-functionality/hunting_for_bugs_in_signup_feature.md)
- [ ] Username terlarang (index.php, login.php, admin) → path hijack → Route: `web2-vuln-classes` → HTH: [signup](https://kathan19.gitbook.io/howtohunt/sign-up-functionality/hunting_for_bugs_in_signup_feature.md)
- [ ] XSS di username/email/nama saat registrasi (+ blind via collaborator) → Route: `security-arsenal` → HTH: [signup](https://kathan19.gitbook.io/howtohunt/sign-up-functionality/hunting_for_bugs_in_signup_feature.md), [xss](https://kathan19.gitbook.io/howtohunt/xss/xss.md)
- [ ] Email verification bypass: forced browsing, manipulasi respons, tukar link verifikasi antar-akun → Route: `web2-vuln-classes` → HTH: [signup](https://kathan19.gitbook.io/howtohunt/sign-up-functionality/hunting_for_bugs_in_signup_feature.md)
- [ ] OTP: default (111111/123456/000000), bocor di respons, reuse OTP lama, manipulasi respons, brute-force bila tanpa rate-limit → Route: `web2-vuln-classes` → HTH: [otp](https://kathan19.gitbook.io/howtohunt/authentication-bypass/otp_bypass.md), [rate-limit](https://kathan19.gitbook.io/howtohunt/rate-limit/rate_limit.md)
- [ ] OTP lockout normalization: `victim+1@`, `victim(1)@`, `VICTIM@`, `v.i.c.t.i.m@`, varian nomor telepon → cek counter rate-limit terpisah dari lookup; bounded, akun sendiri → Route: `hunt-parser-bypass` §4, `web2-vuln-classes` §19
- [ ] 2FA/MFA: skip-2FA langsung ke /dashboard, manipulasi respons, forced profile linking, absennya `state` → Route: `web2-vuln-classes` → HTH: [2fa](https://kathan19.gitbook.io/howtohunt/mfa-bypass/mfa_bypasses.md), [2fa-bypass](https://kathan19.gitbook.io/howtohunt/mfa-bypass/2fa_bypass.md)
- [ ] Password reset: token bocor via Referer, array-email takeover, OTP reset brute-force, ganti email+password via API, manipulasi respons → Route: `web2-vuln-classes` → HTH: [reset-flaws](https://kathan19.gitbook.io/howtohunt/password-reset-functionality/password_reset_flaws_by_sm4rty.md), [reset-leak](https://kathan19.gitbook.io/howtohunt/password-reset-functionality/password_reset_token_leakage.md), [reset-ato](https://kathan19.gitbook.io/howtohunt/password-reset-functionality/account_takeover_by_password_reset_functionality.md)
- [ ] Session: flag cookie, scope, durasi, multi-session, randomness, token baru saat login/logout, session puzzling, fixation → Route: `web2-vuln-classes` → HTH: [session](https://kathan19.gitbook.io/howtohunt/broken-auth-and-session-management/session_based_bugs.md), [checklist-auth](https://kathan19.gitbook.io/howtohunt/checklist/web-application-pentesting-checklist.md)
- [ ] Sibling credential-attach: `addLogin`/`link`/`connect` vs `changeEmail`/`changePassword` — cek re-auth per operasi; Flask signed cookie decode → forge/pickle → Route: `web2-vuln-classes` §13 Path 6, `hunt-python-web` §5, `hunt-session` Phase 11
- [ ] Rate-limit login/OTP/reset: testem HEAD/verb-tamper, spoof header IP, tambah `/`, ubah UA/cookie → Route: `web2-vuln-classes` → HTH: [ratelimit-bypass](https://kathan19.gitbook.io/howtohunt/rate-limit/ratelimitbypass.md)

### M3 — Access control / IDOR (per ID/endpoint objek)

- [ ] Ganti ID milik sendiri → milik user lain (horizontal) + peran lain (vertikal) → Route: `hunt-idor-bac` → HTH: [idor](https://kathan19.gitbook.io/howtohunt/idor/idor.md)
- [ ] Tambah param ID ke request yang tak punya (`?user_id=...`) → HTH: [idor tc-1](https://kathan19.gitbook.io/howtohunt/idor/idor.md)
- [ ] Ganti nama param (account_id→album_id) + parameter pollution (`?id=self&id=victim`) → HTH: [idor tc-2/3](https://kathan19.gitbook.io/howtohunt/idor/idor.md)
- [ ] Ganti verb (POST→PUT/DELETE, GET→POST) + ganti Content-Type (xml/json/form) → HTH: [idor tc-4/5](https://kathan19.gitbook.io/howtohunt/idor/idor.md)
- [ ] Ekstensi file (.json/.xml/.config) + ID numerik vs GUID vs string + array (`{"id":[19]}`) + wildcard (`*`) → HTH: [idor tc-6/7/8/9](https://kathan19.gitbook.io/howtohunt/idor/idor.md)
- [ ] Fitur baru + aksi tulis di objek read-only (PUT harga/qty) → HTH: [idor tc-10](https://kathan19.gitbook.io/howtohunt/idor/idor.md)
- [ ] 403/401 bypass klasik: `/*`, `/./`, `/%2f/`, trailing `/`, HTTP→HTTPS, header X-Forwarded-For/X-Rewrite-Url → Route: `web2-vuln-classes` → HTH: [403](https://kathan19.gitbook.io/howtohunt/status-code-bypass/403bypass.md), [status-bypass](https://kathan19.gitbook.io/howtohunt/status-code-bypass/status_code_bypass.md)
- [ ] 403/401 bypass modern (2024–2026): `?/x=.js` static-suffix, `%3f/%23` canonicalization, `;/`+`..;/` matrix, `%2f` parser-differential, trusted-header SSO (`X-Forwarded-User`, `X-Auth-Request-User`, `X-WEBAUTH-USER`), IP-allowlist spoof pakai egress IP target, `--request-target` absolute-form, JWT alg-none/HS256-key-confusion → Route: `security-arsenal` §"401/403 Bypass — Family Modern" (wajib catat 401→404/405 = peta, bukan HIT; 200+data = HIT)
- [ ] Mass assignment 20–40 field + null/empty/duplicate/type-confusion per field → Route: `input-validation`

### M4 — Injection (per parameter/input)

- [ ] XSS: reflected (gau+GF+dalfox), stored (nama/alamat/upload/komentar), blind (collaborator), DOM (sink audit), WAF bypass (case/newline/double-encode/recursive/polyglot) → Route: `security-arsenal` → HTH: [xss](https://kathan19.gitbook.io/howtohunt/xss/xss.md), [xss-bypass](https://kathan19.gitbook.io/howtohunt/xss/xss_bypass.md), [csp](https://kathan19.gitbook.io/howtohunt/xss/bypass_csp.md), [postmessage-xss](https://kathan19.gitbook.io/howtohunt/xss/post_message_xss.md)
- [ ] URL parser / redirect sink: `next_url` → `javascript:`/`data:`/`lol:javascript:`; `new URL(v,base).pathname` differential; WAF token split (`'jav'+'ascript:'`, `\x3c`, `'dat'+'a:'`, `window.name`) → Route: `hunt-dom` Phase 7, `hunt-parser-bypass` §3b
- [ ] SQLi: error/boolean/time/union + WAF bypass + second-order → Route: `security-arsenal`, `argus` (blind/OOB) → HTH: [sqli](https://kathan19.gitbook.io/howtohunt/sqli/sql_injection.md)
- [ ] SSTI: high-value sink (email/notification builder, PDF/invoice/report exporter, legacy SSR/CMS, webhook formatter, AI prompt wrapper) → polyglot `${{<%[%'"}}%\` + `{{7*7}}`/`${7*7}`/`<%= 7*7 %>`/`#{7*7}`/`*{7*7}`; blind = OOB/time/error oracle; RCE benign + WAF bypass `|attr` → Route: `hunt-ssti`, `security-arsenal` → HTH: [ssti](https://kathan19.gitbook.io/howtohunt/ssti/ssti.md)
- [ ] Django: `{{6|add:7}}` → 13 / `{% if 1 %}`; custom tag second render; context Path/record/generator → `sys.modules` → RCE → Route: `hunt-python-web` §3, `hunt-ssti` §4b
- [ ] XXE: SVG/XML/office upload, file://, expect://, billion-laughs (bounded 1–2 req) → Route: `security-arsenal`, `argus` (OOB) → HTH: [xxe](https://kathan19.gitbook.io/howtohunt/xxe/xxe_methods.md)
- [ ] Command/OS injection: `;sleep`, `$()`, backtick di filename/param; WAF bypass obfuscation `e\c\h\o$IFS-e$IFS'\x63...'|/???/\b**\h`; bounded, no destructive → Route: `security-arsenal`, `hunt-parser-bypass` §3
- [ ] LDAP/XPath/NoSQL operator (`{"$ne":null}`, `$where`, `||`) di field ID/login → Route: `input-validation`, `argus` (NoSQL)
- [ ] 12-sumbu input-validation per param (type/coercion/boundary/size/struktur/array/encoding/whitespace/duplikat/nama-field/content-type) → Route: `input-validation`
- [ ] HTTP smuggling (CL.TE/TE.CL/H2.CL) + verb tampering + splitting (hanya bila ada sinyal diferensial) → Route: `web2-vuln-classes` → HTH: [desync](https://kathan19.gitbook.io/howtohunt/http-desync-attack/http_desync.md)

### M5 — SSRF / URL-fetch / redirect (per param URL)

- [ ] Skema Enum param URL (url/redirect/next/image/proxy/q/path/callback — daftar HTH) → Route: `hunt-ssrf`, `security-arsenal` → HTH: [ssrf](https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md), [blind-ssrf](https://kathan19.gitbook.io/howtohunt/ssrf/blind_ssrf.md)
- [ ] OOB confirm via collaborator/interactsh DULU sebelum klaim → Route: `argus`
- [ ] Localhost bypass ladder: 127.0.0.1 → [::] → desimal (`2130706433`) → oktal dotted (`0177.0.0.1`) **dan packed** (`017700000001`) → hex dotted/packed (`0x7f000001`) → `127.1` / `127.0.0.0` → IPv6-embed → URL-encode → userinfo `@`/`#` → DNS rebinding → wildcard DNS `*.nip.io` / `sslip.io` (`127.0.0.1.nip.io`, `169.254.169.254.nip.io`) → HTH: [ssrf](https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md)
- [ ] Cloud metadata (169.254.169.254 AWS/GCP/Azure/Oracle/Alibaba + 100.100.100.200) + file:// + dict/gopher bila didukung → HTH: [ssrf](https://kathan19.gitbook.io/howtohunt/ssrf/ssrf.md)
- [ ] Open redirect: skema `?url=evil`, bypass regex via `target.evil.com`, backslash, `@`, `#`, `//`, parameter pollution → Route: `security-arsenal` → HTH: [openredirect-trick](https://kathan19.gitbook.io/howtohunt/open-redirection/find_openredirect_trick.md), [openredirect-bypass](https://kathan19.gitbook.io/howtohunt/open-redirection/open_redirection_bypass.md)
- [ ] Upload-dari-URL / SVG image xlink:href → SSRF/XXE (lihat M7) → HTH: [file-upload](https://kathan19.gitbook.io/howtohunt/file-upload-bypass/file_upload.md)

### M6 — API / JWT / OAuth / GraphQL (per API)

- [ ] Hidden function: fuzz path (wordlist API), versi v1/v2/v3, swagger/openapi, metode tiap rute → Route: `web2-recon` → HTH: [hidden-api](https://kathan19.gitbook.io/howtohunt/api-testing/hidden_api_functionality_exposure.md)
- [ ] JWT: alg-none, RS256→HS256, crack secret, kid (traversal/SQLi/CMD), jku/jwk/x5u, exp/aud/nbf → Route: `argus` → HTH: [jwt](https://kathan19.gitbook.io/howtohunt/jwt-attack/jwt.md)
- [ ] OAuth: tentukan code vs implicit; implicit→ganti email/token; state hilang (linking CSRF); redirect_uri→webhook (curi code); scope escalation → Route: `hunt-oauth-oidc` → HTH: [oauth](https://kathan19.gitbook.io/howtohunt/oauth/oauth.md), [oauth-hunting](https://kathan19.gitbook.io/howtohunt/oauth/oauth-2.0-hunting-methodology.md)
- [ ] SAML bila ada: XSW, comment injection, signature stripping → Route: `web2-vuln-classes`
- [ ] GraphQL: introspection, clairvoyance, batching, aliasing-IDOR, depth bomb (bounded) → Route: `graphql-audit` → HTH: [graphql](https://kathan19.gitbook.io/howtohunt/graphql/graphql.md)
- [ ] API key: scope check (pola Algolia: attributesToRetrieve `*`, filter/facet atribut internal, index kedua, dev key di source map) → Route: `web2-vuln-classes`
- [ ] Google `AIza` key: jangan langsung Low — probe Identity Toolkit `accounts:signUp` / `signInWithPassword` (akun sendiri, `poc-security-*`); bila app percaya domain email tanpa verifikasi → unauth registration / internal access → Route: `hunt-source-leak` Phase 9, `hunt-spa-api`

### M7 — File upload (per fungsi upload)

- [ ] Extension ladder: blacklist (.phtml/.phar/.svg/.gif/.csv/.xml/.html) → whitelist bypass (`file.php.jpg`, `%00`, `/.`, `#`, double-ext) → Route: `security-arsenal` → HTH: [file-upload](https://kathan19.gitbook.io/howtohunt/file-upload-bypass/file_upload.md)
- [ ] Content-Type + magic bytes + EXIF polyglot + `.htaccess`/web.config + zip-slip (tanpa RCE destruktif) → HTH: [file-upload](https://kathan19.gitbook.io/howtohunt/file-upload-bypass/file_upload.md)
- [ ] Dampak baca: SVG-stored-XSS, XXE via SVG, SSRF via xlink:href/upload-URL, CSV injection, filename SQLi/LFI (`../../`), nama file XSS → HTH: [file-upload](https://kathan19.gitbook.io/howtohunt/file-upload-bypass/file_upload.md)
- [ ] XML importer XXE: Android XML/XLIFF/.resx/stringsdict/DOCX — `DOCTYPE ENTITY SYSTEM file:///etc/passwd` + `http://169.254.169.254/`; blind ke collaborator → Route: `hunt-python-web` §7, `security-arsenal`
- [ ] Metadata/description/filename/alt-text: PDF engine (Gotenberg), EXIF, SVG/DOCX XML, `Content-Disposition` → error-based/blind OOB; jangan unggah file berbahaya → Route: `hunt-parser-bypass` §6, `web2-vuln-classes` §9
- [ ] Penyimpanan: akses langsung webroot? host/port sama? terikat auth? AV scan? size/count limit? → HTH: [checklist-upload](https://kathan19.gitbook.io/howtohunt/checklist/web-application-pentesting-checklist.md)

### M8 — Business logic / race / uang (per flow sensitif)

- [ ] Alur skip: checkout/success langsung, coupon+poin+refund kombinasi, invite/promo/verify-phone/verify-email/forget-password tanpa rate-limit → Route: `hunt-business-logic` + M16 BTF → HTH: [rate-limit](https://kathan19.gitbook.io/howtohunt/rate-limit/rate_limit.md), [checklist-bizlogic](https://kathan19.gitbook.io/howtohunt/checklist/web-application-pentesting-checklist.md)
- [ ] Race: limit-overrun (follow/vote/invite), multi-endpoint checkout, single-endpoint email-change, reset-token reuse (Burp parallel/single-packet, bounded) → Route: `hunt-business-logic` → HTH: [race](https://kathan19.gitbook.io/howtohunt/race-condition/race_conditions.md)
- [ ] Integritas: harga/qty/saldo/diskon di client, trust relationship, segregation of duties → Route: `hunt-business-logic`
- [ ] Chain: tiap temuan low tanya "B+C apa?" (IDOR→bypass, XSS→ATO, SSRF→metadata, redirect→OAuth) → Route: `bug-bounty` §Known A→B→C Chains + `triage-validation`

### M9 — Client-side / browser (per app)

- [ ] postMessage: origin check tiap handler + replay cross-origin (PoC 2-origin) → Route: `web2-vuln-classes`
- [ ] DOM XSS sink audit (innerHTML/eval/location.hash) + open redirect client + CSP bypass → Route: `security-arsenal` → HTH: [xss](https://kathan19.gitbook.io/howtohunt/xss/xss.md), [csp](https://kathan19.gitbook.io/howtohunt/xss/bypass_csp.md)
- [ ] CORS: origin reflection/null/credentialed + dampak baca (tanpa downstream = skip) → Route: `argus` → HTH: [cors](https://kathan19.gitbook.io/howtohunt/cors/cors.md), [cors-bypass](https://kathan19.gitbook.io/howtohunt/cors/cors_bypasses.md)
- [ ] CSRF: state-changing GET, SameSite, token per-action + bypass (method/content-type) → Route: `web2-vuln-classes` → HTH: [csrf](https://kathan19.gitbook.io/howtohunt/csrf/csrf.md), [csrf-bypass](https://kathan19.gitbook.io/howtohunt/csrf/cross_site_request_forgery_bypass.md)
- [ ] Clickjacking/tabnabbing (`target=_blank` tanpa `rel=noopener`) + impact click nyata → HTH: [tabnabbing](https://kathan19.gitbook.io/howtohunt/tabnabbing/tabnabbing.md)
- [ ] Request signing/anti-bot block replay → Route: `client-reverse`

### M10 — Infra / network (per host)

- [ ] Header injeksi: Host evil, X-Forwarded-Host/Server, X-Original-URL/X-Rewrite-Url, Host ganda, backslash/`@`/`?` trick, Host→SQLi/XSS → Route: `web2-vuln-classes`, `argus` → HTH: [host-header](https://kathan19.gitbook.io/howtohunt/host-header-attack/host-header.md)
- [ ] Cache: poisoning (unkeyed header) + deception (`.css` suffix di endpoint sensitif) + X-Forwarded-Host refleksi → Route: `web2-vuln-classes`
- [ ] Cloud: S3 listing/write, takeover CNAME, origin IP (findorigin), docker socket, debug/.git/backup, version leak, EXIF GPS → Route: `web2-recon` → HTH: [s3](https://kathan19.gitbook.io/howtohunt/misconfigurations/s3-bucket_misconfig.md), [takeover-easy](https://kathan19.gitbook.io/howtohunt/subdomain-takeover/easy_methods.md), [exif](https://kathan19.gitbook.io/howtohunt/exif-geo-data-not-stripped/exif_geo.md), [version-leak](https://kathan19.gitbook.io/howtohunt/sensitive-info-leaks/version_leak.md)
- [ ] WAF bypass via header bila terblok (range/CT/encoding) → HTH: [waf-headers](https://kathan19.gitbook.io/howtohunt/waf-bypasses/waf_bypass_using_headers.md)
- [ ] Transfer-Encoding case oracle: `ChunKed`/`Chunked`/`CHUNKED`; tanpa terminating `0` → server bug langsung 200 vs benar hang → Route: `web2-vuln-classes` §17
- [ ] CMS/JIRA terdeteksi (AEM/Drupal/WP/Moodle/Jira) → checklist spesifik → HTH: [cms](https://kathan19.gitbook.io/howtohunt/cms/wordpress.md), [jira](https://kathan19.gitbook.io/howtohunt/jira-attack/jira.md)

### M11 — Kripto / secret / mobile / LLM (kondisional)

- [ ] Secret di JS/bundle/docs: uji RELEVANSI (aktifkan? restricted? by-design publik?) sebelum klaim → Route: `web2-recon`
- [ ] Mobile (APK/IPA): proxy traffic → decompile → secret/endpoint → deeplink/intent → pinning bypass bila perlu → Route: `mobile-pentest`
- [ ] LLM/chatbot/agent: prompt injection, jailbreak, system leak, indirect injection, exfil channel, **generated-file XSS** (JSON/URL → PPT/HTML) → Route: `argus`, `web2-vuln-classes` §11
- [ ] Kredensial: hanya via pipeline breach-check; spray butuh go/no-go manusia → Agent: `credential-hunter` + Route: `credential-attack`

### M12 — 401/403 / access-denied bypass (per endpoint restricted)

> **Gate tambahan dari overlay `principal-engineer` (skills/bughunt-core/methods/restricted-bypass.md).** M3
> menguji bypass dalam konteks IDOR; M12 adalah gate tersendiri untuk **setiap**
> 401/403/404 mencurigakan sebelum endpoint ditandai "protected". Wajib dicatat
> `BYPASSED` / `FAILED` / `MUT n/N` / `AUTH-BLOCKED` / `NOT TESTED` + bukti.
> Payload: `security-arsenal` (§403 Quick Reference + Family Modern); eksekutor:
> `mutate_path.py` + `diff_probe.py` + skill `hunt-parser-bypass` §1b.

- [ ] Baseline kontrol (random path) + catat status/len/body; bandingkan tiap varian
- [ ] 1. **Path & encoding** — case, `/./`, `/../`, `..;/`, double encode, Unicode, null byte, trailing `%20/%09/%0a/#/?/;`
- [ ] 1b. **Static-extension / dot-segment** — `?refID=1/.css`, `/.js`, `;.css`, `%2e.css`, `/.&./.&./`, `..;/` → `200 + data` = HIT (pola `UserInfo.aspx?refID=1/.css`) → Route: `hunt-parser-bypass` §1–2
- [ ] 1c. **Segment percent-encoding** — `/%61pi/...`, `/api/%77s/...`, `/api/ws/%6Bunden`, double `/%2561pi/...`, `%2e%2e`, overlong `%C0%AF`; kirim **path mentah** (`curl --path-as-is` / `diff_probe.py`). Pola nyata: `/api/ws/kunden` 401 → `/%61pi/ws/kunden` 200 + PII. Minimal **40 varian** (`mutate_path.py`) sebelum DEAD; tulis `MUT n/N` → Route: `hunt-parser-bypass` §1b
- [ ] 2. **Method** — GET/POST/PUT/PATCH/DELETE/TRACE + `X-HTTP-Method-Override`, `X-Original-Method`
- [ ] 3. **Header** — `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`, `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Forwarded-Host`, `Referer`, `Origin`
- [ ] 4. **Parameter tricks** — `?admin=true`, `?debug=1`, `?feature=x`, duplicate/array
- [ ] 5. **Protocol** — HTTP/1.0 vs 1.1 vs 2, absolute-form request line, `--path-as-is`
- [ ] 6. **Auth context** — unauth/low-priv/high-priv, cookie/JWT manipulation, expired session
- [ ] 7. **Tech/WAF-specific** — Cloudflare/AWS/F5/Imperva/Envoy-Istio/Spring-Tomcat matrix/JWT verifier
- [ ] Verdict: `200 + data` berbeda baseline = **BYPASSED/HIT**; `401→404/405` = peta; `DEAD` setelah **>=40 varian path** + famili lain ditolak + `MUT n/N`; `AUTH-BLOCKED` = residual (bukan closed)

### M13 — Error handling, feature flag, hidden functionality (per app/endpoint)

> **Gate tambahan overlay `principal-engineer` (skills/bughunt-core/methods/radar.md).** Error dan
> fitur tersembunyi adalah sumber info disclosure + hidden attack surface.

- [ ] Force error: type confusion, oversized, null, array/object, duplicate, special char
- [ ] Bandingkan error auth vs unauth; cari stack trace/internal path/versi/SQL error/debug/metadata hint
- [ ] Cari `feature/flag/beta/test/debug/experimental` di param/header/cookie/JS bundle
- [ ] Uji fitur disabled/hidden/eksperimental (read-only dulu; write hanya akun sendiri)
- [ ] Catat HIT/DEAD/N-A + bukti; error yang membocorkan secret/path = kandidat medium+

### M14 — App-Layer DoS (per input/surface — bounded, bukan network DDoS)

> Overlay `principal-engineer` §5.6a + skills/bughunt-core/methods/input-and-dos.md. **Network/volumetric DoS = OOS.**
> **App-layer DoS hanya diuji jika `PROGRAM-RULES.md` mengizinkan** (banyak program
> melarang stress/DoS). Wajib bounded: 1–2 request per hipotesis, timeout 10s,
> stop jika >5s; dilarang flood/paralel massal. Policy silent → `N-A`.

- [ ] **ReDoS/algorithmic complexity** — field yang divalidasi server (email, URL, slug, keyword, filename, search); payload `(a+)+$`, `a@a!`, 10k `a`, regex/wildcard; ukur TTFB, bukan total.
- [ ] **Unbounded width/pagination** — array 1k–10k+ (tag/links/images/ids), `limit`/`pageSize`/`offset` raksasa/negatif; cek 5xx/timeout/response size.
- [ ] **Quadratic form parsing** — React RSC `$K` pointer × field (CVE-2026-23870): 10k×10k ~900KB; 1 request, policy-gated → Route: `hunt-nextjs` Phase 2b.
- [ ] **Depth/nesting** — JSON/XML 100–10k level, nested GraphQL/recursive object; cari parser error/5xx/stack overflow.
- [ ] **Type confusion/numeric edge** — `[]`/`{}`/`true`/`null`/`1e309`/`2^63`/`-1`/string pada field angka/ID; cari 5xx/panic/reset (bukan 400).
- [ ] **Decompression/zip bomb** — 3MF/zip/image/office kecil yang mengembang besar; bounded (jangan kirim yang bisa mematikan service).
- [ ] **Shared-resource contention** — row lock, global queue, cache invalidation, worker pool, search index, export/report/3MF processing; A heavy + B small.
- [ ] **Cache stampede/expensive query** — query unik/regex/wildcard yang memaksa recompute global; ukur TTFB endpoint lain.
- [ ] **Cross-account/shared-resource proof** — A kirim payload berat; B (akun lain) kirim 1 request kecil saat A berjalan. B lambat/5xx = shared (A:H); B normal = self-DoS (Low/N-A).
- [ ] **Host vs fungsi** — setelah serangan, cek endpoint lain. Host tetap 200 + hanya fungsi berat lambat = functional DoS, bukan host-wide.
- [ ] **Evidence** — status, TTFB vs upload, ukuran request, waktu task/queue, delta B, catatan tidak flooding; PoC akun sendiri + cleanup.
- [ ] **Severity** — `A:H` hanya dengan dampak lintas user/shared/queue macet; self-DoS/feature slowness = Low/N-A; network flooding = OOS.

### M15 — Source/SAST (bila source/JS/APK/CI-CD tersedia)

> Resource `sast.md` + skill `source-audit`. Scanner = **lead**, bukan finding.
> Default stack: Semgrep OSS + gitleaks + trufflehog. Joern/CodeQL opsional untuk
> dataflow dalam atau public repo dengan build.

- [ ] **Source inventory** — repo publik, JS bundle/source map (`sourcesContent`), APK/IPA decompile, CI/CD, IaC, leaked archive.
- [ ] **Semgrep** — `p/ci`, `p/secrets`, ruleset per stack; `--json`, `SEMGREP_SEND_METRICS=off`, `--max-target-bytes` untuk bundle.
- [ ] **Secret scan** — gitleaks `dir/detect`, trufflehog `--only-verified`; validasi key aktif dan in-scope.
- [ ] **Sink→source→endpoint** — map rule/file/line ke route/request nyata; kirim PoC.
- [ ] **False positive** — cek sanitizer/encoding/allowlist antara source dan sink.
- [ ] **Dedupe** — satu root cause = satu finding; jangan laporkan semua hit rule.
- [ ] **Triage** — tanpa PoC = `DEADENDS` "scanner lead, unproven"; tidak boleh `A:H`/Critical.
- [ ] **Catat** — baris `SAST` di `PROBES.md` + command/rule/file/line.

### M16 — Flow abuse (break the flow) & negative space (inline per endpoint)

> Overlay: `../bughunt-core/methods/flow-abuse.md` (skills/bughunt-core/methods/flow-abuse.md).
> **Dijalankan sambil probe, bukan fase terpisah**: begitu endpoint ber-state
> disentuh, mutasinya masuk batch request yang sama. "Sudah mengikuti alur UI"
> bukan bukti.

- [ ] **FLOW-MAP ringkas** (catatan kerja 5–8 baris, bukan deliverable) — state, transisi, guard server vs guard client saja, nilai dari client.
- [ ] **BTF inline** — mutasi dikirim di batch yang sama dengan probe fungsi utama. Daftar 12 mutasi: overlay §2. **Minimum universal**: BTF-6 (forged state), BTF-7 (state akun lain), BTF-12 (tanpa auth) + 1 probe negative space. Tabel pemicu per tipe: overlay §2.
- [ ] Counter `BTF x/12` per flow di `PROBES.md`; status `HIT`/`DEAD`/`N-A` + bukti (yang tidak relevan ditandai, bukan dikosongkan).
- [ ] **INJECTION-MAP** (`source-audit` §10, alias `SOURCE-MAP.md`) — ditumbuhkan 1 baris per sink yang ditemukan dan langsung diprobe; `Sanitizer TIDAK`/`TAK-YAKIN` wajib jadi probe runtime.
- [ ] **Negative space** — cek absennya kontrol: validasi tipe/panjang/allowlist, ownership check, auth di handler (bukan hanya route), rate/replay guard, encoding per konteks, batas bisnis, `tenant_id` dari sesi bukan body.
- [ ] Sink non-form: header (`X-Forwarded-*`, `User-Agent`, `Referer`), filename, webhook URL, cache key, template email/PDF, worker/cron.
- [ ] Gate akhir (hanya membaca catatan): 0 baris `INJECTION-MAP` `UNTESTED`, dan tidak ada flow yang counter BTF-nya kosong.

### M17 — Closeout & coverage audit (per target, sebelum klaim exhausted)

> Sumber lapangan: `../bughunt-core/resources/mdpsec-field-lessons.md` §5. Prinsipnya:
> kandidat bernilai tinggi **tidak boleh hilang** hanya karena tidak terpicu UI.
> Jalankan `python3 <skills-dir>/bughunt-core/scripts/probe_audit.py . --coverage`
> (atau `/hunt-gate`) — gate ini harus bisa diperiksa mesin, bukan dirasa.

- [ ] **Identity lane tercatat** di `NEXT.md`: `unauth` / `single` / `dual` (= ACCESS_MODE). Tanpa ini, klaim "tidak bisa diuji" tidak sah.
- [ ] **Untested shapes = 0**: setiap entri `surface.txt` sudah menerima minimal 1 test event, **atau** punya pengecualian sah (`scope-excluded` / `policy-excluded` + alasan 1 baris).
- [ ] **Per-class eligible remainder = 0** untuk kelas yang applicable (ssrf, ssti, xxe, deser, lfi, redirect, upload, idor, unauth-access, path-bypass, method-override, api-version, func-level, graphql-authz). Sisa harus nol atau beralasan.
- [ ] **Disruptive tail** (uji berisiko: ganti password/email, reset completion, revoke sesi) punya status + alasan — bukan dihilangkan diam-diam.
- [ ] **Handoff artifact** `RECON-NOTES.md`: daftar *Untested Tier 1 shapes* + *Classes with a pending remainder* + probe berikutnya. Ini yang dibaca `/hunt-resume`.
- [ ] **Refusal ≠ DEAD**: kelas yang dihentikan oleh safeguard model dicatat sebagai `BLOCKED` + alasan otorisasi/scope, bukan `DEAD` (dan tidak masuk statistik "sudah diuji").
- [ ] Setelah semua bersih: tulis gate §0D + bukti, baru boleh menyimpulkan surface exhausted.

## §3 Format tracking PROBES.md (di direktori target)

```text
## <unit surface> — <tanggal>
- [IDOR-1] ganti ID→akun lain | DEAD (403 konsisten, bukti: req-001.log) | 2026-10-14
- [XSS-2] stored di nama | HIT (PoC: poc-xss-nama.png) → triage → report? | 2026-10-14
- [SSRF-3] param url= | N-A (tak ada param URL di surface ini) | 2026-10-14
- [ERROR-FF] force error + feature/flag/beta/debug/experimental | DEAD (error generik, tidak ada flag) | 2026-10-14
- [BYPASS-401/403] 7 kategori (path/method/header/param/protocol/auth/WAF) | FAILED (>=2 teknik, bukti: req-00x.log) | 2026-10-14
- [DOS-APP-1] array 2k / limit 1e8 / depth 5k | DEAD (B 0.51s saat A 15s = self-DoS) atau HIT (B 5xx saat A) | 2026-10-14
- [SAST-1] Semgrep p/javascript + gitleaks pada bundle APK/JS | HIT (rule eval→endpoint, PoC req-0xx) atau DEAD (scanner-only) | 2026-10-14
- [BTF 3/12] checkout: BTF-6 paid=true DEAD; BTF-7 order_id akun lain DEAD; BTF-12 no-cookie DEAD | 2026-11-14
```

Kode: HIT (terbukti + PoC) · DEAD (terbukti negatif + bukti) · N-A (tak applicable + alasan 1 baris) · OPEN (belum). Dilarang: PARTIAL tanpa tanggal follow-up, HIT tanpa file bukti.

### Coverage matrix (per asset/endpoint)

| Asset/Endpoint | ✅ Fully | 🔄 Partial | Bypass attempted (result) | ⏳ Needs deeper | ⚠️ Residual risk |
|---|---|---|---|---|---|
| <host/path> | <kelas yang sudah tuntas> | <kelas berjalan> | <401/403: BYPASSED/FAILED/NOT TESTED> | <kelas belum> | <alasan + next probe> |

Status hidup: ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority ·
⚠️ Residual risk. Update minimal tiap 5 siklus; jangan klaim exhausted tanpa
matriks ini terisi (skills/bughunt-core/methods/closeout.md/§0I-6).

## §4 Sinkronisasi skill (agent opsional)

| Sinyal | Load |
|---|---|
| Mulai sesi / ganti target / tersesat | `bb-methodology` |
| Recon, enum, crawling, JS harvesting, monitoring | `web2-recon` |
| Kelas vuln spesifik, bypass table, contoh paid | `web2-vuln-classes` (index; skill dedicated menang) |
| IDOR / BOLA / BFLA / objek/tenant | `hunt-idor-bac` |
| URL/header yang di-fetch server | `hunt-ssrf` |
| Checkout/wallet/kupon/refund/race | `hunt-business-logic` |
| OAuth/OIDC/SSO/social login | `hunt-oauth-oidc` |
| Payload XSS/SQLi/SSRF/XXE/upload/path-traversal | `security-arsenal` |
| Semua sumbu input, ID confusion, mass assignment | `input-validation` |
| App-layer DoS (ReDoS/width/depth/type/decompression/queue) | `input-validation` §5 + `web2-vuln-classes` §27 + gate `triage-validation` DoS |
| Source/SAST (repo/JS/source map/APK/CI-CD) | resource `sast.md` + `web2-recon`/`mobile-pentest`/`cicd-security` + gate `triage-validation` SAST |
| JWT confusion/crack, NoSQLi, blind/OOB, LLM red-team, CORS | `argus` |
| GraphQL apapun | `graphql-audit` |
| Signed/anti-bot request tak bisa replay | `client-reverse` |
| Spray kredensial (pipeline → go/no-go) | `credential-attack` (pipeline + HARD STOP) |
| APK/IPA, deeplink, WebView, pinning | `mobile-pentest` |
| Workflow injection, runner, secret CI, supply chain | `cicd-security` |
| Kontrak/token audit | `web3-audit`, `meme-coin-audit` |
| Validasi temuan sebelum lapor | `triage-validation` (+ `/hunt-verify`) |
| Chain low→impact | `bug-bounty` §Known A→B→C Chains + `triage-validation` |
| Inventory Phase 0 / coverage / residual risk | `principal-engineer` + `../bughunt-core/templates/PHASE0-INVENTORY.md` |
| Flow abuse / BTF / negative space / INJECTION-MAP | resource `flow-abuse-and-source-first.md` + M16 |
| Bypass 401/403/404 | skills/bughunt-core/methods/restricted-bypass.md → `/bypass-403` → `security-arsenal` |
| Tulis laporan H1/BC | `report-writing` |

Alur baku per HIT: matriks ini → `triage-validation` → (chain: `bug-bounty` §A→B→C bila low) → `report-writing`. Skill ini TAK PERNAH menulis laporan; ia hanya memastikan tidak ada probe yang miss. (Tabel routing normatif: skills/bughunt-core/methods/routing.md; peta global & alias: `../bughunt-core/resources/bughunting-map.md`.)

## §5 Indeks HowToHunt (rujukan cepat per kelas)

Recon: [workflow](https://kathan19.gitbook.io/howtohunt/recon/workflow.md) · [github](https://kathan19.gitbook.io/howtohunt/recon/github_dorking.md) · Auth: [api](https://kathan19.gitbook.io/howtohunt/api-testing/hidden_api_functionality_exposure.md) · [ato](https://kathan19.gitbook.io/howtohunt/account-takeover-methodology/account_takeovers_methods.md) · [2fa-bypass](https://kathan19.gitbook.io/howtohunt/authentication-bypass/2fa_bypasses.md) · [ban-bypass](https://kathan19.gitbook.io/howtohunt/authentication-bypass/account_ban_bypass.md) · [session](https://kathan19.gitbook.io/howtohunt/broken-auth-and-session-management/session_based_bugs.md) · [saml](https://kathan19.gitbook.io/howtohunt/saml/saml.md) · [weak-pass](https://kathan19.gitbook.io/howtohunt/weak-password-policy/weak_password_policy.md) · [html-inject-reset](https://kathan19.gitbook.io/howtohunt/html-injection/html_injection_on_password_reset_page.md) · Inject: [sqli](https://kathan19.gitbook.io/howtohunt/sqli/sql_injection.md) · [xxe-billion](https://kathan19.gitbook.io/howtohunt/xxe/billion_laugh_attack.md) · [csrf-mindmap](https://kathan19.gitbook.io/howtohunt/csrf/csrf-1.md) · [param-pollution](https://kathan19.gitbook.io/howtohunt/parameter-pollution/parameter_pollution_in_social_sharing_buttons.md) · DoS: [aldos](https://kathan19.gitbook.io/howtohunt/application-level-dos/ald_methods.md) · CMS: [aem](https://kathan19.gitbook.io/howtohunt/cms/aem.md) · [drupal](https://kathan19.gitbook.io/howtohunt/cms/drupal.md) · [moodle](https://kathan19.gitbook.io/howtohunt/cms/moodle.md) · Sensitive: [github-method](https://kathan19.gitbook.io/howtohunt/sensitive-info-leaks/github_recon_method.md) · [shodan-cve](https://kathan19.gitbook.io/howtohunt/sensitive-info-leaks/shodan_cve_dorks.md) · Lain: [signup-mindmap](https://kathan19.gitbook.io/howtohunt/sign-up-functionality/sign-up-mindmap.md) · [takeover-top](https://kathan19.gitbook.io/howtohunt/subdomain-takeover/sub_or_top_level_domain_takeover.md) · [cve](https://kathan19.gitbook.io/howtohunt/finding-cves/easycve.md) · [checklist-owasp](https://kathan19.gitbook.io/howtohunt/checklist/web-application-pentesting-checklist.md) · [codereview](https://kathan19.gitbook.io/howtohunt/web-page-source-code-review/codereviewtips.md)

## §6 Atribusi

Metodologi: [HowToHunt](https://kathan19.gitbook.io/howtohunt) oleh Kathan Patel (KathanP19) + 70 kontributor komunitas. Skill ini meringkas + memetakan panduan mereka ke matriks probe + routing skill internal; panduan penuh tetap dibaca di situs aslinya.
