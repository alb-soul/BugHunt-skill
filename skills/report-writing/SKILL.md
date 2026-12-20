---
name: report-writing
description: Bug bounty report writing for H1/Bugcrowd/Intigriti/Immunefi — report templates, human tone guidelines, impact-first writing, CVSS 3.1 scoring, title formula, impact statement formula, severity decision guide, downgrade counters, pre-submit checklist, and high-quality report patterns (discovery narrative, dose-response and control-ladder tables, before/after state, measured blast radius). Use after validating a finding and before submitting. Never use "could potentially" — prove it or don't report.
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Challenge Cloudflare: `../bughunt-core/resources/flaresolverr.md`.

# REPORT WRITING

Impact-first. Human tone. No theoretical language. Triagers are people.

> **Prasyarat (v2).** Laporan hanya ditulis untuk catatan `findings/F-xx.md` berstatus
> `TRIAGED` yang sudah lolos `/hunt-verify` (`hunt_verify.py` → `VERIFIED`). Alur validasi:
> `../bughunt-core/methods/validation.md`; gate klaim: skill `triage-validation`; redaksi
> bukti: skill `evidence-hygiene`. Setelah submit, ubah status catatan ke `REPORTED`.

---

## THE MOST IMPORTANT RULE

> **Never use "could potentially" or "could be used to" or "may allow".**
> Either it does the thing or it doesn't. If you haven't proved it, don't claim it.

```
BAD:  "This vulnerability could potentially allow an attacker to access user data."
GOOD: "An attacker can access any user's order history by changing the user_id
       parameter to the target user's ID. I confirmed this using two test accounts:
       attacker@test.com (ID 123) successfully retrieved victim@test.com (ID 456)
       orders, including their shipping address and payment method last 4 digits."
```

## LIVING REPORT vs SUBMITTED REPORT

Dua artefak berbeda, jangan dicampur:

- **Living report (internal, per target):** `PROBES.md` + `PRIMITIVES.md` +
  `RESIDUALS.md` (+ `PHASE0-INVENTORY.md` bila ada) — coverage, residual risk, chain
  notes, surface baru. Diatur oleh `../bughunt-core/methods/closeout.md`.
- **Submitted report:** template platform (H1/Bugcrowd/Intigriti/Immunefi) saja.
  Jangan tempel coverage matrix internal kecuali benar-benar membantu triager
  memahami scope. Fokus: impact terbukti + langkah reproduksi.

## DEDUPE & MATERIAL CONTRIBUTION (WAJIB sebelum submit)

> Sumber: `../bughunt-core/resources/mdpsec-field-lessons.md` §6 (field practice mdp_sec).

1. **Cek dulu, tulis kemudian.** Sebelum membuat laporan baru, cari di seluruh
`findings/F-xx.md` — termasuk yang berstatus `NA`/`INGREDIENT` — apakah root cause + operasi
sama sudah pernah dilaporkan. Jangan ciptakan artefak kedua hanya karena log
fase lupa menyebutkan pointer.
2. **Satu root cause = satu laporan.** Dua temuan dengan mekanisme sama di
endpoint berbeda = MERGED (sebutkan kanoniknya), bukan dua submission.
3. **Material contribution**: merge hanya sah kalau laporan kedua menyumbang
bukti baru (prasyarat yang sebelumnya belum terbukti, dampak lebih tinggi,
varian yang membuktikan skala). Merge **tidak** boleh menaikkan CANDIDATE → REPORTABLE
kecuali bukti gabungan benar-benar membuktikan prasyaratnya.
4. **Jangan hapus riwayat.** Yang digabung tetap ada, ditandai `MERGED` + pointer
ke kanonik; yang gugur tetap di `findings/F-xx.md` dengan status `NA` + alasan
berkategori di body (bila digabung: `MERGED → F-xx`). Tidak ada file yang dihapus.
5. **Severity bukan dari judul.** Kalau angka severity di draf tidak didukung
bukti di lampiran, turunkan — jangan sebaliknya.

## PERSISTENCE RULE

Every report-writing session must leave a complete finding folder on disk, next to
the claim record it reports. Save the report draft, pre-submit checklist,
references, downgrade counters, and final submission note under `findings/F-xx/`
(same ID as `findings/F-xx.md`). Never rely on terminal or tmux scrollback for
content the hunter needs later.

Minimum files:

```text
findings/
├── F-01.md                   # catatan klaim (front-matter v2) — dibaca hunt_gate/hunt_verify
└── F-01/                     # artefak laporan untuk F-01
    ├── hackerone-report.md   # or bugcrowd-report.md / intigriti-report.md / immunefi-report.md / csirt-email.md
    ├── submission-notes.md   # final checklist, references, caveats, next action
    └── evidence/             # redacted screenshots, curl output, response bodies (rujuk ID E-<n>)
```

`F-xx.md` tetap sumber kebenaran klaim (status, rung, kontrol, evidence); draf laporan
tidak boleh mengklaim lebih dari isinya. If `submission-notes.md` already exists,
append/update it instead of creating a duplicate.

---

## TITLE FORMULA

```
[Bug Class] in [Exact Endpoint/Feature] allows [attacker role] to [impact] [victim scope]
```

**Good titles (specific, impact-first):**
```
IDOR in /api/v2/invoices/{id} allows authenticated user to read any customer's invoice data
Missing auth on POST /api/admin/users allows unauthenticated attacker to create admin accounts
Stored XSS in profile bio field executes in admin panel — allows privilege escalation
SSRF via image import URL parameter reaches AWS EC2 metadata service
Race condition in coupon redemption allows same code to be used unlimited times
```

**Bad titles (vague, useless to triager):**
```
IDOR vulnerability found
Broken access control
XSS in user input
Security issue in API
Unauthorized access to user data
```

---

## APP-LAYER DOS — TITLE & EVIDENCE

Network/transport-layer DoS (flooding, volumetric) = **OOS**. Application-layer
DoS is reportable only with **cross-user/shared-resource** proof.

**Title formula:**
```
[DoS class] in [endpoint + field] lets [role] hold [worker/DB/queue] for [N s]
and return [5xx / function unavailable] for [victim scope]
```

**Good:**
```
Unbounded links array in PUT /v1/design-user-service/my/personal holds a profile worker for 15 s and returns HTTP 500
ReDoS in email validation makes login take 12 s per request and ties up the auth worker pool
```
**Bad:**
```
DoS in profile update
Server is slow with many links
Possible denial of service
```

**Evidence table (WAJIB):**
| input | request size | status | TTFB | total | B's 1-request time during A |
|-------|--------------|--------|------|-------|-----------------------------|

- TTFB vs upload: upload kecil + TTFB besar = server-side processing.
- Cross-account: A heavy + B small. B lambat/5xx = shared (A:H). B normal =
  self-DoS (Low/N-A), **do not report as DoS**.
- Host vs function: unrelated endpoints 200 + only one heavy function slow =
  functional DoS, not host-wide; don't claim A:H for the whole host.
- State bounded testing: 1–2 requests, no flooding, cleanup, test account only.
- Never send a zip bomb/huge payload that could take the service down.

---

## SAST / SOURCE FINDING — TITLE & EVIDENCE

Scanner output (Semgrep/gitleaks/trufflehog/Joern/CodeQL) is a **lead**, not a
finding. Report only after sink→source→endpoint→runtime PoC.

**Title formula:**
```
[Bug class] in [sink/function] at [file:line] allows [role] to [impact] via [endpoint]
```

**Evidence wajib:**
- Scan command + rule id + file:line (satu root cause, bukan dump 50 hit).
- Source→sink code path (fungsi, parameter, sanitizer/encoding yang absen).
- Runtime request/PoC (curl/browser) yang memicu sink.
- Untuk secret: validasi key aktif/in-scope, redact nilai, jangan pakai di luar scope.
- Dedupe: satu root cause = satu finding; false positive/dead code tidak dilaporkan.

---

## LAPORAN KUALITAS TINGGI (pola Simon Koeck — bonus ×1.2 di Google VRP)

Laporan yang mudah diverifikasi triager dibayar lebih dan lebih jarang di-downgrade:

- **"How I found it" singkat**: sumber pertama (CSP host lain, cookie berukuran aneh, kode
  parser) → langkah diskriminatif. Triager bisa mengikuti alur, bukan hanya payload.
- **Tabel dosis-respons** untuk bukti blind (`sleep(0/3/5/8)` → waktu; untuk DoS kurvanya dari
  instance lokal, target hanya 1–2 request sesuai aturan DoS di atas) dan **tangga kontrol**
  (tanpa cookie / 1 byte salah / valid tanpa payload / valid + payload) dengan pesan masing-masing.
- **Tabel before/after state** untuk write (objek absen → dibuat → marker muncul → terhapus → 404).
- **"How far it went"**: jangkauan terukur (host saudara yang terdampak, jumlah izin identitas
  dari introspeksi read-only) dan **di mana Anda berhenti** ("tidak membaca env/kredensial,
  tidak memanggil layanan internal") — ini menaikkan kepercayaan, bukan menurunkan impact.
- **Root cause bernomor + fix per langkah** (mis. 4 masalah dalam chain); tunjukkan bahwa fix
  langkah pertama memutus chain.
- Konsep yang mungkin asing bagi triager (generator → frame → `sys.modules`, pickle `REDUCE`)
  dijelaskan satu kalimat polos.

---

## HACKERONE REPORT TEMPLATE

```markdown
## Summary

[One paragraph: what the bug is, where it is, what an attacker can do. Be specific.
Include: endpoint, method, parameter, data exposed, required access level.]

Example: "The `/api/users/{user_id}/orders` endpoint does not verify that the
authenticated user owns the requested user_id. An attacker can enumerate any
user's order history, including PII (email, address, phone) and purchase history,
by incrementing the user_id parameter. No privileges beyond a standard free
account are required."

## Vulnerability Details

**Vulnerability Type:** IDOR / Broken Object Level Authorization
**CVSS 3.1 Score:** 6.5 (Medium) — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
**Affected Endpoint:** GET /api/users/{user_id}/orders

## Steps to Reproduce

**Environment:**
- Attacker account: attacker@test.com, user_id = 123
- Victim account: victim@test.com, user_id = 456
- Target: https://target.com

**Steps:**

1. Log in as attacker@test.com, obtain Bearer token

2. Send the following request:

```
GET /api/users/456/orders HTTP/1.1
Host: target.com
Authorization: Bearer ATTACKER_TOKEN_HERE
```

3. Observe response:

```json
{
  "orders": [
    {"id": 789, "items": [...], "email": "victim@test.com", "address": "123 Main St..."}
  ]
}
```

The response contains victim's full order history and PII despite being requested
by a different user.

## Impact

An authenticated attacker can enumerate all user orders by iterating user_id values.
This exposes: full name, email, shipping address, purchase history, and payment
method (last 4). With ~100K users, this represents a mass PII breach affecting
all registered users. Exploitation requires only a free account and takes minutes
with a simple loop.

## Recommended Fix

Add server-side ownership verification:
```python
if order.user_id != current_user.id:
    raise Forbidden()
```

## Supporting Materials

[Screenshot showing attacker's session returning victim's order data]
[Video walkthrough if available]
```

---

## BUGCROWD REPORT TEMPLATE

```markdown
# [IDOR] User order history accessible without authorization via /api/users/{id}/orders

**VRT Category:** Broken Access Control > IDOR > P2

## Description

[Same impact-first paragraph as HackerOne summary]

## Steps to Reproduce

[Same structured steps — exact HTTP requests, exact responses]

## Proof of Concept

[Screenshot/video showing the actual impact]

## Expected vs Actual Behavior

**Expected:** 403 Forbidden when user_id does not match authenticated user
**Actual:** 200 OK with victim's full order data

## Severity Justification

P2 (High) — Direct read access to other users' PII. Affects all user accounts.
No user interaction required. Exploitable by any authenticated user.
Automated enumeration could exfil all [N] user records in minutes.

## Remediation

Add ownership verification: `if order.user_id != current_user.id: raise 403`
```

---

## INTIGRITI REPORT TEMPLATE

```markdown
# [Bug Class]: [Exact Impact] in [Endpoint/Feature]

## Description

[Impact-first paragraph. Start with what an attacker can do, not with how you found it.
Include: endpoint, method, parameter, data exposed, required privileges.]

## Steps to Reproduce

**Environment:**
- Attacker: email=attacker@test.com (standard account, no special role)
- Victim: email=victim@test.com
- Tested: [date]

**Reproduction steps:**

1. [Login as attacker / visit URL / send request]

2. Send the following HTTP request:

\```http
METHOD /endpoint HTTP/1.1
Host: target.com
Authorization: Bearer ATTACKER_TOKEN
Content-Type: application/json

{"param": "victim_id_here"}
\```

3. Observe response contains victim's private data:

\```json
{"email": "victim@test.com", "address": "123 Main St", ...}
\```

## Impact

[Specific, quantified impact. What data, how many users, what can attacker do.]

CVSS 3.1 Score: X.X ([Severity]) — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## Remediation

[1-3 sentence concrete fix. Include code if helpful.]

## Attachments

[Screenshot or Loom video showing the impact — Intigriti triagers prefer video for complex bugs]
```

**Intigriti-specific notes:**
- Title format: `[Bug Class]: [One-line impact]` (no formula required, but keep it specific)
- Severity is set by you: Critical/High/Medium/Low/Exceptional
- CVSS 3.1 is standard (CVSS 4.0 also accepted on newer programs)
- PoC video is valued much more than screenshot alone — record with Loom
- Safe harbor: Intigriti enforces it, be comfortable going slightly aggressive with testing

---

## IMMUNEFI REPORT TEMPLATE

```markdown
# [Bug Class] — [Protocol Name] — [Severity]

## Summary

[One paragraph with: root cause, affected function, economic impact, attack cost.
Include numbers where possible: "attacker can drain $X in Y transactions."]

## Vulnerability Details

**Contract:** `VulnerableContract.sol`
**Function:** `claimRedemption()`
**Bug Class:** Accounting State Desynchronization
**Severity:** Critical

### Root Cause

[Exact code snippet showing the vulnerable code with comments]

## Proof of Concept

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
// Foundry PoC — run: forge test --match-test test_exploit -vvvv

contract ExploitTest is Test {
    // ... full working exploit
}
```

## Impact

[Quantified: "Attacker can drain X% of TVL = $Y at current rates.
Requires $Z gas. Attack is repeatable."]

## Recommended Fix

[Specific code change with before/after]
```

---

## INDONESIAN GOV / CSIRT VDP - EMAIL REPORT TEMPLATE

Kanal pelaporan VDP pemerintah Indonesia (Kominfo, kementerian/lembaga, BUMN) biasanya lewat **email CSIRT/PSIRT instansi**, bukan portal H1/Bugcrowd. Format ini dibuat untuk laporan yang **langsung copy-paste ke email**. Restart opencode setelah edit skill.

### Gaya Bahasa Indonesia yang wajib (natural, bukan terjemahan AI)
- **Pakai strip pendek `-`**, bukan em-dash `—` atau en-dash, contoh "8.8 (High) - AV:N/...".
- **Hindari tanda titik koma `;`** untuk menyambung kalimat, ganti dengan koma atau konjungsi `dan`/`sementara`/`sehingga`, contoh "Blokir port X dari internet, dan hanya izinkan dari VPN".
- **Hindari panah `→` / `=>`** di teks naratif, ganti dengan kata kerja ("menghasilkan", "berubah jadi"). Panah boleh tetap dipakai di dalam blok output command asli (hasil tool).
- Tulis seperti manusia menjelaskan ke insinyur: kalimat pendek, urut kausal, tanpa klausa bertumpuk. Hindari padanan kata yang kaku (mis. "yakni", "yang mana", "adapun" berlebihan), cukup "yaitu" sesekali, sisanya langsung ke inti.
- Hindari pembuka kaku seperti "Perlu kami sampaikan juga bahwa ...", cukup "Catatan, ..." atau langsung ke inti.

### Format untuk Gmail (WAJIB)
Email ini ditulis dan dikirim lewat Gmail, dan Gmail TIDAK mem-parse Markdown. Jadi di BODY email:
- JANGAN pakai backtick satu ( ` ) maupun tiga (``` ``` ```). Tulis command/data sebagai teks biasa di baris terpisah.
- JANGAN pakai tabel Markdown ( | ... | --- ). Ganti jadi daftar poin "- ".
- JANGAN pakai penanda bold (**teks**). Di Gmail tampil literal. Susun kalimat seperlunya; untuk penekanan pakai format Gmail manual (bold / code block) saat menempel.
- Gunakan strip "-", bukan em-dash.
- BOLEH/sengaja dipertahankan: heading "## Summary" dst (pemisah seksi) dan bullet "- ". Tampil literal tapi terbaca rapi.
- PoC berupa perintah siap-jalan (utamakan curl), bukan blok raw HTTP. Penomoran langsung "1. 2. 3." tanpa label "Langkah 1".
- Bukti panjang (request/response, tabel) kirim sebagai lampiran PDF/DOCX, jangan ditempel mentah ke body.

### Aturan format
- **Subject (English)** wajib: `[VULN_REPORT] <TITLE>`, dengan TITLE yang memuat **root cause** dan **(worst) impact** dalam 1 kalimat.
- **Isi body (Bahasa Indonesia)**, ringkas, pakai heading `##` per seksi (lihat "Format untuk Gmail" soal apa yang boleh/tidak dipakai).
- Tetap impact-first (aturan utama `report-writing`): larangan "could potentially" berlaku juga di Bahasa Indonesia, kata "berpotensi" hanya boleh untuk dampak yang tidak diuji karena ROE dan WAJIB ditandai eksplisit sebagai tidak diuji.
- Sertakan **pasangan kontrol vs exploit** di PoC (mis. Host normal memberi 401, lalu Host cacat berubah jadi 200) supaya triager tahu mana yang normal dan mana yang bug.
- CVSS 3.1 wajib, tambahkan catatan jika CVE punya skor resmi berbeda (mis. "CVSS 4.0 resmi = 9.5 per advisory").
- Lampiran: sebut di bagian `## Note`, letakkan file bukti (curl output, header, JSON respon) sebagai attachment atau paste di bawah.

### Template baku

**Subject:**
```
[VULN_REPORT] <Judul: menyebut bug class + root cause + worst impact, Bahasa Inggris>
```

**Body:**
```markdown
Selamat pagi, Bapak/Ibu/Tim CSIRT <Instansi>

Saya {{REPORTER_NAME}}, seorang bug hunter dan web security researcher. Melalui email ini saya melaporkan terkait kerentanan yang saya temukan pada asset <host_instansi>, yakni detail sebagai berikut :

## Summary
<1-2 kalimat: apa kerentanannya, di mana, dan dampaknya membuat apa>

## Severity
- CVSS 3.1: <skor> (<Severity>) - <vector>
- <catatan singkat jika perlu, mis. perbandingan skor resmi advisory, alasan severity>

## PoC/Step to Reproduce
<kalimat pengantar, mis. "Cukup dijalankan dengan curl dari internet, tanpa token atau kunci API.">

1. <aksi langkah 1>

<perintah curl siap-jalan>

Hasil: <status code + bukti bedanya dari kontrol>

2. <dst., runtut dan to the point>

## Dampak
- <dampak 1, singkat dan jelas>
- <dampak 2>
- <kalau ada yang tidak diuji karena etika/ROE, tulis eksplisit "TIDAK diuji", jangan dihapus>

## Rekomendasi perbaikan
- <1-3 langkah sederhana yang memungkinkan, mis. upgrade versi X ke Y, tutup port, validasi header>

## Note
Adapun lampiran bukti terkait foto/video saya sertakan di bawah.

Hormat saya,
{{REPORTER_NAME}}
```

### Checklist khusus CSIRT gov
```
[ ] Subject Bahasa Inggris: [VULN_REPORT] + root cause + worst impact
[ ] Salam pembuka "Selamat pagi, Bapak/Ibu/Tim CSIRT <Instansi>" (jangan generik)
[ ] Nama + peran periset di kalimat pembuka
[ ] CVSS 3.1 + vector           [ ] Pasangan kontrol vs exploit di PoC
[ ] Dampak: klaim yang terbukti    [ ] Bagian "TIDAK diuji" eksplisit utk yang ROE
[ ] Rekomendasi sederhana           [ ] Note lampiran + tanda tangan
[ ] Format Gmail: 0 backtick / ``` ``` ``` / tabel | / ** - PoC curl, penomoran "1. 2.", heading ## saja
[ ] Nama pelapor: {{REPORTER_NAME}} (isi sendiri; jangan hardcode di skill)
```

---

## CVSS 3.1 QUICK SCORING

### Formula
```
CVSS = f(AV, AC, PR, UI, S, C, I, A)
```

### Metric Values (koefisien, BUKAN bobot yang dijumlahkan)

Nilai di bawah adalah koefisien internal rumus CVSS 3.1. Skor akhir dihitung
dengan rumus, bukan dengan menjumlahkan angka-angka ini.

| Metric | Value | Koefisien |
|---|---|---|
| **AV** | Network / Adjacent / Local / Physical | 0.85 / 0.62 / 0.55 / 0.20 |
| **AC** | Low / High | 0.77 / 0.44 |
| **PR (S:U)** | None / Low / High | 0.85 / 0.62 / 0.27 |
| **PR (S:C)** | None / Low / High | 0.85 / 0.68 / 0.50 |
| **UI** | None / Required | 0.85 / 0.62 |
| **C / I / A** | High / Low / None | 0.56 / 0.22 / 0.00 |

### Formula (CVSS 3.1)

```
ISS = 1 - (1-C)(1-I)(1-A)
Exploitability = 8.22 × AV × AC × PR × UI

S:U → Impact = 6.42 × ISS
      Base = Roundup(min(ISS + Impact, 10))

S:C → Impact = 7.52 × (ISS - 0.029) - 3.25 × (ISS - 0.02)^15
      Base = Roundup(min(1.08 × (Impact + Exploitability), 10))
```

Gunakan kalkulator resmi (FIRST/NVD) untuk skor final; tulis vector string
lengkap di laporan agar bisa diverifikasi.

### Typical Scores by Bug Class

| Bug | Typical CVSS | Severity |
|---|---|---|
| IDOR (read PII) | 6.5 | Medium |
| IDOR (write/delete) | 7.5 | High |
| Auth bypass → admin | 9.8 | Critical |
| Stored XSS (any user) | 5.4–8.8 | Med–High |
| SQLi (data exfil) | 8.6 | High |
| SSRF (cloud metadata) | 9.1 | Critical |
| Race condition (double spend) | 7.5 | High |
| GraphQL auth bypass | 8.7 | High |
| JWT none algorithm | 9.1 | Critical |

---

## SEVERITY DECISION GUIDE

### Critical (P1)
- Full account takeover of any user without interaction
- Remote code execution
- SQLi with ability to dump/modify entire DB
- Auth bypass to admin panel
- SSRF to cloud metadata → IAM credentials exfil

### High (P2)
- Mass PII exposure (email, phone, SSN, payment data)
- Privilege escalation from user to admin
- SSRF reaching internal services (data returned)
- Stored XSS executing for all users of sensitive feature
- Payment bypass / financial loss without limit

### Medium (P3)
- IDOR on specific user's non-critical data
- XSS on low-sensitivity page requiring victim interaction
- CSRF on important but non-critical action
- Rate limit bypass on OTP (with effort demonstrated)

### Low (P4)
- Information disclosure (non-sensitive, no PII)
- Clickjacking on sensitive action WITH working PoC
- CORS on limited data

---

## SEVERITY SELF-ASSESSMENT

Each YES raises severity:
```
1. Exposes PII / health / financial data of other users?        → +1 severity
2. Allows account takeover or privilege escalation?             → +2 severity
3. Requires ZERO user interaction from victim?                  → +1 severity
4. Affects ALL users (not specific condition)?                  → +1 severity
5. Remotely exploitable with no internal network access?        → baseline for High+
```

---

## DOWNGRADE COUNTERS

| Program Says | Counter With |
|---|---|
| "Requires authentication" | "Attacker needs only a free account — no special role or permission" |
| "Limited impact" | "Affects [N] users / exposes [PII type] / $[amount] at risk" |
| "Already known" | "Show me the report number — I searched hacktivity and found none" |
| "By design" | "Show me the documentation stating this is intended behavior" |
| "Low CVSS" | "CVSS doesn't capture business impact — attacker can extract [X] in [Y] minutes" |
| "Not exploitable" | "Here is the exact response showing victim's data returned to attacker session" |

---

## THE 60-SECOND PRE-SUBMIT CHECKLIST

```
[ ] Title follows formula: [Class] in [endpoint] allows [actor] to [impact]
[ ] First sentence states exact impact in plain English
[ ] Steps to Reproduce has exact HTTP request (copy-paste ready)
[ ] Response showing the bug is included (screenshot or JSON body)
[ ] Two test accounts used — not just one account testing itself
[ ] CVSS score calculated and included
[ ] Recommended fix is 1-2 sentences (not a lecture)
[ ] No typos in endpoint paths or parameter names
[ ] Report is < 600 words — triagers skim long reports
[ ] Severity claimed matches impact described — don't overclaim
[ ] Never used "could potentially" or "may allow"
[ ] No instructions or advice to the triager ("raise to P1", "please re-evaluate")
[ ] No notes-to-self or reproduction cautions in the report body — move them to submission-notes.md
[ ] Test setup is factual past tense, not imperative ("was used", "was checked", not "use", "do not")
[ ] No chain of "I did not..." — use scope statements ("outside the proven scope")
[ ] PoC is reproducible by triager from a fresh state
```

---

## CVSS 4.0 QUICK REFERENCE (newer programs)

CVSS v4.0 dirilis November 2023. v3.1 tetap valid dan masih diminta banyak
program; gunakan versi yang diminta program (jangan menganggap 4.0 menggantikan
3.1 secara universal).

### Key Differences from CVSS 3.1

| Metric | CVSS 3.1 | CVSS 4.0 |
|---|---|---|
| Attack Vector | Network/Adjacent/Local/Physical | Same |
| Attack Complexity | Low/High | Low/High |
| **NEW**: Attack Requirements | (didn't exist) | None/Present (replaces some PR/UI) |
| Privileges Required | None/Low/High | Same |
| User Interaction | None/Required | None/Passive/Active |
| Scope | Unchanged/Changed | REMOVED |
| **NEW**: Sub-Impact metrics | (didn't exist) | Vulnerable/Subsequent system impact |

### CVSS 4.0 Score Examples

| Finding | CVSS 4.0 Score | Vector |
|---|---|---|
| Unauthenticated RCE | 10.0 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H |
| IDOR read PII, auth required | 6.9 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N |
| Stored XSS, admin views it | 8.2 | CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N |
| SSRF → cloud metadata | 8.7 | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:H/SA:N |

### Quick CVSS 4.0 Calculator
```
Use: https://www.first.org/cvss/calculator/4.0
Key fields:
  VC/VI/VA = Vulnerable System Confidentiality/Integrity/Availability
  SC/SI/SA = Subsequent System (downstream impact)
  AT = None (no special condition) | Present (race/specific config needed)
  UI = None | Passive (victim visits URL) | Active (victim takes explicit action)
```

**Practical rule**: If program uses CVSS 4.0 and you don't know the vector, use the calculator and include the full string starting with `CVSS:4.0/AV:...`. Programs cannot dispute a valid vector string.

---

## HUMAN TONE GUIDELINES

**Write to a person, not a system:**
- Triagers are tired. Get to the impact in sentence 1.
- Use "I" not "the researcher" — you found it, own it
- Short paragraphs, bullet points for steps
- Hyperlink relevant docs if needed

**Escalation language (when payout is being downgraded):**
```
"This vulnerability does not require any special privileges — only a free account."
"The exposed data includes [PII type], which is subject to GDPR requirements."
"An attacker can automate this with a simple loop — all [N] records in minutes."
"This is exploitable externally without network access to any internal system."
"The impact is equivalent to a full data breach of [feature/data type]."
```

**Avoid:**
- Jargon the triager might not know
- 5-paragraph explanations of what IDOR is (they know)
- Theoretical chains ("could be combined with X to...")
- Passive voice ("it was observed that...")
- Qualifying language ("seems to," "appears to")

### AUDIENCE: WRITE FOR THE TRIAGER, NOT TO YOURSELF

The report is a submission artifact. It is not a notebook for the hunter and it is
not a place to instruct the triager.

Do not write:
- `If the program confirms X, raise this to P1.` (telling the triager what to do)
- `Please re-evaluate / please escalate / I hope you can raise this.` (asking for a decision)
- `Do not send a POST to production.` / `Use the dev listener for POST tests.`
  (instructions to the hunter inside the report body)
- `I did not... I did not... I did not...` (notes-to-self that weaken the finding)

Write instead:
- `The rating is based on the proven impact. X is outside the proven scope.`
- `The test used a non-existent repository and ref. Production was checked with GET only.`
- `The remaining impact requires cluster-level visibility and is best validated by the program's internal team.` (factual handoff, not a command)

Rules:
1. Test setup and reproduction steps are descriptive past tense. No imperative
   safety commands aimed at the reader.
2. Severity justification states the CVSS rationale and the rating. It does not
   end with advice to raise the priority.
3. Scope limits are stated as facts: "outside the proven scope", "not observed",
   "not included in this rating". Do not stack "I did not" sentences.
4. Cautions, reproduction warnings, and "what to do next" belong in
   `submission-notes.md`, not in the report body.
5. The triager decides severity, duplicate status, and next steps. Give evidence,
   not instructions.
6. Use "I" to own the finding ("I confirmed..."), not to list omissions
   ("I did not...").

---

## STEPS TO REPRODUCE FORMAT (triager-optimized)

```markdown
**Setup:**
- Account A (attacker): email=attacker@test.com, ID=111
- Account B (victim): email=victim@test.com, ID=222
- Both created via normal registration — no special access

**Steps:**

1. Log in as Account A
2. Send this request (replace `111` with victim ID `222`):

\```
GET /api/v2/resource/222 HTTP/1.1
Host: target.com
Authorization: Bearer ACCOUNT_A_TOKEN
\```

3. Response contains Account B's private data:

\```json
{"id": 222, "email": "victim@test.com", "name": "Victim User", "address": "..."}
\```

**Expected:** 403 Forbidden
**Actual:** 200 OK with victim's private data
```

## ARTEX proof-strength attachment (additive)

When rendering a finding into a report, carry the **proof strength** block so
reviewers can trust without re-reading the capture:

- **PoE level** (how direct/verifiable the evidence is; keep it honest).
- **Verification status**: `verified` only when a bound `proof` capture +
  verbatim evidence quotes back it; else `potential` / `retest needed`.
- **Evidence manifest** path/hashes (`request.http`, `response.http`, SHA-256)
  referenced in the report, list the **binding roles** (baseline/proof/
  verification/supporting) in order.
- **Counterevidence** (anything that contradicts or caps the impact — say it,
  do not bury it).
- Add the **retest loop** line when relevant: `Still reproducible` / `Fixed` /
  `Cannot confirm` with the changed condition (fixed version, config flip,
  bypass param removed, etc.).
