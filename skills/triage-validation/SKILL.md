---
name: triage-validation
description: "Pengetahuan triage temuan: Gate Q1–Q8, 4-rung proof, So-What, kill-signal/N-A, NEVER SUBMIT, chain-required, CVSS 3.1, dedupe. Dipakai SEBELUM menulis laporan. Triage menentukan apa yang boleh DIKLAIM, bukan apa yang boleh DIUJI — alur primitif → eskalasi/chain → triage klaim → verifikasi ada di bughunt-core/methods/validation.md."
---

# TRIAGE & VALIDATION

> **Alur klaim v2** ada di `../bughunt-core/methods/validation.md`: HIT/ANOM → primitif
> `P-xx` → eskalasi & chain (wajib) → triage klaim → verifikasi independen → laporan.
> File ini menyimpan **pengetahuan** (Q1–Q8, kill-signal, N/A, CVSS, never-submit).
>
> Satu jawaban gagal = temuan **belum bisa diklaim** apa adanya → kembali ke eskalasi
> atau jadikan `INGREDIENT`. Pemotongan langsung hanya `STOP-HARD` (out-of-scope,
> dilarang policy, butuh aksi destruktif, data riil melebihi bukti minimal).
> Sinyal prioritas (5 menit, >2 prasyarat, documented, 30 menit) **menurunkan urutan**,
> bukan membuang primitif.

> "N/A hurts your validity ratio. Informative is neutral. Only submit what passes all 8 checks."

---

## THE GATE (Q1–Q8)

Jawab berurutan. Jawaban gagal = status klaim (`NA`/`INGREDIENT`/`STOP-HARD`), bukan
"kill"; primitifnya tetap disimpan untuk chain.

---

### Q1: Can an attacker use this RIGHT NOW, step by step?

Complete this template:
```
1. Setup:   I need [own account / another user's ID / no account]
2. Request: [exact HTTP method, URL, headers, body — copy-paste ready]
3. Result:  I can [read / modify / delete] [exact data shown in response]
4. Impact:  The real-world consequence is [account takeover / PII read / money stolen]
5. Cost:    Time: [X minutes], Capital: [$0 / $X subscription required]
```

**If you CANNOT write step 2 as a real HTTP request → belum bisa diklaim** (kembali ke eskalasi; simpan sebagai primitif).

---

### Q2: Is the impact on the program's accepted impact list?

Go to the program page. Find "Vulnerability Types" or "Out of Scope."

Common tiers:
- **Critical**: Any-user ATO without interaction, RCE, SQLi with data exfil, admin auth bypass
- **High**: Mass PII exfil, privilege escalation, internal SSRF with data, stored XSS all users
- **Medium**: IDOR on specific user non-critical data, XSS on sensitive page requiring click
- **Low**: Non-sensitive info disclosure, clickjacking with PoC

**If your bug maps to a listed exclusion → `NA`** (atau `STOP-HARD` bila policy melarang).

---

### Q3: Is the root cause in an in-scope asset?

Confirm:
- Vulnerable domain is on the in-scope list (not `*.internal.target.com`)
- It's a production asset (not staging/dev unless explicitly in scope)
- It's not a third-party service the company just uses (not Stripe, Salesforce, Google Auth)

**If out-of-scope → `STOP-HARD`** (satu-satunya pemotongan langsung untuk scope).

---

### Q4: Does it require privileged access that an attacker can't realistically get?

- "Admin can do X" = risiko sentralisasi → **`NA`/`INGREDIENT`**, bukan klaim sendiri
- "Non-admin can do X that only admin should do" = valid
- "Requires physical access / MFA device" = usually invalid
- "Requires compromised victim account to work" = questionable, low severity at best

---

### Q5: What is the product's INTENT for this behavior? (WAJIB riset, bukan asumsi)

Sisip/ubah baris ini di `HUNT_LOG.md` **sebelum** memberi severity:
```
INTENT_CLASS: [SECURITY BUG | INTENDED-BUT-OVEREXPOSED | BUSINESS-DECISION | UNCLEAR]
SOURCES_CHECKED: [1..5 di bawah]
QUOTE: "<kutipan singkat dari sumber resmi>"
```

**Sumber wajib diperiksa berurutan (effort 5–15 menit, bukan 30 detik):**

1. **Program policy** — halaman H1/Bugcrowd/Intigriti: accepted impact, out-of-scope, best practice
2. **Target docs resmi** — developer docs, API reference, changelog, status page
3. **Kode publik** — GitHub/GitLab target: cari nama endpoint/field (`is:issue`, `grep`)
4. **Program disclosure** — testcase yang sudah accept/reject dengan pola serupa (rasio accept:reject sekitar 1:4)
5. **Riset publik** — blog/CVE/incident report yang menyebut fitur persis ini

**Aturan klasifikasi:**

| Verdict | Kapan | Contoh |
|---|---|---|
| `SECURITY BUG` | Data atau integritas live melewati batas yang seharusnya tertutup. Aturan ini valid | IDOR baca data user lain, authz tidak terotorisasi |
| `INTENDED-BUT-OVEREXPOSED` | Fungsi publik memang designed begitu, tapi field/record yang dikembalikan berlebihan sehingga batas bocor | Endpoint publik mengembalikan PII yang tak perlu |
| `BUSINESS-DECISION` | Program dengan sengaja mengizinkan perilaku ini → kategori REJECT, jangan lapor | Rate limit sengaja longgar, register tanpa verifikasi email |
| `UNCLEAR` | Tidak ada bukti intent → **NEEDS-EVIDENCE**, jangan kirim apa adanya | Didokumentasikan ambigu |

**Jangan pernah menyimpulkan intent dari:**
- Nama endpoint (`/internal`, `/admin`, `/debug` — nama bukan bukti)
- Praktik umum / "biasanya begini di industri"
- Kategori produk atau intuisi pribadi
- Snippet hasil pencarian — **buka sumbernya**

**Proteksi anti-false-positive (WAJIB):**
- **Tidak ada larangan ≠ memang disengaja.** "Tidak ada yang melarang di ToS" BUKAN alasan aman. Tetap uji.
- **Marketing/legal tidak bisa menghapus batas otorisasi.** Klaim "kami melindungi data pengguna" tidak membuktikan kontrolnya benar-benar ada.
- **Perilaku yang memang akan dikerjakan perusahaan sendiri** → curiga `BUSINESS-DECISION`; cari bukti Intent sebelum menyebut ini bug.
- **Satu privilege saja tidak membuat behavior jadi valid.** Kalau sumber tidak ada, jawabannya `UNCLEAR`.

**Jika verdict = `BUSINESS-DECISION` → kategori REJECT, jangan tulis laporan.**
**Jika `UNCLEAR` → tulis di `HUNT_LOG.md` sebagai open question, jangan submit.**

---

### Q6: Can you prove impact beyond "technically possible"?

- XSS → show actual cookie theft or session hijack, not just `alert(1)` or `alert(document.domain)`
- SSRF → hit an internal endpoint that returns data, not just DNS ping
- SQLi → show actual data exfil from a real table, not just error message
- IDOR → show actual other-user's data in response, not just a 200 status code

**If you can only show "technically possible" → turunkan severity, bukan buang primitif.**

**Q6b — Kontrol negatif (WAJIB sebelum klaim `TRIAGED`).** Tulis tiga
request berdampingan: (1) normal, (2) uji, (3) **kontrol** yang membuktikan
respons "sukses" bukan respons generik — akun/email fiktif, token acak/kosong,
ID yang tidak ada, origin lain, tanpa cookie. Kalau (3) memberi respons identik
dengan (2), klaim belum terbukti → `UNPROVEN`, bukan klaim.
Contoh lapangan ada di `CHANGELOG.md` (kasus kontrol negatif captcha).

**Q6c — Escalation pass (WAJIB sebelum triage klaim).** Daftar
efek samping primitif ini pada pihak lain: URL yang dilihat tim, email/notifikasi
yang dikirim, webhook/integrasi yang dirutekan, cache bersama, token/key yang
dicetak, persistensi setelah pelaku dikeluarkan/token dicabut. Uji minimal satu
efek samping yang paling kuat. Detail: `../bughunt-core/methods/validation.md` §2.

---

### Q7: Is this a known-invalid bug class?

Check the NEVER SUBMIT list below. If it's on this list without a chain → `NA`/`INGREDIENT`.

---

### Q8: Identity check — which session found this, and does it survive?

For any finding made under an authenticated hunt, record the answer to each:

```
1. Session ID:        [tag request/log yang kamu pakai — BBHUNT_SESSION_ID bila MCP audit logger aktif, atau nama file log sendiri]
2. Identity:          [low-priv user A / high-priv user B / API key / etc.]
3. Anonymous repro:   Does the same request work with NO auth header?
4. Cross-identity:    Does it work under session B with the same data scope?
5. Stale-cred repro:  Does a logged-out / expired session still get the data?
```

Why this matters:
- **IDOR / BOLA**: must work with session A reading session B's data — if it
  only works with no auth, that's "missing auth" not IDOR (different bug,
  different severity).
- **Priv-esc**: must work with low-priv session reading high-priv data — if
  both sessions can already see it, no bug.
- **Auth bypass**: must work *without* a valid session — if it stops working
  when you log out, you've found a permissions issue, not a bypass.
- **Always check both directions**: a finding that only reproduces under
  one identity is often a real, scoped permission boundary, not a vuln.

Kalau MCP audit logger aktif (`audit.jsonl`), entri bertag `session_id`;
kalau tidak, simpan `session-A.txt`/`session-B.txt` + timestamp sendiri.
Mekanisme logging **opsional**, kewajiban identitas **tidak**: re-run request
di tiap identitas dan pastikan bug bertahan sebelum menulis laporan. Ini
penyebab paling umum "confirmed IDOR" berubah N/A.

If you cannot answer the identity questions, treat the finding as unproven.
Blank answers auto-fail on auth-related findings.

---

## APP-LAYER DOS GATE (WAJIB — sebelum klaim A:H)

Network/transport-layer DoS (flooding, volumetric, SYN/packet flood) = **OOS**.
Application-layer DoS = **IN SCOPE**, tapi harus lolos gate ini:

1. **Bounded proof?** 1–2 request, timeout 10s, tidak flood/paralel massal.
2. **Server-side?** TTFB vs upload (`time_starttransfer`); upload kecil + TTFB
   besar = proses server, bukan network.
3. **Cross-account/shared?** A heavy + B (akun lain) small saat A berjalan.
   B lambat/5xx = shared (A:H). B normal = **self-DoS = Low/N-A**.
4. **Host vs fungsi?** Endpoint lain tetap 200 + hanya fungsi berat lambat =
   functional DoS, bukan host-wide. Jangan klaim A:H untuk seluruh host.
5. **Shared resource?** Row lock, queue, worker pool, cache, search index,
   export/3MF processing — tunjukkan resource yang benar-benar dipakai bersama.
6. **Single-request failure?** 5xx/panic/connection reset/queue macet dari satu
   request = kandidat; 200 lambat tapi selesai = feature slowness (Low).

Jika hanya request berat milik sendiri yang lambat, **jangan lapor sebagai DoS**.
Jangan pernah mengirim zip bomb/huge payload yang bisa mematikan service.

---

## SAST / SOURCE FINDING GATE (WAJIB — scanner bukan finding)

Semgrep/gitleaks/trufflehog/Joern/CodeQL menghasilkan **lead**, bukan finding.
Sebelum tulis report:

1. **Sink→source**: tunjukkan aliran dari input user (param/header/body/postMessage)
   ke sink berbahaya.
2. **Reachability**: endpoint/route nyata, auth level, dan request yang memicu.
3. **Runtime PoC**: curl/browser/request; tanpa PoC → `DEADENDS.md`
   "scanner lead, unproven", bukan report.
4. **Sanitizer/encoding/allowlist**: cek apakah ada kontrol di antara source-sink.
5. **Dedupe**: satu root cause = satu finding; jangan laporkan semua hit rule.
6. **False positive**: placeholder key, test fixture, unreachable dead code.
7. **Severity**: ikuti impact runtime; scanner-only tidak boleh `A:H`/Critical.

---

## 4-RUNG PROOF GATE (WAJIB — field-proven, mdp_sec)

> Sumber: `../bughunt-core/resources/mdpsec-field-lessons.md` §1–§4. Prinsip benchmark
> black-box: **"proven, not claimed"** — temuan dihitung hanya kalau semua rung terbukti.

| Rung | Pertanyaan | Kalau gagal |
|---|---|---|
| **R1 Reach** | bisa dijangkau dari keadaan penyerang? | bukan finding |
| **R2 Primitive** | mekanisme rentan bekerja di target hidup? | bukan finding |
| **R3 Impact** | dampak konkret terbukti (data/uang/akun/eksekusi)? | NA atau CANDIDATE |
| **R4 Delivery** | prasyarat (ID/token/state) **bisa diperoleh** penyerang tanpa akun korban? | **CANDIDATE**, bukan DIG |

**Owned-test-account trap (paling sering menggugurkan IDOR).** Punya akun A dan B
membuktikan R2 saja. Itu **test harness**, bukan kapabilitas penyerang. R4 wajib
dibuktikan terpisah: ID enumerable/low-entropy, atau bocor di list/search/profile/
autocomplete/JS/error/redirect. UUIDv4/v5 high-entropy **bukan** sumber akuisisi.
Membaca ID korban dari akun uji milik sendiri **bukan** bukti R4.

**Rate-limit / brute-force / lockout** = *hardening miss* → NA, kecuali laporan
menunjukkan hasil akhir: kredensial/OTP benar-benar ditebak, akun benar-benar
diambil, atau oracle enumerasi bekerja atas populasi nyata. Pengecualian: rahasia
low-entropy yang nilainya melekat (gift-card/coupon/OTP panjang-tanpa-expiry) +
jalur tak ter-throttle + target valid → boleh DIG dengan hit nyata atau hitungan
ruang + laju.

**SSRF** eksternal-only (tanpa reach internal/link-local/RFC1918/IMDS/file-read
terbukti) = NA pada program ber-floor P4/P5. Primitive terbukti + satu jalur
internal belum diuji = CANDIDATE (sebutkan jalurnya).

**Credential exposure**: string mirip secret ≠ finding. Butuh bukti liveness
minimal + **kontrol negatif**; jangan pakai kredensial melebihi itu; akun nonaktif
tidak membuktikan apa pun.

**Severity yang diklaim penulis bukan otoritas** — nilai dari bukti yang ada,
bukan dari judul.

## BUCKET VERDICT (dipetakan ke level klaim v2)

Level klaim resmi ada di `../bughunt-core/methods/validation.md` §4. Istilah lama:

| Bucket | Level klaim v2 | Aturan |
|---|---|---|
| **DIG** | `REPORTABLE` | lolos Gate Q1–Q8 + 4-rung + So-What; siap naik ke laporan |
| **CANDIDATE** | `CANDIDATE` | R1–R3 terbukti, **satu** prasyarat spesifik (R4) belum; kembali ke eskalasi |
| **NA** | `NA` / `INGREDIENT` | luar scope / dampak rendah tanpa rantai / mekanisme tak terbukti / hardening tanpa eksploitasi; fitur/by-design tetap `INGREDIENT` untuk chain |
| **MERGED** | tetap | root cause + operasi sama; merge **tidak boleh** menaikkan level klaim |

Aturan: CANDIDATE wajib menuliskan prasyarat persis + tes berikutnya + kondisi
berhenti (bukti apa yang menyatakan prasyarat tak terjangkau). Jangan pernah
menghapus temuan; pindahkan ke `NA-DISPROVED/` dengan alasan berkategori.
Bucket ini masuk `PROBES.md` / laporan internal, bukan diklaim di judul submit.

## SECOND-ORDER IMPACT & CHAIN GATE (WAJIB — overlay principal-engineer)

Sebelum menulis report, jawab 5 pertanyaan ini untuk setiap finding:

1. **Chain:** apa yang bisa di-chain dari finding ini? (A→B→C)
2. **Escalation:** bisa jadi ATO, mass data access, privilege escalation, RCE,
   atau internal pivot?
3. **Victim:** siapa yang terdampak — user lain, admin, sistem internal, atau
   hanya diri sendiri?
4. **Preconditions:** butuh interaksi victim? berapa langkah/precondition?
   Lebih dari 2 precondition = **turunkan prioritas** (bukan buang).
5. **Evidence:** chain hypothesis sudah dibuktikan minimal satu langkah nyata,
   atau masih teori?

Aturan:
- Self-only tanpa downstream consumer → bukan finding (kecuali ada chain).
- Low yang bisa dichain → muat `bug-bounty` §Known A→B→C Chains + tabel "Conditionally Valid With Chain"; jangan submit low sendirian.
- Chain yang belum dibuktikan tetap ditulis sebagai hypothesis di internal notes,
  bukan klaim di report.
- Setiap finding wajib punya baris "possible chains" di living report.

## IMPACT MAXIMIZATION (WAJIB)

- Estimasi jumlah user/data terdampak dan sensitivitasnya.
- Nilai mass-exploitability: otomatis vs manual, satu request vs banyak.
- Pertimbangkan business impact: finansial, PII, sistem internal, reputasi.
- Pilih severity dari impact yang **terbukti**, bukan potensi.
- **Iterasi CVSS, jangan berhenti di A:N.** Cari vektor availability yang
  terbukti (shared queue/cache/lock/global state) sebelum menutup. A:N → A:H
  bisa menaikkan High ke Critical (contoh nyata: bounty ~2x).
- **Map semua fungsionalitas sebelum final severity.** Baca modul account
  settings lengkap (termasuk source map lama/unminified), bukan hanya UI.
- **Agent/automation kill ≠ dead.** WAF block, 403, timeout, atau “agent
  bilang dead” bukan bukti. Verifikasi manual sebelum menulis DEADENDS.
- Jika impact hanya "lihat data non-sensitif" dan program tidak membayar info
  disclosure → `NA` (primitif tetap disimpan).

## RESIDUAL RISK (WAJIB)

Tulis di internal report / `PHASE0-INVENTORY.md`:
- area yang sudah dicek tapi belum tuntas;
- teknik yang belum dicoba (termasuk 401/403 bypass yang belum lengkap);
- alasan berhenti (WAF, auth, waktu, scope);
- next probe bila kondisi berubah.

Jangan pernah menyatakan "area done" tanpa residual risk yang eksplisit.

## 4 PRE-SUBMISSION GATES

Run in sequence. ALL 4 must PASS.

### Gate 0: Reality Check (30 seconds)
```
[ ] Bug is REAL — confirmed with actual HTTP requests, not code reading alone
[ ] Bug is IN SCOPE — checked program scope page explicitly
[ ] Reproducible from scratch — can reproduce starting from fresh session
[ ] Evidence ready — screenshot, response body, or video
```

### Gate 1: Impact Validation (2 minutes)
```
[ ] Can answer: "What can attacker DO that they couldn't before?"
[ ] Answer is more than "see non-sensitive data" (unless program pays for info disclosure)
[ ] Real victim: another user's data, company's data, financial loss
[ ] Not relying on victim doing something unlikely
```

### Gate 2: Deduplication Check (5 minutes)
```
[ ] Searched HackerOne Hacktivity for this program + similar bug title/endpoint
[ ] Searched GitHub issues for target repo
[ ] Read most recent 5 disclosed reports for this program
[ ] Not a "known issue" in their changelog or public docs
[ ] Google: "TARGET_NAME ENDPOINT_NAME bug bounty"
```

### Gate 3: Report Quality (10 minutes)
```
[ ] Title: [Bug Class] in [Endpoint] allows [actor] to [impact]
[ ] Steps to Reproduce: copy-pasteable HTTP request
[ ] Evidence: screenshot/video of actual impact (not just 200 status)
[ ] Severity: matches CVSS 3.1 score AND program's severity definitions
[ ] Remediation: 1-2 sentences of concrete fix
[ ] NEVER used "could potentially" or "may allow"
```

---

## NEVER SUBMIT LIST

Submitting these destroys your validity ratio.

```
Missing CSP / HSTS / security headers
Missing SPF / DKIM / DMARC
GraphQL introspection alone (no auth bypass, no IDOR demonstrated)
Banner / version disclosure without working CVE exploit
Clickjacking on non-sensitive pages (no sensitive action PoC)
Tabnabbing
CSV injection (no actual code execution shown)
CORS wildcard (*) without credential exfil proof of concept
Logout CSRF
Self-XSS (only exploits own account)
Open redirect alone (no ATO or OAuth theft chain)
OAuth client_secret in mobile app (known, expected)
SSRF DNS callback only (no internal service access or data)
Host header injection alone (no password reset poisoning PoC)
Rate limit on non-critical forms (search, contact, login with Cloudflare)
Session not invalidated on logout
Concurrent sessions
Internal IP in error message
Mixed content
SSL weak ciphers
Missing HttpOnly / Secure cookie flags alone
Broken external links
Autocomplete on password fields
Pre-account takeover (usually — very specific conditions required)
```

---

## COMMON N/A CLASSES — N/A SIGNALS

These pass basic gut-check but consistently come back N/A. Each row has a **specific signal** that determines the claim status (`NA`; primitif tetap disimpan untuk chain).

| Finding | Why it N/As | Sinyal N/A — bila terlihat, status `NA` |
|---|---|---|
| Reflected XSS | CSP blocks execution; sandbox context; no session access | Dalfox found `alert(1)` but no cookie in response; `Content-Security-Policy` header present |
| SSRF — DNS callback only | No internal data reached; programs require HTTP response with data | Interactsh/Collaborator got DNS ping but no HTTP reply with internal content |
| IDOR — own data only | Attacker == victim; no cross-account access proven | User ID in response matches your own test account |
| Self-only state bypass (KYC/age/verification/verified-flag/own-cart) | Attacker bisa membuat state itu sendiri di akun sendiri; tidak ada batas yang dilanggar | Kamu set `verified=true` di akunmu sendiri dan server menerimanya. **Sinyal yang MEMBUKA klaim:** ada **downstream consumer** yang mempercayai state itu (mis. payout/limit baru terbuka) → jadi chain |
| 500 / internal error sebagai "authz bypass" | Error ≠ kontrol hilang; path random juga 500 | `GET /random-xyz` dan `GET /real-endpoint` sama-sama 500, body identik. **Sinyal yang MEMBUKA klaim:** body berbeda / bocorkan data, internal host, atau stack detail yang tak ada di baseline |
| Baseline-equivalent response | Status code target = status code path random | Target 200 tapi path random juga 200 HTML yang sama → bukan surface, jangan lapor |
| SQLi — error message only | WAF filtered or error is cosmetic; no data exfiltrated | Got DB error string but no actual table rows returned |
| CORS wildcard `*` | `*` blocks `withCredentials`; no PII actually exfiltrated | `Access-Control-Allow-Credentials: true` absent; credentialed request returns 403 |
| Rate limit missing — non-sensitive endpoint | Program only pays for rate-limit on auth/payment/OTP surfaces | Endpoint handles search, contact form, or sits behind Cloudflare |
| Nuclei `info` template match | Version detection, not exploitation | Template severity is `info`; no CVE PoC executed against live service |
| MFA rate limit (no lockout) | Impact depends on OTP brute-force succeeding — it usually doesn't | 15 requests returned 200 but no OTP code was accepted |
| Open redirect alone | Redirect is informational without token theft chain | No OAuth `redirect_uri` parameter; no auth code or token in the redirected URL |
| Auth bypass — admin precondition | Requires compromised admin to trigger; attacker can't get there | "Admin can do X on behalf of user" — attacker must already be admin |
| XSS via `alert(document.domain)` | Not proof of session theft | PoC shows domain popup only; no `document.cookie` exfil, no event listener |
| SAML metadata exposed | Disclosure only — aids attack but is not standalone impact | No private key or signing cert extracted; metadata is publicly documented by IdP |

**Decision rule:** if your finding matches a kill signal → klasifikasikan `NA` (atau
`INGREDIENT` bila bisa jadi bahan chain), simpan primitifnya, lalu pindah probe.

---

## CONDITIONALLY VALID — CHAIN REQUIRED

Build the chain first, prove it works end to end, THEN report.

| Standalone Finding | Chain Required | Valid Result |
|---|---|---|
| Open redirect | + OAuth redirect_uri → auth code theft | ATO (Critical) |
| Clickjacking | + sensitive action + working PoC | Medium |
| CORS wildcard | + credentialed request exfils user PII | High |
| CSRF | + sensitive action (transfer funds, change email, delete account) | High |
| Rate limit bypass | + OTP/reset token brute force succeeds | Medium/High |
| SSRF DNS-only | + internal service access + data returned | Medium |
| Host header injection | + password reset email uses injected host | High |
| Prompt injection | + other-user data (IDOR) OR exfil OR generated-file XSS (PPT/HTML) | High |
| Exposed Google API key (AIza) | + Identity Toolkit signUp/signIn, OR domain-trust without email verify → internal/admin | High/Critical |
| S3 bucket listing | + JS bundles contain API keys or OAuth secrets | Medium/High |
| Self-XSS | + CSRF to trigger it on victim without their knowledge | Medium |
| Subdomain takeover | + OAuth redirect_uri registered at that subdomain | Critical |
| GraphQL introspection | + auth bypass mutation or IDOR on node() | High |

---

## CVSS 3.1 QUICK REFERENCE

### Common Score Examples

| Finding | Score | Severity | Vector |
|---|---|---|---|
| IDOR read PII, any user, auth required | 6.5 | Medium | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| IDOR write/delete, any user | 7.5 | High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Auth bypass → admin panel | 9.8 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| Stored XSS → cookie theft, stored | 8.8 | High | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N |
| SQLi → full DB dump | 8.6 | High | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N |
| SSRF → cloud metadata | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N |
| Race → double spend | 7.5 | High | AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N |
| GraphQL auth bypass | 8.7 | High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| JWT none algorithm | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |

### Metric Quick Guide

| What you have | Metric | Value |
|---|---|---|
| Exploitable over internet | AV | Network (N) |
| No special timing or race | AC | Low (L) |
| Free account needed | PR | Low (L) |
| No login needed | PR | None (N) |
| Admin needed | PR | High (H) |
| No victim action | UI | None (N) |
| Victim must click | UI | Required (R) |
| Reads all data | C | High (H) |
| Reads some data | C | Low (L) |
| Modifies all data | I | High (H) |
| Crashes service | A | High (H) |
| Affects only app | S | Unchanged (U) |
| Affects browser/OS/cloud | S | Changed (C) |

---

## PRIORITY SIGNALS (bukan pemotong)

Tujuannya cepat menemukan lead bernilai — **bukan membuang primitif**:

1. **5 menit**: Q1 belum bisa diisi → turunkan urutan, coba eskalasi/chain lain dulu.
2. **Precondition**: >2 prasyarat simultan → turunkan prioritas (bukan kill).
3. **Impact test**: "penyerang membawa pulang apa?" — belum ada yang tangible → `CANDIDATE`, lanjut eskalasi.
4. **Admin bypass**: "admin bisa X" → `NA`/`INGREDIENT`, bukan klaim sendiri.
5. **Design doc**: documented behavior → cek intent/sumber dulu; tanpa sumber = `UNCLEAR`.
6. **Rabbit hole**: 30+ menit tanpa PoC → turunkan urutan, jangan hapus primitif.

Pemotongan langsung hanya `STOP-HARD` (out-of-scope, policy, destruktif, data riil berlebih).

---

## ANTI-PATTERNS THAT LOSE MONEY

```
Writing a report before confirming the bug exists (most common)
Submitting theoretical impact without proof
"The API returns more fields than necessary" (sensitivity matters — is it actually sensitive?)
Chaining A+B into one report when they're separate bugs (two separate payouts)
Reporting B saying "similar to A in my other report" — fresh Gate 0 for every bug
Overclaiming severity — triagers trust you less next time
Under-describing impact — triager doesn't understand why it matters
```

## FlareSolverr (reproducibility, bukan alasan NA)
- PoC yang butuh `cf_clearance` tetap valid — tulis cara memperolehnya di Q1 Setup,
  jangan anggap DEAD hanya karena "butuh cookie".
- Challenge page (403 `Just a moment...`) BUKAN bukti "endpoint mati" maupun "terproteksi" — Q6 tidak boleh dijawab dari respons challenge.
- Prosedur solver + batasan (IP-bound, cooldown OTP): `../bughunt-core/resources/flaresolverr.md`.
