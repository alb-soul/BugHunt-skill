---
name: bb-methodology
description: Use at the START of any bug bounty hunting session, when switching targets, or when feeling lost about what to do next. Master orchestrator that combines the 5-phase non-linear hunting workflow with the critical thinking framework (developer psychology, anomaly detection, What-If experiments), plus the Principal Engineer Phase 0–5 overlay (mandatory recon inventory, 401/403 bypass gate, second-order impact/chaining, coverage matrix + residual risk). Routes to all other skills based on current hunting phase. Also use when asking "what should I do next" or "where am I in the process."
---

# Bug Bounty Methodology: Workflow + Mindset

Master orchestrator for hunting sessions. Combines the 5-phase non-linear workflow with the critical thinking framework that separates top 1% hunters from the rest.

---

## PART 1: MINDSET (How to Think)

### Core Principle

Hunting is not "find a bug" -- it is "prove an attack scenario." Think like an attacker with a specific goal, not a scanner looking for patterns.

### Daily Discipline: Define, Select, Execute

Before touching any tool:

1. **Define**: "Today I target [feature/domain] to achieve [CIA impact]"
2. **Select**: Choose 1-2 vuln classes (IDOR, Race Condition, etc.)
3. **Execute**: fokus pada teknik terpilih, TANPA keluar dari gate kontrak
   (`bughunt-core` §0B-3/§0D). "No wandering" mengatur prioritas waktu, bukan
   larangan menguji di luar daftar: open-set pass §0D-2 dan depth sweep §0I-2
   tetap wajib sebelum exhausted. Hipotesis di luar rencana dicatat `[NOV-xx]`
   lalu diuji setelah prioritas utama (atau segera bila murah).

### 5 Ultimate Goals (Pick One Per Session)

1. **Confidentiality** -- steal data the attacker shouldn't see
2. **Integrity** -- modify data the attacker shouldn't change
3. **Availability** -- disrupt service (app-level DoS only: ReDoS, algorithmic complexity, unbounded width/depth, type confusion, decompression, queue/lock contention. Network flooding/DDoS is OOS. Cross-account/shared-resource proof required before A:H)
4. **Account Takeover** -- control another user's account
5. **RCE** -- execute commands on the server

### 4 Thinking Domains

#### 1. Critical Thinking (deep analysis)

**Flow abuse (jangan cuma follow the flow):** model state machine tiap fitur
bernilai lalu jalankan 12 mutasi BTF (skip step, reorder, replay, race,
forged terminal state, cross-account state, partial completion, numeric abuse,
downgrade, stale token, unauth transition) — checklist lengkap di
`../bughunt-core/resources/flow-abuse-and-source-first.md` §2. Minimum universal:
BTF-6 + BTF-7 + BTF-12 + 1 negative space, inline di batch probe yang sama
(`hunt-checklist` M16). "Sudah dicoba di UI" bukan bukti.

**Question trust boundaries:**
- Frontend control disabled? Send request directly via proxy
- `user_role=user` cookie? Change to `admin`
- `price=1000` in POST? Change to `1`
- `<script>` blocked? Try `<img onerror=...>`

**Reverse-engineer developer psychology:**
- Feature A has auth checks -> Similar feature B (newly added) probably doesn't
- Complex flows (coupon + points + refund) -> Edge cases have bugs
- `/api/v2/user` exists -> Does `/api/v1/user` still work with weaker auth?

**What-If experiments:**
- Skip checkout -> hit `/checkout/success` directly
- Skip 2FA -> navigate to `/dashboard`
- Send coupon request 10x simultaneously -> Race condition?
- Replace `guid=f8a2...` with `id=100` on sibling endpoint -> IDOR?

#### 2. Multi-Perspective (multiple angles)

| Perspective | What to check |
|------------|---------------|
| Horizontal (same role) | User A's token + User B's ID -> IDOR |
| Vertical (different role) | Regular user -> `/admin/deleteUser` |
| Data flow (proxy view) | Hidden params in JSON: `debug=false`, `discount_rate` |
| Time/State | Race conditions, post-delete session reuse |
| Client environment | Mobile UA -> legacy API with weaker auth |
| Business impact | "What's the $ damage if this breaks?" |

#### 3. Tactical Thinking (pattern detection)

- **Naming anomaly**: `userId` everywhere but suddenly `user_id` -> different dev, weaker security
- **Error diff**: Same 403 but different JSON structure -> different backend systems
- **200 but wrong body length/content**: `200 OK` with tiny response or "just a moment" text → WAF soft block, not a real response. Run `bypass_403.sh` to confirm and get baseline diff.
- **Environment diff**: Prod vs Dev/Staging -> debug headers, CSP disabled
- **Version diff**: JS file before/after update -> new endpoints, removed params
- **Supply chain**: Check framework/library versions for known CVEs
- **Third-party integration**: Stripe/Auth0/Intercom -> webhook signature missing?

#### 4. Strategic Thinking (big picture)

- **Asymmetry**: Defender must patch ALL holes. You only need ONE.
- **Intuition engineering**: Log why something "feels wrong." Verify later. Update mental DB.
- **Unknown management**: Can't understand something? Add to "investigate later" list. Just-in-Time Learning.

#### 5. AI-Assisted Thinking (model as a second analyst)

Use AI to expand hypotheses, not to declare verdicts. The model is a fast adversarial planner; the browser, proxy, and live requests are the proof layer.

- **Decompose the feature**: ask for actors, assets, entry points, state transitions, and trust boundaries.
- **Generate sibling paths**: versioned endpoints, mobile routes, legacy APIs, alternate roles, and admin-only variants.
- **Build a role matrix**: anonymous, user A, user B, stale session, fresh session, admin, service account.
- **Ask for dev shortcuts**: "Where would a tired developer skip a check or reuse a helper?"
- **Ask for chains**: "If this bug is real, what bug B and C sit next to it?"
- **Turn ideas into requests**: every AI suggestion must become a single reproducible HTTP experiment.
- **Kill weak signals fast**: if AI cannot point to a concrete request, response diff, or cross-account delta, the idea stays as a hypothesis.

High-signal prompts:
- "Given this endpoint and feature, list the 10 most likely trust-boundary mistakes."
- "What sibling endpoints, methods, or roles should I test next?"
- "Which bug class would a rushed implementation likely miss here?"
- "What does the smallest proof request look like?"
- "What would make this become a real report instead of a scanner hit?"

### Amateur vs Pro: 7-Phase Comparison

| Phase | Amateur | Pro |
|-------|---------|-----|
| Recon | Main domain only | Shadow IT, dev environments, all assets |
| Discovery | Look for errors | Look for design contradictions, business logic flaws |
| Exploit | Give up when blocked | Build filter-bypass payloads |
| Escalation | Report the phenomenon only | Chain to real harm (session steal, ATO) |
| Feasibility | Include unrealistic conditions | Minimize attack prerequisites |
| Reporting | State facts only | Quantify business risk |
| Retest | Check if old PoC fails | Analyze fix method, find incomplete patches |

### Two Approach Routes

- **Route A (Feature-based)**: "This feature is complex" -> deep-dive its input handling -> find vuln
- **Route B (Vuln-based)**: "I want IDOR" -> find endpoints with sequential IDs -> test access control

### Anti-Patterns (Stop Doing These)

- **Program hopping**: Stick with one target minimum 2 weeks / 30 hours
- **Tool-only hunting**: Automation finds duplicates. Manual testing finds unique bugs.
- **Rabbit hole**: Max 45 min per parameter. Set a timer. If stuck, sleep on it.
- **Host tunnel vision**: Fixating on one host while siblings you already discovered sit untested. A host is not a dead end until every verb + parameter on it is baselined.
- **No goal**: "Just looking around" = wasted time. Always Define first.

---

## PART 2: WORKFLOW (What to Do)

### Field-proven 10-phase model (mdp_sec)

> Detail + aturan per gate: `../bughunt-core/resources/mdpsec-field-lessons.md`.
> Ini bukan pengganti fase di bawah — ini urutan yang terbukti di lapangan untuk
> hunting ber-AI, terutama bagian yang sering dilewat: **closeout** dan **verifikasi independen**.

| Fase | Isi | Gate kuncinya |
|---|---|---|
| 0 recon | surface map ringan | kandidat operasi bernilai tinggi dicatat, bukan hanya endpoint |
| 1 access | identity lane: unauth / single / dual | **unauth dulu**; registrasi hanya setelah gate §0B-3 |
| 2 sweep | sapuan endpoint × kelas | tiap kandidat dapat test event |
| 3 **mid-sweep coverage audit** | audit cakupan sementara + rilis resource | untested shapes = 0 atau exclusion sah (M17); **closeout final tetap §0D** |
| 4 browser walk | jalur UI terautentikasi | temuan UI dipetakan balik ke request |
| 5 critical | hunt dampak tinggi | 4-rung: R1–R4 (delivery wajib) |
| 6 triage | klasifikasi + dedupe | DIG / CANDIDATE / NA / MERGED |
| 7 validate+escalate | buktikan prasyarat lebih dulu | CANDIDATE → uji R4 sebelum eskalasi |
| 8 **independent verify** | pass read-only, input immutable | verified / disproven / needs-evidence |
| 9 triage gate | reproduksi hidup + intent riset | "fresh, verbatim, kontrol negatif" |
| 10 self-duplicate | konvergensi duplikat | material contribution |

### The 5-Phase Non-Linear Flow

```
+-------------------------------------------------+
|                                                 |
|  +----------+    +----------+    +----------+   |
|  | 1. RECON |---+| 2. MAP   |---+| 3. FIND  |  |
|  +----------+    +-----+----+    +-----+-----+  |
|       ^                |               |         |
|       |                v               v         |
|       |          +----------+    +----------+    |
|       +----------| 4. PROVE |---+| 5. REPORT|   |
|                  +----------+    +----------+    |
|                                                  |
|  Non-linear: stuck at any phase -> go back       |
|  New API found at phase 3 -> return to phase 2   |
|  WAF blocks at phase 4 -> origin IP from phase 1 |
|  Gate 0.5 (UNAUTH EXHAUSTION) before any account |
+-------------------------------------------------+
```

**THIS IS NOT LINEAR.** Move freely between phases. When stuck, return to a previous phase.

### Principal Engineer Overlay (Phase 0–5 mapping — WAJIB)

`../bughunt-core/resources/principal-engineer.md` adalah overlay canonical yang mengadopsi
prompt "Principal Security Engineer + Elite Bug Hunter + Tech Lead". Muat di
awal hunt. Ia **tidak mengganti** 5-phase flow di bawah — ia memetakan phase
prompt ke phase OpenCode + artefak wajib:

| Prompt phase | OpenCode phase | Artefak wajib | Route |
|---|---|---|---|
| Phase 0 Ingest & map | Phase 0/1 | `PHASE0-INVENTORY.md` | `web2-recon`, `hunt-checklist` M1 |
| Phase 1 Passive deepening | Phase 1 RECON | delta + provenance | `web2-recon`, `client-reverse`, `mobile-pentest`, `cicd-security` |
| Phase 2 Active recon | Phase 2 MAPPING | `surface.txt` + `PROBES.md` | `web2-recon`, `hunt-checklist` |
| Phase 3 Multi-path hunting | Phase 2.5/3 DISCOVERY | baris PROBES per kelas | `web2-vuln-classes`, `security-arsenal`, `input-validation`, `argus`, `graphql-audit` |
| Phase 4 Deep dive | Phase 4 PROVE & ESCALATE | chain notes | `bug-bounty` §A→B→C + `triage-validation` |
| Phase 5 Documentation | Phase 5 VALIDATE & REPORT | coverage + residual | `triage-validation`, `report-writing` |

Tiga gate baru yang wajib dibawa dari overlay:
1. **401/403 gate** — 7 kategori (path/encoding, method, header, parameter,
   protocol, auth context, tech/WAF); status `BYPASSED/FAILED/NOT TESTED` di
   `PROBES.md`; `DEAD` setelah >=2 teknik/famili.
2. **Second-order/chaining** — setiap finding wajib punya catatan chain +
   impact maksimum sebelum triage.
3. **Coverage matrix + residual risk** — status ✅/🔄/⏳/🔥/⚠️; area tidak
   "done" tanpa multi-teknik.

Detail + template: `../bughunt-core/resources/principal-engineer.md`,
`../bughunt-core/templates/PHASE0-INVENTORY.md`, `../bughunt-core/templates/PROBES.md`.

### Phase 0: SESSION START (Every Time)

**Before touching any tool, answer these:**

1. **Define**: "Today I target [feature/domain] to achieve [C/I/A/ATO/RCE]"
2. **Select**: Choose 1-2 vuln classes (IDOR, XSS, SSRF, etc.)
3. **Execute**: Focus ONLY on selected techniques
4. **Identity**: start **anonymous**. Do NOT register an account during setup.
   Exhaust the anonymous surface first (Phase 0.5 gate below). Only when a
   session is genuinely required (IDOR, BOLA, privilege escalation, auth
   bypass, mass-assignment) and the gate has passed, load auth **once** —
   see `~/Tools/Agentic-Bug-Hunter/docs/auth-sessions.md`. Then every downstream tool (httpx, katana,
   ffuf, nuclei, dalfox, PoC verifiers) sends those headers automatically and
   audit log entries are stamped with a stable `session_id` hash.

**Route selection -- Wide or Deep?**

| Signal | Wide (recon sweep) | Deep (focused testing) |
|--------|-------------------|----------------------|
| New program, first day | X | |
| Wildcard scope `*.target.com` | X | |
| Main webapp, been here >3 days | | X |
| Scope update (new domain added) | X | |
| Found interesting subdomain | | X |
| Hunting IDOR / BOLA / auth bugs | | X (auth-aware) |

### Phase 0.5: UNAUTH EXHAUSTION GATE (account-last — mandatory)

Registration is an **escalation of last resort**, not a setup step. A session
changes the threat model, burns account slots, triggers WAF/rate-limit, and
hides bugs that only exist for anonymous users. Before creating any account,
prove the anonymous surface is exhausted.

| # | Pillar | Minimum evidence |
|---|--------|------------------|
| U1 | Surface inventory | every host/endpoint/param/JS/subdomain/port logged; per-host baseline + 7-verb route oracle done |
| U2 | Source & secrets | JS bundles, source maps, robots/sitemap/.well-known, error bodies, APK/IPA/extension reviewed; every secret candidate validated for scope (not just grepped) |
| U3 | Restricted bypass | each 401/403/405/406/429 tried with >=2 distinct techniques (verb, path normalization, header/IP, content-type, method override, case/encoding, trailing) before it is marked closed |
| U4 | Misconfig | storage, debug/actuator/console/.git/.env/backup, credentialed CORS, cache poison/deception, SSRF/redirect, takeover |
| U5 | Leak & PII | unauth endpoints/errors/API docs/GraphQL returning data; field over-fetching; object IDs without auth |
| U6 | Unauth actions | apply/subscribe/contact/report/upload/reset/enum tested within write-guard |
| U7 | Infra | DNS/CNAME/takeover, non-web ports, CI/CD, mobile/extension static analysis |
| U8 | Convergence | 2 consecutive expansion rounds with 0 new hosts/endpoints; 0 surface lead still OPEN; 0 class-matrix rows still OPEN |

**U3 minimum (7 kategori).** Sebelum menandai 401/403/404 mencurigakan sebagai
"protected", uji: (1) path & encoding, (2) method + override, (3) header
`X-Original-URL`/`X-Rewrite-URL`/`X-Override-URL`/IP/host/referer/origin,
(4) parameter tricks, (5) protocol HTTP/1.0/1.1/2 + absolute-form,
(6) auth context (unauth/low/high, cookie/JWT), (7) tech/WAF-specific.
Catat `BYPASSED`/`FAILED`/`NOT TESTED` + bukti; `401→404/405` = peta, bukan HIT;
`DEAD` hanya setelah >=2 teknik/famili.

**Phase U is active hunting, not passive inventory.** While the gate is open,
every surface unit must run its applicable class matrix — probe and prove, not
just list endpoints. Injection lives everywhere (path, query, body, header,
filename, redirect, search/sort, template, GraphQL args, unauth endpoints), so
client-side, server-side and business-logic hunting happen **together** in this
phase:

| Domain | Minimum classes |
|---|---|
| Client-side | reflected/stored/DOM XSS, HTMLi, postMessage origin, prototype pollution, CSS injection, client redirect, CSP, source map, token storage |
| Server-side | SQLi/NoSQLi, SSTi, CMDi, XXE, SSRF, LFI/traversal, deserialization, smuggling, host-header/cache |
| Input validation (12 axes) | type/coercion, numeric edge, boundary, size, structure, array width, encoding, whitespace/case, duplicate, field name, Content-Type, mass assignment |
| App-layer DoS | ReDoS/algorithmic complexity, unbounded width/pagination, depth/nesting, type confusion/5xx, decompression, queue/lock contention (bounded; network flooding OOS) |
| Source/SAST | Semgrep/gitleaks/trufflehog pada repo/JS/source map/APK/CI-CD/IaC; scanner hit→sink→source→PoC (bounded) |
| Business logic | price/qty/coupon, workflow skip, race/limit overrun, refund/credit, enum with downstream consumer, state machine |
| Auth flow (no account) | OTP/recovery/reset abuse, session/token handling, response tampering, verification bypass, rate-limit bypass |
| Infra/secret | error/JS/source-map exfil, key scope validation, cloud/storage, takeover |

Rules: log `HIT/DEAD/N-A` + evidence per applicable row in `PROBES.md`; "DEAD"
requires >=2 techniques or 2 payload families; keep payloads bounded (no DoS);
test every unauth-reachable sink now — do not wait for an account; test
anonymous business flows (apply/report/subscribe/reset/claim/upload/checkout).
`UNAUTH_EXHAUSTED` is invalid if only the endpoint inventory is complete.

**Account gate (all must be true):**
1. U1–U8 passed and written to `NEXT.md`: `UNAUTH_EXHAUSTED: yes — evidence U1..U8`.
2. A feature/class is **structurally untestable** without a session; write
   `ACCOUNT_NEEDED_BECAUSE: <reason>`.
3. No hard blocker that makes signup pointless (SMS/KYC/invite/admin-only) —
   if present, mark `needs-auth-manual` and keep hunting other anonymous surface.
4. Self-service accounts only. Paid/admin accounts require explicit user approval.

**Hard rules:**
- Creating an account during Phase 0/setup is a flow violation.
- Do not sign up "just so crawling works" — crawl anonymously first.
- Do not retry a failed signup (429/captcha/blocked domain) more than once per
  cooldown; pivot.
- Testing the signup/login/reset **flow** anonymously (enumeration, OTP,
  rate-limit, response tampering, verification bypass) is still valid Phase U
  work. That is attack-surface testing — not account creation.

If the gate is not satisfied: continue anonymous phases. Do not register.

### CONTINUOUS EXECUTION CONTRACT (no voluntary stops)

Auto mode hunts continuously. Do **not** end a turn with a summary while any
feasible probe remains. Each turn must end with an executed probe + result.
Stop only when: (a) Surface Completion Gate passes with evidence, (b) a valid
blocker exists (credentials that cannot be self-created, destructive action,
large fuzzing approval, ambiguous scope), or (c) the user asks a direct question.
Otherwise: pick the next probe from `NEXT.md`, run it, log it, continue.

### Phase 1: RECON

**Goal**: Maximize attack surface. Find what others missed.

**Wide approach** (initial sweep):
```
Subdomain enum -> DNS resolution -> HTTP probing -> Port scan -> Tech detect
```

**Deep approach** (targeted):
```
Google Dorks -> JS file download -> Hidden param discovery -> API mapping
```

| What you find | Next action |
|--------------|-------------|
| Live subdomains with tech stack | Phase 2 (Mapping) |
| Known software (WordPress, Jira) | Check CVEs + defaults immediately |
| Cloud resources (S3, Firebase) | Test permissions (read/write/list) |
| 403 **or 200 + block page** on endpoint | `tools/bypass_403.sh <url>` auto-detects soft blocks (200+block-body). Verdict: bypassed/needs_review/blocked. If all blocked after 5 min, skip |
| Nothing after 5 min on a host | Skip, try next host (5-minute rule) |

**Command**: `/recon target.com`

**After every recon (mandatory):**

> Jalankan dari `~/Tools/Agentic-Bug-Hunter` — path `tools/` relatif ke root toolkit.

```bash
python3 tools/lead_board.py ingest target.com
python3 tools/lead_board.py show target.com
python3 tools/lead_board.py next target.com
# Route in plain language: "GraphQL endpoint → skills/graphql-audit"
# touch status when you start / kill / report a lead
```
(`hunt.py` runs ingest + EOL automatically unless `--skip-leads`.)

### Phase 2: MAPPING & ANALYSIS

**Goal**: Understand the app like its developer does.

**Checklist:**
- [ ] Map all endpoints (Burp/Caido sitemap + JS analysis)
- [ ] Identify auth model (cookie, JWT, OAuth, SAML?)
- [ ] Find business-critical flows (payment, registration, password reset, data export)
- [ ] Download and analyze JS files for hidden routes, secrets, logic
- [ ] Run source/SAST (Semgrep + gitleaks/trufflehog) on available repo/JS/source map/APK/CI-CD/IaC; map sink→source→endpoint
- [ ] Identify roles and permissions (user, admin, API keys)
- [ ] Note "weird" behaviors (anomalies in naming, errors, timing)

| What you find | Next action |
|--------------|-------------|
| JS files with interesting code | Taint analysis (Sink -> Source) |
| OAuth/SAML authentication | OAuth/SAML checklist |
| API with ID parameters | Phase 3, target IDOR |
| Complex business logic (payment, coupon) | Phase 3, target BizLogic |
| postMessage listeners | DOM analysis, postMessage-tracker |

### Phase 3: VULNERABILITY DISCOVERY

**Goal**: Find the bug. Use Error-based first, then Blind-based.

**Decision flow based on what you're testing:**

```
What input are you testing?
+-- ID parameter (user_id, order_id)
|   -> IDOR checklist
+-- Search/filter/sort field
|   -> SQLi, NoSQLi probing
+-- URL input / webhook / PDF gen
|   -> SSRF checklist
+-- Text field reflected in page
|   -> XSS (DOM or reflected)
+-- File upload
|   -> SVG XSS, web shell, path traversal
+-- Price/quantity/coupon
|   -> Business logic, race conditions
+-- Login / 2FA / password reset
|   -> Auth bypass
+-- Profile update API
|   -> Mass Assignment
+-- Template / wiki editor
|   -> SSTI
+-- Nothing obvious
    -> Fuzz with ffuf, try Error-based probing
```

**Error vs Blind decision:**
1. Try Error-based first (send `'`, `"`, `{{7*7}}`, `${7*7}`) -- watch for 500 errors, stack traces
2. No error? Time-based (`SLEEP(10)`, `; sleep 10;`) -- watch response time
3. No time diff? OOB (`curl attacker.com`, interactsh) -- watch for DNS callback
4. Still nothing? Boolean (`AND 1=1` vs `AND 1=0`) -- watch content-length diff

| What you find | Next action |
|--------------|-------------|
| Low-impact behavior (redirect, self-XSS, cookie injection) | Chain it -- find a connector gadget |
| Confirmed vuln (XSS, IDOR, SQLi) | Phase 4 (Prove and Escalate) |
| Blocked by WAF/CSP/403 **or soft-block 200** | `/bypass-403 <url>` → check verdict (not just status) → `tools/waf_encoder.py "<payload>"` → if upload: `tools/multipart_mutator.py` → 5 min, kill |
| Known software vuln (CVE) | 1-day speed workflow |
| Nothing after 20 min on this endpoint | Rotate (20-minute rule) |

### Phase 4: PROVE & ESCALATE

**Goal**: Prove maximum business impact. Turn Low into Critical.

**Escalation decision:**
```
What did you find?
+-- XSS
|   +-- Can steal cookie/token? -> Session hijack -> ATO
|   +-- Cookie is HttpOnly? -> Force email change via XHR -> ATO
|   +-- Self-XSS only? -> Find CSRF to trigger it
+-- IDOR
|   +-- Can read PII? -> Automate scraping, show scale
|   +-- Can change password/email? -> Direct ATO
|   +-- UUID only? -> Find UUID leak source, then retry
+-- SSRF
|   +-- DNS only? -> DON'T REPORT. Try cloud metadata
|   +-- Can reach 169.254.169.254? -> Extract keys -> RCE
|   +-- Internal port scan? -> Find Redis/K8s -> RCE
+-- SQLi
|   +-- Error-based? -> Extract data (passwords, tokens)
|   +-- Can INTO OUTFILE? -> Web shell -> RCE
|   +-- Blind? -> Boolean/Time extraction
+-- Open Redirect
|   +-- OAuth flow? -> Token theft -> ATO
|   +-- javascript: scheme? -> XSS
+-- Blocked by defense
|   -> Bypass (WAF/CSP/proxy/sanitizer/2FA)
+-- Low-impact, can't escalate alone
    -> Find connector gadget for chain
```

**After proving impact, check:**
- [ ] Can attack work with 0-1 clicks? (minimize prerequisites)
- [ ] Does it affect all users or specific role?
- [ ] What's the business $ impact?

### Phase 5: VALIDATE & REPORT

**Goal**: Get paid. Make triager's job easy.

**Pre-report gate:**
```
Run /validate (7-Question Gate)
+-- All 7 pass? -> Write report
+-- Any fail? -> KILL the finding. Don't waste time.
+-- Borderline? -> Run /triage for quick go/no-go
```

**Report:**
```
Run /report
+-- Platform-specific format (H1/Bugcrowd/Intigriti/Immunefi)
+-- Title: [Bug Class] in [Endpoint] allows [role] to [impact]
+-- Impact-first summary (sentence 1 = what attacker CAN do)
+-- Exact HTTP requests in Steps to Reproduce
+-- Under 600 words
+-- CVSS 3.1 score that MATCHES actual impact
```

**Coverage & residual risk (wajib):** update `PHASE0-INVENTORY.md`/`PROBES.md`
with status ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority ·
⚠️ Residual risk per asset. Tulis residual risk eksplisit: area yang belum
tuntas, teknik yang belum dicoba, alasan berhenti, next probe. Jangan klaim
"done" tanpa bukti multi-teknik (termasuk bypass attempt bila relevan).

**After submission:**
- [ ] While waiting for triage: try to escalate further (A->B signal method)
- [ ] If fix deployed: re-test for bypass (incomplete patch = new bug)
- [ ] Record finding with `/remember` for hunt memory

---

## PART 3: NAVIGATION & TIMING

### Non-Linear Navigation Quick Reference

| I'm stuck because... | Go to... |
|----------------------|----------|
| Can't find any subdomains | Phase 1: Try different recon sources, Google Dorks |
| Found subdomain but don't know what to test | Phase 2: Map the app, download JS, understand auth |
| Testing but nothing works | Phase 3: Switch vuln class (20-min rotation rule) |
| Found a bug but impact is low | Phase 4: Escalation paths or gadget chaining |
| WAF/CSP/403 blocking my payload | `/bypass-403` → fingerprint WAF → `waf_encoder.py` variants → kill if 5 min spent (403 even after `/bypass-403` + WAF fingerprint + `waf_encoder.py` variants) |
| Been stuck for 45 min on one param | STOP. Rabbit hole. Move to next endpoint. |
| New API endpoint discovered during testing | Return to Phase 2: map it before attacking |
| Tempted to register an account | STOP — Phase 0.5 gate. Exhaust anonymous surface first. |
| Found one bug | A->B signal: same dev made more mistakes. Hunt 20 min for siblings. |

### 20-Minute Rotation Clock

Every 20 minutes ask yourself: **"Am I making progress?"**
- Yes -> Continue
- No -> Rotate to next: endpoint -> subdomain -> vuln class -> target
- **Auto-switch surface (queue, don't camp)**: you do NOT abandon a host mid-work. A new host/subdomain/endpoint is *queued* the moment it appears (log it, baseline it, tag one vuln class) so it is never lost. Switch your focus host only when the current one stalls (20-min rule) or is exhausted (every verb + parameter baselined). Never let one host consume the whole session. Hunt converges only when two consecutive rounds yield zero new surface.
- Been on same target 2+ weeks with no findings? -> Consider switching program

### Tool Routing by Phase

| Phase | Tools | Why this order |
|-------|-------|----------------|
| Recon: Subdomains | `subfinder` -> `amass` -> `puredns` -> `httpx` | Passive first (no detection) -> resolve DNS -> probe HTTP + tech stack |
| Recon: URLs | `gau` + `waymore` -> `katana` -> `uro` | Archive (forgotten endpoints) -> active crawl (JS-rendered) -> deduplicate |
| Recon: JS | `jsluice` + `mantra` + `trufflehog --only-verified` | Extract URLs/secrets -> find API keys -> verify keys actually work |
| Recon: Ports | `naabu` (wide) -> `rustscan` (deep) | Fast top-1000 sweep -> full 65535 on interesting targets |
| Recon: Scan | `nuclei -tags cve` -> `nuclei -tags takeover` | Known CVEs first -> then takeover (act immediately) |
| **After recon (ALWAYS)** | `python3 tools/lead_board.py ingest <target>` → `show` → `next` | Route every signal to a `hunt-*` skill; never lose a lead. `touch` when you start/kill/report |
| After recon: EOL | `python3 tools/eol_check.py --tech "php=7.4,nginx=1.18"` | Flag EOL products from `technologies.txt` fingerprints |
| Mapping: Params | `arjun` + `paramspider` + ParamMiner / `tools/param_discovery.sh` | Brute-force hidden params + mine archives + cache headers |
| Mapping: GraphQL | `bash tools/graphql_audit.sh <url>` | Introspection → fingerprint → batching → IDOR → injection |
| Mapping: CI/CD | `bash tools/cicd_scanner.sh owner/repo` | Workflow injection / secret exfil / runner poisoning |
| Mapping: JS code | Download -> `jsluice` -> VS Code/Cursor grep | Extract -> static analysis -> AI-assisted taint analysis |
| Mapping: Dorks | Manual Google Dorks | Custom per-target queries find what automation misses |
| Discovery: Fuzz | `ffuf -ac` + `cewl` custom wordlist | Auto-calibrate filtering + target-specific words beat generic lists |
| Discovery: XSS | `kxss` -> `dalfox` | Filter (which params reflect?) -> scan (only reflective params) |
| Discovery: SQLi | `ghauri` | Modern blind SQLi on ID-like parameters |
| Discovery: SSRF | `interactsh-client` | Self-hosted OOB listener for blind SSRF/XXE/RCE |
| Discovery: WAF | `wafw00f` → `tools/bypass_403.sh` → `tools/waf_encoder.py` → `waf_response_analyzer.py` | Fingerprint → soft-block aware bypass → encoded variants → score response |
| Exploit: 403 | `tools/bypass_403.sh` / `byp4xx` | Soft-block (200+block body) aware; verdict: bypassed/needs_review/blocked |
| Exploit: Upload | `tools/multipart_mutator.py --file shell --field f` | Parser-confusion multipart variants |
| Exploit: Takeover | `tools/takeover_scanner.sh` / `subzy` | CNAME against vulnerable services |
| Exploit: Cloud | `tools/cloud_recon.sh` + `aws` CLI | Scan bucket permissions -> extract metadata credentials |
| Exploit: Secrets | `tools/secrets_hunter.sh` / `trufflehog --only-verified` | Only verified working keys (no false positives) |
| Orchestrate | `python3 tools/hunt.py --target T` | Recon → lead ingest → EOL → scan (add `--graphql` / `--cve-hunt` as needed) |

### Session End Checklist

- [ ] `lead_board.py show <target>` — any high-priority leads still `new` / stale?
- [ ] Save all Burp/Caido project files
- [ ] Record any "weird but not yet exploitable" behaviors (future gadgets)
- [ ] Update notes with failed attempts (don't re-test with same techniques)
- [ ] Log findings with `/remember`
- [ ] `touch` every lead you killed or reported
- [ ] Challenge-blocked surface cleared via FlareSolverr (or recorded as `needs-browser-manual`)?

## FLARESOLVERR ROUTING
Phase 3 "blocked by WAF/403" splits two ways: true WAF block (rule fires on the payload — encode/bypass, kill after 5 min) vs Cloudflare **challenge** (`cf-mitigated`, `Just a moment...` — a fingerprint check, not a verdict on your payload). Challenge → FlareSolverr (`sessions.create` → `request.get` → `cf_clearance`); never mass UA-spoofing. Record clearance as tool-baseline in state; if OTP/auth paths IP-ban after repeats, cooldown ±30 min then max 1 retry, else `needs-browser-manual` and pivot. Full protocol + limits: `../bughunt-core/resources/flaresolverr.md`.
