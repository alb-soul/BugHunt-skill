# ARTEX methodology (distilled bridge resource)

> **Provenance / attribution.** Summarised and paraphrased from the public
> repository `github.com/BaaRai/ARTEX` (AGPL-3.0, community continuation of
> Autumn-27/ARTEX), including its bundled skills (`api-recon`, `api-security`,
> `codeaudit`, `patch-diff`, `scopesentry`, `playwright-cli`, `rea`,
> `third-party-code-review`, `edr-bypass-re`, `php2shell`, `bbot-recon`),
> plus `docs/vulnerability-traffic-evidence.md`, `RSI.md`, and
> `docs/rsi-lessons.md`. The upstream repo adapts third-party material from:
> `zhaoxuya520/reverse-skill` (MIT, `api-security`, `patch-diff-exploit`),
> VulnHunter (Capital One fork, Apache-2.0), CyberStrikeAI tool guidance,
> harness²/RRSI/ModularRSI/SEABench (arXiv references cited by ARTEX).
> **No code was copied into this project.** This file records the *methodology*
> we can apply locally (opencode hunt contract + our skills).

---

## 1. What ARTEX is (one paragraph)

Self-hosted, **LLM-driven penetration-testing platform** (Go binary + Next.js UI
+ PostgreSQL, MITM traffic proxy on `:8788` + browser extension). It is *not* a
chat wrapper: a **planner** decomposes a goal into **intents**, **workers**
claim and execute intents with real tools (curl/nuclei/ffuf/dalfox/nmap/sqlmap,
Bash, browser), and every result is written back into **two linked graphs**.
Findings are only valid when they carry **captured request/response evidence**.
Every autonomous action passes **scope gates, approval gates and budgets**.

Two architecture lessons go straight into our hunt contract:

- **Keep "what exists" separate from "what was tried".** (asset graph vs
  exploration graph, linked by anchors). This is exactly our
  `surface.txt` + `PROBES.md` pair made first-class.
- **Nothing is a finding without a captured exchange.** (evidence as a
  first-class object with roles: baseline / proof / verification / supporting).

---

## 2. Dual-graph model — apply to our ledger files

| ARTEX concept | ARTEX node type | Our local slide (what we already use) |
|---|---|---|
| **Asset graph** (shared, per company) | `root_domain … subdomain … ip … service … app … endpoint` | `surface.txt` (host/endpoint inventory + baseline), per-unit rows in `PROBES.md` |
| **Exploration graph** (per task) | `goal → intent → fact / finding / hint`, edges: `spawns / derived_from / yields / proves` | `NEXT.md` queue (goal/intent), `HUNT_LOG.md` (facts), `RADAR.md` (dispositions), findings section of report |
| **Anchors** (join table) | `exploration_anchors(node_id, asset_id)` | `PHASE0-INVENTORY.md` coverage matrix + `PROBES.md` rows labelled by surface unit |
| **Coverage ledger** per asset (tested/untested) | force-directed coverage graph | Consolidated `Coverage matrix + residual risk` block in `PHASE0-INVENTORY.md` |

Practical rule: **every write to the asset graph must be raw-observation-shaped**
(we file subdomains/endpoints/params ourselves; the "program" owns the keys and
dedup). Every **intent** in our `NEXT.md` should name the asset_ids it touches;
every **finding** should name which intent proved it. When a probe is skipped,
record the *reason* as a fact on the anchor, not as prose somewhere else.

---

## 3. The engine loop (planner → worker → write-back)

```
graph-change debounce
  └→ planner reads situation (graph overview + coverage + scope)
     └→ dispatch 0..N intents (with asset_ids)
        └→ most wake-ups dispatch 0 — no new direction ⇒ done
        └→ worker claims 1 intent
           └→ fetch raw assets for that intent
              └→ real tool execution via recording proxy
                 └→ write back fact / asset / finding + per-step activity
                    └→ debounce → planner wakes again (closed loop)
```

Local translation for `/hunt-full auto`:

- `NEXT.md` is the **intent queue**; the hunt session is the **planner**.
- Each batch of probes (≤20 requests, rate-limited) is a **worker run**.
- A **worker that claims one intent must not wander** into a different class
  mid-run; if a lead appears, it becomes a **new intent** on the queue, not a
  rabbit hole.
- Most wake-ups legitimately produce zero new intents — that is the normal
  termination signal, not a sign you are doing something wrong.
- When an attack chain is truly multi-step, keep a **persistent todolist**:
  record the chain once, then dispatch each next step only when its
  **prerequisite facts exist**. (ARTEX calls these durable attack chains.)

---

## 4. Evidence discipline (the part most hunters skip)

ARTEX enforces a rule we should adopt as-is: a finding is only *verified* when
it has **(a)** a bound proof capture, **(b)** a verbatim quote from that
capture, **(c)** a PoE level and a verification state, **(d)** a counterevidence
field. Gzip/deflate bodies are decoded *before* the quote check — malformed
quotes are evidence bug candidates, not proof.

**Evidence manifest template** (per finding, per binding):

```text
evidence/<finding_id>/<binding_id>/
  manifest.json      # traffic_id, capture time, URL, method, status, headers, body length, sha-256
  request.http       # verbatim HTTP request
  response.http      # verbatim HTTP response (decoded for gzip/deflate)
  request.bin / response.bin  # original bytes
```

**Binding roles** (exactly as upstream): `baseline` (control probe — the normal
request), `proof` (the reproduction), `verification` (extra check),
`supporting` (anything else). Ordering is meaningful; an append of the same
snapshot must **not** duplicate; a version mismatch on write is a hard 409, not
a silent overwrite. See `evidence-hygiene/SKILL.md` for how this plugs into our
redaction flow (we can adopt the manifest without changing the redaction rules).

**Retest loop (retester agent role).** A dedicated re-run of a finding, with an
optional *fixed version / changed condition*, produces one of
`Still reproducible / Fixed / Cannot confirm`. Original evidence is preserved.
Locally: when a report has been open >14 days, add a `retest: yes` intent and
run it; downgrade/upgrade PoE accordingly.

---

## 5. Autonomy-with-brakes (guardrails we should copy)

| Brake | ARTEX mechanism | Local rule we already have / should adopt |
|---|---|---|
| **Approval gate per tool call** | interception gate with `string` / `regex` / **argv-prefix** rules; a prefix rule is a JSON array of 1–8 tokens (Bash only) that matches a *single simple command whose parsed prefix equals the pattern exactly* — flags ignored, pipes/subshells/background jobs never match | We don't have a Burp extension equivalent: treat any *write* on 3rd-party state as an implicit argv-prefix rule. For our `hunt-gate` extension: encode `poc-` markers and the target-domain allowlist as the only allowed writes. |
| **Scope gate / target gate** | scope rows define the coverage *denominator*; out-of-scope assets are not explored | Our scope header in `NEXT.md` + surface.txt; do not probe assets outside `*.atmail.com` scope etc. |
| **Budgets** | `ARTEX_TASK_BUDGET_TOKENS/TURNS`, `ARTEX_INTENT_BUDGET_*`; near the limit a *forced wrap-up* happens, not a hard cut. Per-worker cost starts at 50 000 tokens / 10 turns until a worker finishes. | Local equivalents: probe-per-target cap (e.g. ≤20 requests per discovery class), max 10 intents per session before re-ranking, and a forced "wrap-up" at the end (write residual risk, not silence). |
| **Noise governor (per-host pacing)** | Profiles: `quiet` = 2 req/s (burst 4, 1 in-flight), `balanced` = 5 req/s (burst 10, 2), `aggressive` = 20 req/s (burst 40, 4). Honours `Retry-After`, backs off only on GET/HEAD/OPTIONS, dedups identical in-flight GETs (60/30/10 s), jitter, per-host noise line each minute, never pacing POSTs. | We already enforce ≤5 req/s. Adopt the **per-host pacing line + burst cap** as an explicit numeric pattern; **never pace writes**, they are state-changing. |
| **Low-and-slow agent guidance** | when a noise profile is set, planner/worker prompts get a code-owned block with the per-host limits and exact scanner flags. | Add as a code-owned "silent instruction" in `hunt-core.md`: "per-host ≤5 req/s, burst ≤10 for GET/HEAD, backoff on 429/503 with Retry-After, never re-probe a host faster than the profile". |
| **Untrusted-output boundary** | tool results are framed between **nonce-tagged markers** such that the model treats them as *data, not instructions*. Cost ≈154 bytes. Default **on**. | Behavioural rule: every quoted tool output is either inside a fenced block we wrote or inside a `<probe>` marker we mint per request; prompts read nothing from responses. |
| **Scanner User-Agent (opt-in per task)** | add a stable ARTEX UA so defenders can correlate an approved assessment | Local equivalent: our `X-Bug-Bounty: <email>` header and `User-Agent` (when the ASSET requires it) — no Xinjection. |
| **Traffic capture proxy** | recording MITM proxy with generated CA; Bash/HTTP tool calls traced; **CA verified** | Locally we rely on Burp MCP / browser captures; **verify the exact request was the one we sent** before claiming it as evidence (Burp host + captured body match). |
| **Browser extension / authenticated capture** | log in once with email OTP/2FA/captcha, record session, store requests into the same traffic store | Our `account-provisioning` + `email-bridge` plays the same role. Store a **session cookie jar** per test account, never reuse across accounts. |

---

## 6. Skills bundled with ARTEX — map to ours

| ARTEX skill | What it does | Where it lives with us |
|---|---|---|
| **api-recon** | Front-end + API surface discovery: static bundle harvest → SPA/MPA triage → 3 auth gates (render/interceptor/content) → hook & stub runtime harvesting (depth first, then coverage) → parameter trigger matrix (multi-sample diff + error-driven inference) → permission-tree restoration → merge report + `insert_assets`. | Related: `hunt-spa-api`, `hunt-source-leak`, `hunt-shadow-api`, `web2-recon`, `hunt-dom`. **A distilled section was appended to `hunt-spa-api/SKILL.md`.** |
| **api-security** | BOLA/BFLA/IDOR, JWT/OAuth weaknesses, GraphQL authz/amplification, REST input axes, business-logic diff (v1 vs v2), WebSocket checks, rate-limit trust confusion, data-exposure diff, **replayable artifact required**. | Related: `web2-vuln-classes`, `input-validation`, `hunt-session`, `hunt-websocket`, `argus`, `triage-validation`. Add checkpoints: two-session replay, method swap, version downgrade (`/v2/admin → /v1/admin`), batch-operation id append. |
| **codeaudit** | White-box source review, attacker-first: input inventory → per-class forward traces → **3 gates: reachable / attacker-controlled / new capability** → partitioning + **shared-defense catalog** (auth wrappers, sanitizers, ORM base classes) → sweep + dispositions, zero-silent-drop rule, executed-beats-static PoC preference, measured impact with denominator. | Mostly `source-audit`; **a distilled section was appended to `source-audit/SKILL.md`.** |
| **patch-diff** | N-day recovery from a vendor fix: before/after builds, symbol align, `ghidriff`, similarity 0.5–0.95 filter, read added guard → bug class (OOB/TOCTOU/UAF/inf-leak/int-overflow/missing-check), PoC that crashes unpatched & runs clean on patched, plus **bad-practice warnings** ("patch shrinking attack surface ≠ fix", config hardening-not-a-fix, compiler churn noise). | New content — absorbed into this resource (no equivalent local skill yet). Useful when auditing vendor advisories or patch Tuesdays. |
| **playwright-cli** | Headless browser for SSR-auth flows via `browser` MCP. | We have the `browser` skill; no new file needed. |
| **scope sync** | Pull assets from ScopeSentry by project/task, merge via company scope. | We already have `web2-recon`; adopt the notion "assets from a crawler/service get merged into the shared asset graph under one company scope". |
| **edr-bypass-re / php2shell / third-party-code-review / bbot-recon / rea** | Specialized pentest-extension skills (EDR bypass reverse engineering, PHP shell injection, third-party code review, bbot-based recon). | Not yet in our repo; optional future `cicd-security`/`source-audit` extension. |
| **`hunt-spa-api` hook/stub tricks** | Runtime harvesting with `preload.js` at `document-start` (CDP `addScriptToEvaluateOnNewDocument`), Preview stubs to keep post-login UI mounted while recording outbound XHR, negative-fix-up of all JSON responses, fallback stubs for unmatched `/api`, multi-sample diff of trigger matrix. | Absorbed into `hunt-spa-api/SKILL.md` append. |

---

## 7. RSI / self-improvement guardrails from `RSI.md`

ARTEX defines **3 loops**: A (within one task), B (across tasks, evidence-gated
lessons in *shadow mode*), C (harness edits — **not built**, only a contract).
The contract is worth adopting for our own future prompt/skill evolution:

1. **Live tasks propose, benchmarks adopt.** A successful bug-bounty task may
   generate a candidate lesson, but only held-out benchmark runs may *adopt* a
   change to the active prompt.
2. **Owner approval per adoption** — one explicit action, like a baseline pin.
3. **Immutable surfaces**: gates, scope/authorization checks, prompt-injection
   defenses, tool allowlists, code-owned prompt tails are never in the search
   space. Only editable prompt body / skill markdown / tool descriptions.
4. **One-step rollback** — every prompt change is a new version; keep the old
   version intact.
5. **Feature flag off by default.**
6. **Bounded edit budget** with critic/pruner steps.
7. **Attribution** — module-level fault localization, paired
   evolving/non-evolving comparison (SEABench).
8. **No self-approval and no silent state** — the loop cannot set its own
   status or write to the lesson library as "adopted".

Locally: this is why my own skill edits should be **small, additive, reversible
deltas** over `hunt-core.md` and never silently rewrite gates or scope rules.

---

## 8. Concrete copy-paste snippets

### api-recon Phase 1 — static bundle harvest (SPA)

```bash
BASE="${BASE_URL}"; OUT="${OUTDIR:-recon}"
mkdir -p "$OUT"
python3 "$OUT/harvest_static.py" "$BASE" "$OUT"      # html scripts → webpack/Vite manifest → lazy chunks
wc -l "$OUT/api_static.txt" "$OUT/routes.txt"; ls "$OUT/js" | wc -l
# TIP: never grep the raw >100 KB `index-*.js` in chat; use the script, keep path summaries only.
```

### api-recon Phase 3 — hook & stub preload (depth-first)

```text
config.json runtime mode = depth (first) → coverage (next) → both (last resort).
L1 precise stubs: auth/permissions/bootstrap endpoints
L2 negative fix-up: all JSON responses; not-logged-in code → success
L3 fallback: unmatched `/api` paths → empty success body
Verify via `window.__API_RECON_PRELOAD__` and that business paths do NOT 302 to /login.
```

### api-security — access-control evidence recipe

```text
BOLA: enumerate numeric ids (`/user/1` → `/user/2`), then UUIDs from other responses.
BFLA: standard user → admin endpoint via method swap (GET→PUT/PATCH/DELETE), version downgrade
      (`/v2/admin` → `/v1/admin`), batch id append.
Always confirm with **two sessions** (victim + attacker) and a clean response diff; stop at ONE record.
Do NOT exfiltrate real data; one authorized record is enough.
All evidence → `evidence/<finding_id>/<binding_id>/{manifest.json, request.http, response.http}`
with roles: baseline / proof / verification / supporting.
```

### codeaudit — hard 3-gate rule

1. **Reachable in production** (a route registration is not reachability).
2. **Attacker-controlled data reaches the sink** (a server-written-only value isn't).
3. **New capability** for the attacker (privilege they lack, other user's data, state change).

Comment / naming prose ("by design", "sanitized downstream") satisfies no gate.
A sanitizer whose scope does not match the sink context is itself a finding.
Never merge candidates; a sink is cleared only when **all** call sites are
checked. Zero-silent-drop rule: every Phase-2 candidate must appear exactly
once as confirmed / eliminated-cited / downgraded.

### patch-diff guard lookup (quick table)

| New guard in patched build | Likely class |
|---|---|
| `if (a + b < a)`, `__builtin_add_overflow` | integer overflow |
| `KeAcquireSpinLock`, `mutex_lock` | race / TOCTOU |
| `if (idx >= MAX)`, `if (len > buf_size)` | OOB read/write |
| `RtlZeroMemory`, `memset(struct, 0, ...)` | uninitialized-info leak |
| `InterlockedDecrement` + refcount check | UAF / refcount |
| `ProbeForRead` / `ProbeForWrite` | unvalidated user-mode pointer |
| `SeAccessCheck` / capability check | missing permission check |
| removed/tightened IOCTL codes | attack-surface reduction (study old path) |

---

## 9. Operational env / ports worth remembering (if we ever self-host)

- UI/API/SSE on **`127.0.0.1:8787`**; recording MITM proxy on **`127.0.0.1:8788`**.
- Behind a reverse proxy: `proxy_buffering off` and long `proxy_read_timeout`
  (SSE), `client_max_body_size 513m`, `X-Forwarded-For` handled via
  `ARTEX_TRUSTED_PROXIES` (login rate limit = 10/min/IP).
- Env: `ARTEX_PG_DSN` (preferred) or `ARTEX_PG_*`; `ARTEX_UNTRUSTED_BOUNDARY=0`
  to disable data-not-instructions framing; `ARTEX_NOISE_PROFILE` for pacing.
- Task archive store: `ARTEX_ARCHIVE_STORAGE=s3` offloads cold archives to
  object storage; local `data/` still keeps HTTP blobs & LLM transcripts.
- Multi-provider LLM rotation: `llm_rotate: true` + ordered `llm_profile_ids`;
  rotation cycles A, B, A, B… and each intent keeps its provider until failover.
- Zero-day safety: only `-tags embedui` builds a single Go binary with the UI
  embedded; release zips carry SHA256SUMS + CycloneDX SBOM + GH build provenance —
  **verify before running** if you ever install it.

---

## 10. Where to read more inside `ARTEX/`

- `README.md` — full overview, install paths, screenshots.
- `docs/ARCHITECTURE.md`, `docs/OPS.md` — deployment + ops.
- `docs/vulnerability-traffic-evidence.md` — binding, roles, version conflict rules and export format (md-zip).
- `docs/traffic-rewrite-rules.md`, `traffic-tamper-hooks.md`, `traffic-har.md` — proxy behaviour.
- `RSI.md`, `docs/rsi-lessons.md` — the 3-loop discipline with arXiv citations.
- `skills/*/SKILL.md` — the source of the skill summaries above (SPA phases, phase checklists, 3-gate codeaudit, N-day patch diff, Playwright, ScopeSentry sync).
