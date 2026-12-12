---
name: bb-methodology
description: "Hunting mindset & prioritization — how to think, not what to run: critical/multi-perspective/tactical/strategic domains, AI-as-second-analyst, amateur-vs-pro gaps, two approach routes, anti-patterns, and the 20-minute rotation. Use at session start, when switching targets, when feeling lost, or before deciding what to do next. Gates, phases, and tool routing live in bughunt-core (AGENTS.md + methods/)."
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Challenge Cloudflare: `../bughunt-core/resources/flaresolverr.md`.

# Bug Bounty Mindset — How to Think

Hunting is not "find a bug"; it is **prove an attack scenario**. Think like an attacker
with a specific goal, not a scanner looking for patterns. Gates, phases, and tool
routing are owned by the kernel and `methods/` — this skill is the thinking layer.

## Daily discipline: Define → Select → Execute

1. **Define**: "Today I target [feature/domain] to prove [CIA impact]".
2. **Select**: choose 1–2 vulnerability classes (IDOR, race, authz, …).
3. **Execute**: spend the session on those, without leaving the kernel's hard limits.
   "No wandering" governs time priority, not scope: off-plan hypotheses still get
   tested later (or immediately when cheap) — write them down instead of forgetting.

## 5 ultimate goals (pick one per session)

1. **Confidentiality** — read data the attacker should not see.
2. **Integrity** — modify data the attacker should not change.
3. **Availability** — app-layer resource exhaustion only (and only where policy
   allows); network flooding is out of scope.
4. **Account takeover** — control another user's account.
5. **RCE** — execute code on the server.

## 4 thinking domains (+ AI as second analyst)

### 1. Critical thinking (deep analysis)

- **Model the state machine** of every valuable feature, then break the flow:
  skip/reorder/replay/race/forged-state/cross-account/partial/numeric/downgrade/
  stale/unauth transitions. The 12 mutations and minimum coverage live in
  `../bughunt-core/methods/flow-abuse.md`; run them inline with the main probe.
- **Question trust boundaries**: is the control client-only? Is the role/price/
  tenant/flag taken from the request? Does the server recompute what the UI shows?
- **Reverse-engineer developer psychology**: feature A has auth checks; the newer
  sibling B probably does not. Complex flows (coupon + points + refund) carry edge
  cases. `/api/v2` exists — does `/api/v1` still accept weaker auth?
- **What-if experiments**: skip to the terminal step, jump past 2FA, replay a
  coupon 10× concurrently, swap a GUID for a numeric ID on a sibling endpoint.

### 2. Multi-perspective (multiple angles)

| Perspective | What to check |
|---|---|
| Horizontal (same role) | User A's session + User B's ID → IDOR |
| Vertical (different role) | regular user → `/admin/deleteUser` |
| Data flow (proxy view) | hidden JSON params: `debug`, `discount_rate`, `tenant_id` |
| Time/state | race conditions, post-delete session reuse, stale tokens |
| Client environment | mobile UA → legacy API with weaker auth |
| Business impact | "what is the $ damage if this breaks?" |

### 3. Tactical thinking (pattern detection)

- **Naming anomaly**: `userId` everywhere, then `user_id` — different developer,
  weaker checks.
- **Error diff**: same 403 but different body shape → different backend.
- **200 but wrong body**: tiny body or "just a moment" text = soft block, not a hit.
- **Environment diff**: prod vs staging → debug headers, CSP off.
- **Version diff**: JS before/after deploy → new endpoints, removed params.
- **Supply chain**: framework/library versions with known CVEs.
- **Third-party integration**: Stripe/Auth0/Intercom → missing webhook signature?

### 4. Strategic thinking (big picture)

- **Asymmetry**: the defender must patch every hole; you need one.
- **Intuition engineering**: log why something feels wrong, verify later, update
  your mental database.
- **Unknown management**: park what you cannot understand yet and revisit; do not
  pretend it is understood.

### AI-assisted thinking (model as second analyst)

Use the model to expand hypotheses, never to declare verdicts. The browser, proxy,
and live requests are the proof layer.

- Decompose the feature: actors, assets, entry points, state transitions, trust boundaries.
- Generate sibling paths: versioned endpoints, mobile routes, legacy APIs, admin variants.
- Build a role matrix: anonymous, user A, user B, stale session, fresh session, admin.
- Ask for developer shortcuts: "where would a tired developer skip a check?"
- Ask for chains: "if this is real, what B and C sit next to it?"
- Turn every suggestion into a single reproducible HTTP experiment; if the model
  cannot point to a concrete request or delta, it stays a hypothesis.

High-signal prompts: "list the 10 most likely trust-boundary mistakes here", "which
sibling endpoints/methods/roles should I test next", "what is the smallest proof
request", "what would make this a report instead of a scanner hit".

## Amateur vs pro: 7-phase comparison

| Phase | Amateur | Pro |
|---|---|---|
| Recon | main domain only | shadow IT, dev/staging, every asset |
| Discovery | looks for errors | looks for design contradictions & business logic flaws |
| Exploit | gives up when blocked | builds filter-bypass payloads |
| Escalation | reports the phenomenon | chains to real harm (session steal, ATO) |
| Feasibility | keeps unrealistic preconditions | minimizes attack prerequisites |
| Reporting | states facts | quantifies business risk |
| Retest | checks whether the old PoC still fires | analyzes the fix, finds incomplete patches |

## Two approach routes

- **Feature-based**: "this feature is complex" → deep-dive its input handling and
  state machine → find the flaw.
- **Vuln-based**: "I want IDOR" → find endpoints with sequential IDs → test access control.

## Anti-patterns (stop doing these)

- **Program hopping**: stay on one target at least ~2 weeks / 30 hours.
- **Tool-only hunting**: automation finds duplicates; manual testing finds unique bugs.
- **Rabbit hole**: cap ~45 minutes per parameter; set a timer, sleep on it if stuck.
- **Host tunnel vision**: siblings you already discovered sit untested; a host is
  not "done" until every verb + parameter is baselined.
- **No goal**: "just looking around" wastes the session. Define first.
- **Checklist tunnel vision**: filling every matrix row without a `MODEL:`/hypothesis
  is a stiff hunt, not a thorough one (`methods/explore-first.md`).

## 20-minute rotation clock

Every 20 minutes ask: **"Am I making progress?"**

- **Yes** → continue.
- **No** → rotate: endpoint → subdomain → vuln class → target.
- **Queue, don't camp**: when a new host/endpoint appears, log it, baseline it, tag
  one vuln class, and keep it in the queue. Switch focus only when the current host
  stalls (20-min rule) or is exhausted. Never let one host consume the session.
- Same target 2+ weeks with no findings → consider switching program.

## Where to go next

| If you are… | Read |
|---|---|
| unsure which phase/skill applies | `../bughunt-core/methods/routing.md` |
| about to claim completion / exhausted | `../bughunt-core/methods/closeout.md` |
| unsure whether a finding is claimable | `../bughunt-core/methods/validation.md` |
| buried in a class | `../bughunt-core/methods/floor-matrix.md` |
| blocked by a bot-management challenge | `../bughunt-core/resources/flaresolverr.md` + `hunt-antibot` |
