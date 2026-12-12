---
name: bughunt-core
description: "Kontrak + resource bersama BugHunt-skill: gate UNAUTH-first, baseline calibration, route oracle, anti-berhenti, write-guard, BTF/flow abuse, SAST, evidence, template state. Muat PERTAMA sebelum skill hunt lain atau entry command (/hunt-full, /hunt-init)."
---

# BugHunt Core — kontrak & resource bersama

Skill ini adalah **otak bersama** paket BugHunt. Muat ini dulu; skill spesialis
(`hunt-ssti`, `hunt-session`, …) mengasumsikan aturan di sini sudah aktif.

> **Path**: semua rujukan di bawah relatif terhadap direktori skill ini.
> Di Hermes, gunakan `${HERMES_SKILL_DIR}` bila perlu path absolut.

## 1. Baca berurutan

| Urutan | File | Isi |
|---|---|---|
| 1 | `contract.md` | kontrak global (mode auto, gate, write-guard, bahasa) |
| 2 | `resources/hunt-core.md` | aturan normative §0A–§0M |
| 3 | `resources/principal-engineer.md` | overlay Phase 0–5, 401/403, coverage/residual |
| 4 | `resources/flow-abuse-and-source-first.md` | BTF-12, INJECTION-MAP, negative space |
| 5 | `resources/sast.md` | Semgrep/gitleaks/trufflehog, source→sink |
| 6 | `resources/mdpsec-field-lessons.md` | 4-rung proof, So-What, bucket, dedupe |
| 7 | `resources/field-tips-2026-11.md` | tips lapangan terbaru |
| 8 | `resources/artex-method.md` | planner→worker, dual graph, evidence manifest (non-normative) |
| tiap unit surface | `resources/explore-first.md` | OBSERVE → MODEL → HYP → TEST; daftar kelas = lantai, bukan batas; ANOM log |
| saat host ber-`tech` | `resources/tech-playbooks.md` | set probe minimal per produk (ADFS, Citrix, Jenkins, CMS, ...) |

Skrip inti (v1.6): `scripts/host_sweep.py` (semua host → `hosts.tsv`),
`scripts/probe_audit.py --all --next 15` (gate + antrean kerja deterministik),
`scripts/hunt_net.py` (UA/header/rps dari `PROGRAM-RULES.md`), `mutate_path.py`,
`diff_probe.py`, `scope_check.py`, `hunt_init.py`.

## 2. Gate minimum (ringkas — detail di hunt-core)

1. **UNAUTH-first**: habiskan surface anonim (U1–U8) sebelum registrasi. Registrasi
   hanya setelah `UNAUTH_EXHAUSTED: ya` + `AKUN_DIBUTUHKAN_KARENA` di `NEXT.md`.
2. **Scope check**: setiap host/endpoint baru wajib lolos `scope.json` sebelum
   baseline/probe. Discovery ≠ authorization.
3. **Baseline calibration**: probe path random per host sebelum menyimpulkan
   status code. `502/503` seragam = DEAD; `500` ≠ bypass.
4. **Route oracle**: `GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD`; `405 + Allow`
   = route ada. Jangan kirim verb destruktif ke route yang belum dipahami.
5. **401/403 gate**: 7 kategori bypass sebelum menandai `FAILED`.
6. **Write-guard**: write hanya di akun test sendiri + marker `poc-security-*`;
   data user lain read-only; cleanup setelah PoC.
7. **Finding tanpa PoC = bukan finding**. `could potentially` dilarang.
8. **Host sweep**: semua host → `scripts/host_sweep.py --merge` → `hosts.tsv`;
   host LIVE unik wajib disentuh; host ber-`tech` → `resources/tech-playbooks.md`.
9. **Berhenti hanya** bila `python3 scripts/hunt_gate.py .` → `GATE: PASS`
   (+ token), blocker keras, user meminta, atau konteks hampir penuh (handoff).
   Gate yang di-pipe (`| tail/head`) tidak sah. Tidak ada budget probe/waktu;
   checkpoint tiap ±25 probe lalu lanjut (Operating Loop di `contract.md`).

## 3. File state (di direktori target)

`NEXT.md` · `PROBES.md` · `RADAR.md` · `DEADENDS.md` · `HUNT_LOG.md` ·
`surface.txt` · `PHASE0-INVENTORY.md` · `INJECTION-MAP.md` · `scope.json` ·
`PROGRAM-RULES.md`.

Template: `templates/`. Scaffold: entry `/hunt-init` atau
`python3 skills/bughunt-core/scripts/hunt_init.py <dir>`.

## 4. Routing cepat

| Situasi | Skill |
|---|---|
| Mulai/ganti target, bingung | `bb-methodology` |
| Matriks probe per surface | `hunt-checklist` |
| Input/ID/body/header | `input-validation` |
| Kelas web umum | `web2-vuln-classes` |
| IDOR/BOLA/BFLA, objek/tenant/role | `hunt-idor-bac` |
| URL/header yang di-fetch server | `hunt-ssrf` |
| Checkout/wallet/kupon/refund/race/state | `hunt-business-logic` |
| OAuth/OIDC/SSO/social login/token | `hunt-oauth-oidc` |
| Payload/bypass | `security-arsenal` |
| Recon/JS/subdomain | `web2-recon`, `hunt-source-leak`, `hunt-spa-api`, `hunt-shadow-api` |
| Session/DOM/WebSocket/host-header/error | `hunt-session`, `hunt-dom`, `hunt-websocket`, `hunt-host-header`, `hunt-exceptional-conditions` |
| Framework | `hunt-nextjs`, `hunt-nodejs`, `hunt-springboot`, `hunt-laravel`, `hunt-aspnet` |
| API/LLM | `graphql-audit`, `argus` |
| Auth/identitas | `credential-attack`, `account-provisioning`, `m365-entra-attack`, `okta-attack` |
| Cloud/CI/mobile/client | `cloud-iam-deep`, `cicd-security`, `mobile-pentest`, `client-reverse` |
| Source code | `source-audit` |
| Crypto | `web3-audit`, `meme-coin-audit` |
| Validasi sebelum lapor | `triage-validation` → `report-writing` |

## 5. Perintah entry

- `/hunt-full <target>` — pipeline penuh mode auto.
- `/hunt-init <dir>` — scaffold ledger + `.hermes.md`/`AGENTS.md` + scope.
- `/hunt-resume <dir>` — lanjut dari `NEXT.md`.
- `/hunt-verify <path>` — verifikasi independen read-only.
- `/hunt-gate` — audit ledger via `scripts/probe_audit.py`.

## 6. Catatan portabilitas

- Semua skill lain merujuk balik ke folder ini (`../bughunt-core/...`), jadi
  install per-skill di Hermes tetap aman **selama `bughunt-core` ikut terpasang**.
- `contract.md` adalah salinan `AGENTS.md` di root repo; CI memeriksa keduanya
  identik. Edit `AGENTS.md`, lalu jalankan `python3 scripts/sync_contract.py`.
