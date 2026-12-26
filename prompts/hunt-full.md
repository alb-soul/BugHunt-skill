---
description: Hunting lengkap mode auto — muat kernel, mulai Operating Loop BOOT. Usage: /hunt-full <target> [base-recon-path] [konteks]
---

# /hunt-full

> Path `../skills/...` relatif ke folder prompt (layout repo/pi/claude). Bila tidak ditemukan,
> cari `bughunt-core/SKILL.md` di `~/.pi/agent/skills`, `~/.claude/skills`,
> `~/.config/opencode/skills`, `~/.hermes/skills`, atau `skills/` repo.

Muat `../skills/bughunt-core/contract.md` (= `AGENTS.md`) — **kernel**. Detail metode dibaca
sesuai tabel routing kernel. Bootstrap `bughunting` (Step 0) **tidak berlaku** di mode auto.

$ARGUMENTS

## Mulai

1. **BOOT:** baca policy target, diff `scope.json`, isi `PROGRAM-RULES.md` (UA/header/rps),
   `hunt_init.py` bila ledger belum ada, lalu `hunt_policy.py . --require-automation` (wajib lulus).
   Base recon user: `recon_routes.py ingest . --from <base-recon-path>` — semua file, bukan sampel.
2. **SWEEP (lebar dulu):** `host_sweep.py . --from <tiap file host/subdomain> --merge` → `hosts.tsv`;
   `recon_routes.py probe .` + `js .`; `port_check.py .`; `origin_probe.py . --all`.
3. **PICK:** `probe_audit.py . --all --next 15` → `NEXT.md`; ikuti gilirannya, jangan menetap di satu titik.
4. **UNDERSTAND:** `methods/explore-first.md` per host — `MODEL:` + ≥3 `[HYP-xx] (dari: …)`.
5. **LOOP** — tiap primitif/`CANDIDATE` dikejar sampai `TRIAGED` atau turun dengan bukti — sampai `hunt_gate.py .` → `GATE: PASS token=<…>`.

## Batas

Batas keras + standar bukti ada di kernel. Jangan pipe gate. Jangan berhenti karena "tidak ada bug";
STOP hanya lewat gate PASS, blocker keras, user, atau konteks penuh (tulis handoff `NEXT.md` ≥10 probe).
Severity dan kata klaim mengikuti `methods/validation.md` — dilarang "confirmed/critical" sebelum `TRIAGED`.
