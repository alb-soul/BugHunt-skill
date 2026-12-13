---
name: bughunt-core
description: "Kernel + metode BugHunt-skill: kontrak (AGENTS.md/contract.md), Operating Loop, tabel gate mesin, dan metode (explore-first, feature-map, surface, access, restricted-bypass, flow-abuse, input-and-dos, source-sast, radar, floor-matrix, closeout, validation, routing). Muat PERTAMA sebelum skill hunt lain atau entry /hunt-full, /hunt-init, /hunt-verify."
---

# BugHunt Core — kernel + metode

Skill ini adalah **pintu masuk** paket BugHunt. Muat ini dulu; skill spesialis
mengasumsikan kernel sudah aktif. **Aturan normatif tidak disalin di sini** — pemiliknya
`contract.md` (kernel) dan `methods/*.md`.

> **Path**: rujukan relatif terhadap direktori skill ini. Di Hermes, gunakan
> `${HERMES_SKILL_DIR}` bila perlu path absolut.

## 1. Baca berurutan

| Urutan | File | Isi |
|---|---|---|
| 1 | `contract.md` | kernel: aktivasi/mode, Operating Loop, batas keras, standar bukti, tabel gate, file state, indeks routing |
| 2 | `methods/<sesuai routing>` | satu pemilik per topik; jangan muat semua sekaligus |
| 3 | `methods/explore-first.md` | siklus OBSERVE → MODEL → HYP → TEST per unit surface |
| 4 | `resources/tech-playbooks.md` | set probe minimal saat host punya `tech` |
| 5 | `resources/environment.md` | tool/MCP/wordlist/shell per mesin |

## 2. Peta file

- **Kernel:** `contract.md` (salinan `AGENTS.md`; jangan edit manual).
- **Metode:** `methods/` — `explore-first` · `feature-map` · `surface` · `access` · `restricted-bypass` ·
  `flow-abuse` · `input-and-dos` · `source-sast` · `radar` · `floor-matrix` · `closeout` ·
  `validation` · `routing`.
- **Referensi (L3):** `resources/` — `environment.md`, `tech-playbooks.md`,
  `field-tips-2026-11.md`, `field-tips-2026-12.md`, `hunt-news.md`, `artex-method.md`,
  `flaresolverr.md`, `email-bridge.md`, `scripting-conventions.md`,
  `indeks-howtohunt.md`, `bughunting-map.md`.
- **Skrip:** `scripts/host_sweep.py` · `probe_audit.py` · `hunt_gate.py` ·
  `hunt_verify.py` · `hunt_policy.py` · `scope_check.py` · `hunt_init.py` ·
  `hunt_net.py` · `mutate_path.py` · `diff_probe.py` · `feature_harvest.py`.
- **Template state:** `templates/` (termasuk `FEATURES.md`, `FEATURE-CARD.md`, `PRIMITIVES.md`, `finding.md`).

## 3. Entry

- `/hunt-full <target>` — pipeline penuh mode auto (mulai BOOT).
- `/hunt-init <dir>` — scaffold ledger + pointer kernel.
- `/hunt-resume <dir>` — lanjut dari state; aksi pertama `hunt_gate.py`.
- `/hunt-verify <dir>` — verifikasi independen (konteks baru, read-only).
- `/hunt-gate` — audit ledger via `scripts/probe_audit.py`.

## 4. Portabilitas

- Skill lain merujuk balik ke folder ini (`../bughunt-core/...`); `bughunt-core` wajib
  ikut terpasang.
- `contract.md` = `AGENTS.md` + header; CI memeriksa keduanya identik. Edit `AGENTS.md`,
  lalu `python3 scripts/sync_contract.py`.
- Stub 1 versi: `resources/hunt-core.md`, `resources/principal-engineer.md`,
  `resources/explore-first.md`, `resources/flow-abuse-and-source-first.md`,
  `resources/sast.md` — hanya peta "bagian lama → pemilik baru".
- Pengetahuan lapangan (`resources/field-tips-*.md`, `resources/hunt-news.md`,
  `resources/mdpsec-field-lessons.md`) **bukan** bacaan boot. Buka satu file hanya
  bila host/kelas yang sedang diuji disebut di dalamnya.
