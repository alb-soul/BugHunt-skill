# CHANGELOG — BugHunt-skill

Semua riwayat perubahan, alasan desain, contoh lapangan ("kasus nyata"), dan catatan
versi hidup di sini — **bukan** di file normatif (`AGENTS.md`, `methods/`). File
normatif hanya berisi aturan imperatif yang berlaku.

## Baseline v1.8.0 (diukur 2026-12-13, sebelum refactor v2)

Alat ukur: `python3 scripts/measure_pack.py` (perkiraan token = karakter / 3.6).
Baseline diukur di branch `refactor/v2` dari `main` @ `0468fbc` (v1.8.0).

### Beban boot `/hunt-full` (file yang dibaca sebelum probe pertama)

| File | Token |
|---|---|
| `AGENTS.md` (kontrak) | 8.878 |
| `prompts/hunt-full.md` | 2.253 |
| `resources/hunt-core.md` | 16.511 |
| `resources/principal-engineer.md` | 5.075 |
| `resources/flow-abuse-and-source-first.md` | 3.091 |
| `resources/explore-first.md` | 2.007 |
| `skills/hunt-checklist/SKILL.md` | 11.135 |
| `skills/bb-methodology/SKILL.md` | 8.626 |
| **Total boot** | **57.576** |

### Ukuran lain

| Metrik | Nilai |
|---|---|
| Kernel (`AGENTS.md`) | 8.878 tok (target v2 ≤ 5.000) |
| `methods/*.md` | belum ada |
| 45 `SKILL.md` | 263.428 tok total |
| 3 terbesar | `web2-vuln-classes` 31.178 · `security-arsenal` 24.128 · `bug-bounty` 22.528 |
| `hunt-checklist` | 11.135 tok |
| `bb-methodology` | 8.626 tok |

### Duplikasi frasa aturan (jumlah file yang memuat)

Definisi: seluruh `.md` prosa paket — `skills/`, `resources/`, `methods/`, `prompts/`,
`README.md`, `AGENTS.md`; mengecualikan `mcp/`, `archive/`, `templates/`, `node_modules`,
`REFACTOR-*`, `RULES-INVENTORY.md`, `CHANGELOG.md`.

| Frasa | File v1.8 |
|---|---|
| `UNAUTH_EXHAUSTED` | 33 |
| `flaresolverr` (case-insensitive) | 24 |
| `7 kategori` (bypass) | 14 |
| `poc-security` (write-guard) | 11 |
| anti-berhenti / voluntary stop / jangan berhenti | 13 |
| `route oracle` | 11 |
| `BTF-6/7/12` | 12 |
| `MUT n/N` / `minimal 40 varian` / `--min-mut` | 9 |
| `NOVELTY` | 8 |
| `baseline calibration` | 9 |

### Sejarah / "Kasus nyata" di file normatif

- 11 kemunculan "Kasus nyata" di seluruh paket; 1 file di L0/L1 (`AGENTS.md`).
- Target v2: 0 di L0/L1; semua contoh lapangan dipindah ke file ini.

### Tes & gate baseline

- `python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"` → **97 tes OK**.
- `python3 scripts/sync_contract.py --check` → OK (tidak drift).
- `python3 scripts/validate_pack.py` → OK; cek baru (anggaran token, duplikasi frasa,
  sejarah di L0/L1) masih **mode laporan** (belum menggagalkan).

### Konflik aturan yang tercatat saat inventaris

Lihat `RULES-INVENTORY.md` §"Ringkasan konflik". Yang paling material:

1. Cadence ledger "tiap 5 siklus" vs "checkpoint ±25 probe" → dipilih **±25 probe** (v1.6).
2. Ambang DEAD route 401/403 "≥2 teknik" (PE §5.2) vs "≥40 varian path" (hunt-core §0I-2,
   checklist M12) → dipilih **≥40 varian + famili lain**.
3. Gate penutup punya tiga versi (AGENTS §12 ringkas, hunt-core §0D 22 checkbox,
   PE §11 11 checkbox) → disatukan di `methods/closeout.md`; `hunt_gate.py` tetap
   penentu PASS mesin.
4. BTF minimum "6/7/12 + negative space" vs "12/12 untuk flow uang/identitas/role"
   → dipertahankan **bertingkat** (lantai universal + kewajiban penuh untuk flow bernilai).

## v2.0.0 — refactor struktur & validasi temuan (sedang dikerjakan)

Ringkasan per fase diisi saat fase selesai. File ini juga menampung seluruh
"Kasus nyata" yang sebelumnya tersebar di file normatif.
