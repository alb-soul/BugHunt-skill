---
description: Hunt regresi — diff deterministik surface sekarang vs snapshot terakhir (host/endpoint baru, flip status 403→200, tech drift, secret baru) lalu isi antrean. Usage: /hunt-diff <dir-target> [--no-save]
---

# /hunt-diff

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).

Muat `../skills/bughunt-core/contract.md` dan `../skills/bughunt-core/methods/regression.md`.

$ARGUMENTS

## Langkah

1. Pastikan surface segar: `host_sweep.py <dir> --from <file host> --merge` lalu
   `python3 ../skills/bughunt-core/scripts/surface_map.py <dir>`.
2. `python3 ../skills/bughunt-core/scripts/hunt_diff.py <dir>` (atau `--no-save` untuk dry run)
   → `REGRESSION.md` + snapshot `.snapshots/`. Run pertama = baseline.
3. Triage sesuai `methods/regression.md`: secret baru → flip status → host/endpoint baru → tech
   drift. Host/endpoint baru tetap lewat `scope_check.py` sebelum probe.
4. Tulis kandidat ke `NEXT.md` lalu lanjut Operating Loop (`/hunt-resume <dir>`).
