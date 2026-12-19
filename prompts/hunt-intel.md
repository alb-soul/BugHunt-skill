---
description: Intel on-demand untuk target — CVE/advisory sesuai tech stack, laporan publik (Hacktivity/MCP hackerone + pustaka pola lokal), KEV, dan endpoint yang belum diuji. Usage: /hunt-intel <dir-target>
---

# /hunt-intel

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).

Muat `../skills/bughunt-core/contract.md` (batas keras berlaku: intel ≠ izin menguji).

$ARGUMENTS

## Langkah

1. Tech stack dari `hosts.tsv` (kolom tech) / `surface_map.json` — jangan recon ulang.
2. CVE & advisory per produk+versi: NVD, GitHub Advisory, CISA KEV
   (`resources/kev-coverage.md` bila ada; segarkan dengan `scripts/refresh_cve_index.py` di repo pack), dan
   `../skills/bughunt-core/resources/tech-playbooks.md`. Versi tidak pasti → tandai "perlu konfirmasi versi".
3. Laporan publik: MCP `hackerone` bila terpasang (`search_disclosed_reports`, `get_program`,
   `get_program_scope`) + `web2-vuln-classes/references/patterns/<kelas>.md`.
4. Silangkan dengan ledger: endpoint/CVE yang belum ada di `PROBES.md` → kandidat `NEXT.md`.
   Memori lintas engagement (opt-in) → `/hunt-pickup`.
5. Output ringkas: ALERT (CVE cocok versi), FITUR BARU, LAPORAN PUBLIK relevan, antrean usulan.
   Tidak ada request ke target di command ini selain yang sudah ada di ledger.
