---
description: Alias /hunt-full — hunting clientside + serverside mode auto. Usage: /hunt-all <target> [base-recon]
---

# /hunt-all

Identik dengan `/hunt-full $ARGUMENTS`. Muat kernel `../skills/bughunt-core/contract.md`,
mulai **BOOT** di `../skills/bughunt-core/methods/surface.md`, lalu loop sampai
`hunt_gate.py .` PASS. Tidak ada bootstrap interaktif di mode auto.

Kelas clientside + serverside dijalankan paralel per surface (bukan sweep serial):
lantai kelas di `../skills/bughunt-core/methods/floor-matrix.md`, pola pikir di
`explore-first.md`. Batas keras + gate ada di kernel; validasi di `methods/validation.md`.
Jangan pipe gate.
