# RESIDUALS — residual AUTH-BLOCKED yang diterima user

> Dibuat **hanya** jika user eksplisit menerima residual. Gate:
> `python3 skills/bughunt-core/scripts/hunt_gate.py . --allow-residual`.
> Setiap baris `AUTH-BLOCKED` harus punya `AUTH-EXHAUSTED:` atau `POLICY:` di
> `PROBES.md`, atau entri `ACCEPTED:` di file ini. Tanpa itu gate tetap FAIL.

ACCEPTED-BY-USER: YYYY-MM-DD — <nama/inisial>

## Daftar residual

- ACCEPTED: findings/F-xx.md — <user menerima temuan ini berhenti di CANDIDATE; alasan>
- ACCEPTED: PROBES.md:<line> — <alasan; kenapa tidak bisa diuji; dampak jika tidak diuji>
