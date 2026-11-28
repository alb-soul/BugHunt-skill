---
description: Lanjutkan hunt dari state file (NEXT/PROBES/DEADENDS) tanpa recon ulang
argument-hint: "[direktori-target]"
---
Lanjutkan sesi hunt dari state di `$1` (jika kosong, pakai direktori kerja saat ini).

**Langkah**
1. Muat skill yang relevan (minimal `bug-bounty` + `bb-methodology`; tambahkan skill stack sesuai tech yang tercatat). Ikuti kontrak `../skills/bughunt-core/resources/hunt-core.md` — terutama §0D (anti-berhenti) dan §0I-2 (gate 401/403).
2. Baca state: `NEXT.md`, `PROBES.md`, `INJECTION-MAP.md`, `DEADENDS.md`, `HUNT_LOG.md`, `surface.txt`, `PHASE0-INVENTORY.md`. Jangan recon ulang dari nol.
3. Jalankan `python ../skills/bughunt-core/scripts/probe_audit.py <dir>` untuk mendapatkan daftar **baris terbuka** yang sebenarnya. Ini sumber kebenaran, bukan ingatan.
4. Susun antrean: (a) baris `OPEN`/`NOT TESTED` di `PROBES.md`, (b) baris `UNTESTED` di `INJECTION-MAP.md` dengan `Sanitizer TIDAK/TAK-YAKIN`, (c) item `NEXT.md`.
5. Kerjakan antrean berurutan sebagai batch probe: fungsi utama + mutasi BTF yang berlaku + 1 probe negative space. Setelah tiap batch, update status baris (HIT/DEAD/N-A + bukti) dan tulis `HUNT_LOG.md`.
6. Kalau antrean habis: perbarui `NEXT.md` dengan 5 probe baru, atau kalau memang sudah lolos Surface Completion Gate §0D, tulis gate + buktinya dan baru berhenti.

**Larangan**: menutup dengan ringkasan selama masih ada baris terbuka yang feasible; mengklaim "sudah dites" tanpa baris ledger + bukti.
