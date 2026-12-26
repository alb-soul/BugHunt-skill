---
description: Lanjutkan hunt dari file state (NEXT/RADAR/DEADENDS/PRIMITIVES). Usage: /hunt-resume <dir-target>
---

# /hunt-resume

Muat kernel `../skills/bughunt-core/contract.md` lebih dulu.

1. Baca state di direktori target: `NEXT.md`, `PROBES.md`, `DEADENDS.md`, `RADAR.md`,
   `HUNT_LOG.md`, `PRIMITIVES.md`, `findings/`, `hosts.tsv`.
2. **Sesi lama / ledger v2 belum lengkap:** jalankan
   `python3 ../skills/bughunt-core/scripts/hunt_init.py . --upgrade` — hanya membuat
   file/folder v2 yang belum ada (PRIMITIVES.md, FEATURES.md, FEATURE-CARD.md,
   RESIDUALS.md, findings/), tanpa menimpa `PROBES.md`/`NEXT.md` yang ada.
   Ledger dari sebelum v2.5: jalankan juga `recon_routes.py ingest .` → `probe .` → `js .`,
   `port_check.py .`, `origin_probe.py . --all`. `GATE: PASS` lama tidak berlaku lagi.
3. Buka ulang halaman policy dan diff `scope.json` (aset baru, mobile, CIDR, klausul baru) —
   jangan mewarisi scope sesi lama.
4. Aksi pertama: `python3 ../skills/bughunt-core/scripts/hunt_gate.py .` (juga wajib setelah
   compaction). Jangan menulis ringkasan sebagai ganti gate.
5. Lanjut item teratas `NEXT.md`; bila kosong/starved → `probe_audit.py . --all --next 15`.
6. Setiap respons berakhir dengan probe yang sudah dijalankan. STOP hanya lewat gate PASS,
   blocker keras, user, atau konteks penuh (+handoff `NEXT.md` ≥10 probe runnable).
