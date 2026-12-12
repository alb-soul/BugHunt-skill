---
description: Lanjutkan hunt dari file state (NEXT/RADAR/DEADENDS/PRIMITIVES). Usage: /hunt-resume <dir-target>
---

# /hunt-resume

Muat kernel `../skills/bughunt-core/contract.md` lebih dulu.

1. Baca state di direktori target: `NEXT.md`, `PROBES.md`, `DEADENDS.md`, `RADAR.md`,
   `HUNT_LOG.md`, `PRIMITIVES.md`, `findings/`, `hosts.tsv`.
2. Buka ulang halaman policy dan diff `scope.json` (aset baru, mobile, CIDR, klausul baru) —
   jangan mewarisi scope sesi lama.
3. Aksi pertama: `python3 ../skills/bughunt-core/scripts/hunt_gate.py .` (juga wajib setelah
   compaction). Jangan menulis ringkasan sebagai ganti gate.
4. Lanjut item teratas `NEXT.md`; bila kosong/starved → `probe_audit.py . --all --next 15`.
5. Setiap respons berakhir dengan probe yang sudah dijalankan. STOP hanya lewat gate PASS,
   blocker keras, user, atau konteks penuh (+handoff `NEXT.md` ≥10 probe runnable).
