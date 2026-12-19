---
description: Ingatan lintas engagement (opt-in) — tampilkan riwayat target dari ledger memori lokal (sesi, tech, endpoint teruji, temuan) atau simpan ringkasan hunt saat ini. Usage: /hunt-pickup <host|dir-target> [--remember] [--gc]
---

# /hunt-pickup

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).
> Untuk melanjutkan hunt yang sama dari file state, pakai `/hunt-resume`; command ini untuk
> recall **lintas** engagement.

$ARGUMENTS

## Langkah

- **Recall:** `python3 ../skills/bughunt-core/scripts/hunt_memory.py show <host>` → riwayat
  (sesi, terakhir dilihat, tech, endpoint teruji, temuan). Tidak ada data → katakan begitu, lalu
  sarankan `/hunt-init`.
- **Simpan (opt-in):** `hunt_memory.py remember <dir-target>` — hanya bila user meminta. Default
  pack tidak menyimpan apa pun lintas engagement.
- **Metrik:** `hunt_memory.py metrics` (agregat generik per kelas/tech, tanpa host).
- **GC:** `hunt_memory.py gc --days <n>` menghapus entri lama.

Ledger di `~/.bughunt/memory/` (atau `$BUGHUNT_MEMORY`). Isinya data target — jangan di-commit
atau dikirim ke layanan luar. Data lama = petunjuk, bukan bukti: verifikasi ulang sebelum dipakai.
