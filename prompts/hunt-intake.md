---
description: Interogasi intake engagement (satu pertanyaan per giliran) sebelum probe pertama — scope, otorisasi, impact yang dibayar/crown jewel, akun, waktu, stop-condition. Usage: /hunt-intake <dir-target> [url-program]
---

# /hunt-intake

> Path `../skills/...` relatif ke folder prompt. Bila tidak ditemukan, cari `bughunt-core/` di
> `~/.claude/skills`, `~/.pi/agent/skills`, `~/.config/opencode/skills`, atau `skills/` repo.

Muat `../skills/bughunt-core/contract.md` (kernel) lalu `../skills/bughunt-core/resources/intake-grill.md`
(intent *engagement-intake*). **Pra-engagement saja** — setelah Operating Loop berjalan, jangan
buka ulang intake (pertanyaan di tengah loop = stall).

$ARGUMENTS

## Langkah

1. Turunkan dulu yang bisa diturunkan sendiri: bila ada URL program →
   `python3 ../skills/bughunt-core/scripts/scope_import.py <url-atau-handle> --out <dir>/scope.json`
   (lihat `/hunt-scope-import`), lalu `offensive-osint` §scope-triage untuk noise namespace.
2. Tanyakan **satu pertanyaan per giliran**, bercabang dari jawaban: tipe & otorisasi → aturan
   scope → impact yang dibayar (bounty) / crown jewel (red team) → posisi awal & akun → materi
   auth → waktu & rate → jebakan OOS → stop-condition → bentuk deliverable.
3. **Gerbang kelengkapan:** tidak keluar sebelum semua field terisi atau ditandai
   `UNKNOWN (alasan)`.
4. Tulis `scope.json` + `PROGRAM-RULES.md` (template `../skills/bughunt-core/templates/`) dan
   `ENGAGEMENT.md` (brief satu layar). Red team → isi `REDTEAM_ALLOWED` hanya bila ada RoE tertulis.
5. `hunt_policy.py <dir>` harus exit 0, lalu serahkan ke `/hunt-init` → `/hunt-full`.

Jangan menanyakan kredensial rahasia di chat untuk disalin ke file publik; materi auth disimpan
di direktori hunt saja.
