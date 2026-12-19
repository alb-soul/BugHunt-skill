---
description: Impor scope program publik (HackerOne/Bugcrowd/Intigriti/YesWeHack via bounty-targets-data) ke scope.json — fail-closed, aset ambigu ditandai untuk ditinjau. Usage: /hunt-scope-import <dir-target> <platform:handle|url-program>
---

# /hunt-scope-import

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).

$ARGUMENTS

## Langkah

1. `python3 ../skills/bughunt-core/scripts/scope_import.py <platform:handle|url> --out <dir>/scope.json`
   (`--dry-run` untuk melihat dulu; `--data <file.json>` untuk dump bounty-targets-data lokal).
2. Baca ringkasan: aset in/out, aset `REVIEW` (wildcard aneh, deskripsi bebas, IP/CIDR, mobile) —
   aset REVIEW **tidak** masuk `in_scope` sampai dikonfirmasi dari halaman policy.
3. Isi `policy_url` + `authorization_note` dari halaman program (skrip tidak mengarang otorisasi),
   lalu `PROGRAM-RULES.md`.
4. `hunt_policy.py <dir>` → exit 0. Diff dengan scope lama bila ada (aset baru = lead `/hunt-diff`).

Data pihak ketiga bisa basi — halaman policy program tetap sumber kebenaran.
