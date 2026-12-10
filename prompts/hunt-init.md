---
description: Scaffold state hunt (PROBES, INJECTION-MAP, NEXT, DEADENDS, HUNT_LOG, scope.json, PROGRAM-RULES) sebelum mulai probing
argument-hint: "[direktori-target] [daftar-surface]"
---

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

Buat kerangka state hunt di `$1` (default: direktori kerja saat ini), untuk surface `$2` (default: turunan dari recon yang ada).

**Kenapa ini wajib lebih dulu:** kontrak `hunt-core` §0D dan `hunt-checklist` M1–M17 hanya bisa ditegakkan kalau ledger-nya ada. Extension/runner `hunt-gate` membaca `PROBES.md` / `INJECTION-MAP.md` / `NEXT.md`; tanpa file itu, tidak ada yang bisa memblokir klaim "selesai".

**Langkah**
1. Tentukan direktori target (`$1`). Kalau kosong, pakai direktori kerja. Jangan menimpa file yang sudah ada — kalau sudah ada ledger, lanjutkan dengan `/hunt-resume`.
2. Jalankan scaffolder (lebih deterministik daripada menulis manual):
   ```bash
   python3 ../skills/bughunt-core/scripts/hunt_init.py "<dir-target>" "<target-domain>"
   ```
   Script membuat: `PROBES.md`, `INJECTION-MAP.md`, `NEXT.md`, `DEADENDS.md`, `HUNT_LOG.md`, `surface.txt`, `PHASE0-INVENTORY.md`, `RADAR.md`, `RECON-NOTES.md`, `scope.json`, `PROGRAM-RULES.md`, plus `.hermes.md` + `AGENTS.md` (pointer kontrak, agar auto-load di Hermes/OpenCode).
3. Isi `scope.json` (in/out of scope, policy URL — **dari halaman policy langsung**, termasuk app mobile, CIDR, path ber-huruf besar, klausul "all called URLs") dan `PROGRAM-RULES.md` (automation/DoS/multi-account/WAF + `USER_AGENT`/`REQUIRED_HEADERS`/`MAX_REQ_PER_SEC`) **sebelum** probing. Jika policy tidak menyebut → anggap tidak diizinkan.
3b. Merge + sweep semua host: `python3 ../skills/bughunt-core/scripts/host_sweep.py "<dir>" --from <file subdomain/host base recon> --merge` → `hosts.tsv`.
4. Salin baris matriks `hunt-checklist` yang applicable ke `PROBES.md` (IDOR, INJ-CLIENT, INJ-SERVER, IV-12, BIZLOGIC, REDOS, BYPASS-401/403, BTF x/12, ERROR-FF, SATELIT-*). Tulis `OPEN` + tanggal; jangan menyalin placeholder `OPEN/HIT/DEAD/N-A` apa adanya.
5. Tulis probe konkret pertama ke `NEXT.md` dari `NEXT-QUEUE` audit (langkah 6) — minimal 5, semuanya bisa jalan tanpa user.
6. Verifikasi:
   ```bash
   python3 ../skills/bughunt-core/scripts/probe_audit.py "<dir>" --all --next 15 --min-mut 40
   ```
   `OPEN > 0` wajar di awal; `DEPTH 0` juga wajar (belum ada route 401/403 yang ditutup). Kalau `no-ledger`, file belum tersimpan di path yang benar.
7. Ringkas: file yang dibuat, jumlah baris OPEN, dan probe pertama yang akan dijalankan.

**Aturan**: tulis hanya `poc-*` untuk artefak bukti; jangan menyentuh aset di luar scope yang tercatat di `scope.json`.
