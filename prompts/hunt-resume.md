---
description: Lanjutkan hunt dari state file (NEXT/PROBES/DEADENDS) tanpa recon ulang
argument-hint: "[direktori-target]"
---

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

Lanjutkan sesi hunt dari state di `$1` (jika kosong, pakai direktori kerja saat ini).

**Langkah**
1. Muat skill yang relevan (minimal `bug-bounty` + `bb-methodology`; tambahkan skill stack sesuai tech yang tercatat). Ikuti kontrak `../skills/bughunt-core/resources/hunt-core.md` — terutama §0D (anti-berhenti) dan §0I-2 (gate 401/403).
2. Baca state: `NEXT.md`, `PROBES.md`, `INJECTION-MAP.md`, `DEADENDS.md`, `HUNT_LOG.md`, `surface.txt`, `PHASE0-INVENTORY.md`, `hosts.tsv`. Jangan recon ulang dari nol — tetapi **jangan percaya label lama begitu saja**: buka ulang halaman policy (scope bisa bertambah) dan uji ulang setiap label host-level `blocked/IP allowlist/geo/AUTH-BLOCKED` yang tidak memenuhi kontrak §19 (≥3 path + method + vendor).
2b. Merge & sweep host: `python3 ../skills/bughunt-core/scripts/host_sweep.py <dir> --from <file host/subdomain yang ada di dir> --merge --rescan` (host baru + refresh disposisi lama seperti NO-DNS/NO-HTTP).
3. Jalankan `python ../skills/bughunt-core/scripts/probe_audit.py <dir> --all --next 15 --min-mut 40` untuk mendapatkan daftar **baris terbuka + depth** yang sebenarnya. Ini sumber kebenaran, bukan ingatan.
3b. Baca baris `MODEL:`/`[HYP-xx]`/`[ANOM-xx]` yang ada: pemahaman target adalah state juga. Item audit `UNDERSTAND` = host P1/P2 tersentuh tanpa MODEL atau <3 HYP berasal-observasi → kerjakan explore-first (`../skills/bughunt-core/resources/explore-first.md`) sebelum mengisi lantai kelas.
4. Pakai `NEXT-QUEUE` dari audit sebagai antrean (sudah urut: QUEUE-STARVED → OPEN → HOST-SWEEP/UNSWEPT → host P1/P2 belum disentuh → DEPTH → COVERAGE → P3). Item bersyarat (akun/device/VPN) pindah ke "Butuh user" — bukan alasan berhenti.
5. Kerjakan antrean berurutan sebagai batch probe: fungsi utama + mutasi BTF yang berlaku + 1 probe negative space. Setelah tiap batch, update status baris (HIT/DEAD/N-A + bukti) dan tulis `HUNT_LOG.md`.
6. Kalau antrean habis: jalankan open-set pass §0D-2 (`NOVELTY: 20/20 seed=…`) lalu perbarui `NEXT.md` dengan 5 probe baru; jalankan `python3 ../skills/bughunt-core/scripts/hunt_gate.py <dir>` sampai `GATE: PASS`, tulis gate + buktinya, dan baru berhenti.

**Larangan**: menutup dengan ringkasan selama masih ada baris terbuka yang feasible; mengklaim "sudah dites" tanpa baris ledger + bukti.
