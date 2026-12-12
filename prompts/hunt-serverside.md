---
description: Hunting surface bug sisi server: SSRF, unauthorized/unauthenticated action, IDOR, SQLi, server-side prototype pollution, HTTP request smuggling, XXE, path traversal, command injection, auth bypass, mass assignment, race condition, dll. Tambahkan kata `auto` untuk mode otomatis.
---

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

# /hunt-serverside — Hunting Surface Bug Sisi Server

Baca & ikuti: prompt `bughunting` (file `prompts/bughunting.md` di paket) dan `../skills/bughunt-core/resources/hunt-core.md`.

> **Bila mode `auto`:** dari `bughunting` hanya Persona & Constraints yang dipakai —
> Step 0 bootstrap / "berhenti dan ngobrol" TIDAK berlaku. Jalankan Operating Loop
> (`contract.md`): `host_sweep.py --merge` → `probe_audit.py . --all --next 15` →
> **explore-first per host** (`resources/explore-first.md`: OBSERVE view-source/JS/source map/
> GTM/flow/spec → `MODEL:` → ≥3 `[HYP-xx] (dari: …)` → `[ANOM-xx]`) + playbook teknologi
> (`resources/tech-playbooks.md`) → baru lantai kelas (daftar = minimum, bukan batas) → probe. Berhenti hanya
> `hunt_gate.py .` → `GATE: PASS`. Tidak ada budget probe/waktu.

$ARGUMENTS

## Mode eksekusi (hunt-core §0B)
- Default **interactive**: tanya-lanjut per fase.
- Tambahkan kata `auto` → mode **auto**: buat agenda `todowrite`, eksekusi berurutan, pivot otomatis (§0C), laporan otomatis. Tanya hanya untuk scope/sesi/aksi destruktif.

## Tujuan
Cari & eksplorasi **potensi surface bug sisi server** pada API/endpoint/halaman yang digapai (Burp history, live pages, JS, dan sesi user bila disuplai).

## Fase hunting (berjenjang, hemat waktu)
Jalankan semua yang relevan; tandai `Skip (no surface)` hanya jika probing membuktikan permukaan tidak ada.

1. **Recon permukaan** (sekali): peta endpoint/API/form/param/JS/robots; catat mana yang needs-auth.
2. **SSRF** — cari input URL/webhook/import/fetch yang difetch server; uji target internal (`127.0.0.1`, `169.254.169.254`, host internal).
3. **Unauthorized / Unauthenticated Action** — akses endpoint admin/fungsional tanpa sesi/token, atau dengan sesi role rendah.
4. **IDOR** — akses objek milik user lain via id/param tidak terproteksi.
5. **SQLi** — uji param dengan payload deteksi (error-based, boolean, union) di semua input.
6. **Server-Side Prototype Pollution (SSPP)** — JSON body/`__proto__`, constructor pollution yang memengaruhi logika server.
7. **HTTP Request Smuggling** — cek front-end/back-end discrepancy (CL.TE / TE.CL) bila ada proxy/CDN.
8. **XXE** — upload/import XML, external entity.
9. **Path Traversal / LFI** — file path param, `../`, `..%2f`, read file internal.
10. **Command Injection / OS Injection** — input yang dieksekusi shell/system.
11. **Auth Bypass / Broken Auth** — bypass login, JWT/`alg=none`, cookie forgery, default kredensial.
12. **Mass Assignment** — tambah field tak terduga di JSON/body untuk ubah state.
13. **Race Condition / TOCTOU** — aksi berulang paralel (redeem, transfer, limit).
14. **NoSQLi / GraphQL / lainnya** — bila stack terdeteksi (Mongo, GraphQL endpoint, dsb.).

## Hemat & adaptif
- Reuse permukaan dari recon awal.
- Untuk authz/IDOR/unauthorized: bila user bisa sediakan **2 akun** (A & B), pakai untuk pembuktian horizontal — **opsional**; tanpa itu lakukan yang bisa (anonim vs login sendiri), tandai yang butuh 2 akun.
- WAF/rate-limit → tandai `Blocked`, pivot.
- CF block → replay dengan solver/cookie bila tersedia (hunt-core §0C.5).

## Output
- Tiap temuan → format standar (hunt-core §4), validasi di Burp Repeater.
- Laporan akhir: tabel temuan (fase, severity, endpoint), status per fase (Done/Skip/Blocked/Needs-auth/Needs-2-accounts), prioritas perbaikan.

## Constraints
- Hanya dalam scope; **no DoS jaringan/volumetrik**; app-layer DoS diuji bounded (hunt-core §0J, M14); no brute-force berlebihan (login); no aksi merusak (delete/drop/write) tanpa izin; hormati rate-limit; Bahasa Indonesia.
- Source/SAST: repo/JS/APK/CI-CD → Semgrep + gitleaks/trufflehog sebelum fuzzing (`resources/sast.md`, M15).
