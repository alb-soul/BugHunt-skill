---
description: Hunting surface bug sisi client (sebagian besar tanpa perlu otorisasi akun): XSS (reflected/stored/DOM), HTML injection, client-side prototype pollution, web cache poisoning/deception, open redirect, AI chatbot prompt injection, broken link hijack, sensitive disclosure, parameter pollution, hidden parameter, GTM, dll. Tambahkan kata `auto` untuk mode otomatis.
---

# /hunt-clientside — Hunting Surface Bug Sisi Client

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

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
Cari & eksplorasi **potensi surface bug sisi client** — kebanyakan **tidak butuh otorisasi akun** — pada semua permukaan yang bisa digapai (Burp history, live pages, JS bundle, HTML source, header respons).

## Fase hunting (berjenjang, hemat waktu)
Jalankan semua yang relevan; tandai `Skip (no surface)` hanya jika probing membuktikan permukaan tidak ada.

1. **Recon permukaan** (sekali): kumpulkan semua halaman, endpoint, form, input parameter, JS bundle, header respons, dan halaman non-nav (login, error, dsb.).
2. **XSS** — reflected, stored, DOM. Uji semua refleksi input di HTML/JS/attribute/URL; cek sink DOM (`innerHTML`, `eval`, `document.write`, `location`).
3. **HTML Injection** — injeksi tag/attribute yang dirender tanpa sanitasi.
4. **Client-Side Prototype Pollution (CSPP)** — cari `Object.prototype` pollution via query/fragment/JSON, sink gadget di JS library.
5. **Open Redirect** — uji semua param redirect (`next`, `redirect`, `return`, `url`, `goto`, `ref`, `target`, `dest`) di semua halaman & JS.
6. **Web Cache Poisoning** — uji GET endpoint dengan header/cache-buster; cari input yang memengaruhi respons ter-cache (host header, X-Forwarded-*, param tak ber-key).
7. **Web Cache Deception** — trik ekstensi/path (`;.css`, `..%2f.css`, `?x=.js`) agar cache menyimpan halaman sensitif.
8. **AI Chatbot / Assistant Discovery** — cari widget chat/Ask AI/agent/API AI → permukaan **prompt injection**; daftar endpoint unik.
9. **Broken Link Hijack** — cari link eksternal mati / domain expired (pada halaman/JS) yang bisa diambil alih.
10. **Sensitive Information Disclosure** — API key, token, kredensial, path internal, komentar di source/JS/header/response.
11. **Parameter Pollution** — duplikasi param (`a=1&a=2`), `[]`, `%00`; amati perbedaan parsing.
12. **Hidden Parameter Discovery** — temukan param tersembunyi (via JS, form tersembunyi, fuzz param umum).
13. **GTM yang dikontrol user** — cari GTM/analytics variable yang mengambil nilai dari input/URL/refleksi user.
14. **Lainnya yang muncul** — CSRF, clickjacking, CORS misconfig, CSP misconfig (bila relevan & ada surface).

## Hemat & adaptif
- Reuse permukaan dari recon awal (jangan recon ulang tiap fase).
- WAF/rate-limit → tandai `Blocked`, pivot.
- Area needs-auth → kumpulkan & laporkan di akhir (minta sesi bila mau lanjut).
- CF block → replay dengan solver/cookie bila tersedia (hunt-core §0C.5).

## Output
- Tiap temuan → format standar (hunt-core §4), validasi di Burp Repeater.
- Laporan akhir: tabel temuan (fase, severity, endpoint), status per fase, prioritas perbaikan.

## Constraints
- Hanya dalam scope; **no DoS jaringan/volumetrik**; app-layer DoS diuji bounded (hunt-core §0J); no brute-force berlebihan; hormati rate-limit; Bahasa Indonesia.
- Source/SAST: JS bundle/source map → Semgrep + gitleaks/trufflehog sebelum fuzzing (`resources/sast.md`, M15).
