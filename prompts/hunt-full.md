---
description: Alias dari /hunt-all auto — hunting lengkap (clientside + serverside) mode otomatis penuh. Usage: /hunt-full <target> [base-recon-path] [konteks: burp aktif, email-bridge, dsb.]
---

# /hunt-full — Alias `/hunt-all auto`

Baca & ikuti: prompt `bughunting` (file `prompts/bughunting.md` di paket), `../skills/bughunt-core/resources/hunt-core.md`, dan overlay `../skills/bughunt-core/resources/principal-engineer.md`.

$ARGUMENTS

## Semantik
- Perintah ini **identik dengan `/hunt-all auto $ARGUMENTS`**.
- Jalankan alur `/hunt-all` — fase clientside 1–14 + serverside 1–14 + Non-Classic Radar (§0F) — dalam **auto penuh** (hunt-core §0B), tanpa jeda tanya kecuali blocker valid (§0B).
- Terapkan sekaligus:
  - §0E ingest base recon user + delta (jangan recon ulang dari nol),
  - §0G routing skill/agent otomatis per fase,
  - §0H severity filter (medium+) & write-guard (write hanya pada akun test sendiri),
  - **Phase 0 inventory** (`principal-engineer` §2): output `PHASE0-INVENTORY.md` (template `templates/PHASE0-INVENTORY.md`) — inventory kategori, tech, prioritas High/Medium/Low, peta hierarkis,
  - **401/403 gate** (`hunt-core` §0I-2, `hunt-checklist` M12): setiap 401/403/404 mencurigakan lewat 7 kategori bypass + status `BYPASSED/FAILED/NOT TESTED` sebelum "protected",
  - **Second-order + coverage** (`hunt-core` §0I-3/§0I-6): setiap finding punya chain note; coverage matrix + residual risk diupdate,
  - §0B-3 **UNAUTH-first / account-last**: habiskan surface anonim (U1–U8) dulu — termasuk hunt aktif clientside (XSS/DOM/postMessage), serverside (SQLi/NoSQLi/SSTi/CMDi/XXE/SSRF/LFI/deserialization/smuggling), 12 sumbu input-validation, app-layer DoS, dan business logic pada flow anonim. Akun hanya setelah gate `UNAUTH_EXHAUSTED` lulus, baru §1C email-bridge (last resort).
  - **Source/SAST** (`hunt-core` §0K, `hunt-checklist` M15, `resources/sast.md`): bila repo/JS/source map/APK/CI-CD/IaC tersedia, jalankan Semgrep + gitleaks/trufflehog **sebelum fuzzing**; scanner hit wajib sink→source→endpoint→PoC, tanpa PoC masuk `DEADENDS.md`.
  - **App-layer DoS** (`hunt-core` §0J, `hunt-checklist` M14): ReDoS/width/depth/type confusion/decompression/queue, bounded 1–2 request, cross-account A heavy + B small; network flooding/DDoS OOS.
  - **Auto-hunt kontinu**: jangan berhenti setelah satu siklus atau ringkasan; ambil probe berikutnya dari `NEXT.md` dan jalankan di turn yang sama sampai Surface Completion Gate (§0D) atau blocker valid (§0B).
  - **Flow abuse inline** (`hunt-core` §0L, `hunt-checklist` M16, `resources/flow-abuse-and-source-first.md`): tiap endpoint ber-state mendapat BTF dalam batch yang sama (minimal BTF-6/7/12 + 1 negative space). Bukan fase terpisah.
  - **Ledger = alat ukur, bukan formalitas** (tambahan DeepAI Code): `PROBES.md` / `INJECTION-MAP.md` / `NEXT.md` wajib ada sebelum probing; kalau belum, jalankan `/hunt-init`. Baris `OPEN`/`NOT TESTED`/`UNTESTED` adalah daftar kerja, bukan catatan.
  - **Anti-bot / challenge** di luar Cloudflare (DataDome, Akamai, Kasada, PerimeterX, Imperva, AWS WAF, CAPTCHA, TLS/JA3) → muat `hunt-antibot`; jangan tandai "blocked" sebelum dua lapis (L1 curl_cffi, L2 browser) dicoba dan dicatat.

## Alur
1. **Setup & ingesti** (hunt-core §0–§0E, `principal-engineer` §2): scope, legal, parse `$ARGUMENTS` (target, path base recon, konteks burp/wsl/email-bridge), bangun `surface.txt` + file state + `PHASE0-INVENTORY.md` dari template.
2. **Recon ringan delta** (§0E.3): endpoint/subdomain/JS/port baru — bukan mengulang base.
3. **Eksekusi fase** clientside + serverside berurutan, routing skill di §0G, pivot otomatis §0C.
4. **Validasi** tiap finding (PoC request+response, Burp Repeater), ID `F1..Fn`, severity §0H.
5. **Closeout + loop** sampai Surface Completion Gate (§0D) lolos. Jalankan audit cakupan (M17): `python ../skills/bughunt-core/scripts/probe_audit.py . --coverage` — untested shapes harus 0 atau punya exclusion sah, dan tiap kelas eligible harus habis atau beralasan. Tulis `RECON-NOTES.md` (untested Tier-1 shapes + classes with pending remainder) supaya `/hunt-resume` bisa lanjut.
6. **Laporan agregat**: tabel temuan (fase, severity, endpoint), status per fase (Done/Skip/Blocked/Needs-auth), prioritas perbaikan.

## Constraints
- Hanya dalam scope; **no DoS jaringan/volumetrik**; app-layer DoS diuji bounded (hunt-core §0J); no brute-force berlebihan; no aksi merusak; hormati rate-limit & WAF; Bahasa Indonesia.
- Write action hanya pada akun test sendiri (§0H).
- Triage mengikuti 4-rung proof gate (R1 reach → R2 primitive → R3 impact → R4 delivery) dan So-What test: `../skills/bughunt-core/resources/mdpsec-field-lessons.md`. R1–R3 tanpa R4 = CANDIDATE, bukan temuan siap submit.

## Gate penutup (tambahan DeepAI Code — wajib)
Sebelum menutup sesi atau menulis ringkasan akhir:
1. Jalankan `python ../skills/bughunt-core/scripts/probe_audit.py <dir-target>` (atau `/hunt-gate`).
2. Kalau keluar dengan `OPEN`/`NOT TESTED`/`UNTESTED` atau ada item `NEXT.md` → **jangan tutup**, kerjakan dulu. Extension `hunt-gate` akan memaksa continuation bila kamu mencoba berhenti dengan ledger terbuka (maks 3x, anti-loop).
3. Kalau ledger bersih, tetap tulis checkbox Surface Completion Gate §0D beserta buktinya sebelum klaim selesai.
4. Sesi yang diinterupsi: pastikan `NEXT.md` berisi 5 probe berikutnya supaya `/hunt-resume` bisa melanjutkan.
