---
description: Alias dari /hunt-all auto — hunting lengkap (clientside + serverside) mode otomatis penuh. Usage: /hunt-full <target> [base-recon-path] [konteks: burp aktif, email-bridge, dsb.]
---

# /hunt-full — Alias `/hunt-all auto`

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

Baca & ikuti: prompt `bughunting` (file `prompts/bughunting.md` di paket), `../skills/bughunt-core/resources/hunt-core.md`, dan overlay `../skills/bughunt-core/resources/principal-engineer.md`.

> **Mode AUTO penuh.** Dari `bughunting` hanya Persona & Constraints yang
> dipakai — **Step 0 bootstrap dan "berhenti dan ngobrol" TIDAK berlaku.**
> Jalankan **Operating Loop** (`contract.md`/`AGENTS.md`, bagian paling atas)
> sampai `hunt_gate.py .` → `GATE: PASS` (+ token). Jangan pipe gate. Tidak ada
> budget probe/waktu.

$ARGUMENTS

## Langkah pertama yang wajib (urut, tanpa jeda tanya)
1. Scope re-read dari halaman policy → `scope.json` + `PROGRAM-RULES.md` (`USER_AGENT`/`REQUIRED_HEADERS`/`MAX_REQ_PER_SEC`). Ledger belum ada → `hunt_init.py`. Target CLI tidak otomatis in-scope. Wajib lulus `python3 ../skills/bughunt-core/scripts/hunt_policy.py <dir> --require-automation` sebelum traffic otomatis.
2. `python3 ../skills/bughunt-core/scripts/host_sweep.py <dir> --from <tiap file host/subdomain di base recon> --merge` → `hosts.tsv`.
3. `python3 ../skills/bughunt-core/scripts/probe_audit.py <dir> --all --next 15` → isi `NEXT.md` → mulai dari item #1.
4. **Explore-first per host** (`../skills/bughunt-core/resources/explore-first.md`): OBSERVE (view-source, JS bundle + source map, endpoint/spec, sink → INJECTION-MAP, GTM/dataLayer, flow & state, integrasi, error/header; host ber-`tech` → `../skills/bughunt-core/resources/tech-playbooks.md`) → `MODEL: <host> …` → ≥3 `[HYP-xx] … (dari: <observasi>)` → uji → `[ANOM-xx]` untuk tiap penyimpangan.
5. Daftar kelas (clientside/serverside/IV-12/bizlogic/M1–M17) = **lantai minimum, bukan batas** — dipakai setelah HYP untuk menutup sisa. Matriks penuh tanpa HYP/ANOM = hunt kaku → kembali ke OBSERVE.

## Semantik
- Perintah ini **identik dengan `/hunt-all auto $ARGUMENTS`**.
- Jalankan alur `/hunt-all` — fase clientside 1–14 + serverside 1–14 + Non-Classic Radar (§0F) — dalam **auto penuh** (hunt-core §0B), tanpa jeda tanya kecuali blocker valid (§0B).
- Terapkan sekaligus:
  - §0E ingest base recon user + delta (jangan recon ulang dari nol),
  - §0G routing skill/agent otomatis per fase,
  - §0H severity filter (medium+) & write-guard (write hanya pada akun test sendiri),
  - **Phase 0 inventory** (`principal-engineer` §2): output `PHASE0-INVENTORY.md` (template `templates/PHASE0-INVENTORY.md`) — inventory kategori, tech, prioritas High/Medium/Low, peta hierarkis,
  - **401/403 gate** (`hunt-core` §0I-2, `hunt-checklist` M12): setiap 401/403/404 mencurigakan lewat 7 kategori bypass + status `BYPASSED/FAILED/MUT n/N/AUTH-BLOCKED/NOT TESTED` sebelum "protected",
  - **Second-order + coverage** (`hunt-core` §0I-3/§0I-6): setiap finding punya chain note; coverage matrix + residual risk diupdate,
  - §0B-3 **UNAUTH-first / account-last**: habiskan surface anonim (U1–U8) dulu — termasuk hunt aktif clientside (XSS/DOM/postMessage), serverside (SQLi/NoSQLi/SSTi/CMDi/XXE/SSRF/LFI/deserialization/smuggling), 12 sumbu input-validation, app-layer DoS, dan business logic pada flow anonim. Akun hanya setelah gate `UNAUTH_EXHAUSTED` lulus, baru §1C email-bridge (last resort).
  - **Source/SAST** (`hunt-core` §0K, `hunt-checklist` M15, `resources/sast.md`): bila repo/JS/source map/APK/CI-CD/IaC tersedia, jalankan Semgrep + gitleaks/trufflehog **sebelum fuzzing**; scanner hit wajib sink→source→endpoint→PoC, tanpa PoC masuk `DEADENDS.md`.
  - **App-layer DoS** (`hunt-core` §0J, `hunt-checklist` M14): ReDoS/width/depth/type confusion/decompression/queue, bounded 1–2 request, cross-account A heavy + B small; network flooding/DDoS OOS.
  - **Auto-hunt kontinu**: jangan berhenti setelah satu siklus atau ringkasan; ambil probe berikutnya dari `NEXT.md` dan jalankan di turn yang sama sampai Surface Completion Gate (§0D) atau blocker valid (§0B).
  - **Depth + open-set** (`hunt-core` §0D-2/§0I-2): tiap route 401/403 wajib `MUT n/N` (≥40 varian `mutate_path.py` + `diff_probe.py`); sebelum exhausted wajib `NOVELTY: 20/20 seed=…` (20 hipotesis yang tidak disalin dari skill). Konvergensi host/endpoint saja bukan bukti.
  - **Flow abuse inline** (`hunt-core` §0L, `hunt-checklist` M16, `resources/flow-abuse-and-source-first.md`): tiap endpoint ber-state mendapat BTF dalam batch yang sama (minimal BTF-6/7/12 + 1 negative space). Bukan fase terpisah.
  - **Ledger = alat ukur, bukan formalitas** (tambahan DeepAI Code): `PROBES.md` / `INJECTION-MAP.md` / `NEXT.md` wajib ada sebelum probing; kalau belum, jalankan `/hunt-init`. Baris `OPEN`/`NOT TESTED`/`UNTESTED` adalah daftar kerja, bukan catatan.
  - **Anti-bot / challenge** di luar Cloudflare (DataDome, Akamai, Kasada, PerimeterX, Imperva, AWS WAF, CAPTCHA, TLS/JA3) → muat `hunt-antibot`; jangan tandai "blocked" sebelum dua lapis (L1 curl_cffi, L2 browser) dicoba dan dicatat.

## Alur
1. **Setup & ingesti** (hunt-core §0–§0E, `principal-engineer` §2): scope, legal, parse `$ARGUMENTS` (target, path base recon, konteks email-bridge; burp n/a), bangun `surface.txt` + file state + `PHASE0-INVENTORY.md` dari template.
2. **Recon ringan delta** (§0E-2): endpoint/subdomain/JS/port baru — bukan mengulang base.
3. **Eksekusi fase** clientside + serverside berurutan, routing skill di §0G, pivot otomatis §0C.
4. **Validasi** tiap finding (PoC request+response, Burp Repeater), ID `F1..Fn`, severity §0H.
5. **Closeout + loop** sampai Surface Completion Gate (§0D) lolos. Jalankan `python ../skills/bughunt-core/scripts/hunt_gate.py .` sampai `GATE: PASS` dan `probe_audit.py . --all --min-mut 40` untuk antrean — OPEN, DEPTH, COVERAGE-GAP, HOST-*, NEXT runnable, dan QUEUE-STARVED harus 0 (atau exclusion sah); `AUTH-BLOCKED` dilaporkan sebagai residual, bukan closed. Tulis `RECON-NOTES.md` (untested Tier-1 shapes + classes with pending remainder) supaya `/hunt-resume` bisa lanjut.
6. **Laporan agregat**: tabel temuan (fase, severity, endpoint), status per fase (Done/Skip/Blocked/Needs-auth), prioritas perbaikan.

## Constraints
- Hanya dalam scope; **no DoS jaringan/volumetrik**; app-layer DoS diuji bounded (hunt-core §0J); no brute-force berlebihan; no aksi merusak; hormati rate-limit & WAF; Bahasa Indonesia.
- Write action hanya pada akun test sendiri (§0H).
- Triage mengikuti 4-rung proof gate (R1 reach → R2 primitive → R3 impact → R4 delivery) dan So-What test: `../skills/bughunt-core/resources/mdpsec-field-lessons.md`. R1–R3 tanpa R4 = CANDIDATE, bukan temuan siap submit.

## Gate penutup (tambahan DeepAI Code — wajib)
Sebelum menutup sesi atau menulis ringkasan akhir:
1. Jalankan `python ../skills/bughunt-core/scripts/hunt_gate.py <dir-target>` (wajib `GATE: PASS` + token), lalu `probe_audit.py <dir-target> --all --next 15 --min-mut 40` untuk antrean.
2. Kalau gate FAIL karena `OPEN`/`NOT TESTED`/`UNTESTED`, item `DEPTH` (MUT/NOVELTY), `HOST-*`, `COVERAGE-GAP`, `QUEUE-STARVED`, `NEXT` runnable, artifact/evidence HIT, atau preflight scope/policy → **jangan tutup**, kerjakan `NEXT-QUEUE` dulu. "Budget habis" bukan alasan menutup. Extension/hook `hunt-gate` akan memaksa continuation bila memungkinkan (anti-loop).
3. Kalau `hunt_gate.py` PASS, tetap tulis checkbox Surface Completion Gate §0D beserta buktinya (termasuk `MUT 40/40` dan `NOVELTY: 20/20 seed=…`) sebelum klaim selesai. `GATE-PASS` runner bukan pengganti triage/independent verification.
4. Sesi yang diinterupsi: pastikan `NEXT.md` berisi 5 probe berikutnya supaya `/hunt-resume` bisa melanjutkan.
