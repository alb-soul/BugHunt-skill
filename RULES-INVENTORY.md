# RULES-INVENTORY — inventaris aturan normatif v1.8 → v2.0.0

> **Sementara** (dihapus saat rilis v2.0.0; ringkasannya masuk `CHANGELOG.md`).
> Tujuan: memastikan **tidak ada aturan yang hilang** saat file lama dipecah ke
> `AGENTS.md` (kernel) + `skills/bughunt-core/methods/*.md` + skill spesialis.
>
> Cara pakai:
> - Setiap aturan normatif (WAJIB/DILARANG/ambang angka/gate/status) punya **tepat
>   satu pemilik baru**. Kolom "Pemilik baru" = file yang memuat kalimat imperatifnya.
> - File lain hanya boleh merujuk 1 baris ke pemilik (mis. kernel: "detail: methods/x.md").
> - Kolom ✅ dicentang **setelah** kalimat itu benar-benar ada di pemilik baru dan
>   terverifikasi (F2). Semua ID wajib ✅ sebelum rilis.
> - Kolom "Konflik" mencatat aturan sama dengan angka/versi berbeda. Keputusan:
>   versi paling ketat/terbaru; rinciannya dilaporkan di laporan fase.
>
> Singkatan pemilik: `K` = `AGENTS.md` (kernel) · `M:<file>` = `skills/bughunt-core/methods/<file>`
> · `RES:<file>` = `skills/bughunt-core/resources/<file>` · `SK:<skill>` = `skills/<skill>/SKILL.md`
> · `PR:<file>` = `prompts/<file>` · `README` · `CHANGELOG`.

## A. AGENTS.md v1.8 (kontrak global)

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-AG-01 | Aktivasi hanya di direktori hunt (`scope.json`/`NEXT.md`) atau saat user meminta hunt; di luar itu asisten normal | AGENTS.md:10–14 | K | | ✅ |
| R-AG-02 | Mode default AUTO; berjalan sampai gate lolos; dilarang berhenti karena "tidak ada bug" | AGENTS.md:310 | K | | ✅ |
| R-AG-03 | Selama hunt, tiap respons berakhir dengan probe yang sudah dijalankan; ringkasan hanya saat gate/blocker/user | AGENTS.md:313 | K | | ✅ |
| R-AG-04 | Tanya hanya untuk: kredensial khusus, scope ambigu, aksi destruktif, fuzzing besar; akun test hanya setelah gate UNAUTH + policy | AGENTS.md:319 | K + M:access | | ✅ |
| R-AG-05 | Base recon user = titik mulai; jangan recon ulang kecuali >30 hari/diminta | AGENTS.md:325 | M:surface | | ✅ |
| R-AG-06 | Ekspansi surface kontinu: harvest tiap probe, scope check, baseline, min 1 kelas, antrean; berhenti setelah 2 round 0 baru | AGENTS.md:329 | M:surface | | ✅ |
| R-AG-07 | Secret/token mati tetap peta: catat endpoint pemakai + uji 1 request; terpisah dari auth bypass | AGENTS.md:339 | M:surface | | ✅ |
| R-AG-08 | File state wajib + lokasi template; sesi baru harus bisa lanjut dari file | AGENTS.md:345 | K (daftar) + M:closeout (handoff) | Konflik: "tiap 5 siklus" vs "±25 probe" | ✅ |
| R-AG-09 | ACCESS MODE RICH/PARTIAL/UNAUTH ditulis di `NEXT.md`; AUTH-BLOCKED = residual, bukan closed | AGENTS.md:350 | M:access | | ✅ |
| R-AG-10 | Baseline calibration per host sebelum sweep; 502/503 seragam = DEAD; 500 ≠ bypass | AGENTS.md:356 | M:surface | | ✅ |
| R-AG-11 | Route oracle 7 verb; `405 + Allow` = route ada; uji tiap verb di Allow; wajib di UNAUTH | AGENTS.md:360 | M:surface | | ✅ |
| R-AG-12 | Skip-list default N-A (CORS tanpa ACAC, enum/timing, header, banner, self-XSS, open redirect tanpa OAuth); pengecualian bila ada consumer/chain | AGENTS.md:364 | M:radar | | ✅ |
| R-AG-13 | Intent research 5 sumber sebelum severity + klasifikasi + kutipan; ToS tanpa larangan ≠ aman | AGENTS.md:369 | M:validation | | ✅ |
| R-AG-14 | Self-only bypass butuh downstream consumer, bukan finding sendiri | AGENTS.md:375 | M:validation | | ✅ |
| R-AG-15 | Surface Completion Gate: daftar kondisi (kelas/host/JS/subdomain/Radar/HYP/scope/MUT/NOVELTY) | AGENTS.md:379 | M:closeout | Konflik: daftar §0D vs §12 (gate mesin) | ✅ |
| R-AG-16 | Gate mesin `hunt_gate.py` + `AUDIT.json`; 0 item HOST/COVERAGE/QUEUE/OPEN/DEPTH/UNDERSTAND; residual ber-bukti; gate di-pipe tidak sah | AGENTS.md:388 | K (tabel gate) + M:closeout | | ✅ |
| R-AG-17 | Checkpoint tiap ±25 probe, bukan budget; hanya batas konteks/policy/user; handoff ≥10 probe | AGENTS.md:397 | K | Konflik: "5 siklus" (lihat R-AG-08) | ✅ |
| R-AG-18 | Non-Classic Radar A–G wajib per surface | AGENTS.md:404 | M:radar | | ✅ |
| R-AG-19 | Finding tanpa PoC = bukan finding; "could potentially" dilarang | AGENTS.md:408 | M:validation | | ✅ |
| R-AG-20 | Input validation 12 sumbu wajib tiap uji input; ID format confusion; mass assignment 20–40 field; DoS bounded hanya bila policy | AGENTS.md:410 | M:input-and-dos | | ✅ |
| R-AG-21 | SAST wajib bila source/JS/APK/CI-CD; scanner hit = lead; tanpa PoC → DEADENDS | AGENTS.md:418 | M:source-sast | | ✅ |
| R-AG-22 | Flow abuse inline; BTF minimal 6/7/12 + 1 negative space; counter `BTF x/12`; INJECTION-MAP 1 baris; "sudah dicoba di UI" dilarang | AGENTS.md:420 | M:flow-abuse | Konflik: "min 3" vs "12/12 untuk flow uang" di flow-abuse §2 | ✅ |
| R-AG-23 | Routing skill sebelum fase; urutan sebelum lapor: triage → chain → re-triage → verify → report | AGENTS.md:429 | M:routing | | ✅ |
| R-AG-24 | Target medium/high/critical; write hanya akun test sendiri; marker `poc-security-<konteks>_<timestamp>` | AGENTS.md:433 | K (batas) + M:validation (detail) | | ✅ |
| R-AG-25 | Scope/policy gate: `scope_check.py` sebelum host baru; baca `PROGRAM-RULES.md` sebelum aksi berisiko; tidak disebut = tidak diizinkan | AGENTS.md:438 | K (batas) + M:surface (alur) | | ✅ |
| R-AG-26 | Scope dibaca ulang dari sumber tiap sesi + diff `scope.json` (aset baru, mobile, CIDR, klausul) | AGENTS.md:443 | K (1 baris) + M:surface | | ✅ |
| R-AG-27 | Blokir diklasifikasi per path: ≥3 path + 1 method + 1 header/UA, vendor disebut; WAF ≠ geo | AGENTS.md:449 | M:surface | | ✅ |
| R-AG-28 | Kontrol negatif wajib sebelum klaim (normal vs uji + kontrol pembeda) | AGENTS.md:458 | M:validation | | ✅ |
| R-AG-29 | Buntu = ≥2 alternatif sebelum BLOCKED; tulis di DEADENDS; "butuh user" terakhir | AGENTS.md:464 | M:closeout | | ✅ |
| R-AG-30 | Artefak besar (APK/IPA/JS/source map) diekstrak penuh → surface.txt → host_sweep merge | AGENTS.md:470 | M:source-sast | | ✅ |
| R-AG-31 | Escalation pass untuk setiap Low/Info/BFLA sebelum DEADENDS (efek ke pihak lain, persistensi) | AGENTS.md:475 | M:validation | | ✅ |
| R-AG-32 | Ledger host lengkap: semua sumber host masuk surface via host_sweep; file samping tidak sah | AGENTS.md:482 | M:surface | | ✅ |
| R-AG-33 | Daftar kelas = lantai, bukan batas; OBSERVE→MODEL→HYP≥3 (dari observasi)→TEST→ANOM; ANOM OPEN menahan gate; HIT/ANOM → update MODEL; gate `--understand`; HIT-ORIGIN | AGENTS.md:487 | M:explore-first | | ✅ |
| R-AG-34 | PE overlay non-negotiables: Phase 0 artifact, 401/403 gate, second-order, error/flag/hidden, impact max, coverage+residual, many roads, flow abuse inline | AGENTS.md:95 | M:surface/M:radar/M:validation (masing-masing) | Duplikasi; dipecah per topik | ✅ |
| R-AG-35 | Stack global 45 skill + 11 agent + 38 command legacy (daftar) | AGENTS.md:132 | README + RES:map (non-normatif) | | ✅ |
| R-AG-36 | Tool bridge + MCP (burp/email/captcha/flare/jsmon) spesifik mesin | AGENTS.md:250 | RES:environment | | ✅ |
| R-AG-37 | "Cara memulai di chat baru" (template prompt) | AGENTS.md:204 | README | | ✅ |
| R-AG-38 | Bahasa Indonesia untuk semua respons | AGENTS.md:303 | K | | ✅ |
| R-AG-39 | Mode interaktif hanya bila user menyebut `interactive`/`manual` | AGENTS.md:239 | K | | ✅ |
| R-AG-40 | `fokus <kelas>`: satelit rule — tiap unit surface tetap dapat probe silang singkat, dicatat `SATELIT` | AGENTS.md:240 | K | | ✅ |
| R-AG-41 | Gate penutup: `hunt_gate.py` PASS + token; HIT wajib `poc-*` + evidence; runner PAUSED ≠ PASS; verify `--strict`; anti-cherry-pick; pasca-compaction aksi pertama gate | AGENTS.md:65–93 | K (tabel) + M:validation (verify) | Perlu diperbarui F3: evidence ber-ID | ✅ |
| R-AG-42 | HIT `(info)` tidak membebaskan artifact; `--skip-evidence` hanya legacy/review | AGENTS.md:80 | M:validation | | ✅ |
| R-AG-43 | Blocker `AUTH-BLOCKED` sah hanya dengan `AUTH-EXHAUSTED:`/`POLICY:`; residual accepted di `RESIDUALS.md` | AGENTS.md:76 | M:access | | ✅ |

## B. hunt-core.md v1.8 (normatif penuh)

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-HC-01 | Dasar legal: BBP/VDP/CSIRT/pentest/CTF hanya sesuai scope+policy; target non-program butuh izin eksplisit; tolak bila di luar izin; postur defensif | hunt-core §0A | K (batas) + M:surface (scope) | | ✅ |
| R-HC-02 | Setiap host/endpoint baru lolos `scope.json` sebelum probe | §0A.2 | K (batas) + M:surface | | ✅ |
| R-HC-03 | RoE: no DoS jaringan/volumetrik, no exfil massal, no brute-force berlebihan, no aksi merusak; app-layer DoS hanya bila policy, bounded | §0A.3 | K + M:input-and-dos | | ✅ |
| R-HC-04 | Dua mode kerja (auto default, interaktif eksplisit); auto bukan izin membabi-buta | §0B | K | | ✅ |
| R-HC-05 | ACCESS MODE (RICH/PARTIAL/UNAUTH) + contoh baris NEXT + prioritas tiap mode | §0B-2 | M:access | | ✅ |
| R-HC-06 | U1–U8 pilar surface anonim + bukti minimum (inventory, source, bypass, misconfig, leak, unauth action, infra, konvergensi) | §0B-3 | M:access | | ✅ |
| R-HC-07 | FASE U digerakkan pemahaman (OBSERVE/MODEL/HYP/ANOM/lantai); DEAD setelah ≥2 teknik/famili; payload presisi dulu; injeksi di semua sink anonim; bizlogic anonim; klaim butuh matriks+MODEL/HYP; matriks penuh tanpa HYP = kaku | §0B-3 | M:access + M:explore-first | Duplikasi dengan M:explore-first | ✅ |
| R-HC-08 | Gate registrasi 5 syarat + larangan (registrasi di setup, retry >1× per cooldown, akun sebagai alasan berhenti); uji flow auth tetap boleh | §0B-3 | M:access | | ✅ |
| R-HC-09 | Auto-pivot: blokir ≠ stop; no surface → skip dengan bukti; satu temuan bukan akhir; reuse recon; origin bypass hanya bila policy; fuzzing besar konfirmasi | §0C | M:closeout (atau K 1 baris) | | ✅ |
| R-HC-10 | Anti-berhenti 9 aturan: turn tidak kosong, DEAD ≥2 tes, PoC wajib, tiap 5 siklus/±25 probe, append log, jangan pindah target, continuous, checkpoint, antrean ≥3 | §0D | K (loop) + M:closeout | Konflik: 5 siklus vs ±25 probe | ✅ |
| R-HC-11 | Surface Completion Gate lengkap (termasuk SAST, konvergensi, Radar, matriks, BTF, INJECTION-MAP, 401/403, MUT 40, NOVELTY, secret mati, triage/verify, scope, second-order, PHASE0, coverage/residual) | §0D | M:closeout | Konflik dengan AGENTS §12 (versi ringkas) | ✅ |
| R-HC-12 | Open-set pass: 20 hipotesis dari nol, format `NOVELTY: 20/20 seed=<4hex>`, larangan menyalin, bukti request, meta finding masuk RADAR/hunt-news; gate | §0D-2 | M:closeout | | ✅ |
| R-HC-13 | Base recon ingest: inventory file, klasifikasi, surface, jangan hapus data mati, delta, provenance, state awal, recon ulang hanya >30 hari | §0E | M:surface | | ✅ |
| R-HC-14 | Continuous expansion: tabel harvest, intake 1 siklus (scope/surface+provenance/baseline/1 kelas/antrean), rekursi, konvergensi 2 round, anti-pola | §0E-2 | M:surface | | ✅ |
| R-HC-15 | Host sweep: merge semua sumber, `hosts.tsv` (disposisi/fingerprint/tech/block/baseline/cluster/prioritas), cluster representatif `*`, urutan P1→P3, playbook dulu, gate `--hosts`, re-sweep ≥10 host baru | §0E-3 | M:surface | | ✅ |
| R-HC-16 | Klasifikasi blokir: per path ≥3 path + 1 method + 1 header/UA + vendor; taksonomi vendor; WAF path → mutasi; geo butuh bukti | §0E-4 | M:surface | | ✅ |
| R-HC-17 | Radar A–G tiap surface; baris applicable wajib HIT/DEAD/N-A + minimal 1 hipotesis | §0F | M:radar | | ✅ |
| R-HC-18 | Baseline: 2 path random per host, tabel perbandingan, catat RADAR G, `ffuf -ac`, 500 bukan bypass | §0F-G | M:surface | Catatan: nama path "opencode-calibration" perlu jadi `poc-calibration` | ✅ |
| R-HC-19 | Route oracle: tabel arti 404/405/401/200, sweep 7 verb, catat `Allow`, safety OPTIONS/HEAD dulu, ID sendiri untuk write | §0F-G2 | M:surface | | ✅ |
| R-HC-20 | Routing skill/agent per fase (tabel ±30 baris) | §0G | M:routing (indeks kernel ≤25 baris) | | ✅ |
| R-HC-21 | Aturan routing: muat sebelum fase, satu skill, urutan sebelum lapor, peta non-normatif, hunt-news saat stuck, precedence skill dedicated, jangan dua generalis, hemat konteks | §0G | M:routing | | ✅ |
| R-HC-22 | Severity: fokus medium/high/critical; low skip kecuali impact nyata/chain; catat CVSS 3.1 per finding | §0H | K (1 baris) + M:validation | | ✅ |
| R-HC-23 | Skip-list 5 kelas + pengecualian + catat N-A/DEADENDS ("skip ≠ buta") | §0H | M:radar | Duplikasi AGENTS §9 | ✅ |
| R-HC-24 | Write-guard: write hanya akun test sendiri; data lain read-only; aksi destruktif dilarang mutlak; cross-account write pakai 2 akun sendiri + before/after + restore; ragu = tanya sekali | §0H | K (batas) + M:validation | | ✅ |
| R-HC-25 | Marker write `poc-security-<konteks>_<timestamp>` (field/file/body), file bukti `poc-`, pengecualian dicatat, cleanup | §0H | M:validation | | ✅ |
| R-HC-26 | Gate 401/403 7 kategori (path/encoding ≥40 varian + path mentah, method, header, param, protocol, auth context, tech/WAF) + status + `200+data`=HIT + DEAD setelah 40 + AUTH-BLOCKED | §0I-2 | M:restricted-bypass | Konflik: PE §5.2 "≥2 teknik" vs ≥40 varian → pilih 40 | ✅ |
| R-HC-27 | Second-order impact per finding: chain, ATO/mass data/priv-esc/RCE/pivot, siapa terdampak, preconditions | §0I-3 | M:validation | | ✅ |
| R-HC-28 | Error handling/feature flag/hidden functionality: paksa error, bandingkan auth vs unauth, cari stack/path/versi/debug; cari flag/beta/debug di param/header/cookie/JS; uji read-only dulu | §0I-4 | M:radar | | ✅ |
| R-HC-29 | Impact maximization tanpa overclaim ("could potentially" dilarang) | §0I-5 | M:validation | | ✅ |
| R-HC-30 | Coverage matrix status ✅/🔄/⏳/🔥/⚠️ + kolom minimum + residual risk eksplisit | §0I-6 | M:closeout | | ✅ |
| R-HC-31 | Many roads: prioritaskan high-impact, jangan tinggalkan low-priority, area tidak "done" tanpa multi-teknik | §0I-7 | M:radar (atau K) | | ✅ |
| R-HC-32 | App-layer DoS: kelas (ReDoS, width, depth, type confusion, decompression, contention, cache stampede) + 8 aturan eksekusi (1–2 request, TTFB, cross-account A/B, host vs fungsi, evidence, PoC aman, routing, A:H hanya shared) | §0J | M:input-and-dos | | ✅ |
| R-HC-33 | SAST alur 6 langkah (inventory, Semgrep, secret, sink→source→endpoint, triage, catat) | §0K | M:source-sast | | ✅ |
| R-HC-34 | Flow abuse 4 langkah (BTF batch, counter, INJECTION-MAP, jangan tunda) | §0L | M:flow-abuse | | ✅ |
| R-HC-35 | Tool/environment: Burp MCP opsional, shell/WSL, wordlist, notes sesi + redaksi | §1 | RES:environment | | ✅ |
| R-HC-36 | Fuzzing disiplin: presisi>volume, konfirmasi wordlist besar, wordlist kecil dulu, jangan fuzz tanpa target; rate rendah, backoff 429/503, delay, dedupe/resume, reuse session, pantau respons, hormati policy; ragu → tanya | §1B | K (1 baris) + M:surface (detail) | | ✅ |
| R-HC-37 | Email bridge last resort setelah gate; alur make/wait/extract; multi-akun hanya bila policy; retry sekali; read-only inbox; jangan spam | §1C | M:access + RES:email | | ✅ |
| R-HC-38 | Konvensi scripting (file .py untuk logika >3 baris, path native, retry alternatif) + evidence otomatis plugin | §1D | RES:script | | ✅ |
| R-HC-39 | Alur umum hunting 8 langkah | §2 | M:routing (1 diagram) + M:surface | Duplikasi dengan Operating Loop | ✅ |
| R-HC-40 | Constraints §3: scope, no DoS, fuzzing §1B, no destruktif, no paksa auth, skip butuh bukti, anti-berhenti, base recon, Radar, routing, severity/write-guard, Bahasa | §3 | K + M:* (terdistribusi) | Duplikasi besar | ✅ |
| R-HC-41 | Format temuan standar F<n> (kategori/endpoint/bukti/PoC/rekomendasi) | §4 | M:validation | Diganti catatan temuan `findings/F-xx.md` (F3) | ✅ |
| R-HC-42 | ARTEX bridge additive: 3-gate codeaudit, evidence manifest + retester, 3-step auth-gate SPA recon | §0M | RES:artex (pointer) + M:source-sast (3-gate) | | ✅ |

## C. principal-engineer.md v1.8 (overlay)

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-PE-01 | Muat overlay di awal hunt/Phase 0/sebelum exhausted/sebelum report; status per fase ≠ berhenti; konflik → hunt-core+AGENTS menang | PE §0 | M:routing + M:closeout | | ✅ |
| R-PE-02 | Role/mindset: many roads, thoroughness, passive dulu, living system, asumsi error halus, second-order wajib, dokumentasi | PE §1 | SK:bb-methodology | | ✅ |
| R-PE-03 | Phase 0 wajib: `PHASE0-INVENTORY.md`, kategori inventory, tech, endpoint/param/JS, prioritas High/Medium/Low, peta hierarkis | PE §2 | M:surface | | ✅ |
| R-PE-04 | Sebelum sweep: scope check tiap host, baseline random, route oracle 7 verb, 502/503 = DEAD | PE §2.5 | M:surface | | ✅ |
| R-PE-05 | Phase 1 passive deepening (Wayback/URLScan/CT/leak/JS/APK/integrasi/cloud) + intake siklus sama | PE §3 | M:surface | | ✅ |
| R-PE-06 | Phase 2 active recon: bruteforce cerdas, param discovery, API enum, vhost/takeover, auth flow map, role surface, upload/export, SAST, mini-target rekursif | PE §4 | M:surface | | ✅ |
| R-PE-07 | Phase 3 kelas inti 5.1–5.13 (access control, flow abuse, 401/403, auth, injection, bizlogic/race, API/GraphQL/WS/RSC, DoS, SAST, client, caching, error, flags, infra, second-order, impact max) | PE §5 | M:floor-matrix + M:radar + method terkait | Duplikasi dengan checklist M3–M11 | ✅ |
| R-PE-08 | Phase 4 deep dive: petakan fitur penuh, lintas privilege, concurrency/TOCTOU, max impact; jika berisiko merusak → stop & dokumentasikan | PE §6 | M:closeout | | ✅ |
| R-PE-09 | Phase 5 living report (struktur), coverage matrix status/kolom, residual risk (area/teknik/alasan/next), report hanya setelah triage | PE §7 | M:closeout | | ✅ |
| R-PE-10 | Rules of engagement (scope, rate, no DoS, non-destruktif PoC, write marker, read-only data lain, stop jika merusak, jangan "done" tanpa multi-teknik, residual) | PE §8 | K + M:validation | | ✅ |
| R-PE-11 | Output style: hierarkis, status ikon, beberapa jalur paralel, jelaskan prioritas + residual | PE §9 | SK:bb-methodology | | ✅ |
| R-PE-12 | Integration map "siapa memiliki apa" | PE §10 | RES:map / CHANGELOG | Non-normatif | ✅ |
| R-PE-13 | Quick gate copy-paste (11 checkbox) | PE §11 | M:closeout (digabung, bukan duplikat) | Duplikasi §0D | ✅ |

## D. hunt-checklist v1.8 (matriks)

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-CL-01 | Cara pakai: muat di awal hunt + sebelum klaim exhausted; salin baris ke PROBES; matriks bukan pengganti MODEL/HYP | checklist §0 | M:floor-matrix + SK:hunt-checklist (alias) | | ✅ |
| R-CL-02 | Pre-probe gates untuk semua baris: scope check, baseline, route oracle, policy, write-guard, evidence | checklist §1 | M:floor-matrix (ringkas) + M:surface | | ✅ |
| R-CL-03 | M1 Recon & attack-surface per target | checklist M1 | M:surface | | ✅ |
| R-CL-04 | M2 Signup/login/session (uji flow anonim; akun last resort) | checklist M2 | M:access | | ✅ |
| R-CL-05 | M3 Access control/IDOR per ID/endpoint objek | checklist M3 | M:floor-matrix | | ✅ |
| R-CL-06 | M4 Injection per parameter/input | checklist M4 | M:floor-matrix | | ✅ |
| R-CL-07 | M5 SSRF/URL-fetch/redirect per param URL | checklist M5 | M:floor-matrix | | ✅ |
| R-CL-08 | M6 API/JWT/OAuth/GraphQL per API | checklist M6 | M:floor-matrix | | ✅ |
| R-CL-09 | M7 File upload per fungsi upload | checklist M7 | M:floor-matrix | | ✅ |
| R-CL-10 | M8 Business logic/race/uang per flow sensitif | checklist M8 | M:floor-matrix | | ✅ |
| R-CL-11 | M9 Client-side/browser per app | checklist M9 | M:floor-matrix | | ✅ |
| R-CL-12 | M10 Infra/network per host | checklist M10 | M:floor-matrix | | ✅ |
| R-CL-13 | M11 Kripto/secret/mobile/LLM kondisional | checklist M11 | M:floor-matrix | | ✅ |
| R-CL-14 | M12 401/403 bypass per endpoint (7 kategori, ≥40 varian, status) | checklist M12 | M:restricted-bypass | | ✅ |
| R-CL-15 | M13 Error handling/feature flag/hidden functionality per app | checklist M13 | M:radar | | ✅ |
| R-CL-16 | M14 App-layer DoS bounded + policy + cross-account A/B + A:H | checklist M14 | M:input-and-dos | | ✅ |
| R-CL-17 | M15 Source/SAST bila artefak tersedia | checklist M15 | M:source-sast | | ✅ |
| R-CL-18 | M16 Flow abuse/BTF + negative space inline | checklist M16 | M:flow-abuse | | ✅ |
| R-CL-19 | M17 Closeout & coverage audit per target sebelum exhausted | checklist M17 | M:closeout | | ✅ |
| R-CL-20 | Format tracking PROBES.md (unit surface, status, bukti) | checklist §3 | M:closeout (template) | | ✅ |
| R-CL-21 | Sinkronisasi skill (agent opsional) | checklist §4 | M:routing | | ✅ |
| R-CL-22 | Indeks HowToHunt per kelas | checklist §5 | RES:indeks-howtohunt | | ✅ |

## E. flow-abuse-and-source-first.md v1.8

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-FA-01 | Tiga mode gagal (follow flow, surface-only, presence check) — alasan overlay | flow §intro | CHANGELOG (sejarah) + M:flow-abuse 1 baris | | ✅ |
| R-FA-02 | Inline, bukan fase; pemicu per endpoint; batch sama maks ~10 request; 401/403 → gate M12 dulu | flow §0 | M:flow-abuse | | ✅ |
| R-FA-03 | FLOW-MAP catatan 5–8 baris + kolom (state/transisi/guard server/guard client/side effect/trust boundary) | flow §1 | M:flow-abuse | | ✅ |
| R-FA-04 | 12 mutasi BTF (skip/reorder/replay/race/async/forged state/cross-account/partial/numeric/downgrade/stale/unauth) | flow §2 | M:flow-abuse | | ✅ |
| R-FA-05 | Status BTF: flow belum diuji bila ≥6/12 tanpa status; flow uang/identitas/role = 12/12 | flow §2 | M:flow-abuse | Konflik: AGENTS "minimal 6/7/12 + NS" | ✅ |
| R-FA-06 | Tabel pemicu per tipe endpoint (login/OTP, checkout, langganan, invite, upload, OAuth, CRUD, JWT) | flow §2 | M:flow-abuse | | ✅ |
| R-FA-07 | INJECTION-MAP = SOURCE-MAP satu file; kolom; aturan keras (TIDAK/TAK-YAKIN wajib probe; ADA perlu bukti; entrypoint non-UI masuk) | flow §3 | M:flow-abuse | | ✅ |
| R-FA-08 | Sumber lead: param tersembunyi, diff validasi, header ke sink, sink non-route, spec drift | flow §3 | M:flow-abuse | | ✅ |
| R-FA-09 | Negative space: tabel kontrol yang seharusnya ada; cari absennya kontrol | flow §4 | M:flow-abuse | | ✅ |
| R-FA-10 | Eksekusi 5 langkah (batch saat probe, catat, sink→map+probe, 401/403 gate, dead-end) | flow §5 | M:flow-abuse | | ✅ |
| R-FA-11 | 7 anti-pattern dilarang ("sudah dicoba di UI", "403 aman", "tidak ada input", "hanya GET", "tombol disabled", "framework aman", "nanti BTF") | flow §6 | M:flow-abuse | | ✅ |
| R-FA-12 | Gate penutup 6 checkbox (BTF x/12, bukti, INJECTION-MAP 0 UNTESTED, BTF-6/7/12+NS, 401/403 status, DEAD ≥2 teknik) | flow §7 | M:closeout (rujuk M:flow-abuse) | | ✅ |
| R-FA-13 | Routing flow-abuse (source-audit, bypass, arsenal, input-validation, bizlogic, shadow API, evidence, triage) | flow §8 | M:routing | | ✅ |

## F. mdpsec-field-lessons.md v1.8

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-MD-01 | 4-rung R1 reach / R2 primitive / R3 impact / R4 delivery; R1–R3 tanpa R4 = CANDIDATE; owned-test-account trap | mdpsec §1 | M:validation | | ✅ |
| R-MD-02 | So-What test: dampak konkret; daftar dampak yang tidak lolos | mdpsec §2 | M:validation | | ✅ |
| R-MD-03 | Empat keranjang DIG/CANDIDATE/NA/MERGED + aturan (jangan hapus, severity dari bukti, merge tidak menaikkan) | mdpsec §3 | M:validation | Diganti level klaim v2 (REPORTABLE/CANDIDATE/INGREDIENT/NA/STOP-HARD) | ✅ |
| R-MD-04 | Gate penyelamat severity: rate-limit/lockout, SSRF external-only, credential exposure, self-only, DoS murni | mdpsec §4 | M:validation | | ✅ |
| R-MD-05 | Closeout audit: identity lane, untested shapes=0, per-class remainder=0, disruptive tail, `RECON-NOTES.md` | mdpsec §5 | M:closeout | | ✅ |
| R-MD-06 | Independent verify read-only input immutable; fresh reproduction verbatim; 403 retry sekali; reklasifikasi bila berbeda; self-duplicate convergence + NA-DISPROVED | mdpsec §6 | M:validation | | ✅ |
| R-MD-07 | Refusal per kelas = data, dokumentasikan otorisasi, catat blocker (jangan DEAD); biaya per solve → prioritas kelas | mdpsec §7 | M:validation (refusal) + SK:bb-methodology (prioritas) | | ✅ |
| R-MD-08 | Pemetaan pelajaran → fase/skill | mdpsec §8 | CHANGELOG (non-normatif) | | ✅ |

## G. explore-first.md v1.8

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-EF-01 | Daftar kelas = lantai minimum, bukan batas; pekerjaan utama = pahami target lalu turunkan HYP | explore 1–12 | M:explore-first (+ K 1 baris) | | ✅ |
| R-EF-02 | Siklus OBSERVE→MODEL→HYP≥3→TEST→ANOM→RE-MODEL→lantai; inline bukan fase | explore §siklus | M:explore-first | | ✅ |
| R-EF-03 | Format `MODEL:` (≥80 char, tanpa `|`) + isi minimum (fungsi/aktor/data/trust/state/konsumen/asumsi) | explore siklus 2 | M:explore-first | | ✅ |
| R-EF-04 | Format `[HYP-xx] … (dari: …)` + uji kegenerikan (tidak bisa ditempel ke target lain) | explore siklus 3 | M:explore-first | | ✅ |
| R-EF-05 | `[ANOM-xx]` wajib untuk penyimpangan; diselidiki sampai HIT/DEAD/N-A; ANOM OPEN menahan gate | explore siklus 5 | M:explore-first | | ✅ |
| R-EF-06 | 11 sumber pengamatan (view-source, JS, source map, endpoint/spec, sink, GTM, flow, integrasi, error/header, i18n, mobile, bisnis) | explore §sumber | M:explore-first | | ✅ |
| R-EF-07 | Anti-pola (baris lantai tanpa MODEL, HYP generik, ANOM tak dicatat, "sudah lihat JS" tanpa artefak, baca source hanya untuk secret) | explore §anti-pola | M:explore-first | | ✅ |
| R-EF-08 | Gate `--understand`: MODEL ≥80 char + ≥3 HYP dengan `dari:`; ANOM/HYP OPEN menahan gate; laporan `HIT-ORIGIN` | explore §gate | M:explore-first | | ✅ |
| R-EF-09 | Contoh pola "di luar daftar" (bundle role admin, GTM document.write, NEXT_DATA flag, source map v1, error mobile, callback_url) | explore §contoh | CHANGELOG (contoh lapangan) | | ✅ |

## H. triage-validation v1.8

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-TV-01 | Gate Q1–Q8 (exploitability, impact list, scope, privilege, intent, proof, known-invalid, identity) | triage §THE GATE | M:validation | | ✅ |
| R-TV-02 | Q5 intent research 5 sumber + klasifikasi + kutipan | triage Q5 | M:validation | v2: minimal ≥1 sumber resmi; tanpa sumber = UNCLEAR | ✅ |
| R-TV-03 | Q6 proof + Q6b kontrol negatif + Q6c escalation/efek pihak lain | triage Q6 | M:validation | Q6c pindah ke sebelum triage (F3) | ✅ |
| R-TV-04 | Q8 identity matrix (anon/A/B/stale) | triage Q8 | M:validation | | ✅ |
| R-TV-05 | DoS gate (policy, bounded, cross-account, A:H hanya shared) | triage DoS | M:input-and-dos | | ✅ |
| R-TV-06 | SAST gate (scanner bukan finding, butuh PoC) | triage SAST | M:source-sast | | ✅ |
| R-TV-07 | 4-rung proof gate | triage | M:validation | Duplikasi mdpsec §1 | ✅ |
| R-TV-08 | Bucket verdict DIG/CANDIDATE/NA/MERGED + "jangan hapus laporan" | triage | M:validation | Diganti level klaim v2 | ✅ |
| R-TV-09 | Second-order impact & chain gate wajib | triage | M:validation | | ✅ |
| R-TV-10 | Impact maximization wajib | triage | M:validation | | ✅ |
| R-TV-11 | Residual risk wajib | triage | M:closeout | | ✅ |
| R-TV-12 | 4 pre-submission gates (reality check, impact, dedupe, report quality) | triage | M:validation + SK:report-writing | | ✅ |
| R-TV-13 | NEVER SUBMIT list | triage | SK:triage-validation (pengetahuan) | | ✅ |
| R-TV-14 | COMMON N/A classes / kill signals | triage | SK:triage-validation | | ✅ |
| R-TV-15 | Conditionally valid — chain required table | triage | SK:bug-bounty + M:validation | | ✅ |
| R-TV-16 | CVSS 3.1 quick reference + severity guide | triage | SK:report-writing + M:validation | | ✅ |
| R-TV-17 | KILL FAST RULES (5 menit, >2 prasyarat, documented = kill, 30 menit tanpa PoC) | triage | M:validation → **diubah** jadi sinyal prioritas (bukan kill), kecuali STOP-HARD | Konflik langsung dengan desain v2 | ✅ |
| R-TV-18 | "One wrong answer = STOP immediately" | triage intro | M:validation → **diubah**: gagal = belum bisa diklaim, kembali eskalasi/INGREDIENT | Konflik langsung dengan desain v2 | ✅ |
| R-TV-19 | Anti-pattern yang kehilangan uang | triage | SK:triage-validation | | ✅ |
| R-TV-20 | FlareSolverr reproducibility (bukan alasan kill) | triage | RES:flaresolverr 1 baris + M:validation | | ✅ |

## I. prompts/ v1.8

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-PR-01 | `/hunt-full` = `/hunt-all auto`; baca bughunting persona + hunt-core + PE; Step 0 bootstrap tidak berlaku; langkah pertama scope→sweep→audit→explore-first; semantik; alur 6 langkah; constraints; gate penutup | prompts/hunt-full.md | PR:hunt-full (≤600 tok) + K | | ✅ |
| R-PR-02 | `/hunt-all` identik `/hunt-full`; fase clientside+serverside+radar; auto-pivot; constraints | prompts/hunt-all.md | PR:hunt-all (alias tipis) | | ✅ |
| R-PR-03 | `/hunt-clientside` fase 1–14 clientside + mode + constraints | prompts/hunt-clientside.md | PR:hunt-clientside (alias fokus) | | ✅ |
| R-PR-04 | `/hunt-serverside` fase 1–14 serverside + mode + constraints | prompts/hunt-serverside.md | PR:hunt-serverside (alias fokus) | | ✅ |
| R-PR-05 | `/bughunting` persona + Step 0 bootstrap + mode interaktif + shortcut + constraints | prompts/bughunting.md | PR:bughunting (persona + interaktif) | Step 0 hanya interaktif | ✅ |
| R-PR-06 | `/hunt-resume` lanjut dari state (NEXT/RADAR/DEADENDS) | prompts/hunt-resume.md | PR:hunt-resume | | ✅ |
| R-PR-07 | `/hunt-init` scaffold ledger + template | prompts/hunt-init.md | PR:hunt-init | | ✅ |
| R-PR-08 | `/hunt-verify` verifikasi independen (konteks baru, bukti immutable) | prompts/hunt-verify.md | PR:hunt-verify | v2: semua HIT+findings, replay read-only | ✅ |
| R-PR-09 | `/update-bughunting-skills` update knowledge → hunt-news | prompts/update-bughunting-skills.md | PR:update-bughunting-skills + RES:hunt-news | | ✅ |

## J. bb-methodology v1.8 (pola pikir)

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-BM-01 | Disiplin harian: define → select → execute per sesi | bb-methodology §Daily Discipline | SK:bb-methodology | | ✅ |
| R-BM-02 | Pilih 1 dari 5 ultimate goals per sesi | §5 Ultimate Goals | SK:bb-methodology | | ✅ |
| R-BM-03 | 4 thinking domains + AI-assisted (critical/multi-perspective/tactical/strategic) | §4 Thinking Domains | SK:bb-methodology | | ✅ |
| R-BM-04 | Amateur vs pro 7-phase comparison | §Amateur vs Pro | SK:bb-methodology | | ✅ |
| R-BM-05 | Dua rute pendekatan: wide vs deep | §Two Approach Routes | SK:bb-methodology + M:routing | | ✅ |
| R-BM-06 | Anti-pattern yang harus dihentikan | §Anti-Patterns | SK:bb-methodology | | ✅ |
| R-BM-07 | 10-phase field model mdpsec | §Field-proven 10-phase | M:surface + M:closeout (fase) | Duplikasi dengan 5-phase | ✅ |
| R-BM-08 | 5-phase non-linear flow | §5-Phase Flow | M:routing (diagram) | Duplikasi Operating Loop | ✅ |
| R-BM-09 | Mapping overlay Phase 0–5 | §PE Overlay mapping | M:routing | Duplikasi PE | ✅ |
| R-BM-10 | Phase 0 session start (scope, inventory, dsb.) | §Phase 0 | M:surface | | ✅ |
| R-BM-11 | Phase 0.5 UNAUTH exhaustion gate (account-last) | §Phase 0.5 | M:access | Duplikasi §0B-3 | ✅ |
| R-BM-12 | Continuous execution contract (no voluntary stops) | §Continuous Execution | M:closeout | | ✅ |
| R-BM-13 | Phase 1 recon, 2 mapping, 3 discovery, 4 prove/escalate, 5 validate/report | §Phase 1–5 | M:surface + M:floor-matrix + M:validation | Duplikasi | ✅ |
| R-BM-14 | Non-linear navigation quick reference | §Navigation | M:routing | | ✅ |
| R-BM-15 | Rotasi 20 menit (anti-tunnel) | §20-Minute Rotation | SK:bb-methodology | | ✅ |
| R-BM-16 | Tool routing by phase | §Tool Routing | M:routing | | ✅ |
| R-BM-17 | Session end checklist | §Session End | M:closeout | | ✅ |
| R-BM-18 | FlareSolverr routing (bukan skill tersendiri) | §FLARESOLVERR ROUTING | RES:flaresolverr + RES:environment | Duplikasi 23 file | ✅ |

## K. Prompt tambahan

| ID | Aturan (ringkas) | Lokasi sekarang | Pemilik baru | Konflik | ✅ |
|---|---|---|---|---|---|
| R-PR-10 | `/account` — provisioning akun test manual (last resort) | prompts/account.md | M:access + SK:account-provisioning | | ✅ |
| R-PR-11 | `/mapping` — peta stack/routing lintas harness | prompts/mapping.md | M:routing + RES:bughunting-map | | ✅ |

## Ringkasan konflik yang ditemukan

| # | Konflik | Keputusan (paling ketat/terbaru) |
|---|---|---|
| 1 | Cadence update ledger: "tiap 5 siklus" (AGENTS §5, hunt-core §0D-4, PE §7.2, checklist) vs "checkpoint ±25 probe" (AGENTS loop, hunt-core §0D-8) | **±25 probe** (v1.6, terbaru); "5 siklus" dihapus; handoff tetap |
| 2 | Ambang DEAD route 401/403: PE §5.2 "≥2 teknik/famili" vs hunt-core §0I-2/checklist M12 "≥40 varian path + famili lain" | **≥40 varian** + `MUT n/N` + famili lain |
| 3 | Gate penutup: AGENTS §12 (ringkas, 7 kondisi) vs hunt-core §0D (22 checkbox) vs PE §11 (11 checkbox) | Satu daftar di `methods/closeout.md`; gate mesin `hunt_gate.py` = PASS; sisanya bukti closeout |
| 4 | BTF minimum: AGENTS §14d "minimal BTF-6/7/12 + 1 negative space" vs flow-abuse §2 "flow uang/identitas/role = 12/12, flow lain ≥6/12 berstatus" | **Lantai universal 6/7/12 + NS; uang/identitas/role = 12/12** (bertingkat, bukan saling meniadakan) |
| 5 | Q6c escalation: v1.8 hanya "sebelum downgrade" vs desain v2 "wajib sebelum triage klaim" | **Sebelum triage** (v2) |
| 6 | Bahasa severity: v1.8 membolehkan "confirmed/critical" sebelum triage vs desain v2 melarang sampai status `TRIAGED` | **Dilarang sampai TRIAGED** (v2) |
| 7 | "One wrong answer = STOP/KILL" vs desain v2 "gagal = belum bisa diklaim" | **Belum bisa diklaim → eskalasi/INGREDIENT**; hanya STOP-HARD yang memotong |
| 8 | Ambang fuzzing besar: "ratusan/ribuan" (AGENTS/kern) vs "≤~20 request tanpa konfirmasi" (hunt-core §1B) | Keduanya berlaku: ≤20 single-shot bebas; >20 terarah; ratusan/ribuan wajib konfirmasi |
| 9 | Baseline path memakai nama mesin `opencode-calibration-*` di file portabel | Diganti `poc-calibration-*` (portabel) di `methods/surface.md` |
| 10 | Bukti HIT: v1.8 gate hanya jumlah record + file `poc-*`; desain v2 menuntut ID evidence + host/path cocok | **v2: per-HIT ID + host/path match** (F3) |
| 11 | `hunt_verify.py` sampel 5 baris acak vs desain v2 semua HIT + findings | **Semua HIT + semua findings + sampel DEAD** (F3) |
| 12 | Bucket mdpsec (DIG/CANDIDATE/NA/MERGED) vs level klaim v2 (REPORTABLE/CANDIDATE/INGREDIENT/NA/STOP-HARD) | **Level klaim v2**; bucket lama dipetakan di `methods/validation.md` |
| 13 | Q5 intent: "riset 5 sumber" vs v2 "minimal 1 sumber resmi dikutip; tanpa sumber = UNCLEAR" | Riset tetap 5 sumber; **klaim wajib ≥1 sumber resmi** |
| 14 | Checkpoint "update tiap 5 siklus" pada coverage matrix (PE §7.2) vs ±25 probe | **±25 probe** untuk checkpoint; coverage diupdate saat checkpoint |
| 15 | Command legacy 38 file masih dirujuk vs keputusan arsip | **Arsip** `archive/legacy-commands/` (F4) + perbarui rujukan |
