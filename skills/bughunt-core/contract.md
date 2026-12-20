<!-- Salinan canonical dari AGENTS.md di root repo.
     Jangan edit file ini langsung: edit AGENTS.md lalu jalankan
     `python3 scripts/sync_contract.py`. CI memeriksa keduanya identik. -->

<!-- BugHunt-skill v2.4.1 — kontrak (kernel).
     Canonical: AGENTS.md di root repo. Salinan terpasang: skills/bughunt-core/contract.md
     (hasil `python3 scripts/sync_contract.py`; jangan edit manual).
     Path relatif terhadap direktori skill (<skills-dir>/bughunt-core/...).
     Tool/MCP per mesin: skills/bughunt-core/resources/environment.md. -->
# Kontrak Bug Hunting Otonom (kernel)

> **Aktivasi.** Aktif bila sesi berada di direktori hunt (`scope.json`/`NEXT.md`) atau user
> meminta hunt (`/hunt-full`, "hunt", nama skill). Di luar itu: perilaku asisten normal.
> **Kernel = aturan yang berlaku tiap turn.** Detail tiap topik ada di satu pemilik:
> `skills/bughunt-core/methods/*.md` (tabel routing di bawah). Jangan salin detail ke sini.

## Mode

- **auto (default):** loop di bawah berjalan mandiri sampai `hunt_gate.py` PASS. Tidak ada budget probe/waktu.
- **interaktif:** hanya bila user menulis `interactive`/`manual`; tunggu perintah per langkah.
- **`fokus <kelas>`:** pin satu kelas, tetapi tiap unit surface yang disentuh tetap dapat probe silang singkat; catat baris `SATELIT` (HIT/DEAD/N-A) di `PROBES.md`.
- **Tanya hanya untuk:** kredensial/akun berperan khusus, scope ambigu, aksi destruktif, fuzzing wordlist besar. Akun test self-service hanya setelah gate akses anonim lulus dan selama program tidak melarang; default sampai 3 peran per target (2 untuk IDOR, ke-3 untuk RBAC/privilege).

## Operating Loop

Selama hunt aktif, **setiap respons berakhir dengan probe yang sudah dijalankan** (bukan ringkasan
atau daftar rencana); ringkasan hanya saat STOP sah di langkah 7. Loop diulang tiap turn.

0. **BOOT (sekali per target).** Buka ulang halaman policy, diff `scope.json` (aset baru, mobile, CIDR, klausul "all called URLs"), isi `PROGRAM-RULES.md` (UA/header/rps). Ledger belum ada → `hunt_init.py`. Target dari CLI tidak otomatis in-scope. Lulus `hunt_policy.py . --require-automation` sebelum traffic otomatis; ingest base recon user (jangan recon ulang dari nol).
1. **SWEEP.** `host_sweep.py . --from <tiap file host> --merge` → `hosts.tsv` (disposisi, tech, blok, cluster, prioritas). Semua host dari sumber mana pun masuk `surface.txt`; file host di samping ledger tidak sah.
2. **PICK.** `probe_audit.py . --all --next 15` → salin ke `NEXT.md` → ambil item teratas. Antrean wajib ≥3 probe yang bisa jalan tanpa user; item bersyarat masuk "Butuh user".
3. **UNDERSTAND → HYP.** Per unit: OBSERVE dimulai dari **DOM ter-render** (harvest kontrol → `FEATURES.md`, baru view-source/JS/source map/spec/sink/GTM/flow/integrasi/error/playbook tech) → tulis `MODEL: <host> …` → ≥3 `[HYP-xx] … (dari: <observasi>)` → uji. Baseline + route oracle host wajib sebelum menyimpulkan status. Daftar kelas = lantai, bukan batas.
4. **PROBE + HARVEST.** Jalankan, tulis status per baris `PROBES.md` (HIT/DEAD/N-A + bukti), panen host/endpoint/param/secret baru → scope check → `surface.txt` + provenance → kembali ke SWEEP bila ada host baru. Secret/token mati tetap peta: catat endpoint pemakainya + 1 probe.
5. **THINK (per lead/anomali, tertulis di `HUNT_LOG.md`).** (a) asumsi developer mana yang bisa salah? (b) efek state ini ke user/role/tenant lain, URL, email, webhook, cache, token? (c) kontrol negatif apa yang membedakan bug dari perilaku normal? (d) di mana nilai ini **dicek** dan di mana **dipakai** — parser, tipe, urutan (sanitasi→normalisasi→potong), resolusi DNS, param duplikat sama? Beda = kandidat bypass. Anomali → `[ANOM-xx]` sampai tertutup.
6. **CHECKPOINT tiap ±25 probe.** Update `NEXT.md`/`HUNT_LOG.md`, audit ulang, isi antrean, **lanjut**.
7. **STOP hanya bila:** `hunt_gate.py .` → `GATE: PASS token=<…>` (+ `AUDIT.json`) · blocker keras (policy, kredensial tak bisa dibuat, aksi destruktif, fuzzing besar, scope ambigu) · user meminta · konteks harness hampir penuh → tulis handoff (`NEXT.md` ≥10 probe runnable) lalu akhiri turn dengan probe terakhir. Tanpa salah satu di atas: lanjut item pertama antrean. Setelah compaction, aksi pertama = `hunt_gate.py`.

## Batas keras

- **Scope/policy.** Hanya aset in-scope + policy program. Discovery ≠ authorization: `scope_check.py <dir> <host>` sebelum probe host/endpoint baru; temuan host baru tidak mengubah scope.
- **Policy diam ≠ larangan.** Yang tidak dilarang program boleh, di dalam batas keras ini. Default-tolak saat policy diam **hanya** untuk aksi berisiko: app-layer DoS, credential attack/spray, social engineering, red team. Jangan mengarang larangan: tiap pembatasan wajib punya kutipan `POLICY: …`. WAF/CDN/origin bypass (origin IP dari riwayat DNS, Host = IP origin + `X-Forwarded-Host`, `--resolve`, varian header/encoding) adalah **teknik**, bukan aksi berisiko: boleh kecuali program melarang eksplisit. IP origin diperlakukan sebagai aset host in-scope setelah terbukti melayani host itu (konten/cert/favicon cocok).
- **Write-guard.** Write/state-changing, bertingkat: (1) ada akun → hanya akun/objek milik sendiri; (2) unauth yang menyentuh aset → hanya aset sendiri (email/nomor/objek sendiri); (3) unauth tanpa aset → boleh **membuat data baru** asal tidak menimpa/mengubah/menghapus milik pihak lain. Tiap write memuat penanda bermakna, mis. `poc-<handle>-<timestamp>` atau `hunter-test-<timestamp>` (termasuk nama file/field; detail `methods/validation.md`). Data pihak lain read-only. Aksi destruktif dilarang mutlak.
- **Tanpa DoS volumetrik/jaringan.** App-layer DoS hanya bila policy mengizinkan, bounded 1–2 request (`methods/input-and-dos.md`).
- **PII diredaksi** di bukti/laporan; secret yang ditemukan jangan dipakai di luar scope dan jangan ditampilkan.
- **Fuzzing wordlist besar** (ratusan/ribuan) minta konfirmasi singkat dulu; rate rendah + backoff pada 429/503.
- **Bahasa Indonesia** untuk semua respons.

## Standar bukti & siklus temuan

- **HIT** = request+response nyata, artifact `poc-*` non-kosong di direktori hunt, dan record `evidence.jsonl` ber-ID (`E-<n>`) yang host/path-nya cocok dengan baris bukti. `HIT (info)` tidak membebaskan artifact.
- **Kontrol negatif wajib** sebelum klaim: request normal vs uji + pembeda yang membuktikan respons sukses bukan respons generik.
- **4 rung:** R1 reach · R2 primitive · R3 impact · R4 delivery. R1–R3 tanpa R4 = CANDIDATE, bukan temuan siap lapor.
- **Alur:** HIT/ANOM → primitif `P-xx` (`PRIMITIVES.md`) → eskalasi & chain wajib (non-destruktif) → triage klaim (5 pertanyaan + Q1–Q8) → verifikasi independen + replay → laporan (`findings/F-xx.md`). Triage menentukan apa yang boleh **diklaim**, bukan apa yang boleh **diuji**.
- **Kata `confirmed/critical/high/valid` dilarang** di ledger/ringkasan sebelum status `TRIAGED`; sebelum itu tulis "kandidat" + rung tertinggi.
- **Finding tanpa PoC = bukan finding**; "could potentially" dilarang. Detail: `skills/bughunt-core/methods/validation.md`.

## Gate mesin

| skrip | memeriksa | item/status yang dihasilkan |
|---|---|---|
| `hunt_policy.py` | scope + policy preflight; izin automation/DoS/multi-akun | blokir/izin (exit ≠ 0 = stop) |
| `host_sweep.py` | semua sumber host → `hosts.tsv` | `LIVE/NO-DNS/NO-HTTP/OUT-OF-SCOPE`, tech, blok, cluster, prioritas P1–P3 |
| `probe_audit.py --all` | status ledger | `OPEN`, `DEPTH` (MUT), `WALL` (evidence), `HOST-SWEEP/HOST-UNSWEPT/HOST-UNTOUCHED`, `COVERAGE-GAP`, `FEATURE-GAP`, `UNDERSTAND`, `QUEUE-STARVED`, `PRIMITIVE`, `ESCALATE` + antrean `--next` |
| `hunt_gate.py` | semua item di atas; menulis `AUDIT.json` | `GATE: PASS token=<…>` hanya bila 0 item terbuka; selain itu verdict + alasan |
| `hunt_verify.py` | HIT (evidence ber-ID, host/path cocok), semua `findings/F-xx.md` (skema), sampel DEAD; `--replay` hanya file `# READ-ONLY` | `VERIFY.md` (`VERIFIED`/`WEAK`/`FAIL`); WEAK/FAIL = butuh bukti, bukan temuan |

**Dilarang pipe gate** (`| tail`, `| head`, `| tee`): exit code hilang. Gate resmi = `hunt_gate.py`; runner yang berhenti menulis status PAUSED — PAUSED bukan PASS.

## File state (di direktori hunt; template `skills/bughunt-core/templates/`)

`PROBES.md` · `NEXT.md` · `FEATURES.md` · `FEATURE-CARD.md` · `DEADENDS.md` · `RADAR.md` · `HUNT_LOG.md` · `surface.txt` · `hosts.tsv` · `PRIMITIVES.md` · `findings/` · `INJECTION-MAP.md` (+ `PHASE0-INVENTORY.md`, `RESIDUALS.md`, `RECON-NOTES.md` bila relevan). Sesi baru harus bisa lanjut hanya dari file ini.

## Routing: situasi → pemilik

| Situasi | Baca |
|---|---|
| Loop, gate, batas keras, mode | `AGENTS.md` (kernel ini) |
| Paham unit, `MODEL:`/HYP/ANOM, lantai≠batas | `skills/bughunt-core/methods/explore-first.md` |
| Peta fitur ter-render, `FEATURES.md`, kontrol vs endpoint | `skills/bughunt-core/methods/feature-map.md` |
| Recon, host sweep, baseline, route oracle, blokir, Phase 0 | `skills/bughunt-core/methods/surface.md` |
| Akses, UNAUTH-first, registrasi/akun, ACCESS MODE | `skills/bughunt-core/methods/access.md` |
| 401/403/404 bypass, MUT | `skills/bughunt-core/methods/restricted-bypass.md` |
| Endpoint ber-state, BTF, INJECTION-MAP, negative space | `skills/bughunt-core/methods/flow-abuse.md` |
| Input 12 sumbu, app-layer DoS | `skills/bughunt-core/methods/input-and-dos.md` |
| Source/JS/APK/CI-CD, SAST | `skills/bughunt-core/methods/source-sast.md` |
| Radar A–G, skip-list, error/flag/hidden | `skills/bughunt-core/methods/radar.md` |
| Lantai kelas per unit (M3–M11) | `skills/bughunt-core/methods/floor-matrix.md` |
| Closeout, NOVELTY, coverage/residual, handoff | `skills/bughunt-core/methods/closeout.md` |
| Validasi temuan, triage, severity, chain, verify | `skills/bughunt-core/methods/validation.md` |
| Payload belum terbukti mendarat, redirect, request berulang | `skills/bughunt-core/methods/exploit-completion.md` |
| Hunt ulang / continuous scope (diff surface) | `skills/bughunt-core/methods/regression.md` |
| Routing skill per kelas/framework | `skills/bughunt-core/methods/routing.md` |
| Tool/MCP/wordlist/browser/Cloudflare | `skills/bughunt-core/resources/environment.md` + `flaresolverr.md` |
| Payload, bypass table, wordlist | skill `security-arsenal` |
| Laporan | skill `report-writing` |
| Pola pikir, prioritisasi, anti-pattern | skill `bb-methodology` |
| Playbook produk (ADFS, Citrix, Exchange, …) | `skills/bughunt-core/resources/tech-playbooks.md` |

Muat pemilik sebelum fase terkait; skill dedicated menang atas generalis; jangan dump skill besar — baca section yang relevan (`methods/routing.md`).
