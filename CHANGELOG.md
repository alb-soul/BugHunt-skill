# CHANGELOG — BugHunt-skill

Semua riwayat perubahan, alasan desain, contoh lapangan ("kasus nyata"), dan catatan
versi hidup di sini — **bukan** di file normatif (`AGENTS.md`, `methods/`). File
normatif hanya berisi aturan imperatif yang berlaku.

## Baseline v1.8.0 (diukur 2026-12-13, sebelum refactor v2)

Alat ukur: `python3 scripts/measure_pack.py` (perkiraan token = karakter / 3.6).
Baseline diukur di branch `refactor/v2` dari `main` @ `0468fbc` (v1.8.0).

### Beban boot `/hunt-full` (file yang dibaca sebelum probe pertama)

| File | Token |
|---|---|
| `AGENTS.md` (kontrak) | 8.878 |
| `prompts/hunt-full.md` | 2.253 |
| `resources/hunt-core.md` | 16.511 |
| `resources/principal-engineer.md` | 5.075 |
| `resources/flow-abuse-and-source-first.md` | 3.091 |
| `resources/explore-first.md` | 2.007 |
| `skills/hunt-checklist/SKILL.md` | 11.135 |
| `skills/bb-methodology/SKILL.md` | 8.626 |
| **Total boot** | **57.576** |

### Ukuran lain

| Metrik | Nilai |
|---|---|
| Kernel (`AGENTS.md`) | 8.878 tok (target v2 ≤ 5.000) |
| `methods/*.md` | belum ada |
| 45 `SKILL.md` | 263.428 tok total |
| 3 terbesar | `web2-vuln-classes` 31.178 · `security-arsenal` 24.128 · `bug-bounty` 22.528 |
| `hunt-checklist` | 11.135 tok |
| `bb-methodology` | 8.626 tok |

### Duplikasi frasa aturan (jumlah file yang memuat)

Definisi: seluruh `.md` prosa paket — `skills/`, `resources/`, `methods/`, `prompts/`,
`README.md`, `AGENTS.md`; mengecualikan `mcp/`, `archive/`, `templates/`, `node_modules`,
`REFACTOR-*`, `RULES-INVENTORY.md`, `CHANGELOG.md`.

| Frasa | File v1.8 |
|---|---|
| `UNAUTH_EXHAUSTED` | 33 |
| `flaresolverr` (case-insensitive) | 24 |
| `7 kategori` (bypass) | 14 |
| `poc-security` (write-guard) | 11 |
| anti-berhenti / voluntary stop / jangan berhenti | 13 |
| `route oracle` | 11 |
| `BTF-6/7/12` | 12 |
| `MUT n/N` / `minimal 40 varian` / `--min-mut` | 9 |
| `NOVELTY` | 8 |
| `baseline calibration` | 9 |

### Sejarah / "Kasus nyata" di file normatif

- 11 kemunculan "Kasus nyata" di seluruh paket; 1 file di L0/L1 (`AGENTS.md`).
- Target v2: 0 di L0/L1; semua contoh lapangan dipindah ke file ini.

### Tes & gate baseline

- `python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"` → **97 tes OK**.
- `python3 scripts/sync_contract.py --check` → OK (tidak drift).
- `python3 scripts/validate_pack.py` → OK; cek baru (anggaran token, duplikasi frasa,
  sejarah di L0/L1) masih **mode laporan** (belum menggagalkan).

### Konflik aturan yang tercatat saat inventaris

Lihat `RULES-INVENTORY.md` §"Ringkasan konflik". Yang paling material:

1. Cadence ledger "tiap 5 siklus" vs "checkpoint ±25 probe" → dipilih **±25 probe** (v1.6).
2. Ambang DEAD route 401/403 "≥2 teknik" (PE §5.2) vs "≥40 varian path" (hunt-core §0I-2,
   checklist M12) → dipilih **≥40 varian + famili lain**.
3. Gate penutup punya tiga versi (AGENTS §12 ringkas, hunt-core §0D 22 checkbox,
   PE §11 11 checkbox) → disatukan di `methods/closeout.md`; `hunt_gate.py` tetap
   penentu PASS mesin.
4. BTF minimum "6/7/12 + negative space" vs "12/12 untuk flow uang/identitas/role"
   → dipertahankan **bertingkat** (lantai universal + kewajiban penuh untuk flow bernilai).

## v2.0.0 — refactor struktur & validasi temuan (sedang dikerjakan)

### F4 — skill spesialis & referensi

**Hasil ukur (setelah F4):**

| Metrik | v1.8 | F2 | F4 |
|---|---|---|---|
| Boot `/hunt-full` | 57.576 | 4.325 | **4.325** |
| Kernel | 8.878 | 2.467 | 2.467 |
| 45 `SKILL.md` | 263.428 | 262.794 | **243.7k** |
| `bb-methodology` | 8.626 | 8.626 | **~2.1k** |
| `hunt-checklist` | 11.135 | 11.135 | **~0.4k** (alias) |
| Frasa aturan di luar pemilik | 9–33 file | 4–15 | **0** (1–2 file = pemilik + kernel) |
| "Kasus nyata" L0/L1 | 1 file | 0 | 0 |

**Yang berubah:**

- Boilerplate "Catatan lokal (opencode)" dihapus dari 17 skill; 16 seksi FlareSolverr
  berulang dihapus. Pengganti: satu baris rujukan di bawah frontmatter
  (`Kontrak, gate & validasi: bughunt-core …`).
- Salinan aturan kontrak (UNAUTH, MUT, write-guard, NOVELTY, anti-berhenti, route
  oracle) dihapus dari skill spesialis dan diganti rujukan ke pemiliknya.
- Indeks section (16 entri) ditambahkan di `web2-vuln-classes`, `security-arsenal`,
  `bug-bounty` — dibaca per section.
- `bb-methodology` dipangkas jadi skill pola pikir (~2.1k): core principle, 5 goals,
  thinking domains + AI analyst, amateur-vs-pro, dua rute, anti-pattern, rotasi 20
  menit. Fase/gate/tool routing (pemilik: kernel + methods) dibuang.
- `hunt-checklist` jadi alias tipis (~0,4k) ke `methods/floor-matrix.md` +
  `explore-first.md`; indeks HowToHunt di `resources/indeks-howtohunt.md`.
- Command legacy 38 file diarsipkan ke `archive/legacy-commands/` (tidak terpasang);
  rujukan diperbarui; `validate_pack` melewati `archive/`.
- `scripts/gen_map.py`: `resources/bughunting-map.md` dibuat otomatis dari frontmatter
  (45 skill + 12 metode + resource + prompt).
- `validate_pack.py` sekarang **mode gagal**: anggaran token kernel ≤5k & metode
  ≤2.5k, frasa kunci hanya di pemilik + kernel, 0 "Kasus nyata" di L0/L1.
- README: struktur v2, catatan instalasi per harness (termasuk patch "muat
  `contract.md` dulu" untuk Claude Code), dokumentasi perekam evidence, perintah
  `gen_map.py`/`measure_pack.py`.

### F3 — validasi temuan v2

**Prinsip baru:** triage menentukan apa yang boleh **DIKLAIM**, bukan apa yang boleh
**DIUJI**. Alur: `HIT/ANOM → P-xx PRIMITIF → ESKALASI & CHAIN → TRIAGE KLAIM →
VERIFIKASI INDEPENDEN + REPLAY → LAPORAN`.

**Yang berubah:**

- `methods/validation.md` (pemilik tunggal): primitif `P-xx` + `PRIMITIVES.md`, tangga
  `ESC-xx-n` berstatus, 5 pertanyaan klaim (BATAS/JALUR SAH/INTENT/KORBAN/KONTROL),
  level klaim `REPORTABLE/CANDIDATE/INGREDIENT/NA/STOP-HARD`, Q1–Q8, bahasa severity
  dikunci sampai `TRIAGED`, re-entry INGREDIENT, verifikasi independen, skema
  `findings/F-xx.md`. Contoh wajib chat anonim → IDOR ada di file ini.
- Template baru: `templates/PRIMITIVES.md`, `templates/finding.md` (front-matter).
- `probe_audit.py`: item `PRIMITIVE` (HIT/ANOM tanpa P-xx) + `ESCALATE` (P-xx tanpa
  tangga berstatus); masuk `--all`, work, antrean `--next` setelah `UNDERSTAND`;
  JSON `primitive_count`/`escalate_count`.
- `hunt_gate.py`: hitung PRIMITIVE/ESCALATE; HIT wajib artifact `poc-` **dan** ID
  evidence `E-<n>` yang ada + host/path cocok; tolak kata
  `confirmed|critical|high|valid` di `findings/*.md`/`FINDINGS.md`/ringkasan sebelum
  `TRIAGED`; `PRIMITIVES.md` masuk file wajib.
- `hunt_verify.py`: default **semua HIT + semua findings + sampel DEAD**; validasi
  skema front-matter (`TRIAGED`/`VERIFIED` wajib boundary, legit_path, intent+sumber,
  victim, controls, rungs, escalation, replay); `--replay` hanya file
  `poc-Fxx-replay.*` berbaris `# READ-ONLY` dan mencatat evidence baru.
- `hunt_runner.py`: prompt untuk item `PRIMITIVE`/`ESCALATE`; path `methods/` diperbaiki.
- `hunt_init.py`: scaffold `PRIMITIVES.md` + folder `findings/`.
- Perekam evidence: OpenCode `hunt-evidence.ts` menulis `id: E-<n>`; baru
  `extensions/claude/hunt-evidence.py` + `hunt-evidence.settings.json` (hook
  `PostToolUse` Bash/WebFetch, hanya bila CWD punya `scope.json`, tak menyentuh
  `CLAUDE.md` global). Cara pasang di README.
- `triage-validation`: "STOP immediately"/"KILL IT"/"KILL FAST RULES" diganti status
  klaim + sinyal prioritas; bucket lama dipetakan ke level klaim v2; Q6c pindah ke
  sebelum triage; dua "Kasus nyata" dipindah ke file ini.

**Tes:** 97 → **115** (`test_hunt_gate`, `test_probe_audit`, `test_hunt_verify`,
`test_validation_v2` untuk primitif/eskalasi/skema/replay/chat-anonim,
`test_evidence_recorder`). Semua lolos.

### F2 — metode

**Hasil ukur (setelah F2):**

| Metrik | v1.8 | F1 | F2 |
|---|---|---|---|
| Boot `/hunt-full` | 57.576 | 49.317 | **4.325** (target ≤15.000) |
| Kernel `AGENTS.md` | 8.878 | 2.467 | 2.467 |
| `methods/*.md` | — | 12 stub | **16.521 total**, terbesar `validation.md` 2.433 (target ≤2.500/file) |
| Total 45 `SKILL.md` | 263.428 | 263.428 | 262.794 |
| "Kasus nyata" di L0/L1 | 1 file | 0 | 0 |

**Yang berubah:**

- 12 file `methods/`: `explore-first` · `surface` · `access` · `restricted-bypass` ·
  `flow-abuse` · `input-and-dos` · `source-sast` · `radar` · `floor-matrix` ·
  `closeout` · `validation` · `routing`. Format seragam: kapan dipakai · langkah ·
  yang dicatat di ledger · gate yang memeriksa · rujukan skill.
- Stub 1 versi (peta bagian lama → pemilik baru): `resources/hunt-core.md`,
  `resources/principal-engineer.md`, `resources/explore-first.md`,
  `resources/flow-abuse-and-source-first.md`, `resources/sast.md`.
- `resources/environment.md`: tool/MCP/wordlist/shell dipindah dari kontrak & hunt-core §1.
- Indeks HowToHunt dipindah dari `hunt-checklist` §5 → `resources/indeks-howtohunt.md`.
- Rujukan path diperbarui di 33 file skill/prompt/README/map + `hunt_init.py`,
  `probe_audit.py`, `hunt_runner.py`; 0 link putus.
- Alasan flow-abuse (tiga mode gagal: follow-the-flow, surface-only, presence check)
  dipindah ke file ini; aturannya di `methods/flow-abuse.md`.
- Aturan tambahan ARTEX (3-gate codeaudit, evidence manifest + retester, 3-step
  auth-gate SPA recon) tetap berlaku sebagai additive → `methods/source-sast.md`
  + `resources/artex-method.md`.

**Catatan perubahan perilaku:** `methods/closeout.md` memuat satu daftar Surface
Completion Gate (dulu tersebar di AGENTS §12, hunt-core §0D, PE §11); penentu PASS tetap
`hunt_gate.py`. Cadence ledger mengikuti ±25 probe (konflik "5 siklus" diputuskan di sini).

### F1 — kernel & prompt

**Hasil ukur (setelah F1, `scripts/measure_pack.py`):**

| Metrik | v1.8 | F1 |
|---|---|---|
| Boot `/hunt-full` | 57.576 | **49.317** (hunt-core/PE/checklist belum dipindah) |
| Kernel `AGENTS.md` | 8.878 | **2.467** (target ≤5.000) |
| `prompts/hunt-full.md` | 2.253 | **405** |
| `methods/*.md` | — | 12 stub (85–90 tok; isi di F2) |
| Total 45 `SKILL.md` | 263.428 | 263.428 (belum disentuh) |
| "Kasus nyata" di L0/L1 | 1 file | **0** |

**Yang berubah:**

- `AGENTS.md` menjadi kernel 7 bagian: aktivasi/mode, Operating Loop 8 langkah, batas
  keras, standar bukti + siklus temuan, tabel gate mesin (termasuk `PRIMITIVE`/`ESCALATE`
  yang diimplementasikan F3), file state, indeks routing 18 baris.
- Keluar dari kernel → `README.md`/`bughunting-map.md` (stack & cara mulai; F4) dan
  `resources/environment.md` (tool bridge, MCP, wordlist, shell).
- Prompt tipis: `hunt-full` 405 tok, `hunt-all`/`hunt-clientside`/`hunt-serverside` alias
  dengan parameter fokus, `bughunting` = persona + interaktif saja, `hunt-resume`/
  `hunt-init`/`hunt-verify` mengikuti alur v2 (kernel, BOOT, gate, verify independen).
- `scripts/validate_pack.py`: hitungan skill cukup di README + peta (kernel tidak lagi
  memuat daftar stack); salinan kernel `contract.md` tidak dihitung sebagai duplikasi.
- `skills/bughunt-core/methods/`: 12 stub (isi menyusul F2).

**Kasus nyata yang dipindah dari file normatif** (dulu di `AGENTS.md` §18–§23 dan
`resources/hunt-core.md`):

1. **Scope diwarisi.** 5 aset in-scope terlewat karena `scope.json` disalin dari sesi lama;
   sesi baru wajib membuka ulang halaman policy dan mendiff scope.
2. **Blokir per host, bukan per path.** Hanya `/snap/` yang diblok, tetapi host ditandai
   "IP allowlist" — API-nya justru terbuka anonim. "Request blocked" AWS WAF ≠ geo-block;
   geo hanya sah dengan pesan geo eksplisit atau uji dari egress lain.
3. **Kontrol negatif.** "Captcha bypass CONFIRMED" ternyata salah: akun fiktif juga mendapat
   pesan sukses identik. Kontrol negatif (akun fiktif/token acak/ID tidak ada) membedakan
   respons generik dari bypass.
4. **Escalation pass.** "Member bisa set custom domain (Low)" ternyata mengalihkan URL webhook
   semua source ke domain pelaku, dan bertahan setelah pelaku dikeluarkan.
5. **Jarak surface vs depth.** `/api/ws/kunden` 401 lalu `/%61pi/ws/kunden` 200 + PII. Re-run
   "hunt full" menyimpulkan exhausted karena tidak ada host/endpoint baru — padahal varian
   encoding path belum diuji. Karena itu `MUT n/N` + open-set pass wajib sebelum exhausted.

**Catatan versi yang dipindah:**

- v1.6: budget "90 menit / 40 probe" dihapus — di lapangan sesi berhenti dengan 225/236 host
  belum disentuh dan antrean berisi item "butuh device/akun/VPN". Diganti checkpoint ±25 probe.
- v1.6 host sweep: ledger nyata menunjukkan hanya 1–20% host pernah disentuh (Bentley 11/1565,
  Swissbankers 11/235, Route 11/88), padahal host `admin-v2-api`, `dev-cms`, `internal-privacyhub`,
  `sentry`, `api-stage`, `claims-stage` ada di daftar. Karena itu `host_sweep.py --merge` wajib.
- v1.8: daftar kelas (U1–U8/M1–M17/playbook/BTF) menjadi **lantai**, bukan batas; siklus
  `OBSERVE → MODEL → HYP → TEST` (`resources/explore-first.md` → `methods/explore-first.md`).

Ringkasan per fase diisi saat fase selesai. File ini juga menampung seluruh
"Kasus nyata" yang sebelumnya tersebar di file normatif.
