# PROMPT — Rombak BugHunt-skill ke v2.0.0 (ramping, satu sumber per aturan, validasi temuan v2)

> Salin seluruh isi di bawah garis ke sesi agent coding (model apa pun). Prompt ini mandiri;
> rencana pendukung ada di `REFACTOR-PLAN.md` (baca juga bila ada di repo).

---

Kamu adalah engineer yang merombak skill pack bug hunting milik saya: repo private
`https://github.com/alb-soul/BugHunt-skill` (gh CLI sudah login). Kerjakan dalam Bahasa Indonesia.
Ini pekerjaan **refactor struktur + penyajian + mekanisme validasi temuan**, bukan menulis ulang
pengetahuan teknis. Ikuti fase di bawah **berurutan**, commit per fase, dan laporkan hasil ukur per fase.

## 0. Aturan main (wajib sepanjang pekerjaan)

1. **Jangan menghilangkan aturan/pengetahuan.** Setiap aturan normatif dipindah ke tepat satu
   pemilik; file lain hanya merujuk 1 baris. Bila ragu apakah sesuatu aturan → anggap aturan,
   masukkan ke inventaris.
2. **Skrip Python (`skills/bughunt-core/scripts/*.py`, `scripts/*.py`) hanya diubah bila fase
   menyuruh** (validasi v2 + rujukan path). Semua tes harus tetap lolos.
3. Kerja di branch `refactor/v2` (dari `main` terbaru). **Jangan push ke `main`, jangan force-push,
   jangan merge** — saya yang memutuskan. Commit per fase dengan pesan `refactor(v2): F<n> — ...`.
4. Setelah tiap fase jalankan dan tampilkan hasil:
   ```bash
   python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"
   python3 scripts/sync_contract.py --check
   python3 scripts/validate_pack.py
   python3 scripts/measure_pack.py      # dibuat di F0
   ```
   Jangan pernah pipe perintah gate/tes ke `tail`/`head` lalu membaca `$?`.
5. `AGENTS.md` adalah canonical kontrak; `skills/bughunt-core/contract.md` selalu hasil
   `python3 scripts/sync_contract.py` (jangan edit manual).
6. Kalimat normatif: imperatif, sekali, di pemiliknya. **Tanpa sejarah/"Kasus nyata"/catatan versi
   di file normatif** — semua itu ke `CHANGELOG.md`.
7. Bila menemukan konflik antar-file (aturan sama, angka beda), **jangan pilih diam-diam**: catat
   di `RULES-INVENTORY.md` kolom "Konflik", pilih versi paling ketat/terbaru, sebutkan di laporan fase.
8. Berhenti dan tanya saya hanya bila: perubahan butuh menghapus pengetahuan teknis, atau sebuah
   keputusan di §2 ternyata tidak bisa dijalankan.

## 1. Konteks & diagnosis (sudah diukur — jangan diulang panjang)

- **Versi dasar harus v1.8.0.** Cek `cat VERSION` dan `git log --oneline -3`. v1.8.0 = commit
  `feat: v1.8.0 — explore-first, daftar kelas = lantai bukan batas` (file
  `skills/bughunt-core/resources/explore-first.md`, gate `probe_audit.py --understand`,
  `HIT-ORIGIN`, kontrak §25). **Bila repo masih v1.7.0 → berhenti dan beri tahu saya** (commit v1.8
  belum di-push).
- Beban baca saat boot `/hunt-full` ≈ **58k token** (estimasi karakter/3.6): `hunt-core.md` 16.3k,
  `hunt-checklist` 11k, kontrak 8.8k, `bb-methodology` 8.6k, `principal-engineer.md` 5k,
  `flow-abuse-and-source-first.md` 3k, prompt 3.6k, `explore-first.md` 2k.
- Pengulangan aturan (jumlah file): `UNAUTH_EXHAUSTED` 34 · `flaresolverr` 23 · "7 kategori bypass" 14 ·
  write-guard `poc-` 13 · anti-berhenti 12 · route oracle 12 · `BTF-6/7/12` 11 · `MUT 40` 9 ·
  `NOVELTY` 9 · baseline 9. Blok "**Catatan lokal (opencode)**" identik di 17 `SKILL.md`.
- Tumpang tindih penuh: gate 401/403+MUT (hunt-core §0I-2, principal-engineer §5.2, hunt-checklist
  M12, bb-methodology) · UNAUTH-first U1–U8 (hunt-core §0B-3, bb-methodology Phase 0.5,
  hunt-checklist M2, kontrak) · anti-berhenti/gate penutup (kontrak §1/§2/§12 + Operating Loop,
  hunt-core §0D, bb-methodology, hunt-checklist §0.7, prompt hunt-full, principal-engineer §11) ·
  app-layer DoS (hunt-core §0J, PE §5.6a, M14, triage, kontrak §14b) · SAST (hunt-core §0K, PE §5.6b,
  M15, sast.md, kontrak §14c) · fase hunt (Operating Loop, hunt-core §2, PE Phase 0–5,
  bb-methodology 5-phase & 10-phase, prompt "Alur").
- Validasi temuan v1.8: (a) gate mesin hanya cek HIT punya file `poc-*` non-kosong + jumlah record
  `evidence.jsonl` ≥ jumlah HIT (tidak terikat per HIT); (b) `hunt_verify.py` sampel 5 baris acak,
  cocokkan host/path secara substring, tidak replay; (c) `triage-validation` Q1–Q8 (+Q5 intent,
  Q6b kontrol negatif, Q6c escalation), 4-rung, bucket — **hanya teks**, dijalankan "sebelum lapor".
  Masalah: label "confirmed/critical" muncul sebelum triage; cek konteks (batas, jalur sah) tidak
  eksplisit; sebaliknya triage berisi "One wrong answer = STOP immediately", "KILL IT", KILL FAST
  RULES (5 menit, >2 prasyarat, documented = kill, 30 menit) yang memotong **sebelum** chain/eskalasi.
  Di Claude Code tidak ada perekam `evidence.jsonl` (hanya plugin OpenCode
  `extensions/opencode/hunt-evidence.ts`).

## 2. Keputusan (default yang dipakai)

1. Versi **v2.0.0** (breaking: path berubah). Path lama diberi **stub** 1 versi.
2. Command legacy `skills/bughunt-core/commands/` (38 file, ~35k tok): **arsipkan** ke
   `archive/legacy-commands/` (tidak terpasang), perbarui rujukan.
3. `bug-bounty` (22k): **pangkas tumpang tindih** dengan `bb-methodology`/`triage-validation`/
   `report-writing`, pertahankan pengetahuan unik (chain A→B→C, impact escalation, bahasa severity),
   beri indeks section.
4. Kernel & file metode: **Bahasa Indonesia**. Skill spesialis berbahasa Inggris dibiarkan.
5. Script dan tes tetap berbahasa seperti sekarang.

## 3. Arsitektur target

```
L0  KERNEL        AGENTS.md (= bughunt-core/contract.md)        selalu dibaca, ≤5k tok
L1  METODE        skills/bughunt-core/methods/*.md               dibaca saat dipicu, ≤2.5k tok/file
L2  PENGETAHUAN   skills/<spesialis>/SKILL.md                    teknik/payload/tanda; tanpa salinan kontrak
L3  REFERENSI     skills/bughunt-core/resources/ (environment, tech-playbooks, field-tips-*, hunt-news,
                  artex-method, flaresolverr, email-bridge, scripting-conventions), CHANGELOG.md, archive/
```

**Target terukur:** boot `/hunt-full` ≤ **15k tok**; kernel ≤ **5k**; tiap file metode ≤ **2.5k**;
setiap frasa aturan kunci hanya muncul di pemiliknya + 1 baris rujukan di kernel; 0 "Kasus nyata"
di L0/L1; 0 link putus; semua tes lolos.

### L0 — `AGENTS.md` (≤5k) berisi HANYA
1. Aktivasi + mode (auto / interaktif / `fokus <kelas>` + aturan satelit) — ≤8 baris.
2. **Operating Loop** (BOOT → SWEEP → PICK → UNDERSTAND/HYP → PROBE+HARVEST → THINK → CHECKPOINT →
   STOP), versi ringkas dari yang ada sekarang, tetap: tanpa budget, checkpoint ±25 probe, stop hanya
   lewat `hunt_gate.py` PASS / blocker keras / user / konteks penuh (+handoff), dilarang pipe gate.
3. Batas keras: scope/policy (`hunt_policy.py`, `scope_check.py`, discovery ≠ authorization), write-guard
   `poc-security-*`, tanpa DoS volumetrik, PII diredaksi, Bahasa Indonesia.
4. Standar bukti & siklus temuan (ringkas, merujuk `methods/validation.md`).
5. **Tabel gate**: kolom `skrip | memeriksa | item yang dihasilkan` — `hunt_policy`, `host_sweep`,
   `probe_audit --all` (OPEN, DEPTH/MUT/NOVELTY, HOST-SWEEP/UNSWEPT/UNTOUCHED, COVERAGE-GAP,
   UNDERSTAND, QUEUE-STARVED, + baru: PRIMITIVE, ESCALATE), `hunt_gate`, `hunt_verify`. Aturan yang
   sudah ditegakkan mesin cukup ada di tabel ini.
6. Daftar file state (1–2 baris).
7. **Indeks routing**: "situasi → file metode / skill" (≤25 baris).
Keluarkan dari kernel: "Stack global" → README/`bughunting-map.md`; "Cara memulai" → README;
Tool bridge + MCP (spesifik mesin) → `resources/environment.md`; semua "Kasus nyata" → `CHANGELOG.md`.

### L1 — `skills/bughunt-core/methods/` (format seragam tiap file)
Header tetap: **Kapan dipakai · Langkah · Yang dicatat di ledger · Gate yang memeriksa · Rujukan skill**.

| File | Sumber yang dilebur |
|---|---|
| `explore-first.md` | pindahkan `resources/explore-first.md` (v1.8) apa adanya, rapikan ke format |
| `surface.md` | hunt-core §0E, §0E-2, §0E-3, §0E-4, §0F-G, §0F-G2 · PE §2–4 · bb-methodology Phase 1–2 · hunt-checklist M1 |
| `access.md` | hunt-core §0B-2, §0B-3 (U1–U8, gate registrasi) · bb-methodology Phase 0.5 · hunt-checklist M2 · ringkasan alur `account-provisioning` |
| `restricted-bypass.md` | hunt-core §0I-2 · PE §5.2 · hunt-checklist M12 · pointer `hunt-parser-bypass`, `mutate_path.py`/`diff_probe.py` |
| `flow-abuse.md` | `resources/flow-abuse-and-source-first.md` · hunt-core §0L · hunt-checklist M16 |
| `input-and-dos.md` | hunt-core §0J · PE §5.6a · hunt-checklist M14 · kontrak §14b (IV-12) |
| `source-sast.md` | `resources/sast.md` · hunt-core §0K · PE §5.6b · hunt-checklist M15 · kontrak §14c, §22 |
| `radar.md` | hunt-core §0F (Radar A–G) · PE §5.7–5.11 · hunt-checklist M13 · skip-list §0H |
| `floor-matrix.md` | hunt-checklist M3–M11 dipadatkan: tabel "tipe unit → lantai kelas → skill"; tegaskan **lantai, bukan batas** |
| `closeout.md` | hunt-core §0D, §0D-2 (NOVELTY) · PE §7, §11 · hunt-checklist M17 · mdpsec §5 · handoff/RESIDUALS |
| `validation.md` | **baru — desain §4 prompt ini** (pemilik tunggal validasi temuan) |
| `routing.md` | hunt-core §0G · decision table `bughunting-map.md` · tool routing bb-methodology |

Setelah isi dipindah: `resources/hunt-core.md` dan `resources/principal-engineer.md` jadi **stub
≤15 baris** (peta "bagian lama → file baru"), karena pointer `AGENTS.md` di direktori target lama
(dibuat `hunt_init.py`) merujuk path itu. Perbarui `hunt_init.py` agar pointer baru menunjuk kernel +
`methods/`.

### L2 — Skill spesialis
- Hapus blok "Catatan lokal (opencode)" (17 file) dan seksi FlareSolverr yang diulang (≈23 file) →
  ganti satu baris standar di bawah judul:
  `> Kontrak, gate & validasi: skill bughunt-core (AGENTS.md + methods/). Challenge Cloudflare: bughunt-core/resources/flaresolverr.md.`
- Tidak boleh ada salinan aturan kontrak (UNAUTH, MUT, write-guard, anti-berhenti, NOVELTY) di skill
  spesialis — ganti dengan rujukan ke file metode.
- `web2-vuln-classes` (31k), `security-arsenal` (24k), `bug-bounty` (22k): tambah **indeks section**
  ≤300 tok di atas ("baca section yang relevan saja").
- `bb-methodology` → skill pola pikir ≈3k (4 thinking domains, anti-pattern, amateur vs pro,
  rotasi 20 menit); buang salinan fase/gate/tool routing.
- `hunt-checklist` → alias tipis (≤1 layar) yang menunjuk `methods/floor-matrix.md` + `explore-first.md`;
  indeks HowToHunt dipindah ke `resources/indeks-howtohunt.md`.
- `triage-validation` → pengetahuan kill-signal/N-A/never-submit/CVSS/chain-required + rujukan
  `methods/validation.md`; lebur `resources/mdpsec-field-lessons.md` ke `methods/validation.md`/triage.
  **Ubah semua bahasa "STOP immediately / KILL IT / KILL FAST"** sesuai §4.

### Prompt (`prompts/`)
- `hunt-full.md` ≤600 tok: mode auto penuh; muat kernel; argumen; mulai BOOT; bootstrap `bughunting`
  tidak berlaku.
- `hunt-all`/`hunt-clientside`/`hunt-serverside`: alias tipis (fokus clientside/serverside = parameter).
- `bughunting.md`: persona + mode interaktif saja.
- `hunt-resume.md`, `hunt-init.md`, `hunt-verify.md`: perbarui ke alur v2 (§4).
- Prompt untuk Claude dipasang dengan patch "muat `contract.md` lebih dulu" (CLAUDE.md global user
  tidak memuat kontrak) — tulis catatan instalasi ini di README.

## 4. Validasi temuan v2 (`methods/validation.md` + skrip)

**Prinsip: triage menentukan apa yang boleh DIKLAIM, bukan apa yang boleh DIUJI.** Tidak ada primitif
yang dibuang sebelum eskalasi & chain dicoba.

### 4.1 Alur
```
HIT/ANOM → P-xx PRIMITIF → ESKALASI & CHAIN (wajib dulu) → TRIAGE KLAIM → VERIFIKASI INDEPENDEN + REPLAY → LAPORAN
```
1. **Primitif** — ledger baru `PRIMITIVES.md` (template di `templates/`). Tiap HIT/ANOM → baris
   `- [P-xx] <host> <kemampuan yang terbukti> | identitas: anon/A/B/stale | rung: R1–R4 | ev: <ID> | status`.
   Primitif tidak pernah dihapus; yang "by design" tetap disimpan sebagai bahan chain.
2. **Eskalasi & chain (wajib, non-destruktif)** — tangga per primitif, tiap anak tangga diberi status
   `HIT/DEAD/N-A/BUTUH-IZIN` + bukti, ditulis sebagai baris `- [ESC-xx-<n>] P-xx <anak tangga> | status`:
   siapa (diri → user lain → tenant lain → admin/sistem) · apa (baca → ubah → hapus → eksekusi/ATO/
   priv-esc/pivot) · berapa (1 → banyak → semua/enumerable) · bertahan? (logout/revoke/dikeluarkan) ·
   efek samping ke pihak lain (URL, email, webhook, cache, token — Q6c) · matriks identitas (anon/A/B/
   stale — Q8) · kombinasi dengan primitif lain + pola `bug-bounty` §A→B→C.
   Contoh wajib di file: "anon bisa membuat chat & mendapat UUID" (fitur) + "UUID bisa ditebak/bocor" +
   "GET chat tanpa cek pemilik" → IDOR baca chat orang lain.
3. **Batas bukti non-destruktif** (patuh `PROGRAM-RULES.md` + write-guard): objek/akun milik sendiri
   bertanda `poc-`; akses data orang lain minimal (1 record, diredaksi); eksekusi = perintah benign/OOB;
   **berhenti di bukti** (mis. buktikan secret terkirim ke host penyerang tanpa menangkap nilainya);
   tanpa DoS/volumetrik.
4. **Triage klaim — hanya setelah tangga eskalasi berstatus.** Hasil = level klaim:
   `REPORTABLE` (lolos 5 pertanyaan + Q1–Q8, rung R4) · `CANDIDATE` (ada anak tangga terbuka → kembali
   eskalasi) · `INGREDIENT` (tidak bisa dilaporkan sendiri: fitur/by-design/self-only → tetap di
   PRIMITIVES) · `NA` (tidak ada batas dilanggar & tidak ada tangga/chain tersisa) · `STOP-HARD`
   (satu-satunya pemotongan langsung: out-of-scope, dilarang policy, butuh aksi destruktif, menyentuh
   data riil melebihi bukti minimal).
   **5 pertanyaan klaim** (wajib terisi):
   1. **BATAS** — "aktor X seharusnya tidak bisa Y terhadap Z": dilanggar di mana?
   2. **JALUR SAH** — aktor yang sama mendapat hasil sama lewat alur/fitur resmi (mode tamu, trial,
      publik, share link)? Ya → `INGREDIENT`, bukan bug sendiri.
   3. **INTENT** — Q5 (≥1 sumber resmi dikutip: URL + tanggal + kutipan; tanpa sumber = `UNCLEAR`).
   4. **KORBAN ≠ PENYERANG** — siapa dirugikan selain diri sendiri? Self-only → `INGREDIENT`.
   5. **KONTROL** — ID evidence request normal / uji / kontrol negatif (Q6b).
5. **Bahasa dikunci** — `confirmed/critical/high/valid` dilarang di ledger, FINDINGS, maupun ringkasan
   sebelum status `TRIAGED`; sebelum itu: "kandidat" + rung tertinggi yang terbukti.
6. **Re-entry** — tiap primitif baru memicu cek kombinasi dengan semua `INGREDIENT`.
7. **Verifikasi independen** — `/hunt-verify` wajib di konteks baru (subagent/sesi baru), hanya diberi
   catatan temuan + artifact, tanpa riwayat hunt; model berbeda bila harness mendukung.

### 4.2 Catatan temuan terstruktur
`findings/F-xx.md` dengan front-matter YAML (template di `templates/finding.md`):
```yaml
id: F-01
status: CANDIDATE   # LEAD | CANDIDATE | TRIAGED | VERIFIED | REPORTED | INGREDIENT | NA | STOP-HARD
primitives: [P-03, P-07]
claim: "<kalimat klaim tanpa kata severity sebelum TRIAGED>"
boundary: "aktor X seharusnya tidak bisa Y terhadap Z"
legit_path: "<dicek: ya/tidak + bukti>"
intent: {class: SECURITY BUG, sources: ["<url> (<tanggal>): <kutipan>"]}
victim: "<siapa selain penyerang>"
controls: {normal: E-12, test: E-13, negative: E-14}
rungs: {R1: E-12, R2: E-13, R3: E-15, R4: null}
escalation: [ESC-03-1, ESC-03-2, ...]
replay: poc-F01-replay.sh
severity: null      # diisi hanya saat TRIAGED, dengan vektor CVSS
verified_by: null   # konteks/model verifikator
```

### 4.3 Perubahan skrip (dengan tes unit baru untuk tiap poin)
- **Evidence ber-ID:** `evidence.jsonl` record punya field `id` (`E-<n>`). Perbarui
  `extensions/opencode/hunt-evidence.ts` agar menulis `id`. Buat perekam untuk Claude Code:
  `extensions/claude/hunt-evidence.py` + snippet hook `PostToolUse` (Bash, WebFetch) yang menulis
  record format sama ke `<cwd>/evidence.jsonl` **hanya bila CWD berisi `scope.json`** (direktori hunt);
  dokumentasikan cara pasang di README (tanpa menyentuh CLAUDE.md global).
- **`probe_audit.py`:** item `PRIMITIVE` (HIT/ANOM tanpa `P-xx` yang merujuknya) dan `ESCALATE`
  (`P-xx` yang anak tangga `ESC-xx-*`-nya belum semua berstatus, atau belum ada sama sekali) — masuk
  `--all`, `work`, dan antrean `--next` (setelah UNDERSTAND, sebelum HOST-UNTOUCHED). JSON memuat
  `primitive_count`, `escalate_count`.
- **`hunt_gate.py`:** hitung PRIMITIVE/ESCALATE; HIT wajib merujuk ID evidence yang ada dan host/path
  record cocok dengan baris (bukan sekadar jumlah record); gagal bila FINDINGS/`findings/*.md`/
  ringkasan memuat `confirmed|critical|high|valid` untuk temuan yang statusnya belum `TRIAGED`.
- **`hunt_verify.py`:** default memeriksa **semua HIT + semua findings** + sampel DEAD; validasi skema
  front-matter (status `TRIAGED`/`VERIFIED` wajib field boundary, legit_path, intent+sources, victim,
  controls, rungs, escalation, replay); opsi `--replay` menjalankan `poc-Fxx-replay.*` **hanya bila
  file diberi tanda `# READ-ONLY`** dan mencatat hasil sebagai evidence baru.
- **`hunt_runner.py`:** prompt untuk item `PRIMITIVE`/`ESCALATE`.
- **`hunt_init.py`:** scaffold `PRIMITIVES.md`, folder `findings/`.

### 4.4 Revisi teks `triage-validation`
- "Ask IN ORDER. One wrong answer = STOP immediately" → "Jawaban gagal = belum bisa **diklaim** apa
  adanya → kembali ke eskalasi atau jadikan INGREDIENT. Pemotongan langsung hanya STOP-HARD."
- "KILL IT" pada Q1/Q2/Q4/Q7 → status klaim (`NA`/`INGREDIENT`/`STOP-HARD` untuk out-of-scope).
- KILL FAST RULES → **sinyal prioritas** (turunkan urutan, jangan buang), kecuali STOP-HARD.
- Q6c escalation pass dipindah ke **sebelum** triage; tambah 5 pertanyaan klaim (§4.1.4).
- Deskripsi frontmatter skill ikut diperbarui (hapus "kill the finding and move on").

## 5. Fase kerja

### F0 — Persiapan
1. `git pull --ff-only`, cek versi (§1), buat branch `refactor/v2`.
2. Buat `scripts/measure_pack.py`: beban boot `/hunt-full` (daftar file boot dari prompt + kernel),
   ukuran tiap file inti, top-10 SKILL.md, jumlah file yang memuat frasa kunci (daftar §1), jumlah
   "Kasus nyata". Output tabel + `--json`. Simpan hasil awal di `CHANGELOG.md` bagian "Baseline v1.8".
3. Buat `RULES-INVENTORY.md` (sementara, dihapus saat rilis): ekstrak **setiap** aturan normatif
   (WAJIB/DILARANG/ambang angka/gate/status) dari `AGENTS.md`, `hunt-core.md`, `principal-engineer.md`,
   `bb-methodology`, `hunt-checklist`, `flow-abuse-and-source-first.md`, `mdpsec-field-lessons.md`,
   `explore-first.md`, `triage-validation`, prompt. Kolom: `ID | aturan (ringkas) | lokasi sekarang |
   pemilik baru | konflik | ✅`.
4. Tambah cek ke `validate_pack.py` dalam **mode laporan** (belum gagal): anggaran token kernel/metode,
   frasa kunci di luar pemilik, "Kasus nyata" di L0/L1.

### F1 — Kernel & prompt
`AGENTS.md` baru ≤5k sesuai §3 L0; `resources/environment.md`; `CHANGELOG.md` (pindahkan semua
"Kasus nyata" + catatan versi); prompt tipis (§3). Sinkron kontrak. Ukur.

### F2 — Metode
Buat `methods/*.md` (§3 L1) dari sumbernya; stub `hunt-core.md` & `principal-engineer.md`; perbarui
semua rujukan path (prompt, skill, skrip runner/init, README, `bughunting-map.md`). Centang
`RULES-INVENTORY.md`: **setiap ID harus punya pemilik baru dan ✅**. Target boot ≤15k.

### F3 — Validasi v2
Kerjakan seluruh §4 (teks + skrip + tes + template + perekam evidence Claude). Tambah tes unit untuk
PRIMITIVE, ESCALATE, evidence ber-ID, kata severity sebelum TRIAGED, skema findings, `--replay`
(read-only), dan contoh "chat anonim" (fitur → INGREDIENT; + IDOR chain → REPORTABLE).

### F4 — Skill spesialis & referensi
Bersihkan boilerplate (§3 L2), indeks 3 skill raksasa, pangkas `bb-methodology`, `hunt-checklist` alias,
lebur `mdpsec-field-lessons`, arsipkan command legacy, `bughunting-map.md` dibuat otomatis dari
frontmatter (`scripts/gen_map.py`), README diperbarui (struktur v2, catatan instalasi per harness).
Ubah cek `validate_pack.py` dari mode laporan ke **mode gagal**.

### F5 — Uji regresi & rilis kandidat
1. Salin satu ledger lama ke direktori sementara (jangan ubah aslinya) dan jalankan
   `probe_audit.py --all --next 15` + `hunt_gate.py` — pastikan gate tetap memblokir dengan alasan yang
   masuk akal (host, UNDERSTAND, PRIMITIVE/ESCALATE).
2. Bandingkan `measure_pack.py` baseline vs sekarang.
3. `VERSION` = 2.0.0, `sync_contract`, hapus `RULES-INVENTORY.md` (pindahkan ringkasannya ke CHANGELOG).
4. Commit; **jangan merge/push ke main**. Push branch `refactor/v2` boleh.

## 6. Laporan akhir (tulis di chat + `CHANGELOG.md`)
- Tabel ukur sebelum/sesudah (boot, kernel, file metode, duplikasi frasa kunci, total SKILL.md).
- Daftar file baru/dihapus/di-stub/diarsipkan.
- `RULES-INVENTORY` ringkas: jumlah aturan, konflik yang ditemukan + keputusan.
- Hasil tes (jumlah, lolos), `validate_pack`, uji regresi ledger lama.
- Hal yang belum selesai / butuh keputusan saya.
