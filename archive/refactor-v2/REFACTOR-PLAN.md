# Rencana rombak struktur BugHunt-skill → v2.0.0

> Status: **draft untuk disetujui** (belum ada perubahan). Basis: v1.8.0 (`0e92d48`).
> Prinsip: rombak **struktur dan penyajian**, bukan isi teknis. Skrip tidak diubah
> kecuali rujukan path. Tidak ada aturan yang hilang — hanya dipindah ke satu pemilik.

## 1. Kondisi sekarang (diukur 2026-12-12, perkiraan token = karakter/3.6)

| Ukuran | Nilai |
|---|---|
| Dibaca saat boot `/hunt-full` (sebelum probe pertama) | **~58k tok** — hunt-core 16.3k · hunt-checklist 11k · kontrak 8.8k · bb-methodology 8.6k · principal-engineer 5k · flow-abuse 3k · prompt 3.6k · explore-first 2k |
| Semua `SKILL.md` (45) | ~261k tok (terbesar: web2-vuln-classes 31k, security-arsenal 24k, bug-bounty 22k) |
| `bughunt-core/resources/*.md` | ~57k tok |
| Command legacy (`bughunt-core/commands/`, 38 file) | ~35k tok |

Pengulangan aturan (jumlah file yang memuatnya): `UNAUTH_EXHAUSTED` 34 · `flaresolverr` 23 ·
"7 kategori bypass" 14 · write-guard `poc-` 13 · anti-berhenti 12 · route oracle 12 ·
`BTF-6/7/12` 11 · `MUT 40` 9 · `NOVELTY` 9 · baseline 9. Blok "Catatan lokal (opencode)"
identik di 17 skill.

Contoh tumpang tindih penuh (isi sama, ditulis ulang):

| Topik | Ditulis penuh di |
|---|---|
| Gate 401/403 + MUT | hunt-core §0I-2 · principal-engineer §5.2 · hunt-checklist M12 · bb-methodology |
| UNAUTH-first / U1–U8 | hunt-core §0B-3 (2.1k) · bb-methodology Phase 0.5 (1.4k) · hunt-checklist M2 · kontrak §3 |
| Anti-berhenti / gate penutup | kontrak §1/§2/§12 + Operating Loop · hunt-core §0D · bb-methodology "no voluntary stops" · hunt-checklist §0.7 · prompt hunt-full · principal-engineer §11 |
| App-layer DoS | hunt-core §0J · principal-engineer §5.6a · hunt-checklist M14 · triage DoS gate · kontrak §14b |
| Source/SAST | hunt-core §0K · principal-engineer §5.6b · hunt-checklist M15 · sast.md · kontrak §14c |
| Second-order / impact max | kontrak PE overlay · hunt-core §0I-3/5 · principal-engineer §5.12–13 · triage |
| Fase hunt (alur) | Operating Loop · hunt-core §2 · principal-engineer Phase 0–5 · bb-methodology 5-phase + 10-phase · prompt hunt-full/hunt-all "Alur" |

Masalah turunan: drift (aturan budget dulu hidup di 3 tempat), aturan penting tenggelam,
kompaksi lebih cepat di model ber-konteks kecil, dan daftar panjang ber-"WAJIB" mengunci
eksplorasi (lihat v1.8 explore-first).

## 2. Target

| Metrik | Sekarang | Target v2 |
|---|---|---|
| Boot `/hunt-full` | ~58k | **≤ 15k** |
| Kernel (selalu dibaca) | kontrak 8.8k + hunt-core 16k | **≤ 5k** |
| File yang memuat satu aturan normatif | 9–34 | **pemilik 1 + rujukan 1 baris di kernel** |
| Sejarah/"kasus nyata" di file normatif | banyak | **0** (pindah ke `CHANGELOG.md`/`hunt-news.md`) |
| Tes + `validate_pack` | 97 OK | tetap OK + cek baru (anggaran token, duplikasi) |

## 3. Arsitektur tiga lapis + referensi

```
L0  KERNEL        AGENTS.md (= bughunt-core/contract.md)          selalu dibaca, ≤5k
L1  METODE        bughunt-core/methods/*.md                        dibaca saat dipicu, ≤2.5k/file
L2  PENGETAHUAN   skills/<spesialis>/SKILL.md                      teknik/payload/tanda; tanpa kontrak
L3  REFERENSI     resources/ (env, playbook, field-tips, news), CHANGELOG, commands legacy
```

### L0 — Kernel (`AGENTS.md`, ≤5k)
Hanya hal yang berlaku di setiap turn:
1. Aktivasi + mode (auto/interaktif/fokus) — 5 baris.
2. **Operating Loop** (BOOT → SWEEP → PICK → UNDERSTAND/HYP → PROBE+HARVEST → THINK → CHECKPOINT → STOP).
3. Batas keras: scope/policy (`hunt_policy.py`, `scope_check.py`), write-guard `poc-`, tanpa DoS volumetrik, bahasa.
4. Standar bukti: PoC nyata, kontrol negatif, 4-rung, `evidence.jsonl`.
5. **Tabel gate** — satu baris per gate: skrip → apa yang dicek → status yang dihasilkan
   (`hunt_gate`, `probe_audit --all`: OPEN/DEPTH/HOST/COVERAGE/UNDERSTAND/STARVED, `hunt_verify`).
   Aturan yang sudah ditegakkan mesin cukup disebut di tabel ini, tanpa paragraf penegasan.
6. State files (daftar 1 baris).
7. **Indeks routing**: "situasi → file metode / skill" (pengganti decision table + bughunting-map di boot).

Keluar dari kernel: "Stack global" (1.5k) → README/bughunting-map; "Cara memulai" → README;
Tool bridge & MCP (spesifik mesin: VPS vs WSL) → `resources/environment.md`; semua "Kasus nyata" → CHANGELOG.

### L1 — Metode (`bughunt-core/methods/`, satu pemilik per aturan)
Format seragam per file: **Kapan dipakai · Langkah · Yang dicatat di ledger · Gate yang memeriksa**.

| File baru | Mengambil dari | Perkiraan |
|---|---|---|
| `explore-first.md` | (sudah ada, v1.8) | 2k |
| `surface.md` | hunt-core §0E/§0E-2/§0E-3/§0E-4/§0F-G/§0F-G2 · PE §2–4 · bb-meth Phase 1–2 · checklist M1 | 2.5k |
| `access.md` | hunt-core §0B-2/§0B-3 · bb-meth Phase 0.5 · checklist M2 · alur `account-provisioning` | 2k |
| `restricted-bypass.md` | hunt-core §0I-2 · PE §5.2 · checklist M12 · `hunt-parser-bypass` (pointer) | 1.5k |
| `flow-abuse.md` | flow-abuse-and-source-first · hunt-core §0L · checklist M16 | 2k |
| `input-and-dos.md` | hunt-core §0J · PE §5.6a · checklist M14 · kontrak §14b | 1.5k |
| `source-sast.md` | sast.md · hunt-core §0K · PE §5.6b · checklist M15 · kontrak §14c/§22 | 1.5k |
| `radar.md` | hunt-core §0F (Radar A–G) · PE §5.7–5.11 · checklist M13 | 1.5k |
| `floor-matrix.md` | hunt-checklist M3–M11 dipadatkan jadi tabel "tipe unit → lantai kelas → skill" | 2.5k |
| `closeout.md` | hunt-core §0D/§0D-2 · PE §7/§11 · checklist M17 · mdpsec §5 · handoff | 1.5k |
| `routing.md` | hunt-core §0G · bughunting-map decision table · bb-meth tool routing | 1.5k |

Yang dihapus/diganti stub setelah dipindah: `hunt-core.md` (16k), `principal-engineer.md` (5k).
Stub = 10 baris "dipindah ke …" untuk 1 versi, karena pointer `AGENTS.md` di direktori target
lama (dibuat `hunt_init.py`) masih merujuk path lama.

### L2 — Skill spesialis
- Hapus blok "Catatan lokal (opencode)" (17 file × ~107 tok) dan seksi FlareSolverr yang
  diulang (23 file) → satu baris: `Kontrak & gate: bughunt-core. Challenge Cloudflare: resources/flaresolverr.md.`
- Tidak ada aturan kontrak (UNAUTH, MUT, write-guard, anti-berhenti) di skill spesialis — rujuk L0/L1.
- Tiga skill raksasa (`web2-vuln-classes` 31k, `security-arsenal` 24k, `bug-bounty` 22k): tambah
  **indeks section** di atas (≤300 tok) agar dibaca per section; cek tumpang tindih `bug-bounty`
  dengan `bb-methodology`/`triage-validation`/`report-writing`.
- `bb-methodology` dipangkas jadi skill pola pikir (4 thinking domains, anti-pattern, rotasi,
  amateur vs pro) ~3k; salinan gate/fase/tool routing dibuang (pemiliknya L0/L1).
- `hunt-checklist` → isinya pindah ke `methods/floor-matrix.md`; indeks HowToHunt ke referensi.
  Nama skill dipertahankan sebagai alias tipis (1 layar) agar routing lama tidak putus.
- `triage-validation` jadi pemilik tunggal validasi temuan; `mdpsec-field-lessons.md` dilebur ke sana.

### L3 — Referensi
`resources/environment.md` (tool/MCP per mesin), `tech-playbooks.md`, `field-tips-*`,
`hunt-news.md`, `artex-method.md`, `flaresolverr.md`, `email-bridge.md`, `scripting-conventions.md`,
`CHANGELOG.md` (baru: semua "kasus nyata" + alasan perubahan), command legacy (diberi label legacy).
`bughunting-map.md` dibuat otomatis dari frontmatter oleh skrip agar tidak drift.

### Prompt
- `hunt-full.md` ≤ 600 tok: "mode auto; muat kernel; argumen; mulai Operating Loop BOOT".
- `hunt-all` / `hunt-clientside` / `hunt-serverside`: alias tipis dengan parameter fokus.
- `bughunting.md`: persona + mode interaktif saja.

## 4. Jaring pengaman (agar tidak ada aturan hilang)

1. **Inventaris aturan** (`RULES-INVENTORY.md`, sementara): ekstrak setiap aturan normatif
   (WAJIB/DILARANG/gate/angka ambang) dari semua file inti → ID `R-001…` + lokasi sekarang +
   **pemilik baru**. Setiap ID harus tercentang sebelum file lama dihapus.
2. **`scripts/measure_pack.py`** (baru, di-commit): beban boot, ukuran per file, duplikasi frasa kunci.
3. **`validate_pack.py` ditambah**: anggaran token kernel ≤5k & file metode ≤2.5k; frasa kunci
   (mis. "40 varian", "U1–U8", "BTF-6") hanya boleh muncul di pemiliknya + kernel; semua link valid.
4. Tes skrip (97) tetap lolos; rujukan path di `hunt_runner.py`, `hunt_init.py`, prompt runner diperbarui.
5. Uji lapangan: ledger lama (salinan) + satu hunt pendek nyata di OpenCode → bandingkan
   perilaku (berhenti?, host tersentuh, MODEL/HYP, HIT-ORIGIN).

## 5. Fase

| Fase | Isi | Selesai bila |
|---|---|---|
| **F0 Persiapan** | branch `refactor/v2`; freeze pengembangan paralel; `measure_pack.py`; `RULES-INVENTORY.md`; cek validate_pack baru (mode laporan dulu) | inventaris lengkap, baseline tercatat |
| **F1 Kernel** | `AGENTS.md` baru ≤5k; `resources/environment.md`; prompt tipis; `CHANGELOG.md` | boot ≤ ~30k (sebelum L1), tes OK |
| **F2 Metode** | buat `methods/*.md`; stub `hunt-core.md`/`principal-engineer.md`; perbarui rujukan | semua R-ID berpemilik; boot ≤15k; duplikasi ≤ pemilik+kernel |
| **F3 Skill** | buang boilerplate 17+23 file; indeks 3 skill raksasa; pangkas bb-methodology; checklist → floor-matrix; mdpsec → triage | validate_pack mode tegas lolos |
| **F4 Referensi** | bughunting-map otomatis; label command legacy; README | link 0 putus |
| **F5 Validasi lapangan** | ledger lama + hunt nyata OpenCode; catat regresi | tidak ada regresi perilaku |
| **Rilis v2.0.0** | merge ke main, tag, install Claude (patch on-demand tetap ke `contract.md`) | — |

Perkiraan kerja: F0–F2 paling berat (pemindahan + inventaris); F3–F4 mekanis.

## 6. Risiko

| Risiko | Mitigasi |
|---|---|
| Nuansa hilang saat diringkas | inventaris R-ID wajib tercentang; contoh lapangan tetap ada di CHANGELOG |
| Path lama dirujuk ledger/target lama & instalasi harness | stub 1 versi; `hunt_init.py` menulis pointer path baru |
| Instalasi teradaptasi (DeepAI `AGENTS.md` manual, patch Claude) | catatan migrasi di README; patch Claude tetap pada `contract.md` |
| Bentrok dengan pengembangan di sesi lain | freeze selama F0–F3; kerja di branch |
| Model lemah butuh penegasan | kalimat tetap imperatif, satu kali, di tempat pemiliknya; penegakan utama oleh gate mesin |

## 7a. Validasi temuan — desain v2 (hasil diskusi 2026-12-12)

**Prinsip: triage menentukan apa yang boleh DIKLAIM, bukan apa yang boleh DIUJI.**
Tidak ada primitif yang dibunuh sebelum eskalasi + chain dicoba. Pemilik tunggal:
`methods/validation.md` (+ `triage-validation` sebagai pengetahuan/kill-signal).

### Masalah di v1.8
- `triage-validation`: "One wrong answer = STOP immediately", "KILL IT", **KILL FAST RULES**
  (5 menit, >2 prasyarat, documented = kill, 30 menit tanpa PoC) → memotong sebelum chain.
- Sebaliknya label "confirmed/critical" bisa muncul sebelum triage (kasus "chat anonim =
  critical": fitur mode tamu dianggap bypass karena tidak ada cek *jalur sah*).
- Cek konteks (batas yang dilanggar, jalur sah, korban ≠ penyerang) tidak eksplisit.

### Alur baru per HIT/ANOM
```
HIT/ANOM ─► P-xx PRIMITIF (apa yang teramati + rung tertinggi + identitas)
          ─► ESKALASI & CHAIN (wajib, sebelum klaim apa pun dan sebelum kill)
          ─► TRIAGE KLAIM (5 pertanyaan + Q1–Q8 penuh)
          ─► VERIFIKASI INDEPENDEN + REPLAY ─► LAPORAN
```

1. **Primitif (`PRIMITIVES.md`, ledger baru):** setiap HIT/ANOM jadi `P-xx` — kemampuan yang
   terbukti ("anon bisa membuat chat & mendapat UUID", "member bisa set custom domain"),
   identitas (anon/A/B/stale), rung (R1–R4), artifact/evidence ID. Primitif **tidak pernah
   dihapus**; "by design" pun tetap disimpan sebagai **bahan chain**.
2. **Eskalasi & chain (wajib, non-destruktif):** tangga dampak terburuk diuji satu per satu
   dan tiap anak tangga diberi status HIT/DEAD/N-A/BUTUH-IZIN:
   - **siapa** (diri sendiri → user lain → tenant lain → admin/sistem),
   - **apa** (baca → ubah → hapus → eksekusi/ATO/priv-esc/pivot),
   - **berapa** (1 → banyak → semua/enumerable), **bertahan?** (setelah logout/revoke/dikeluarkan),
   - **efek samping** pada pihak lain (URL, email, webhook, cache, token — Q6c),
   - **matriks identitas** (anon / A / B / sesi basi — Q8),
   - **kombinasi** dengan primitif lain di `PRIMITIVES.md` + pola `bug-bounty` §A→B→C.
   Contoh: "anon bisa membuat chat" (fitur) + "UUID chat bisa ditebak/bocor" + "GET chat tanpa
   cek pemilik" → IDOR baca chat orang lain = bug nyata yang lahir dari primitif "by design".
3. **Batas bukti non-destruktif (patuh `PROGRAM-RULES.md` + write-guard):** pakai akun/objek
   milik sendiri bertanda `poc-`; bukti akses data orang lain minimal (1 record, diredaksi);
   eksekusi = perintah benign/OOB; **berhenti di bukti** (contoh lapangan: membuktikan
   `client_secret` terkirim ke host penyerang tanpa menangkap nilainya); tanpa DoS/volumetrik.
4. **Triage klaim — hanya setelah tangga eskalasi berstatus.** Hasilnya bukan "kill", melainkan
   **level klaim**:
   | Hasil | Arti |
   |---|---|
   | `REPORTABLE` | lolos 5 pertanyaan + Q1–Q8, rung R4 → lanjut verifikasi independen |
   | `CANDIDATE` | ada anak tangga terbuka yang bisa naik → kembali ke eskalasi |
   | `INGREDIENT` | tidak bisa dilaporkan sendiri (fitur/by-design/self-only) → tetap di `PRIMITIVES.md` untuk chain berikutnya |
   | `NA` | tidak ada batas yang dilanggar & tidak ada anak tangga/chain tersisa |
   | `STOP-HARD` | satu-satunya pemotongan langsung: out-of-scope, dilarang policy, butuh aksi destruktif, atau menyentuh data riil melebihi bukti minimal |

   **5 pertanyaan klaim** (wajib terisi di catatan temuan):
   1. **BATAS** — "aktor X seharusnya tidak bisa Y terhadap Z" — dilanggar di mana?
   2. **JALUR SAH** — apakah aktor yang sama mendapat hasil sama lewat alur/fitur resmi
      (mode tamu, trial, publik, share link)? Ya → primitif `INGREDIENT`, bukan bug sendiri.
   3. **INTENT** — Q5 (≥1 sumber resmi dikutip; tanpa sumber = `UNCLEAR`).
   4. **KORBAN ≠ PENYERANG** — siapa dirugikan selain diri sendiri? (self-only → `INGREDIENT`).
   5. **KONTROL** — ID evidence request normal / uji / kontrol negatif.
5. **Bahasa dikunci:** `confirmed/critical/high/valid` dilarang di ledger/FINDINGS/ringkasan
   sebelum status `TRIAGED`; sebelum itu tulis "kandidat" + rung tertinggi yang terbukti.
6. **Re-entry:** setiap primitif baru memicu pengecekan ulang kombinasi dengan semua
   `INGREDIENT` (murah, otomatis lewat antrean audit).

### Revisi teks yang dibutuhkan
- `triage-validation`: "One wrong answer = STOP" → "satu jawaban gagal = belum bisa diklaim apa
  adanya → kembali ke eskalasi / jadikan INGREDIENT"; KILL FAST RULES jadi **sinyal prioritas**
  (turunkan prioritas, jangan buang), kecuali kondisi `STOP-HARD`.
- Q6c escalation pass dipindah ke **sebelum** triage (bukan hanya sebelum downgrade).

### Penegakan mesin
- `probe_audit`: HIT/ANOM tanpa `P-xx` → item `PRIMITIVE`; `P-xx` dengan anak tangga eskalasi
  belum berstatus → item `ESCALATE` (masuk antrean `--next`).
- `hunt_verify`: catatan temuan `TRIAGED`/`VERIFIED` wajib field BATAS, JALUR SAH, INTENT+sumber,
  KORBAN, kontrol (ID evidence), tangga eskalasi, langkah replay; HIT/klaim terikat ID evidence.
- Gate: kata severity di FINDINGS untuk temuan yang belum `TRIAGED` → gagal.
- Perekam `evidence.jsonl` untuk Claude (hook `PostToolUse`), replay `poc-Fxx-replay.*`
  read-only, verifikasi independen di konteks baru.

## 7. Keputusan yang dibutuhkan dari Anda

1. Versi **v2.0.0** (breaking: path file berubah, ada stub 1 versi) — setuju?
2. **Freeze** pengembangan di sesi/app lain selama F0–F3 — bisa?
3. **Command legacy** (38 file, ~35k tok, script-based Agentic-Bug-Hunter): pertahankan, arsipkan, atau hapus?
4. **`bug-bounty` (22k)**: pangkas tumpang tindihnya dengan `bb-methodology`/`triage`/`report-writing`, atau biarkan sebagai referensi utuh ber-indeks?
5. **Bahasa**: kernel & metode Bahasa Indonesia penuh (skill spesialis yang berbahasa Inggris dibiarkan)?
