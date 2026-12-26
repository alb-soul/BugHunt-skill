# validation — validasi temuan v2 (pemilik tunggal)

**Prinsip.** Triage menentukan apa yang boleh **DIKLAIM**, bukan apa yang boleh **DIUJI**.
Tidak ada primitif yang dibuang sebelum eskalasi & chain dicoba. Pemilik pengetahuan
kill-signal/N-A/CVSS: skill `triage-validation`; laporan: `report-writing`.

**Alur.** `HIT/ANOM → P-xx PRIMITIF → ESKALASI & CHAIN (wajib dulu) → TRIAGE KLAIM →
VERIFIKASI INDEPENDEN + REPLAY → LAPORAN`.

## 1. Primitif (`PRIMITIVES.md`)

Setiap HIT/ANOM menjadi satu baris — **kemampuan yang terbukti**, bukan kesimpulan:

```
- [P-03] api.acme.com anon bisa membuat chat & mendapat UUID | identitas: anon | rung: R2 | ev: E-12 | status: OPEN
```

- `identitas`: `anon` / `A` / `B` / `stale` · `rung`: R1–R4 tertinggi yang terbukti ·
  `ev`: ID evidence · `status`: OPEN/CLOSED/INGREDIENT.
- Primitif **tidak pernah dihapus**. Yang "by design" tetap disimpan sebagai bahan chain —
  fitur yang sah hari ini bisa menjadi bagian bug saat digabung primitif lain.
- Setiap primitif baru memicu **re-entry**: cek kombinasi dengan semua `INGREDIENT` (murah,
  lewat antrean audit).

## 2. Eskalasi & chain (wajib, non-destruktif)

Naikkan tiap primitif lewat tangga; setiap anak tangga diuji dan diberi status
`HIT`/`DEAD`/`N-A`/`BUTUH-IZIN` + bukti:

```
- [ESC-03-1] P-03 baca chat milik user lain via UUID (identitas B) | HIT | ev: E-15
```

Dimensi tangga:
1. **Siapa** — diri → user lain → tenant lain → admin/sistem.
2. **Apa** — baca → ubah → hapus → eksekusi/ATO/priv-esc/pivot.
3. **Berapa** — 1 → banyak → semua/enumerable.
4. **Bertahan?** — setelah logout/revoke/dikeluarkan.
5. **Efek samping ke pihak lain** (Q6c) — URL yang dilihat tim, email/notifikasi, webhook,
   cache bersama, token yang dicetak, data setelah pelaku dikeluarkan.
6. **Matriks identitas** (Q8) — anon/A/B/stale; bedakan arah.
7. **Kombinasi** — gabung dengan primitif lain + pola `bug-bounty` §A→B→C.

**Contoh wajib.** "Anon bisa membuat chat & mendapat UUID" = fitur (INGREDIENT) + "UUID bisa
ditebak/bocor" + "GET chat tanpa cek pemilik" → **IDOR baca chat orang lain** = REPORTABLE.
Tanpa langkah eskalasi, primitif pertama tampak "by design" dan hilang.

## 3. Batas bukti non-destruktif

Patuhi `PROGRAM-RULES.md` + write-guard kernel. **Penanda write** = string bermakna
ber-timestamp (`poc-<handle>-<ts>`, `hunter-test-<ts>`) di field, nama file, dan bukti;
dicatat di `PROBES.md`. Akses data pihak lain **minimal** (1 record, diredaksi); eksekusi = perintah benign/OOB;
**berhenti di bukti** — mis. buktikan `client_secret` terkirim ke host penyerang tanpa
menangkap nilainya. Tanpa DoS/volumetrik.

## 4. Triage klaim — hanya setelah tangga eskalasi berstatus

Hasil = **level klaim**, bukan "kill":

| Level | Arti |
|---|---|
| `REPORTABLE` | lolos 5 pertanyaan + Q1–Q8, rung **R4** → lanjut verifikasi independen |
| `CANDIDATE` | ada anak tangga terbuka yang bisa naik → kembali ke eskalasi, bukan titik berhenti |
| `INGREDIENT` | tidak bisa dilaporkan sendiri (fitur/by-design/self-only) → tetap di `PRIMITIVES.md` untuk chain berikutnya |
| `NA` | tidak ada batas dilanggar & tidak ada tangga/chain tersisa |
| `STOP-HARD` | satu-satunya pemotongan langsung: out-of-scope, dilarang policy, butuh aksi destruktif, atau menyentuh data riil melebihi bukti minimal |

**5 pertanyaan klaim (wajib terisi di catatan temuan):**
1. **BATAS** — "aktor X seharusnya tidak bisa Y terhadap Z": dilanggar di mana?
2. **JALUR SAH** — aktor yang sama mendapat hasil sama lewat alur resmi (mode tamu, trial,
   publik, share link)? Ya → `INGREDIENT`, bukan bug sendiri.
3. **INTENT** — Q5: ≥1 sumber resmi dikutip (URL + tanggal + kutipan); tanpa sumber =
   `UNCLEAR` (belum bisa diklaim).
4. **KORBAN ≠ PENYERANG** — siapa dirugikan selain diri sendiri? Self-only → `INGREDIENT`.
5. **KONTROL** — ID evidence request normal / uji / kontrol negatif (Q6b).

**Q1–Q8 (lengkapi, bukan asumsi):**
- **Q1** — bisa dipakai sekarang, step by step? Tulis setup / request HTTP persis / hasil /
  impact / biaya. Tidak bisa menulis request nyata → belum bisa diklaim.
- **Q2** — impact ada di accepted-impact program? (critical/high/medium tier + exclusion).
- **Q3** — root cause di aset in-scope & produksi (bukan staging/third-party).
- **Q4** — butuh akses privileged yang tak realistis? "Admin bisa X" = risiko sentralisasi;
  "non-admin melakukan yang seharusnya admin" = valid.
- **Q5** — intent: riset 5 sumber berurutan (policy → docs target → kode publik → disclosure
  program → riset publik), klasifikasi `SECURITY BUG` / `INTENDED-BUT-OVEREXPOSED` /
  `BUSINESS-DECISION` / `UNCLEAR`, kutipan. Jangan menyimpulkan dari nama endpoint, praktik
  umum, atau kategori produk. `BUSINESS-DECISION` → tidak dilaporkan; `UNCLEAR` →
  needs-evidence.
- **Q6** — proof di luar "technically possible" (XSS → session/cookie; SSRF → data internal;
  SQLi → data nyata; IDOR → data user lain). **Q6b:** tiga request berdampingan —
  normal / uji / kontrol (akun fiktif, token acak, ID tidak ada). Kontrol identik dengan uji =
  `UNPROVEN`. **Q6c:** escalation pass efek samping pihak lain (lihat §2 dimensi 5) —
  dijalankan **sebelum** triage, bukan setelah memutuskan downgrade.
- **Q7** — kelas invalid yang dikenal? Cek NEVER SUBMIT + kill signal di
  `triage-validation`; tanpa chain → `NA`.
- **Q8** — identitas: sesi mana, anon repro, cross-identity, stale-cred repro. Tidak bisa
  menjawab = unproven. Arah penting: hanya tanpa-auth = missing auth, bukan IDOR; hanya satu
  identitas = batas izin, bukan vuln.

**Sinyal prioritas (bukan pemotong).** 5 menit tanpa arah, >2 prasyarat belum terbukti,
"documented/by design" tanpa sumber, 30 menit tanpa PoC → **turunkan urutan** (kerjakan yang
lebih murah/tinggi hasil dulu), bukan buang. Pemotongan hanya `STOP-HARD` atau `NA` setelah
tangga & chain habis.

## 5. Bahasa dikunci

`confirmed`, `critical`, `high`, `valid` **dilarang** di ledger, `findings/`, dan ringkasan
sebelum status `TRIAGED`. Sebelum itu tulis "kandidat" + rung tertinggi yang terbukti.
Severity hanya diisi saat `TRIAGED` dengan vektor CVSS 3.1.

## 6. Verifikasi independen + replay

`prompt hunt-verify` berjalan di **konteks baru** (subagent/sesi baru; model berbeda bila
harness mendukung) dan hanya diberi catatan temuan + artifact — **tanpa** riwayat hunt.
`hunt_verify.py` default memeriksa **semua HIT** (evidence ber-ID, host/path cocok) + **semua
`findings/*.md`** (skema) + sampel DEAD. `--replay` hanya menjalankan `poc-Fxx-replay.*` yang
bertanda `# READ-ONLY`; hasilnya evidence baru. `WEAK`/`FAIL` = butuh bukti, bukan temuan.

## 7. Catatan temuan `findings/F-xx.md`

```yaml
---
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
escalation: [ESC-03-1, ESC-03-2]
replay: poc-F01-replay.sh
severity: null      # diisi hanya saat TRIAGED, dengan vektor CVSS
verified_by: null   # konteks/model verifikator
---
```

Template: `skills/bughunt-core/templates/finding.md`; primitif: `PRIMITIVES.md`.

**4-rung & So-What.** R1 reach (request+response nyata) · R2 primitive (mekanisme bekerja pada
target hidup) · R3 impact (data/uang/akun/eksekusi terbukti) · R4 delivery (prasyarat ID/token
bisa diperoleh penyerang tanpa akun korban). R1–R3 tanpa R4 = `CANDIDATE` — akun uji sendiri
membuktikan R2, bukan R4. So-What: "penyerang sebenarnya melakukan apa dengan ini?"; dampak
yang tidak lolos: stack trace + "bisa jadi ada CVE", cookie tanpa HttpOnly tanpa XSS,
introspection tanpa eksfil, "bisa ATO jika digabung CSRF" tanpa CSRF terbukti.

**Dedupe.** Satu root cause + operasi sama = satu temuan (MERGED ke kanonik); merge tidak
menaikkan level klaim. Cek `findings/F-xx.md` berstatus `NA`/`INGREDIENT` sebelum membuat
artefak baru. Draf laporan platform disimpan di `findings/F-xx/` (skill `report-writing`).

**Yang dicatat di ledger.** `PRIMITIVES.md` (P-xx + ESC-xx-n), `findings/F-xx.md`,
`PROBES.md`/`HUNT_LOG.md` (Q5 intent + Q8 identitas), evidence `E-<n>`.

**Gate yang memeriksa.** `probe_audit.py --all`: `PRIMITIVE` (HIT/ANOM tanpa P-xx yang
merujuk) dan `ESCALATE` (P-xx tanpa anak tangga berstatus); `hunt_gate.py`: HIT wajib merujuk
ID evidence yang ada + host/path cocok, dan menolak kata severity sebelum `TRIAGED`;
`hunt_verify.py`: skema front-matter + replay read-only.

**Rujukan.** `closeout.md` (gate) · `flow-abuse.md` (BTF) · skill `triage-validation`
(kill-signal, N/A, CVSS) · `bug-bounty` §A→B→C · `report-writing`.
