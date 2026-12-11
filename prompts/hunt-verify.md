---
description: Verifikasi independen read-only atas temuan yang sudah ada (mdp_sec phase 8a/9) — verified / disproven / needs-evidence
argument-hint: "<path-temuan-atau-direktori> [platform]"
---

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

Lakukan **independent verification pass** atas temuan di `$1` (jika kosong, tanya path), untuk platform `$2` (default: HackerOne). Kamu berperan sebagai verifikator, **bukan** hunter: tugasmu membuktikan atau menyanggah, bukan menambah eksplorasi.

Muat skill `triage-validation` + `evidence-hygiene` + `report-writing`, dan ikuti `../skills/bughunt-core/resources/mdpsec-field-lessons.md` §1–§6.

**Paket bukti mesin (jalankan dulu)**: `python3 ../skills/bughunt-core/scripts/hunt_verify.py <dir> --sample 8`, lalu baca `VERIFY.md`. Baris `WEAK` (tidak ada command di `evidence.jsonl`) dan `FAIL` (HIT tanpa artifact) otomatis `needs-evidence` — jangan dibela dengan narasi.

**Input bersifat immutable**
- Baca laporan + bukti yang sudah ada (termasuk `vN/evidence/`). Jangan menulis ulang laporan, jangan memperbaiki narasi, jangan menambah temuan baru sebelum verdict keluar.
- Jangan memakai rekaman lama sebagai bukti saat ini; bukti lama hanya konteks.

**Langkah**
1. **Ambang 4-rung.** Nilai R1 reach → R2 primitive → R3 impact → R4 delivery. Catat rung mana yang benar-benar terbukti dan mana yang hanya diklaim. R1–R3 tanpa R4 = CANDIDATE.
2. **Reproduksi hidup (fresh).** Jalankan perintah di laporan **verbatim**, urut, dari state penyerang yang dinyatakan (unauth → mulai tanpa login; auth → pakai peran akun uji yang tercatat). Catat timestamp UTC + target persis. 403 → satu retry sesuai aturan program; reputasi/WAF bukan bukti patch.
3. **Kontrol negatif.** Ulangi dengan nilai/ID yang tidak sah atau tanpa izin; pastikan perbedaan hasil berasal dari bug, bukan dari cache, sesi basi, atau proxy.
4. **Kalau perintah gagal**: tentukan apakah vuln berhenti mereproduksi atau perintahnya basi/salah. Perbaikan minimal boleh, tapi kalau materi serangan yang berhasil berbeda → nilai ulang judul, dampak, klasifikasi, severity.
5. **Intent riset singkat** (Q5): cek policy program → dokumentasi produk → UI/flow resmi → kontrol sibling. Klasifikasikan `SECURITY BUG` / `INTENDED-BUT-OVEREXPOSED` / `BUSINESS DECISION` / `UNCLEAR` dengan kutipan sumber (URL + tanggal akses).
6. **So-What + bucket.** Hasil akhir: `DIG` / `CANDIDATE` / `NA` / `MERGED`, severity dari bukti (bukan klaim), plus alasan 1–2 kalimat.
7. **Cek duplikat**: cari di seluruh disposisi (termasuk `NA-DISPROVED/`) root cause + operasi yang sama sebelum menyimpulkan.

**Output** (tulis ke `P09-TRIAGE-GATE.md` atau file verdict di folder temuan):
- Verdict: `verified` / `disproven` / `needs-evidence` (+ bucket).
- Tabel 4-rung dengan status tiap rung dan bukti pendukungnya.
- Perintah yang dijalankan + hasil ringkas (status code, body inti, kontrol).
- Sumber intent riset (URL, tanggal, kutipan).
- Kalau `needs-evidence`: sebutkan **fakta persis** yang kurang dan siapa/apa yang bisa memberikannya.

**Larangan**: menaikkan severity tanpa bukti baru; mengklaim "terbukti" tanpa langkah yang benar-benar dieksekusi; menambah eksplorasi baru di luar jalur reproduksi.
