# regression — hunt ulang berbasis diff ("apa yang berubah?")

**Kapan dipakai.** Target yang pernah di-hunt, program continuous-scope/retainer, sesi kedua
pada target yang sama, atau setelah program mem-patch laporan Anda.

**Prinsip.** Sesi ulang tidak membaca ulang surface yang sudah tertutup. Yang berubah sejak
snapshot terakhir adalah surface yang belum diuji siapa pun. Diff dihitung **deterministik**
oleh skrip; LLM hanya memutuskan tindak lanjutnya.

**Langkah.**
1. Segarkan surface seperti biasa: SWEEP (`host_sweep.py . --from … --merge`) lalu
   `surface_map.py .` (ranking endpoint + tech → kelas/skill).
2. `hunt_diff.py .` (folder `scripts/` bughunt-core) → `REGRESSION.md` + snapshot baru di
   `.snapshots/`. Run pertama = baseline (bukan temuan). `--no-save` = dry run.
3. Triage diff, sinyal termurah dulu:
   - **Secret baru** → verifikasi sekarang (sensitif waktu); jangan tampilkan nilainya.
   - **Flip status 401/403/404 → 200** pada path yang sama → uji ulang path itu segera (fix
     yang regresi / gate dicabut / flag menyala). Catat `[ANOM-xx]`.
   - **Host/endpoint baru** → masuk `surface.txt` (scope check dulu) → antrean `NEXT.md`.
   - **Tech drift** → cek skill framework yang kini relevan (`routing.md`).
   - **Aset hilang** → catat sebagai sinyal decommission di `HUNT_LOG.md`, bukan lead.
4. Diff kosong → target tidak bergerak: perluas sumber recon atau pindah target; jangan ulang
   hunt penuh.
5. Setelah patch laporan: diff + uji sibling (`/v1/` vs `/v2/`, method lain, endpoint
   saudara) — tabel A→B di `/hunt-chain`.

**Kadens.** Continuous-scope: harian/mingguan. Target sekali jalan: sebelum sesi kedua.
Memori lintas engagement (opsional, opt-in) lewat `/hunt-pickup` (`hunt_memory.py`).

**Batas.** Flip status/tech drift = **lead**, bukan temuan; tetap lewat alur
`validation.md`. Snapshot berisi data recon — jangan di-commit ke repo publik.

**Gate yang memeriksa.** `probe_audit.py` (`HOST-UNSWEPT`/`HOST-UNTOUCHED` untuk host baru),
`hunt_gate.py` (item terbuka dari antrean baru).

**Rujukan.** `resources/regression-hunting.md` (versi lengkap, CC BY 4.0 Claude-BugHunter) ·
`surface.md` · `closeout.md`.
