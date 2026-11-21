---
description: Scaffold state file hunt (PROBES, INJECTION-MAP, NEXT, DEADENDS, HUNT_LOG) sebelum mulai probing
argument-hint: "[direktori-target] [daftar-surface]"
---
Buat kerangka state hunt di `${1:-direktori kerja saat ini}`, untuk surface `${2:-turunan dari recon yang ada}`.

**Kenapa ini wajib lebih dulu:** kontrak `hunt-core` §0D dan `hunt-checklist` M1–M17 hanya bisa ditegakkan kalau ledger-nya ada. Extension `hunt-gate` membaca `PROBES.md` / `INJECTION-MAP.md` / `NEXT.md`; tanpa file itu, tidak ada yang bisa memblokir klaim "selesai".

**Langkah**
1. Tentukan direktori target. Kalau belum ada, buat. Jangan menimpa file yang sudah ada — kalau ada, lanjutkan dengan `/hunt-resume` dan beri tahu saya.
2. Kumpulkan unit surface: host/endpoint/fitur dari `surface.txt`, hasil recon, atau argumen `$2`. Kalau kosong, ambil dari recon di direktori kerja; kalau tetap kosong, tulis satu unit `<TBD>` dan beri tahu saya.
3. Buat file berikut (salin struktur dari `../skills/_shared/templates/`):
   - `PROBES.md` — satu seksi per unit surface. Isi baris dari matriks `hunt-checklist` yang **applicable** saja: `IDOR`, `INJ-CLIENT`, `INJ-SERVER`, `IV-12`, `BIZLOGIC`, `REDOS`, `BYPASS-401/403`, `BTF x/12`, `ERROR-FF`, plus `SATELIT-*` bila surface menyentuh ID/URL/input. Setiap baris diberi status `OPEN` + tanggal. Jangan menyalin placeholder `OPEN/HIT/DEAD/N-A` apa adanya — tulis `OPEN`.
   - `INJECTION-MAP.md` — header tabel (`# | Entrypoint | Param | Sink | Sanitizer | Reachability | Runtime endpoint | Status`). Kosongkan baris sampai sink ditemukan; setiap sink baru ditambahkan sambil jalan.
   - `NEXT.md` — 5 probe berikutnya yang konkret (bukan "test semua").
   - `DEADENDS.md` — kosong dengan header.
   - `HUNT_LOG.md` — header `timestamp | cmd | hasil`.
   - `PHASE0-INVENTORY.md` — dari `../skills/_shared/templates/PHASE0-INVENTORY.md`, isi scope + tech + prioritas.
   - `surface.txt` — daftar host/endpoint.
4. Verifikasi: jalankan `python ../skills/_shared/scripts/probe_audit.py <dir>`. Harus melaporkan `LEDGER: ...` dan `OPEN: <n>` (n > 0 wajar di awal). Kalau keluar `no-ledger`, berarti file belum tersimpan di path yang benar — perbaiki.
5. Ringkas: daftar file yang dibuat, jumlah baris OPEN per unit surface, dan probe pertama yang akan dijalankan.

**Aturan**: tulis hanya `poc-*` untuk artefak bukti; jangan menyentuh aset di luar scope yang tercatat di recon.
