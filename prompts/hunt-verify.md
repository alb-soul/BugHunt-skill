---
description: Verifikasi independen temuan sebelum lapor. Usage: /hunt-verify <dir-target>
---

# /hunt-verify

Verifikasi berjalan di **konteks baru** (subagent/sesi baru; model berbeda bila harness
mendukung). Beri verifikator hanya catatan temuan (`findings/F-xx.md`) + artifact + ledger
yang relevan — **tanpa** riwayat hunt atau kesimpulan hunter.

1. `python3 ../skills/bughunt-core/scripts/hunt_verify.py <dir-target> --strict` → `VERIFY.md`.
   Default memeriksa semua HIT (evidence ber-ID + host/path cocok) dan semua `findings/*.md`
   (skema front-matter), plus sampel DEAD.
2. Cocokkan klaim dengan bukti: batas yang dilanggar, jalur sah, intent + sumber, korban,
   kontrol (normal/uji/negatif), rung, tangga eskalasi, langkah replay.
3. `--replay` hanya menjalankan file `poc-Fxx-replay.*` yang diberi tanda `# READ-ONLY`;
   hasilnya dicatat sebagai evidence baru (ID baru), bukan menimpa yang lama.
4. Output per temuan: `verified` / `disproven` / `needs-evidence`. Baris `WEAK`/`FAIL` =
   butuh bukti, **bukan** temuan. Tanpa `VERIFIED`, jangan menulis klaim severity final.
