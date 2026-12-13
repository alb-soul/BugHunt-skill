# FEATURE-CARD — kartu uji per fitur bernilai — <target>

> Pemilik aturan: `methods/feature-map.md` + `methods/restricted-bypass.md`.
> Satu seksi per fitur `high` (uang, identitas, file, share, admin, pesan, export)
> atau fitur yang mengubah state / membawa ID. Nav dan link footer tidak dikartu.
>
> Slot wajib untuk fitur anonim ber-state: **HAPPY** dan **BATAS**. Slot lain
> (OTHER, WEIRD, HIDDEN, AUTH) diisi bila relevan; kosongkan dengan alasan, jangan
> biarkan OPEN. Setiap slot tertutup wajib `E-<n>` yang host/path-nya cocok.
>
> `AUTH-GATED` tidak dikartu di fase anonim. Setelah sesi ada, kartu memakai prosedur
> yang sama — tidak ada metodologi "bypass autentikasi" yang terpisah.

## FEAT-002 — Lacak pesanan (app.example.com POST /track)

- HAPPY: satu aksi normal, simpan request asli | DEAD (E-11) | YYYY-MM-DD
- BATAS: ≥2 keluarga relevan + kontrol negatif (path/method/header/objek/field/type) | FAILED (E-12) | YYYY-MM-DD
- OTHER: ID/file/tenant lain bila ada referensi objek | N-A (tidak ada ID di request) | YYYY-MM-DD
- WEIRD: satu type-confusion dan satu batas | DEAD (E-13) | YYYY-MM-DD
- HIDDEN: satu field yang UI tidak kirim (role/tenant/price/debug/url/file) | DEAD (E-14) | YYYY-MM-DD
- AUTH: request yang sama tanpa sesi, dan dengan sesi lain bila ada | N-A (sudah anonim) | YYYY-MM-DD
