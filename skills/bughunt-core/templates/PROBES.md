# PROBES — Ledger per unit surface (explore-first, lalu lantai kelas)

Salin satu seksi di bawah ini ke `PROBES.md` di direktori target **per unit
surface** (satu host / app / fitur). **Urutannya penting** (kontrak §25,
`methods/explore-first.md`):

1. **OBSERVE** unit itu: view-source, JS bundle + source map, endpoint/spec,
   sink, GTM/dataLayer, flow & state, integrasi, error/header, playbook produk.
2. **MODEL:** satu baris (≥80 karakter, tanpa `|`).
3. **HYP** ≥3, spesifik target, masing-masing `(dari: <observasi>)`.
4. **ANOM** untuk setiap respons yang menyimpang.
5. Baru **lantai kelas** (`hunt-checklist` M1–M17) untuk menutup sisa.

Daftar lantai = cakupan MINIMUM yang diaudit gate, **bukan batas eksplorasi**.
Matriks terisi penuh tanpa satu pun HYP/ANOM = tanda hunt kaku.

Status:
- `OPEN` / `PARTIAL` → masih bisa dikerjakan (gate akan menahan klaim selesai).
- `HIT` → terbukti + PoC. `DEAD` → negatif + bukti. `N-A` → tidak applicable + alasan.
- `PARKED` → digilir dulu, wajib tulis syarat lanjut; tetap dihitung belum selesai.
- `DEAD`/`N-A` tanpa alasan nyata atau `E-<n>` ditolak gate (`NO-REASON`).
- `AUTH-BLOCKED` → residual: butuh akun yang tidak diizinkan PROGRAM-RULES.
  BUKAN "sudah diuji"; tidak memaksa loop, tetapi wajib dicatat di residual risk.

Aturan keras:
- Tembok akses `401/403/405/406/429` tidak boleh ditutup tanpa disposisi `[WALL-xx]`
  ber-`E-<n>` yang host/path-nya cocok. Uji bounded dulu (≥2 keluarga relevan +
  kontrol negatif). `MUT n/N seed=<seed>` hanya untuk sweep dalam dan hanya sah
  bila `n` = jumlah record evidence yang benar-benar ada. `MUT 40/40` bukan default.
- `NOVELTY: 20/20 seed=<4hex>` adalah sinyal kekakuan (dicetak di laporan/antrean),
  bukan syarat PASS. Tetap dijalankan sekali per target sebelum klaim selesai.

## <unit surface> — <tanggal>
ACCESS_MODE: <RICH|PARTIAL|UNAUTH> | scope: <in-scope|out-of-scope> | baseline: random-path = <kode/isi ringkas>

### Model (wajib — satu baris `MODEL:`, tanpa `|`, ≥80 karakter)
Contoh format (fenced, tidak dihitung audit — tulis versi nyata di luar fence):
```text
MODEL: app.target.com — SPA React; aktor guest/user/admin (role dari JWT claim r); data invoice+payout; trust: merchant_id dari body, harga dihitung client; state draft→paid via webhook; output ke email+PDF; asumsi dev: route admin cukup disembunyikan di bundle
```

### Hipotesis dari pemahaman (≥3, spesifik target, wajib `(dari: …)`)
```text
- [HYP-01] app.target.com POST /api/v2/payouts percaya merchant_id dari body → payout ke merchant lain (dari: main.js fetch payout + MODEL trust) | OPEN | YYYY-MM-DD
- [HYP-02] app.target.com /internal/export hanya dijaga `if (role==='admin')` di bundle (dari: chunk-admin.js route table) | OPEN | YYYY-MM-DD
- [HYP-03] app.target.com tag GTM Custom HTML menulis utm_content ke DOM (dari: gtm.js?id=GTM-XXXX tag 14) | OPEN | YYYY-MM-DD
```

### Anomali (setiap penyimpangan dari baseline/ekspektasi)
```text
- [ANOM-01] app.target.com /api/v2/users?id=1e0 → 200 + 2 objek (normal 1) | OPEN | YYYY-MM-DD
```

### Lantai kelas (minimum — bukan batas; isi setelah HYP)
- [IDOR-1] ganti ID→akun lain | OPEN | YYYY-MM-DD
- [XSS-2] stored di nama | OPEN | YYYY-MM-DD
- [SSRF-3] param url= | OPEN | YYYY-MM-DD
- [INJ-CLIENT] XSS/HTMLi/DOM/postMessage/prototype/CSS | OPEN | YYYY-MM-DD
- [INJ-SERVER] SQLi/NoSQLi/SSTi/CMDi/XXE/SSRF/LFI/deser/smuggling | OPEN | YYYY-MM-DD
- [IV-12] 12 sumbu input-validation pada input utama | OPEN | YYYY-MM-DD
- [BIZLOGIC] price/qty/coupon/workflow-skip/race pada flow anonim | OPEN | YYYY-MM-DD
- [REDOS] validator/param panjang berulang (bounded 1–2 req) | OPEN | YYYY-MM-DD
- [SATELIT-IDOR] route oracle verb Allow pada path ini | OPEN | YYYY-MM-DD
- [SATELIT-IV] sumbu input-validation (type/coercion) pada input utama | OPEN | YYYY-MM-DD
- [SATELIT-URL] quick SSRF+redirect (bila ada param URL) | OPEN | YYYY-MM-DD
- [ERROR-FF] force error + feature/flag/beta/debug/experimental | OPEN | YYYY-MM-DD
- [WALL-01] app.target.com /api/ws/kunden | FAILED | families: path-encoding, method | E-12 | YYYY-MM-DD
- [BTF x/12] flow <nama>: BTF-6 forged-state · BTF-7 cross-account · BTF-12 unauth + 1 negative space | OPEN | YYYY-MM-DD

## Coverage matrix (per asset/endpoint)

| Asset/Endpoint | ✅ Fully | 🔄 Partial | Bypass 401/403 (result) | ⏳ Needs deeper | ⚠️ Residual risk |
|---|---|---|---|---|---|
| <host/path> | <kelas tuntas> | <kelas berjalan> | BYPASSED / FAILED / AUTH-BLOCKED / MUT n/N | <kelas belum> | <alasan + next probe> |

Status hidup: ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority ·
⚠️ Residual risk. Update minimal tiap 5 siklus (skills/bughunt-core/methods/closeout.md/§0I-6).

## Contoh baris terisi (referensi format — fenced, tidak dihitung audit)

```text
MODEL: api.example.com — API REST v1/v2 untuk SPA; aktor guest/user; data profil pelanggan (kunden); auth via middleware path-prefix /api/ws; asumsi dev: filter path cocok dengan routing
- [HYP-01] api.example.com filter auth mencocokkan path mentah, router menormalisasi → varian encoding lolos (dari: 401 di /api/ws/kunden + 200 di /api/ws/health) | HIT (poc-kunden_20261201.json) | 2026-12-01
- [ANOM-01] api.example.com /api/ws/kunden;x → 404 bukan 401 (beda perilaku filter) | HIT (mengarah ke HYP-01) | 2026-12-01
- [XSS-2] stored di nama | HIT (PoC: poc-xss-nama_20261201.png) → triage | 2026-12-01
- [IDOR-1] ganti ID→akun lain | DEAD (403 konsisten; lihat [WALL-01] E-14) | 2026-12-01
- [SSRF-3] param url= | N-A (tidak ada param URL di surface ini) | 2026-12-01
- [WALL-01] api.example.com /api/ws/kunden | BYPASSED | families: path-encoding | E-15 | 2026-12-01
NOVELTY: 20/20 seed=7f3a
- [NOV-01] HTTP sibling /api/ws/* tanpa middleware auth | HIT (200 JSON) | 2026-12-01
```
