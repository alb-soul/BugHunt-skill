# NEXT — <target>

> Update minimal tiap 5 siklus. Ini jantung sesi: sesi baru harus bisa lanjut
> hanya dengan membaca file ini.

## Status
- Base recon: `<dir>` — <N> host, <M> endpoint (diinjesti <tanggal>)
- Delta aktif: <X> host, <Y> endpoint baru
- Siklus terakhir: #<n> (<tanggal>)
- Blocker saat ini: <tidak ada | butuh sesi | ...>
- Scope: `scope.json` — <n> in-scope, <m> out-of-scope; terakhir dicek <tanggal>
- Program rules: `PROGRAM-RULES.md` — automation <ya/tidak>, DoS <ya/tidak>, multi-akun <ya/tidak>
- ACCESS_MODE: <RICH | PARTIAL | UNAUTH> — alasan: < bukti >
- UNAUTH_EXHAUSTED: <belum | ya — bukti U1..U8> (gate §0B-3; akun tidak boleh dibuat sebelum `ya`)
- AKUN_DIBUTUHKAN_KARENA: <belum relevan | alasan struktural fitur yang mustahil diuji tanpa sesi>
- Baseline calibrate: <host> → <random path: kode/len> ; <host> → <...>
- Phase 0 inventory: `<path/PHASE0-INVENTORY.md>` — <status>
- Coverage matrix: <x/y asset fully covered> · residual risk: <ringkas>
- Bypass 401/403 terakhir: <endpoint> → <BYPASSED/FAILED/NOT TESTED>
- Expansion round terakhir: #<n> → +<A> host baru, +<B> endpoint baru
- Konvergensi: <belum | tercapai (2 round terakhir nol item baru)>

## Probe berikutnya (prioritas, dijalankan atas-ke-bawah)
1. `<host>` `<endpoint>` — kelas: <idor/ssrf/cache/...> — ide: <payload/hipotesis>
2. ...
3. ...
4. ...
5. ...

## Sedang digali
- <surface> — hipotesis: <...> — tes berikutnya: <...>

## Antrean surface baru (§0E-2 — WAJIB scooped dalam siklus yang sama)
> Tiap item WAJIB: scope check → baseline (kalau host) → 1 vuln class → masuk probe di atas.
> Tidak boleh menggantung >1 siklus.

| Item | Tipe | Sumber (provenance) | Scope | Baseline | Kelas | Status |
|---|---|---|---|---|---|---|
| `<host/endpoint>` | host/endpoint/param/key | js/response/error/robots/oauth | in/out | <kode> | <kelas> | <antre/baseline/dihunt> |
| ... | | | | | |

## Butuh user
- [ ] <kredensial/akun/scope/...>