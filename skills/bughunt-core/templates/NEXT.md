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
- Bypass 401/403 terakhir: <endpoint> → <BYPASSED/FAILED/MUT n/N/AUTH-BLOCKED/NOT TESTED>
- MUT sweep: <n>/40 varian untuk <endpoint> (seed <hex>) — <belum | selesai>
- Open-set pass (§0D-2): NOVELTY <x>/20 seed=<hex> — <belum | selesai>
- Expansion round terakhir: #<n> → +<A> host baru, +<B> endpoint baru
- Host sweep (`hosts.tsv`): <tanggal> — LIVE <n> · unik P1/P2/P3 <a>/<b>/<c> · disentuh <x>/<y> · NO-DNS/NO-HTTP <m>
- Base recon (`ROUTES.tsv`): <n> pola · OPEN <a> · LEAD <b> · JS belum dianalisis <c>
- Port (`ports.tsv`): <x>/<y> host dicek · Origin (`origin.tsv`): <x>/<y> host ber-CDN dicek
- Scope dibaca ulang dari policy: <tanggal> — aset baru: <tidak ada | daftar>
- Konvergensi: <belum | tercapai (surface 2 round nol + batas ber-evidence + 0 lead anonim OPEN)>

## Probe berikutnya (prioritas, dijalankan atas-ke-bawah)
> Isi dari `probe_audit.py . --all --next 15` (NEXT-QUEUE). Minimal 3 item harus
> bisa jalan SEKARANG tanpa user. Item "butuh akun/device/VPN/izin" → bagian
> "Butuh user" di bawah, BUKAN di sini (audit: `QUEUE-STARVED`). Checkpoint tiap
> ±25 probe: isi ulang antrean, lalu lanjut — tidak ada budget.
> **Ringkasan/berhenti hanya setelah `hunt_gate.py .` → `GATE: PASS` (+ token);
> jangan pernah pipe gate ke `tail/head`.**
<!-- Contoh — hapus komentar dan ganti dengan probe nyata:
1. `api.example.com` `/api/v1/users/{id}` — kelas: IDOR — ide: ganti id +1
2. `api.example.com` `/api/ws/kunden` — kelas: batas — ide: path+method, bounded
3. `www.example.com` `/search?q=` — kelas: XSS — ide: `<img src=x onerror=...>`
4. `api.example.com` `/v1/export` — kelas: IDOR — ide: tenant B
5. `www.example.com` `/login` — kelas: OAuth — ide: redirect_uri
-->

## Sedang digali
- <surface> — hipotesis: <...> — tes berikutnya: <...>

## Antrean surface baru (§0E-2 — WAJIB scooped dalam siklus yang sama)
> Tiap item WAJIB: scope check → baseline (kalau host) → 1 vuln class → masuk probe di atas.
> Tidak boleh menggantung >1 siklus.

| Item | Tipe | Sumber (provenance) | Scope | Baseline | Kelas | Status |
|---|---|---|---|---|---|---|
| `<host/endpoint>` | host/endpoint/param/key | js/response/error/robots/oauth | in/out | <kode> | <kelas> | <antre/baseline/dihunt> |
| ... | | | | | | |

## Butuh user
- [ ] <kredensial/akun/scope/...>
