# closeout — STOP, completion gate, open-set pass, handoff

**Kapan dipakai.** Setiap checkpoint (±25 probe), sebelum klaim "exhausted/selesai", dan saat
konteks penuh/interupsi (handoff).

**Langkah.**

1. **Kontrak anti-berhenti (tiap turn).**
   - Setiap respons berakhir dengan probe yang **sudah dijalankan** + hasilnya. Dilarang
     menutup turn dengan ringkasan/daftar "next step" selama masih ada probe feasible.
   - Hipotesis mati hanya setelah **≥2 tes independen**; catat 1 baris `DEADENDS.md`.
   - Finding wajib PoC (request+response nyata).
   - Append tiap aksi ke `HUNT_LOG.md` (timestamp | cmd | hasil 1 baris).
   - **Gilir permukaan, jangan terowongan.** Ikuti urutan antrean (2 pendalaman : 1 permukaan lain).
     Satu lead tanpa kemajuan setelah ±10 probe berbeda sumbu → `PARKED` + syarat lanjut, kerjakan
     item lain, lalu kembali. Jangan pindah **target**, dan jangan tutup lead hanya karena digilir.
   - **Checkpoint tiap ±25 probe:** update `NEXT.md`/`HUNT_LOG.md`, audit ulang
     (`probe_audit.py . --all --next 15`), isi ulang antrean, **lanjut**. Checkpoint ≠ berhenti.
   - Antrean tidak boleh lapar: `NEXT.md` wajib ≥3 probe yang bisa jalan tanpa user; item
     bersyarat (akun/device/VPN) masuk "Butuh user", bukan antrean.
   - STOP hanya: gate PASS · blocker keras · user meminta · konteks penuh (handoff).
2. **Surface Completion Gate** — klaim exhausted hanya bila **semua**:
   - `hunt_gate.py .` → `GATE: PASS token=<…>` + `AUDIT.json`: 0 `HOST-SWEEP`/
     `HOST-UNSWEPT`/`HOST-UNTOUCHED`, 0 `COVERAGE-GAP`, 0 `QUEUE-STARVED`, 0 `OPEN`
     (termasuk HYP/ANOM), 0 `DEPTH`, 0 `WALL`, 0 `FEATURE-GAP`, 0 `UNDERSTAND`,
     0 `PRIMITIVE`/`ESCALATE`, 0 `CHECK` (base recon, route, JS, port, origin, bukti host, alasan
     penutupan, primitif `OPEN`, temuan `CANDIDATE`), 0 `PARKED`; residual `AUTH-BLOCKED` ber-bukti.
   - `hosts.tsv` mutakhir (re-sweep setelah ≥10 host baru); tiap host LIVE unik punya status
     tertutup + playbook tech dijalankan.
   - Tiap host `surface.txt` ≥1 vuln class; 0 param ID/objek belum dites; 0 JS belum
     dianalisis; 0 source/JS/map/APK/CI-CD tersedia belum di-SAST; 0 subdomain baru (<7 hari)
     belum dicek.
   - **2 expansion round terakhir 0 host & 0 endpoint baru**; 0 item surface baru tanpa
     baseline/hunt.
   - Radar A–G applicable HIT/DEAD/N-A; 0 baris matriks (`INJ-CLIENT`/`INJ-SERVER`/`IV-12`/
     `BIZLOGIC`/`REDOS`/`DOS-APP`) applicable masih OPEN.
   - Tiap flow ber-state punya `BTF x/12` (minimum tiga mutasi inti + 1 negative space; flow
     uang/identitas/role 12/12); 0 baris `INJECTION-MAP` `UNTESTED` untuk sanitizer
     `TIDAK`/`TAK-YAKIN`.
   - Setiap 401/403/405/406/429 (atau route bertag tembok) punya disposisi `[WALL-xx]` dengan `E-<n>` yang
     host/path-nya cocok (`BYPASSED`/`FAILED`/`WAF-WALL`/`AUTH-BLOCKED`), bukan `NOT TESTED`
     dan bukan "catat dan lanjut". Anotasi sweep hanya sah bila record evidence mencukupi.
   - **Open-set pass dijalankan sebagai sinyal:** `20/20 seed=<4hex>` + 20 baris
     `[NOV-xx]` dicetak di laporan/antrean; ia bukan syarat PASS dan tidak menahan gate.
   - 0 secret/token mati tanpa endpoint pemakainya + 1 probe; 0 temuan manual tanpa
     triage/PoC; 0 nuclei medium/high tanpa review; semua hipotesis Tier-1 berstatus + bukti.
   - 0 host tanpa status scope; tiap finding punya catatan second-order/chain; tiap finding
     sudah re-triage setelah chain + verifikasi independen.
   - `PHASE0-INVENTORY.md` + coverage matrix + residual risk terisi.
   Jika belum → **LANJUT. Jangan tanya.**
2a. **Mentok surface anonim (definisi untuk gate registrasi).** Surface anonim dianggap
   mentok hanya bila **semua** benar:
   - 2 round ekspansi berturut-turut 0 host, 0 halaman publik, 0 endpoint publik baru.
   - Setiap kontrol yang ter-render di halaman publik ada di `FEATURES.md` dengan lensa
     `rendered`, atau sudah `AUTH-GATED` karena menabrak login sungguhan.
   - Setiap endpoint JS/spec/route tersembunyi sudah diprobe **sekali tanpa cookie**:
     `200 + data` menjadi kartu fitur anonim; `401/403` menjadi `[WALL-xx]`.
   - Setiap tembok akses di surface itu punya `[WALL-xx]` ber-`E-<n>` (bounded, bukan `MUT 40/40`
     untuk semua route) atau `AUTH-BLOCKED` ber-bukti.
   - Fitur anonim yang mengubah state atau membawa ID sudah dikartu (`FEATURE-CARD.md`);
     navigasi murni cukup `nav-only`.
   - 0 lead anonim `OPEN`.
   `AUTH-GATED` **tidak** menggagalkan mentok anonim; ia justru sisa yang boleh memicu
   registrasi setelah policy mengizinkan. Lihat `access.md` gate registrasi.
3. **Open-set pass (sekali per target, sinyal — bukan syarat STOP).** Tulis 20 hipotesis
   **dari nol** tanpa membuka skill/template/`PROBES.md` — dari teknologi, respons aneh,
   intuisi arsitektur, atau "kalau saya developer malas, di mana saya lupa?". Simpan sebagai
   baris nyata di luar blok kode:
   `20/20 seed=<4hex>` + `- [NOV-01] … | DEAD (bukti: req-123.log) | <tanggal>`.
   Hipotesis yang sudah ada di matriks/skill tidak dihitung — ganti baru. Tiap hipotesis
   butuh bukti request/response nyata. Temuan meta (kelas baru) → `RADAR.md` +
   `hunt-news.md`. Gate mencetak sinyal kekakuan; nilai <20 tidak
   menahan PASS.
4. **Audit closeout (coverage).** Tiga fakta harus terbukti: (a) **identity lane** tercatat
   (`unauth`/`single`/`dual`, setara ACCESS_MODE); (b) **untested shapes = 0** untuk Tier-1 —
   tiap entri `surface.txt` pernah menerima test event atau punya pengecualian sah
   (`policy-excluded`/out-of-scope); (c) **per-class eligible remainder = 0** — sisa kelas
   eligible (ssrf, ssti, xxe, deser, lfi, redirect, upload, idor, path-bypass, method-override,
   api-version, func-level, graphql-authz, …) nol atau beralasan. "Disruptive tail" (uji
   berisiko: ganti password/email, reset completion) juga wajib status + alasan.
5. **Coverage matrix & residual risk.** Status: ✅ fully covered · 🔄 in progress · ⏳ pending ·
   🔥 high priority · ⚠️ residual. Kolom minimum: fully/partially tested · bypass attempted
   (result) · needs deeper look · residual risk. Tulis residual eksplisit: area belum tuntas,
   teknik belum dicoba, alasan berhenti (WAF/auth/policy), probe berikutnya.
6. **Buntu = cari jalur lain dulu (≥2 alternatif) sebelum `BLOCKED`.** Email tidak datang →
   provider/resend/flow lain (invite vs reset vs magic link). WAF → `hunt-parser-bypass`/
   `hunt-antibot`. Login gagal → endpoint lama/mobile/versi lain. Tulis alternatif di
   `DEADENDS.md`; "butuh user" hanya setelah itu.
7. **Handoff (konteks penuh/interupsi).** `NEXT.md` ≥10 probe runnable + apa yang sedang
   digali; `RECON-NOTES.md` berisi **Untested Tier-1 shapes** + **Classes with a pending
   remainder**; residual accepted di `RESIDUALS.md` (`ACCEPTED-BY-USER:` +
   `ACCEPTED: PROBES.md:<line>`). Akhiri turn dengan probe terakhir yang dijalankan.
8. **Runner & hook.** Stop hook (`adapters/`) menahan sesi auto selama gate belum PASS; pesannya
   berisi item berikutnya, langsung kerjakan. `hunt_runner.py` berhenti sebagai **PAUSED** saat batas safety/stale/gagal;
   PAUSED bukan `GATE-PASS`. Setelah compaction, aksi pertama = `hunt_gate.py`.

**Yang dicatat di ledger.** `NEXT.md`, `HUNT_LOG.md`, `PROBES.md`, `FEATURES.md`,
`FEATURE-CARD.md`, `RADAR.md`, `DEADENDS.md`, `PHASE0-INVENTORY.md`, `RECON-NOTES.md`,
`RESIDUALS.md`.

**Gate yang memeriksa.** `hunt_gate.py` (penentu PASS; menulis `AUDIT.json`), `probe_audit.py
--all` (item di atas, termasuk `WALL` dan `FEATURE-GAP`), `hunt_verify.py` (sebelum lapor).

**Rujukan.** `validation.md` (klaim/verify) · `surface.md` (sweep/baseline) · `flow-abuse.md`
(BTF/INJECTION-MAP) · `resources/tech-playbooks.md`.
