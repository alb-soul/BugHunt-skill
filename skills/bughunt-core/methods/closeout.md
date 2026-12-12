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
   - Jangan pindah target/permukaan selama `NEXT.md` masih punya item actionable.
   - **Checkpoint tiap ±25 probe:** update `NEXT.md`/`HUNT_LOG.md`, audit ulang
     (`probe_audit.py . --all --next 15`), isi ulang antrean, **lanjut**. Checkpoint ≠ berhenti.
   - Antrean tidak boleh lapar: `NEXT.md` wajib ≥3 probe yang bisa jalan tanpa user; item
     bersyarat (akun/device/VPN) masuk "Butuh user", bukan antrean.
   - STOP hanya: gate PASS · blocker keras · user meminta · konteks penuh (handoff).
2. **Surface Completion Gate** — klaim exhausted hanya bila **semua**:
   - `hunt_gate.py .` → `GATE: PASS token=<…>` + `AUDIT.json`: 0 `HOST-SWEEP`/
     `HOST-UNSWEPT`/`HOST-UNTOUCHED`, 0 `COVERAGE-GAP`, 0 `QUEUE-STARVED`, 0 `OPEN`
     (termasuk HYP/ANOM), 0 `DEPTH`, 0 `UNDERSTAND`, 0 `PRIMITIVE`/`ESCALATE`; residual
     `AUTH-BLOCKED` ber-bukti.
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
   - Setiap 401/403/404 mencurigakan punya hasil kategori bypass (`BYPASSED`/`FAILED`/
     `AUTH-BLOCKED`/`sweep MUT`), bukan `NOT TESTED`.
   - **Open-set pass selesai:** `NOVELTY: 20/20 seed=<4hex>` + 20 baris `[NOV-xx]`.
   - 0 secret/token mati tanpa endpoint pemakainya + 1 probe; 0 temuan manual tanpa
     triage/PoC; 0 nuclei medium/high tanpa review; semua hipotesis Tier-1 berstatus + bukti.
   - 0 host tanpa status scope; tiap finding punya catatan second-order/chain; tiap finding
     sudah re-triage setelah chain + verifikasi independen.
   - `PHASE0-INVENTORY.md` + coverage matrix + residual risk terisi.
   Jika belum → **LANJUT. Jangan tanya.**
3. **Open-set pass (sekali per target, sebelum klaim exhausted).** Tulis 20 hipotesis **dari
   nol** tanpa membuka skill/template/`PROBES.md` — dari teknologi, respons aneh, intuisi
   arsitektur, atau "kalau saya developer malas, di mana saya lupa?". Simpan sebagai baris
   nyata di luar blok kode:
   `NOVELTY: 20/20 seed=<4hex>` + `- [NOV-01] … | DEAD (bukti: req-123.log) | <tanggal>`.
   Hipotesis yang sudah ada di matriks/skill tidak dihitung — ganti baru. Tiap hipotesis butuh
   bukti request/response nyata. Temuan meta (kelas baru) → `RADAR.md` + `hunt-news.md`.
   Gate `--depth` menandai `NOVELTY` hilang/<20/`[NOV-xx]` <20.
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
8. **Runner.** `hunt_runner.py` berhenti sebagai **PAUSED** saat batas safety/stale/gagal;
   PAUSED bukan `GATE-PASS`. Setelah compaction, aksi pertama = `hunt_gate.py`.

**Yang dicatat di ledger.** `NEXT.md`, `HUNT_LOG.md`, `PROBES.md`, `RADAR.md`, `DEADENDS.md`,
`PHASE0-INVENTORY.md`, `RECON-NOTES.md`, `RESIDUALS.md`.

**Gate yang memeriksa.** `hunt_gate.py` (penentu PASS; menulis `AUDIT.json`), `probe_audit.py
--all` (item di atas), `hunt_verify.py` (sebelum lapor).

**Rujukan.** `validation.md` (klaim/verify) · `surface.md` (sweep/baseline) · `flow-abuse.md`
(BTF/INJECTION-MAP) · `resources/tech-playbooks.md`.
