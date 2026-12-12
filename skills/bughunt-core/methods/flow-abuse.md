# flow-abuse — BTF, INJECTION-MAP, negative space (inline)

**Kapan dipakai.** Begitu sebuah endpoint ber-state disentuh, atau sebuah sink ditemukan
di kode/JS/spec. **Inline dalam batch probe yang sama**, bukan fase terpisah dan bukan
"nanti di akhir".

**Langkah.**

1. **FLOW-MAP — catatan kerja 5–8 baris** saat pertama menyentuh flow (bukan dokumen):
   `# | state | transisi (request) | guard di server? | guard hanya di client? | side effect | trust boundary`.
   Dua kolom terakhir yang paling sering menghasilkan temuan: nilai apa dari client, dan
   kontrol mana yang hanya ada di UI.
2. **BTF — 12 mutasi break-the-flow**, tiap mutasi request nyata, bukan ide:

   | # | Mutasi |
   |---|---|
   | BTF-1 | Skip step — lompat ke endpoint state akhir (`/checkout/success`, `/verify/complete`) |
   | BTF-2 | Reorder — tukar urutan (bayar sebelum pilih alamat, verifikasi sebelum OTP) |
   | BTF-3 | Replay — kirim ulang request sukses 2–3× (double credit/kupon/refund) |
   | BTF-4 | Parallel/race — 2–10 request serentak pada batas saldo/kuota/stok (bounded) |
   | BTF-5 | Out-of-order async — callback/polling/queue dipicu sebelum state siap |
   | BTF-6 | Forged terminal state — `status=completed`, `paid=true`, `role=admin`, `verified:true` |
   | BTF-7 | Cross-account state — token/state/nonce/flow_id/order_id akun A dipakai di sesi B |
   | BTF-8 | Partial completion — tinggalkan di tengah, lanjut dari sesi/device lain |
   | BTF-9 | Numeric abuse — negatif/nol/desimal/besar/overflow/pembulatan/unit mismatch |
   | BTF-10 | Downgrade/upgrade — cancel/refund setelah benefit terpakai; upgrade tanpa bayar |
   | BTF-11 | Stale/expired — token/OTP/link/session kedaluwarsa diuji ulang setelah logout/ganti password |
   | BTF-12 | Unauthenticated transition — endpoint transisi tanpa cek auth sendiri |

   **Minimum:** semua endpoint ber-state dapat **BTF-6, BTF-7, BTF-12 + 1 probe negative
   space**. Flow uang/identitas/role: **12/12** wajib berstatus. Flow lain dianggap belum
   diuji bila ≥6 dari 12 tanpa status. `N-A` wajib beralasan.
3. **Pemicu per tipe endpoint** (di atas minimum): login/OTP/MFA → BTF-1 skip 2FA, BTF-11
   stale OTP, BTF-3 replay · checkout/uang → BTF-3/4/9 · langganan/plan → BTF-10/8 ·
   invite/role → BTF-7/4 · upload → BTF-9 size/type + negative space MIME · OAuth → BTF-7
   `state`, BTF-11 stale code · CRUD ber-ID → BTF-7 ID akun lain, BTF-6 field forged ·
   JWT/session → BTF-11 expired, BTF-12 tanpa cookie.
4. **INJECTION-MAP (`SOURCE-MAP.md`) — satu file, jangan duplikasi.** Satu baris = satu
   hipotesis injeksi:
   `# | entrypoint | param | sink | sanitizer | reachability | runtime endpoint | status`.
   - Baris `Sanitizer = TIDAK`/`TAK-YAKIN` **wajib** jadi probe runtime; `UNTESTED` menahan
     gate.
   - `Sanitizer = ADA` hanya boleh `DEAD` bila efektivitasnya dibuktikan (baca kode:
     allowlist? parameterized? encoding sesuai konteks?), bukan "framework biasanya aman".
   - Entrypoint tak reachable dari UI tetap masuk peta (worker, cron, queue consumer,
     admin route, internal API) — justru yang sering luput.
   - Lead yang sering terlewat: param tersembunyi (`debug`, `dry_run`, `internal`, `fields`,
     `include`, `expand`, `sort`, `limit`, `locale`, `redirect`); diff validasi path vs query
     atau v2 vs v1; header ke sink (`User-Agent`, `Referer`, `X-Forwarded-*`,
     `Accept-Language`); sink non-route (template email/PDF, log, filename, webhook URL,
     cache key, SSRF target, deserialization); spec drift (field ada di schema tapi tidak
     di UI).
5. **Negative space — cari absennya kontrol**, bukan pesan error. Tabel:
   `sink/aksi | kontrol yang diharapkan | ada? | probe pembuktian` (contoh: `POST /orders`
   hitung total di server; `GET /invoices/:id` ownership; `PATCH /user` allowlist field;
   `POST /invite` rate limit + kapasitas; `GET /search?q=` parameterized; output HTML
   encoding; multi-tenant `tenant_id` dari sesi).

**Yang dicatat di ledger.** `BTF x/12` per flow + status tiap mutasi (HIT/DEAD/N-A + bukti)
di `PROBES.md`; baris `INJECTION-MAP.md` + status; `DEADENDS.md` untuk dead-end.

**Gate yang memeriksa.** `probe_audit.py --all` (baris OPEN / `INJECTION-MAP` `UNTESTED`
untuk sanitizer TIDAK/TAK-YAKIN) dan gate closeout `methods/closeout.md`
(BTF x/12, BTF-6/7/12 + NS, 401/403 berstatus, DEAD ≥2 teknik).

**Anti-pola (dilarang).** "Sudah dicoba di UI" · "403 berarti aman" · "tidak ada kolom input
jadi tidak ada injeksi" · "hanya GET" · "tombolnya disabled" · "framework aman" · "ikuti
alur dulu, BTF nanti".

**Rujukan skill.** `source-audit` (taint dalam) · `restricted-bypass.md` · `security-arsenal`
(payload) · `input-validation` (12 sumbu) · `web2-vuln-classes` (business logic) ·
`hunt-shadow-api` (versi/shadow API) · `evidence-hygiene` · `validation.md` (triage).
