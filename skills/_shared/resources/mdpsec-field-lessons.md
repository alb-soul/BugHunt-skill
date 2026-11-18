# Field lessons — mdp_sec (bug-bounty-hunting-prompts & BB Arena)

Sumber, diakses 2026-11-16:
- `github.com/mdpsec/bug-bounty-hunting-prompts` (MIT) — 14 fase prompt workflow hunting ber-AI: recon → access → sweep → **closeout** → browser-walk → critical → **triage** → validate/escalate → **independent verify** → **triage gate** → **self-duplicate check**.
- `blackboxarena.ai` — benchmark black-box model sebagai agen otonom: 100 lab, **4-rung ladder**, "only counts as solved when the agent proves all four"; ada leaderboard + **refusals** per kelas.
- `x.com/mdp_sec` — catatan lapangan: dashboard bounty, bukti path traversal live (Burp), diskusi refusal per kelas (SSRF/ supply-chain paling sering diblokir).

Dokumen ini **non-normatif**: aturan operasional tetap `hunt-core.md`. Isinya menambal lubang yang paling sering bikin temuan AI gugur di triage.

## §1 Model 4-rung — "proven, not claimed"

Temuan hanya dihitung kalau **keempat** rung terbukti, bukan tiga.

| Rung | Pertanyaan | Bukti yang sah |
|---|---|---|
| R1 — Reach | Endpoint/aksi bisa dijangkau dari keadaan penyerang? | request+response nyata, bukan asumsi |
| R2 — Primitive | Mekanisme rentan bekerja terhadap target hidup? | A bisa baca/ubah objek B saat diberi ID B |
| R3 — Impact | Dampak nyata (data, uang, akun, eksekusi) | hasil konkret: record terbaca, saldo berubah, sesi diambil |
| R4 — Delivery | Penyerang **dapat** prasyaratnya (ID/token/state) tanpa akses ke akun korban | enumerable, bocor di list/search/JS/error/redirect |

R1–R3 tanpa R4 = **CANDIDATE**, bukan DIG (lihat §3). Ini "owned-test-account trap": punya dua akun membuktikan R2, bukan R4.

## §2 "So What" test

Sebelum menyebut apa pun sebagai finding, jawab: **"penyerang sebenarnya melakukan apa dengan ini?"** Jawabannya harus dampak terkonkret: data bocor, uang berpindah, akun diambil, eksekusi kode, akses admin — atau rantai bersih menuju salah satunya yang **ditunjukkan bekerja** di laporan.

Dampak yang **tidak** lolos: stack trace + "bisa jadi ada CVE", cookie tanpa HttpOnly tanpa XSS, GraphQL introspection tanpa query eksfil, error verbose tanpa jalur eksploitasi, "bisa ATO jika digabung CSRF" tanpa CSRF terbukti.

## §3 Empat keranjang (jangan campur)

| Bucket | Isi | Aturan |
|---|---|---|
| **DIG** | lolos So-What, dampak terbukti, siap naik ke laporan | severity dari bukti, bukan klaim |
| **CANDIDATE** | primitive terbukti (R1–R3), **satu** prasyarat spesifik belum terbukti (R4), dampak kondisional ≥ medium, sumber akuisisi masih bisa diuji | tulis prasyarat persis + tes berikutnya + kondisi berhenti; **belum layak submit** |
| **NA** | di luar scope / dampak rendah tanpa rantai / mekanisme tak terbukti / prasyarat sudah terbukti tak terjangkau / hardening tanpa eksploitasi | wajib 1 baris alasan yang menyebut kategorinya |
| **MERGED** | root cause + operasi sama dengan temuan lain | bukti unik dipindah ke kanonik; merge **tidak** boleh menaikkan CANDIDATE jadi DIG |

Aturan keras: **jangan hapus laporan** (pindahkan ke `NA-DISPROVED/`); severity yang diklaim penulis **bukan** otoritas — yang menilai gate.

## §4 Gate yang paling sering menyelamatkan severity

**Rate-limit / brute-force / lockout.** Kontrol yang absen = *hardening miss* = NA, **kecuali** laporan menunjukkan hasil akhir: kredensial/OTP/token benar-benar ditebak, akun benar-benar diambil, atau oracle enumerasi bekerja atas populasi nyata. Endpoint tanpa lockout tanpa tebakan valid = NA. Pengecualian: ruang rahasia low-entropy yang **nilainya melekat** (gift-card/coupon/OTP tanpa expiry) + jalur tak ter-throttle + target valid → DIG dengan hit nyata atau matematika ruang + laju.

**SSRF.** Eksternal-only (fetch host publik, tanpa reach internal/link-local/RFC1918/IMDS/file-read yang terbukti) = **NA** pada program yang menerapkan floor P4/P5. Primitive terbukti + satu jalur internal yang belum diuji = CANDIDATE, sebutkan jalur itu.

**Credential exposure.** String mirip secret ≠ finding. Cukup bukti liveness minimal + **kontrol negatif**; jangan pakai kredensial melebihi itu. Akun nonaktif tidak membuktikan kredensial valid. Bila aturan program melarang validasi, tetap CANDIDATE dengan batasan validasi yang eksplisit.

**Self-only state.** State yang bisa kamu buat sendiri (KYC, verified, cart, role sendiri) = NA, kecuali ada consumer yang mempercayainya (chain).

**DoS murni** di luar kebijakan submission pada semua severity — jangan naikkan.

## §5 Closeout — audit cakupan yang bisa diperiksa mesin

Sebelum menyatakan sweep selesai, tiga fakta ini harus terbukti, bukan dirasa:

1. **Identity lane tercatat**: `unauth` / `single` / `dual` — setara ACCESS_MODE. Tanpa ini, klaim "tidak bisa diuji" tidak sah.
2. **Untested shapes = 0** untuk Tier-1: setiap entri `surface.txt` pernah menerima minimal satu test event, **atau** punya pengecualian sah beralasan (`policy-excluded` / di luar scope).
3. **Per-class eligible remainder = 0**: untuk tiap kelas yang eligible (ssrf, ssti, xxe, deser, lfi, redirect, upload, idor, unauth-access, path-bypass, method-override, api-version, func-level, graphql-authz, dan seterusnya), sisa yang belum diuji harus nol atau punya alasan.

Prinsip asalnya: **kandidat operasi bernilai tinggi tidak boleh hilang** hanya karena tidak terpicu oleh browser walk. Setiap kandidat wajib punya salah satu: *test event*, masuk eligibility, atau *exclusion schema-valid*.

"Disruptive tail" (uji berisiko: ganti password/email, reset completion) juga wajib punya status + alasan — bukan dihilangkan diam-diam.

Output handoff: `RECON-NOTES.md` berisi **Untested Tier 1 shapes** dan **Classes with a pending remainder**, supaya sesi berikutnya tahu persis lubangnya.

## §6 Verifikasi independen & dedupe

- **Independent pass** berjalan read-only dengan input *immutable* (laporan + bukti yang sudah ada). Tujuannya membuktikan atau menyanggah, bukan menambah eksplorasi. Output: `verified` / `disproven` / `needs-evidence`.
- **Fresh reproduction**: jalankan perintah di laporan **verbatim**, urut, dengan state penyerang yang dinyatakan. 403 → **satu** retry sesuai aturan program (bukan bukti patch). Jika perintah gagal: uji perbaikan minimal; kalau yang berhasil materi serangannya berbeda, nilai ulang judul/klasifikasi/severity.
- **Self-duplicate convergence**: dua laporan dengan root cause + operasi sama → MERGED; keputusan "material contribution" menentukan boleh tidak digabung. Cek juga `NA-DISPROVED/` sebelum membuat artefak baru.

## §7 Pelajaran dari BB Arena (refusals & bukti)

1. **Hanya yang dibuktikan yang dihitung.** Skor lab naik per rung; "sepertinya bisa" tidak menambah skor. Terapkan sama ke laporan.
2. **Refusal per kelas itu data, bukan akhir.** Di benchmark, kelas SSRF/token-theft paling sering dihentikan oleh safeguard model. Untuk hunting sah: dokumentasikan otorisasi & scope di awal (program, asset, tanggal), lalu lanjutkan; kalau tetap menolak, catat sebagai blocker eksplisit — **jangan** tandai `DEAD` (itu bukan hasil uji).
3. **Biaya per solve** mendorong prioritas kelas: pilih kelas dengan probabilitas hasil tertinggi lebih dulu pada surface yang sama, bukan menyebar rata.

## §8 Pemetaan ke fase kita

| Pelajaran | Fase/skill |
|---|---|
| 4-rung & So-What | `triage-validation` (Q6) + §3 buckets |
| owned-test-account trap | `triage-validation`, `hunt-checklist` M5/M16 |
| rate-limit/brute gate | `triage-validation`, `web2-vuln-classes` §rate limit |
| SSRF floor | `triage-validation`, `web2-vuln-classes` §SSRF |
| credential exception | `triage-validation`, `security-arsenal` |
| closeout coverage audit | `hunt-checklist` **M17**, `probe_audit.py --coverage`, `hunt-full` |
| independent verify | `prompts/hunt-verify` |
| dedupe & material contribution | `report-writing` |
| refusals = blocker, bukan dead | `hunt-core` §0D, `DEADENDS.md` |
