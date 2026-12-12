# hunt-core — Fondasi Bersama Mode Bug Hunting

Dibaca & diikuti oleh: `/bughunting`, `/hunt-clientside`, `/hunt-serverside`, `/hunt-all`.

---

## §0 — Prinsip Utama (prioritas tertinggi)

### §0A — Legal & Program Context (WAJIB)
Mode ini hanya untuk **pengujian keamanan yang sah & berizin**. Sebelum aksi jaringan apa pun:

1. **Dasar legal** — program publik (BBP/VDP) dianggap mengizinkan pengujian **hanya untuk aset yang tercantum di scope** dan **hanya sesuai policy** program. Jangan menyimpulkan "boleh semua" dari status publik.
   - **BBP** publik (HackerOne, Bugcrowd, YesWeHack, Intigriti, dll.)
   - **VDP** publik (`/security.txt`, `/vulnerability-disclosure-policy`)
   - **CSIRT / instansi gov** (tugas/kontrak/surat)
   - **Pentest berizin** (kontrak/SOW)
   - **CTF / lab resmi** (HackerOne CTF, PortSwigger, dsb.)
   > Target **non-program** (teman/client) butuh izin eksplisit pemilik. Untuk program publik, tetap baca policy dan isi `PROGRAM-RULES.md`.
2. **Scope**: kerja hanya di dalam scope. Di luar scope tidak disentuh. Setiap host/endpoint baru wajib lolos `scope.json` sebelum probe (`skills/bughunt-core/scripts/scope_check.py`).
3. **Rules of engagement**: no DoS jaringan/volumetrik (flooding, DDoS); no exfil massal, no brute-force berlebihan, no aksi merusak, hormati rate-limit & WAF. **App-layer DoS hanya diuji jika `PROGRAM-RULES.md` mengizinkan**, bounded (§0J: 1–2 request per hipotesis, tanpa flooding). Jika policy tidak menyebut → jangan lakukan.
4. **Tolak** bila: target jelas di luar izin, tujuan merusak/ilegal, atau diminta aksi yang melanggar aturan.
5. **Postur defensif**: hasil dipakai untuk perbaikan keamanan pemilik (laporan/remediation), bukan eksploitasi merugikan.

### §0B — Dua Mode Kerja
- **Auto (default):** hunting berjalan mandiri. Agent mengeksekusi berurutan sampai Surface Completion Gate (§0D) lolos, memutuskan lanjut sendiri, mencatat progress via `todowrite` + file state (§0D). Boleh tanya HANYA untuk: scope ambigu (sekali), supply sesi (sekali), izin aksi destruktif, fuzzing besar (§1B).
- **Interactive:** hanya bila user menyebut eksplisit kata `interactive` (atau `manual`). Kerjakan hanya setelah user menyuruh.

> **Catatan:** mode auto BUKAN izin membabi-buta. Semua batasan §1B (fuzzing), §3 (constraints), dan §0A (legal/scope) tetap berlaku penuh.

### §0B-2 — ACCESS MODE (klasifikasi akses, wajib diisi di `NEXT.md`)

Setelah langkah akses (§2.1), tentukan mode dari **bukti**, lalu tulis ke `NEXT.md` sebagai baris pertama. Mode ini menentukan **mana yang diprioritaskan**, bukan apakah hunt jalan.

| ACCESS MODE | Kapan | Prioritas sweep |
|---|---|---|
| **RICH** | ≥2 akun ter-autentikasi + walk menemukan surface ber-auth nyata | Semua kelas. Cross-account penuh (IDOR, mass-assign, workflow) |
| **PARTIAL** | 1 akun, atau walk tipis | Sweep jalan. Kelas cross-account degraded; perkuat single-account + recon statis |
| **UNAUTH** | Tidak ada akun (SMS/KYC/SSO/anti-bot blocking) | Geser ke: bundle & APK secrets, exposed API, admin/metrics/GraphQL, supply-chain, subdomain, **sweep black-boxverbs** (lihat §0F-G) |

> **UNAUTH BUKAN kegagalan.** UNAUTH adalah **titik awal wajib** setiap hunt (lihat §0B-3). Banyak temuan (termasuk critical) berasal dari program yang tidak pernah ada akunnya. Gagal akses = **reprioritaskan**, JANGAN berhenti, JANGAN bubble up ke user kecuali memang butuh kredensial khusus yang tidak bisa dibuat sendiri (§0B).

Contoh baris `NEXT.md`:
```
ACCESS_MODE: UNAUTH | alasan: registrasi butuh SMS, tidak ada nomor riset | konsekuensi: fokuskan black-box verbs + statis
```

### §0B-3 — UNAUTH-FIRST, ACCOUNT-LAST (WAJIB)

**Prinsip.** Akun adalah alat bantu **terakhir**, bukan langkah setup. Registrasi di awal (a) mengubah threat model sebelum surface anonim habis, (b) memicu rate-limit/WAF/flag akun, (c) memboroskan slot akun yang dibatasi program, dan (d) menutupi bug yang justru hanya terlihat tanpa sesi. Urutan baku: **habiskan surface anonim → baru akun**.

**FASE U — wajib lulus sebelum registrasi (tanpa akun):**

| # | Pilar | Bukti minimum |
|---|-------|---------------|
| U1 | Surface inventory | semua host/endpoint/param/JS/subdomain/port masuk `surface.txt`; **setiap host lolos `scope.json`**; baseline per host (§0F-G); route oracle 7 verb (§0F-G2) |
| U2 | Source & pemahaman | semua JS bundle, source map, view-source/config inline, GTM/dataLayer, robots/sitemap/`.well-known`, error response, APK/IPA, extension dianalisis **untuk memahami logika** (route, role/flag client, sink, flow) — bukan hanya grep secret; tiap kandidat secret diuji validitas + scope; tiap host P1/P2 tersentuh punya `MODEL:` + ≥3 HYP berasal-observasi |
| U3 | Restricted bypass | setiap `401/403/405/406/429` dicoba ≥2 teknik saat triage, lalu 7 kategori (§0I-2); route 401/403 butuh **sweep path ≥40 varian** (`mutate_path.py`) sebelum `FAILED`; catat `BYPASSED/FAILED/MUT n/N/AUTH-BLOCKED` + bukti di `PROBES.md` |
| U4 | Misconfig | object storage, debug/actuator/console/`.git`/`.env`/backup, CORS credentialed, cache poison/deception, SSRF/redirect, takeover |
| U5 | Leak & PII | endpoint/response/error/API docs/GraphQL yang mengembalikan data tanpa auth; field over-fetching; objek ID tanpa auth |
| U6 | Unauth action | apply/subscribe/contact/report/upload/reset/enum diuji sebatas write-guard (§0H): non-destruktif, data sendiri, marker `poc-` bila memungkinkan |
| U7 | Infra/network | DNS/CNAME/takeover, port non-web, CI/CD, mobile/extension statis |
| U8 | Konvergensi | 2 expansion round berturut-turut 0 host/endpoint baru; 0 route 401/403 tanpa `MUT n/N`; open-set pass §0D-2 selesai (`NOVELTY: 20/20`); 0 lead surface OPEN yang **bisa diuji anonim**; baris khusus auth = `AUTH-BLOCKED` (bukan `N-A`, bukan closed) |

**FASE U = HUNT AKTIF yang digerakkan PEMAHAMAN, bukan inventaris pasif dan bukan pengisian daftar.** Per unit surface urutannya (`resources/explore-first.md`, kontrak §25):

1. **OBSERVE** — view-source (komentar, hidden input, config inline `__NEXT_DATA__`/`__INITIAL_STATE__`), JS bundle + source map (route tersembunyi, cek role/flag di client, API base/versi, sink DOM, listener `postMessage`, operation GraphQL/WS), endpoint/spec (field schema yang tak dipakai UI), sink → `INJECTION-MAP.md`, GTM/dataLayer/sGTM (tag Custom HTML yang membaca URL/cookie), flow & state (FLOW-MAP), integrasi (OAuth, payment callback, webhook, storage), error/header, i18n/string fitur tersembunyi, playbook produk.
2. **MODEL** — baris `MODEL: <host> …` (fungsi, aktor/role, data, nilai client yang dipercaya server, state, konsumen output, asumsi dev).
3. **HYP** — ≥3 `[HYP-xx] … (dari: <observasi>)` spesifik target; uji dengan request nyata + kontrol negatif.
4. **ANOM** — penyimpangan dari baseline → `[ANOM-xx]` sampai tertutup; pemahaman berubah → perbarui MODEL + HYP baru.
5. **Lantai kelas** — tabel di bawah menutup sisa yang belum tersentuh HYP.

Tabel di bawah adalah **lantai minimum yang diaudit gate, BUKAN ruang lingkup eksplorasi** — hal di luar tabel yang muncul dari pemahaman justru prioritas. Injeksi bisa muncul di mana saja (path, query, body, header, filename, redirect, search/sort, template, GraphQL args, bahkan endpoint tanpa auth), jadi hunt clientside + serverside + business logic berjalan **bersamaan** di fase ini:

| Ranah | Lantai minimum (bukan batas) |
|---|---|
| **Client-side** | reflected/stored/DOM XSS, HTML injection, postMessage origin, prototype pollution, CSS injection, client open redirect, CSP bypass, source map, token storage |
| **Server-side** | SQLi/NoSQLi, SSTi, command injection, XXE, SSRF, LFI/path traversal, deserialization, HTTP smuggling, host-header/cache |
| **Input validation (12 sumbu)** | type/coercion, numeric edge, boundary, size, struktur, lebar array, encoding, whitespace/case, duplicate, nama field, Content-Type, mass assignment |
| **App-layer DoS (hanya jika policy mengizinkan)** | ReDoS/kompleksitas algoritma, array/pagination tanpa batas, deep nesting, type confusion/5xx, decompression/zip bomb, lock/queue/cache contention, export/report/processing mahal |
| **Source/SAST** | Semgrep (multi-language, custom sink), gitleaks/trufflehog (secret), source map/JS bundle, APK/IPA decompile, CI/CD/IaC |
| **Business logic** | price/qty/discount/coupon, workflow skip, race/limit overrun, refund/credit, enum dengan downstream consumer, state machine |
| **Auth flow (tanpa akun)** | OTP/recovery/reset abuse, session/token handling, response tampering, verification bypass, rate-limit bypass |
| **Infra/secret** | exfil via error/JS/source map, validasi scope key, cloud/storage, takeover |

Aturan eksekusi FASE U:
- Tiap baris applicable dicatat di `PROBES.md`: `HIT/DEAD/N-A` + bukti (request/response). "DEAD" hanya setelah **≥2 teknik / 2 family payload**, bukan karena 1 payload ditolak.
- Fokus payload **presisi dulu** (1–2 per hipotesis, bounded); ReDoS/depth/nesting/array-width wajib dibatasi (§1B/§0J) **dan hanya jika `PROGRAM-RULES.md` mengizinkan**. Dilarang flooding/volumetrik atau menghabiskan resource sampai service down.
- Injeksi diuji pada **semua sink yang reachable tanpa auth**; jangan menunggu akun untuk menguji XSS/SQLi/SSTi/SSRF/redirect/ReDoS.
- Business logic diuji pada flow anonim yang bisa dicapai (apply, report, subscribe, reset, claim, upload, checkout publik).
- Klaim `UNAUTH_EXHAUSTED` **tidak sah** hanya karena endpoint sudah didaftar — wajib ada cakupan matriks per surface **dan** MODEL + HYP per host P1/P2 (gate `UNDERSTAND`).
- Matriks terisi penuh tanpa satu pun HYP/ANOM = tanda hunt kaku, bukan tanda tuntas. Kembali ke OBSERVE.

**Gate registrasi — semua harus benar sebelum akun dibuat:**
1. U1–U8 lulus dengan bukti tertulis di `NEXT.md`: `UNAUTH_EXHAUSTED: ya — bukti U1..U8`. Baris `AUTH-BLOCKED` tidak dihitung closed, tetapi dikecualikan dari gate ini (justru itu alasan registrasi).
2. Ada fitur/kelas yang **secara struktural mustahil** diuji tanpa sesi (mis. dashboard employer, cross-account IDOR, resume milik sendiri, workflow ber-state). Tulis satu baris: `AKUN_DIBUTUHKAN_KARENA: <alasan>`.
3. `PROGRAM-RULES.md` menyatakan akun test/multi-akun diizinkan (atau tidak melarang). Jika policy melarang → jangan registrasi; catat `needs-auth-manual`.
4. Tidak ada blokir keras yang membuat registrasi sia-sia (SMS/KYC/undangan/admin-only). Jika ada → `needs-auth-manual`, lanjut surface anonim lain; jangan paksa.
5. Hanya akun self-service (email/password). Akun berbayar/berperan admin butuh izin eksplisit user.

**Larangan tegas:**
- DILARANG menempatkan registrasi di fase setup/Phase 0, atau mendaftar "supaya bisa crawl". Crawl anonim dulu.
- DILARANG mengulang registrasi yang gagal (429/captcha/domain diblokir) lebih dari 1× per cooldown; pivot ke surface anonim.
- DILARANG memakai akun sebagai alasan berhenti menghunt surface anonim yang masih OPEN.
- Yang **tetap boleh** tanpa akun: menguji flow registrasi/login/reset sebagai **attack surface** (enum, OTP, rate-limit, manipulasi respons, verifikasi bypass). Itu unauth testing — bukan pembuatan akun untuk hunting.

**Jika gate belum lulus → lanjutkan fase anonim (Radar A–G). Jangan registrasi.**

### §0C — Aturan Auto-Pivot
1. **Blockir ≠ stop.** WAF/rate-limit/CF → tandai `Blocked`, pivot ke fase/permukaan lain, kembali nanti.
2. **No surface → skip dengan bukti.** Jangan skip tanpa probing (§3).
3. **Satu temuan bukan akhir.** Lanjut semua fase sampai tidak ada yang actionable.
4. **Reuse recon.** Satu kali recon per target, pakai untuk semua fase.
5. **CF block** → gunakan solver/cookie replay bila tersedia; **WAF block + origin IP** → hanya coba via origin jika `PROGRAM-RULES.md` mengizinkan (banyak policy melarang bypass CDN/origin).
6. **Fuzzing besar tetap perlu konfirmasi** — mode auto TIDAK memberi izin membabi-buta menjalankan wordlist besar. Ikuti §1B.

### §0D — Anti-Berhenti & Surface Completion Gate (WAJIB)

**Kontrak eksekusi (berlaku tiap turn selama hunt aktif — lihat §Aktivasi di `AGENTS.md`):**
1. **Turn tidak boleh kosong.** Setiap respons WAJIB berakhir dengan probe yang SUDAH dijalankan + hasilnya. **DILARANG** menutup turn dengan ringkasan/daftar "next step" selama masih ada probe feasible. Ringkasan hanya boleh saat: (a) Surface Completion Gate §0D lolos, (b) blocker valid §0B, atau (c) user bertanya. Selain itu: ambil probe berikutnya dari `NEXT.md`, jalankan, catat hasil.
2. Hipotesis dianggap mati HANYA setelah **>=2 tes independen**; catat 1 baris di `DEADENDS.md`.
3. Finding wajib PoC (request+response nyata). "Could potentially" = dilarang.
4. Tiap **5 siklus**: re-rank surface, tulis 5 probe berikutnya ke `NEXT.md`.
5. Append tiap aksi ke `HUNT_LOG.md` (timestamp | cmd | hasil 1 baris).
6. Jangan ganti target/pindah permukaan selama masih ada item actionable di `NEXT.md`.
7. **Continuous hunt (WAJIB).** Jangan berhenti karena "sudah banyak probe", "sudah dapat beberapa lead", atau "menunggu konfirmasi". Selama masih ada host/endpoint/JS/lead OPEN dan tidak ada blocker valid §0B → **lanjut probe berikutnya dalam turn yang sama**. Auto-hunt berhenti hanya di gate §0D atau blocker keras (kredensial tak bisa dibuat, aksi destruktif, fuzzing besar, scope ambigu).
8. **Checkpoint, bukan budget (v1.6).** Tidak ada batas probe/waktu. Tiap ±25 probe: update `NEXT.md` + `HUNT_LOG.md`, jalankan `probe_audit.py . --all --next 15`, isi ulang antrean, **lanjut**. Batas lama "90 menit / 40 probe" dihapus: di lapangan ia membuat sesi menulis `BUDGET HABIS` dengan 225/236 host belum disentuh dan antrean berisi item "butuh device/akun/VPN" saja. Berhenti hanya: `hunt_gate.py .` → `GATE: PASS` (+ token), blocker keras, user meminta, atau konteks harness hampir penuh (tulis handoff ≥10 probe runnable).
9. **Antrean tidak boleh lapar.** `NEXT.md` "Probe berikutnya" wajib ≥3 probe yang bisa jalan tanpa user. Item bersyarat → "Butuh user". Audit menandai `QUEUE-STARVED` bila dilanggar sementara gap masih ada.

**Surface Completion Gate — boleh klaim "surface exhausted" HANYA jika SEMUA:**
- [ ] `hunt_gate.py .` → `GATE: PASS token=<...>` + `AUDIT.json` (0 HOST-SWEEP/HOST-UNSWEPT/HOST-UNTOUCHED, 0 COVERAGE-GAP, 0 QUEUE-STARVED, 0 DEPTH, 0 OPEN termasuk HYP/ANOM, 0 UNDERSTAND; residual AUTH-BLOCKED punya `AUTH-EXHAUSTED:`/`POLICY:`/`RESIDUALS.md`). Gate yang di-pipe ke `tail/head` tidak sah.
- [ ] `hosts.tsv` mutakhir (sweep ulang setelah ≥10 host baru) dan setiap host LIVE unik punya status tertutup + playbook teknologinya dijalankan (§0E-3)
- [ ] semua host di `surface.txt` sudah dites >=1 vuln class
- [ ] 0 endpoint dengan param ID/objek yang belum dites
- [ ] 0 JS bundle yang belum di-analyze
- [ ] 0 source/JS/source map/APK/CI-CD yang tersedia belum di-SASt (Semgrep/gitleaks/trufflehog)
- [ ] 0 subdomain baru (<7 hari) yang belum dicek
- [ ] **2 expansion round terakhir menghasilkan 0 host baru & 0 endpoint baru** (§0E-2 konvergensi)
- [ ] **0 item surface baru yang masih masuk antrean tanpa baseline/hunt** (§0E-2b)
- [ ] Non-Classic Radar (§0F) applicable sudah terisi HIT/DEAD/N-A per baris
- [ ] 0 unit surface dengan baris `INJ-CLIENT` / `INJ-SERVER` / `IV-12` / `BIZLOGIC` / `REDOS` / `DOS-APP` yang applicable masih OPEN (matrix §0B-3)
- [ ] tiap flow ber-state yang disentuh punya `BTF x/12` (minimal BTF-6/7/12 + 1 negative space; `N-A` beralasan) — §0L / checklist M16
- [ ] 0 baris `INJECTION-MAP.md` `UNTESTED` untuk `Sanitizer TIDAK`/`TAK-YAKIN` (bila source/JS/spec ada)
- [ ] 0 respons 401/403/404 mencurigakan tanpa hasil bypass 7-kategori
      (`BYPASSED`/`FAILED`/`AUTH-BLOCKED`/`NOT TESTED` + bukti)
- [ ] **setiap route 401/403** sudah disapu `mutate_path.py` minimal **40 varian**
      dan baris `MUT n/N` tertulis (atau `AUTH-BLOCKED`) — §0I-2
- [ ] **open-set pass §0D-2** selesai: `NOVELTY: 20/20 seed=<4hex>` + 20 baris
      `[NOV-xx]` di `PROBES.md` (hipotesis tidak disalin dari skill)
- [ ] 0 secret/token mati tanpa endpoint pemakainya dicatat + 1 probe
      (nilai mati ≠ endpoint mati — AGENTS.md §4c)
- [ ] 0 temuan manual tanpa triage/PoC; 0 nuclei medium/high tanpa review
- [ ] semua hipotesis Tier-1 punya status + bukti (bukan target jumlah baris)
- [ ] 0 host di `surface.txt` tanpa status scope (`in-scope`/`out-of-scope`)
- [ ] 0 finding tanpa catatan second-order impact/chain
- [ ] setiap finding sudah melewati re-triage setelah chain + independent verify
- [ ] `PHASE0-INVENTORY.md` + coverage matrix + residual risk terisi
- Jika belum lolos → **LANJUT. Jangan tanya.**
- Saat mengklaim selesai: **tulis gate di atas + buktinya**, baru berhenti.

### §0D-2 — Open-Set Pass (anti "checklist tunnel vision")

Checklist menjawab *"apakah semua yang SAYA tahu sudah dicoba?"* — bukan
*"apakah ada yang TIDAK ada di daftar?"*. Dua mode gagal yang berbeda:

| Mode gagal | Contoh | Ditangkap oleh |
|---|---|---|
| Surface convergence | host/endpoint baru tidak dihunt | §0E-2 (0 baru 2 round) |
| **Depth convergence** | route sama, varian path/encoding tidak diuji | `MUT n/N` §0I-2 |
| **Search completeness** | hipotesis di luar skill tidak pernah muncul | **§0D-2 (pass ini)** |

Kasus nyata: `/api/ws/kunden` 401. Re-run "hunt full" menyimpulkan exhausted
karena tidak ada host/endpoint baru — padahal `/%61pi/ws/kunden` membuka PII.
Tidak ada satu pun baris checklist yang meminta varian encoding segmen itu.

**Protokol (sebelum klaim exhausted, sekali per target):**

1. **Tulis 20 hipotesis dari nol** — tanpa membuka skill, template, atau
   `PROBES.md`. Boleh dari teknologi, response aneh, intuisi arsitektur, atau
   pertanyaan "kalau saya developer yang malas, di mana saya lupa?".
2. Simpan sebagai baris nyata `[NOV-01] … | OPEN` di `PROBES.md` (di luar blok
   kode — audit mengabaikan fence), lalu jalankan. Format hasil (wajib ada):
   ```
   NOVELTY: 20/20 seed=7f3a
   - [NOV-01] hypothesis ... | DEAD (bukti: req-123.log) | 2026-12-01
   ```
   `20/20` = 20 hipotesis, 20 dijalankan. `seed` = 4 hex acak agar pass tidak
   bisa dipalsukan dengan daftar yang sama tiap run.
3. **Larangan menyalin.** Hipotesis yang sudah ada di M1–M17, §0I-2, atau
   skill lain tidak dihitung; ganti dengan yang baru. Kalau 20 terasa mustahil,
   itu tandanya surface belum dipahami — baca response/JS lagi, jangan paksakan.
4. **Boleh reuse request** yang sudah ada, tetapi tiap hipotesis butuh bukti
   request/response nyata. HIT → lead/triage; DEAD → alasan 1 baris.
5. **Temuan meta tetap temuan:** jika pass ini memunculkan kelas baru
   (mis. HTTP/2 :path, WS handshake sibling, signed-URL path), tambahkan ke
   `RADAR.md` dan `hunt-news.md` agar run berikutnya tidak buta lagi.

**Gate:** `probe_audit.py --depth` menandai `NOVELTY` hilang, `NOVELTY` < 20/20,
atau baris `[NOV-xx]` < 20 sebagai depth item pada target yang punya route
401/403. Tanpa itu target **belum exhausted** (audit keluar `DEPTH`), bukan
selesai.

---

### §0E — Base Recon Ingestion (user-provided recon)

Kebiasaan user: menyediakan hasil recon sendiri di sebuah direktori, mis. `/home/.../LokalHunting/H1/<Program>/<target>/`. **Gunakan itu sebagai base — JANGAN recon ulang dari nol.**

Alur wajib:
1. **Inventory dulu.** Baca semua file di direktori base. Klasifikasi tiap file: host / url / endpoint / param / js / secrets / nuclei / cname / dll. Bangun `surface.txt` dari situ. **Setiap host dicek ke `scope.json`; yang tidak lolos ditandai `out-of-scope` dan tidak diprobe.**
2. **Jangan buang data lama.** Host/URL lama tetap dipakai; hanya tandai yang mati (000/DNS) — jangan hapus.
3. **Bangun delta (eksplor aktif lanjutan), bukan mengulang.** Dari base, lakukan:
   - **Isian endpoint:** semua endpoint terkumpul diuji (status per endpoint: 200/401/403/404/000).
   - **Endpoint baru:** eksplor aktif — katana depth-3 JS-aware, gau/waybackurls, JS bundle mining, robots/sitemap, temuan dari respons (redirect, error, param).
   - **Recon lanjutan:** subdomain baru (crt.sh/certstream/Chaos), vhost, port tambahan pada host hidup, ASN/CIDR jika relevan.
   - **Re-fetch JS** untuk bundel yang berubah (bandingkan hash).
4. **Catat provenance.** Tiap endpoint baru: sumber (base / katana / gau / js / manual) + tanggal. Simpan di `NEXT.md`.
5. **Tulis state awal** ke `NEXT.md`, `DEADENDS.md`, `RADAR.md`, `surface.txt` di direktori target sebelum hunting.
6. **Recon ulang penuh** hanya jika base >30 hari ATAU user minta eksplisit.

### §0E-2 — Continuous Surface Expansion (WAJIB — loop sampai konvergen)

> §0E di awal itu **satu kali di awal**. Bagian terbesar dari temuan justru
> muncul **setelah** probing berjalan: bundel JS yang di-baca, error yang
> dibocorkan, response yang menyingkap host lain. Makanya eksplorasi surface
> **bukan langkah sekali jalan — ia loop yang jalan sampai konvergen.**

**Aturan inti:** setiap probe sekaligus jadi alat penemuan. Tidak ada probe
yang boleh dijalankan tanpa ikut memanen surface baru darinya.

#### (a) Wajib harvest dari setiap probe

| Sumber | Yang dipanen |
|---|---|
| Response body | hostname, URL absolut, path API, ID pattern, JSON berisi URL |
| Response header | `Location`, `Link`, `Server`, `X-Powered-By`, CORS `Allow-Origin` |
| **JS bundle** | `fetch`/`axios`/`XMLHttpRequest` URL, `ws://`, base URL API, **API key**, env var, subdomain, GraphQL endpoint, route name |
| Source map (`.map`) | struktur folder asli, nama file sumber, path server |
| Error / stack trace | host internal, framework, path absolut, nama service |
| `robots.txt` / `sitemap.xml` / `.well-known` | path tersembunyi |
| OAuth/OIDC | issuer, JWKS, `redirect_uri` host, scope |
| HTML `<form>`/`<a>`/`src` | endpoint, upload path |
| API JSON | `next`/pagination URL, ID object, endpoint level berikutnya |

#### (b) Intake wajib (1 siklus, tanpa menunda)

Setiap item baru yang ditemukan **harus**, dalam siklus yang sama:
1. **lolos scope check** (`scope.json`; host/URL yang tidak lolos → tandai `out-of-scope`, jangan probe);
2. masuk `surface.txt` **dengan provenance** (sumber + tanggal);
3. dapat **baseline probe** (§0F-G) kalau itu host;
4. dapat **minimal 1 vuln class** yang sesuai tipenya;
5. masuk antrean hunt (`NEXT.md` atau radar surface terkait).

Baris baru yang hostname/IP/port → **treat sebagai host baru**: scope check →
baseline → hunt. Jangan ever "nanti saja".

#### (c) Aturan rekursi

- **Host baru** → scope check → baseline + minimal 1 vuln class + eksplor isinya (JS/endpoint/port).
- **Endpoint dengan param ID/objek** → IDOR + route-oracle sweep verb (§0F-G2).
- **JS baru** → analyze penuh (bukan cuma grep) → hasilnya bisa jadi host/endpoint/API key baru.
- **API key baru** → cek apakah valid & untuk scope mana; kalau valid untuk host/akun lain → surface baru.
- **Subdomain baru** → resolve, scope check, cek liveness, kalibrasi baseline, masuk surface.

#### (d) Kapan loop berhenti (konvergensi)

Satu **expansion round** = satu kali sweep harvest atas semua surface aktif.
Loop **berhenti** hanya kalau **2 round berturut-turut menghasilkan 0 host baru dan 0 endpoint baru**.

> **Metrik ini tidak menangkap kedalaman.** Varian path pada route yang sama
> (mis. `/api/ws/kunden` → `/%61pi/ws/kunden`) tidak menambah host/endpoint,
> jadi 2 round bisa "0 baru" padahal filter auth belum diuji. Konvergensi
> surface ≠ konvergensi depth. Klaim exhausted juga wajib `MUT n/N` per route
> 401/403 (§0I-2) + open-set pass §0D-2.

Selama masih ada item baru → **LANJUT**, jangan buru-buru pindah ke penulisan laporan.

#### (e) Anti-pola yang dilarang

- ❌ Recon sekali di awal lalu langsung menyimpulkan target "sudah explored".
- ❌ Hanya memakai endpoint milik base, mengabaikan host/endpoint yang baru ter-expose saat testing.
- ❌ Menunda item baru ke "nanti" supaya alur terlihat rapi.
- ❌ Menganggap recon "selesai" karena gate §0D lolos, padahal round terakhir masih menghasilkan surface baru.

Provenance wajib dicatat supaya tidak reproses barang yang sama; tapi **tidak ada** item baru yang di-skip diam-diam.

### §0E-3 — Host Sweep, Cluster & Prioritas (WAJIB — v1.6)

Masalah yang ditutup: ledger nyata menunjukkan hanya **1–20% host yang
ditemukan pernah disentuh** (Bentley 11/1565, Swissbankers 11/235, Route 11/88),
padahal host seperti `admin-v2-api`, `dev-cms`, `internal-privacyhub`,
`sentry`, `api-stage`, `claims-stage` ada di daftar. Agent memilih 5–10 host
"menarik" lalu tidak pernah kembali.

1. **Merge semua sumber host** ke `surface.txt`:
   `python3 <skills>/bughunt-core/scripts/host_sweep.py . --from <subs.txt> --from <hosts-all.txt> --merge`
   (scope.json diterapkan; out-of-scope tidak ditulis ke surface).
2. **Sweep** (tanpa `--dry-run`) → `hosts.tsv`: disposisi `LIVE/NO-DNS/NO-HTTP/OUT-OF-SCOPE`,
   status, title, server, `tech` (→ playbook), `block` (vendor WAF/challenge/geo/
   basic/NTLM), baseline acak, `cluster`, skor `priority`, `tier` P1/P2/P3/C.
3. **Cluster:** host dengan fingerprint respons identik dikelompokkan; yang
   bertanda `*` = representatif dan WAJIB dihunt; anggota (`tier C`) tercakup
   representatif — kecuali probe nanti menunjukkan respons berbeda (pecah cluster).
4. **Urutan kerja:** P1 → P2 → P3 berdasarkan skor (nama admin/dev/stage/api/
   sso/ci, teknologi dikenal, 401/403, basic/NTLM). Skor = urutan, bukan
   alasan melewatkan P3.
5. **Playbook dulu:** host dengan `tech` → set minimal di
   `resources/tech-playbooks.md` sebelum wordlist generik.
6. **Gate:** `probe_audit.py . --hosts` (bagian dari `--all`) gagal bila ada
   host tanpa disposisi atau host LIVE unik tanpa status tertutup di
   `PROBES.md`/`DEADENDS.md`/`RADAR.md`.
7. **Re-sweep** setiap ≥10 host baru dari harvest §0E-2, dan saat resume sesi.

### §0E-4 — Klasifikasi blokir (anti label prematur)

- Blokir dinilai **per path**. Host-level `blocked/AUTH-BLOCKED/IP allowlist`
  butuh ≥3 path berbeda (root, API, acak) + 1 method lain + 1 variasi
  header/UA app dengan blokir identik, dan vendor disebut.
- Bedakan: `aws-waf` ("Request blocked") · `cloudfront-geo` (pesan negara eksplisit) ·
  `cloudflare-challenge` · `akamai` · `airlock` · `imperva` · `f5-asm` · app 403 ·
  basic/NTLM (= auth, bukan blokir).
- Rule WAF berbasis path (Airlock, F5, AWS WAF) → uji varian case/`;`/encoding
  (`mutate_path.py`, `hunt-parser-bypass`) — server IIS/ASP.NET case-insensitive.
- Geo-block hanya diklaim dengan pesan geo eksplisit atau bukti dari egress lain.

### §0F — Non-Classic Bug Radar (WAJIB per surface)

Scanner (nuclei/ffuf) hanya menangkap signature. ReDoS, cache poison/deception, misconfig, unauth endpoint, PII, client-side logic, infra — ditemukan dengan **membaca**, bukan menembak. Setiap surface wajib mengisi `RADAR.md` (template tersedia di `../templates/RADAR.md`):

- **A. Cache layer** — unkeyed header, cache deception, parameter cloaking, origin bypass
- **B. Misconfig & exposure** — debug endpoint, .git/.env/backup, CORS, security header, default creds, object storage
- **C. Unauth & PII** — endpoint JS 200-vs-401, verb tampering, field over-fetching, GraphQL, error leak
- **D. Client-side** — DOM XSS sink, postMessage, prototype pollution, client open redirect, token storage, source map
- **E. Server-side logic & app-layer DoS** — ReDoS/kompleksitas algoritma, array/pagination tanpa batas, deep nesting, type confusion/5xx, decompression bomb, lock/queue/cache contention, race, mass assignment, IDOR H+V, smuggling, SSRF metadata
- **F. Network/infra** — takeover, dangling DNS, service non-web, CI/CD, IaC leak
- **G. Baseline calibration** — WAJIB, lihat di bawah

Aturan: baris yang applicable wajib punya hasil **HIT / DEAD / N/A (alasan)**. Tidak boleh dibiarkan kosong. Minimal 1 hipotesis diuji per baris applicable untuk menutup surface.

#### §0F-G — Baseline Calibration (WAJIB — gate anti-false-positive)

**Aturan inti:** sebelum menyimpulkan APA SAJA dari status code, kalibrasi dulu. Status code tanpa baseline = noise.

Lakukan **baseline probe per host** sebelum sweep mana pun:

```
GET /opencode-calibration-<random8chars>
GET /<random8chars>/opencode-calibration
```

Lalu **perbandingan wajib**:

| Path random | Path target | Kesimpulan |
|---|---|---|
| 200 / HTML sama | 200 / HTML sama | **TIDAK ADA surface** — jangan lapor |
| 502/503 seragam | 502/503 seragam | **Upstream mati** — DEAD, bukan temuan |
| 404 | 404 | Route tidak ada — DEAD |
| 404/502 | **200 / JSON / data** | **HIT** (verifikasi isi body, bukan status saja) |
| 401/403 | **200 tanpa auth** | **HIT — unauth exposure** |
| 405 | **200 dengan verb lain** | **HIT — route oracle, lihat §0F-G2** |

Kunci tambahan:
- Baseline **per host**, bukan global. 284 host bisa saja semuanya 502 dari upstream yang sama.
- Catat baseline di `RADAR.md` baris G, bukan hanya di kepala.
- `ffuf` wajib `-ac` (lihat §1B). `-ac` hanya menutup filter per-path; kalibrasi lintas host tetap manual.
- **Internal error (500) BUKAN bypass.** 500 di path random = service hidup tapi endpoint salah. 500 di path target ≠ temuan kecuali ada **perbedaan isi body** yang membocorkan data/internal state.

#### §0F-G2 — 405 / 404 Route Oracle (WAJIB di ACCESS_MODE=UNAUTH)

Banyak API hanya meng-expose sebagian verb lewat GET sweep. `405 Method Not Allowed` berarti **route-nya ADA, verb-nya salah** — ini peta, bukan dead end.

| Response | Arti | Tindakan |
|---|---|---|
| `404` | Route tidak ada | DEAD, lanjut |
| `405` + `Allow: PATCH,PUT,DELETE` | **Route ada** | Uji tiap verb di `Allow` |
| `401/403` di verb itu | Route ada, protected | Catat di surface.txt sebagai kandidat saat mode kaya |
| `200` di verb tak terduga | Verb tak dibatasi / bypass otorisasi | **HIT — uji otorisasi**, kandidat IDOR/mass-assign |

Sweep wajib di mode UNAUTH: `GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD` per endpoint. Catat `Allow` header di `surface.txt`. Ini yang menemukan kandidat `PATCH /v1/users/{id}` saat mode UNAUTH — DELETE/PUT/HTTP-verb-excluded endpoint tidak akan pernah terlihat di GET-only sweep.

> **Keselamatan verb:** `OPTIONS`/`HEAD` dulu. Jangan kirim `DELETE`/`PUT`/`PATCH` ke route yang belum dipahami—bisa menghapus/mengubah state produksi. Untuk route ber-state, gunakan akun test sendiri + marker `poc-` (§0H), atau cukup catat `Allow` dan uji dengan ID milik sendiri.

---

## §0G — Skill & Agent Routing (WAJIB — auto, jangan tunggu user menyebut)

Muat resource sesuai fase. Gunakan tool `skill` untuk merutekan, `task` untuk agent.

| Fase / situasi | Panggil |
|---|---|
| Recon & base ingestion (§0E) | skill `web2-recon` |
| Mulai hunt per target/endpoint/host/fitur + pindah kelas vuln + sebelum klaim exhausted | skill `hunt-checklist` — salin matriks probe ke PROBES.md, eksekusi per baris |
| Endpoint ber-state (uang/identitas/role/kuota/upload/MFA) atau sink di kode/JS | resource `flow-abuse-and-source-first.md` + checklist M16 — BTF inline, bukan fase terpisah |
| Awal hunt / Phase 0 inventory / coverage + residual risk / gate 401/403 | resource `principal-engineer.md` + skill `hunt-checklist` (M12/M13) |
| Kelas vuln spesifik (IDOR/SSRF/XSS/SQLi/LFI/deserialisasi/dll.) | skill `web2-vuln-classes` (index/fallback; skill dedicated menang) |
| Objek/ID/tenant/role/endpoint admin (IDOR, BOLA, BFLA) | skill `hunt-idor-bac` + `input-validation` |
| Parameter/header yang di-fetch server (webhook/import/preview/AI tool) | skill `hunt-ssrf` + `argus` (OOB) |
| Checkout/wallet/coupon/refund/limit/race/state machine | skill `hunt-business-logic` + `hunt-core` §0L |
| OAuth/OIDC/SSO/social login/token | skill `hunt-oauth-oidc` + `hunt-session` |
| Butuh payload / bypass table / wordlist | skill `security-arsenal` |
| **Setiap kali menguji nilai input** (param/ID/body/header/path) | skill `input-validation` — WAJIB, 12 sumbu |
| App-layer DoS (ReDoS, array/pagination, depth, type confusion, decompression, queue/lock) | skill `input-validation` §5 + `hunt-checklist` M14 + `web2-vuln-classes` §27 + gate `triage-validation` DoS |
| Source/SAST (repo/JS/source map/APK/CI-CD) | resource `sast.md` + skill `source-audit` (dataflow taint source→sink→endpoint) + `web2-recon` (JS) / `mobile-pentest` (APK) / `cicd-security` (CI) + gate `triage-validation` SAST |
| SPA/JS-heavy, API tersembunyi di bundle, versi API lama/zombie | skill `hunt-spa-api`, `hunt-shadow-api`; source map/`.env`/`.git` → `hunt-source-leak` |
| Framework spesifik (Next.js/Node/Spring/Laravel/ASP.NET) | skill `hunt-nextjs` / `hunt-nodejs` / `hunt-springboot` / `hunt-laravel` / `hunt-aspnet` |
| Session/auth-flow, DOM clobbering/postMessage, WebSocket, host-header, error/fail-open | skill `hunt-session`, `hunt-dom`, `hunt-websocket`, `hunt-host-header`, `hunt-exceptional-conditions` |
| Perimeter enterprise: M365/Entra, Okta, cloud credential/IAM | skill `m365-entra-attack`, `okta-attack`, `cloud-iam-deep` |
| Butuh akun test (setelah gate §0B-3 lulus) | skill `account-provisioning` + resource `email-bridge.md` |
| Sebelum screenshot/HAR/laporan ber-PII | skill `evidence-hygiene` |
| Scanner terotomasi JSON API: CORS, CRLF/host-header, NoSQLi, JWT, blind OOB, LLM | skill `argus` |
| Endpoint GraphQL | skill `graphql-audit` |
| Scope memuat mobile app (APK/IPA) | skill `mobile-pentest` |
| Request bertanda tangan / anti-bot (sign/sig/hmac/X-Sensor) | skill `client-reverse` |
| Repo publik / GitHub Actions / CI-CD | skill `cicd-security` |
| 403 challenge bot-management (DataDome/Akamai/Kasada/PX/Imperva/AWS WAF/CAPTCHA/JA3) | skill `hunt-antibot` + `resources/flaresolverr.md` (Cloudflare) |
| Route 401/403/404, path normalization, 404→200 | skill `hunt-parser-bypass` §1b + `mutate_path.py` + `diff_probe.py` |
| Buntu / butuh arah metodologi | skill `bb-methodology` |
| Validasi temuan sebelum lapor | skill `triage-validation` (+ `/hunt-verify` untuk verifikasi independen) |
| Perlu naik severity (chain) | skill `bug-bounty` §Known A→B→C Chains / §Conditionally Valid With Chain + `triage-validation` |
| Laporan akhir | skill `report-writing` |
| Ranking surface pasca-recon | skill `bb-methodology` (Wide/Deep) + `hunt-checklist` M1 |
| Loop otonom lintas-sesi | prompt `/hunt-full` + `scripts/hunt_runner.py` (di repo, dijalankan user — tidak ikut terpasang) |
| Web3/DeFi dalam scope | skill `web3-audit` (token: `meme-coin-audit`) |
| Kredensial/spray (hanya bila diminta) | skill `credential-attack` |
| Referensi hunter umum (checklist, gate, template) | skill `bug-bounty` |

> **Agent harness = opsional.** Nama `validator`, `chain-builder`, `report-writer`,
> `recon-ranker`, `autopilot` adalah agent sisi harness yang **tidak di-bundle**.
> Kontrak tidak boleh bergantung padanya: semua gate wajib bisa dijalankan lewat
> skill/command di tabel ini. Jika harness menyediakan agent tersebut, boleh
> dipakai sebagai akselerator — bukan syarat.

Aturan:
1. Muat skill **sebelum** fase terkait dimulai, bukan setelah stuck.
2. Satu skill per kebutuhan; jangan muat semua di awal.
3. Urutan wajib sebelum lapor: `triage-validation` → (`bug-bounty` §chain bila perlu) → `report-writing`.
4. Peta global & alias (non-normative overview): `resources/bughunting-map.md`.
   Feed teknik/bypass terbaru: `resources/hunt-news.md` (diisi via
   `/update-bughunting-skills`) — baca batch terakhir saat stuck di blokir.
5. **Precedence skill:** jika ada skill dedicated untuk kelas/framework yang
   sedang diuji, muat itu **dulu**; `web2-vuln-classes` adalah index/fallback,
   bukan sumber utama. Contoh: session → `hunt-session`, DOM → `hunt-dom`,
   host-header → `hunt-host-header`, WebSocket → `hunt-websocket`,
   error/fail-open → `hunt-exceptional-conditions`, SPA/shadow API →
   `hunt-spa-api`/`hunt-shadow-api`, IDOR/BAC → `hunt-idor-bac`, SSRF →
   `hunt-ssrf`, business logic → `hunt-business-logic`, OAuth → `hunt-oauth-oidc`.
6. **Jangan muat dua skill generalis sekaligus** (`web2-vuln-classes` +
   `bug-bounty`) kecuali butuh referensi silang; pilih yang paling dekat dengan
   fase saat ini untuk menghemat context.
7. **Hemat konteks:** skill besar (`bug-bounty` ~80 KB, `web2-vuln-classes`
   ~100 KB, `security-arsenal` ~77 KB) dibaca **per section** saat dibutuhkan —
   bukan dump penuh. Kontrak tetap `AGENTS.md` + `hunt-core`; ensiklopedia
   hanya untuk kelas yang sedang diuji.

---

## §0H — Severity Filter & Write-Guard (WAJIB)

### Severity
- Fokus temuan **medium / high / critical**.
- **Low di-skip** kecuali: (a) impact nyata (bukan teori), atau (b) bisa dichain ke severity lebih tinggi → muat `bug-bounty` §Conditionally Valid With Chain + `triage-validation`.
- Catat severity ringkas (CVSS 3.1: vektor utama + skor) per finding sejak §4.

### Explicit skip-list (hemat waktu, WAJIB)
Kelas berikut **TIDAK diuji sebagai target primer** karena low-yield / hampir selalu N/A. Lewati, catat `N-A` di `RADAR.md`, pindahsurface. Jangan habiskan belasan probe untuk ini.

| Kelas | Kenapa skip | Pengecualian (baru diuji bila) |
|---|---|---|
| **CORS wildcard/reflected tanpa ACAC** | `*`/`reflect` tanpa credential tidak mencuri PII; 90% program tidak bayar | Ada **credentialed read** (ACAO reflect + ACAC true) yang mengembalikan PII milik user → baru diuji |
| **Low-impact oracles**: username enum, email-exists, response-time delta | tidak ada batas yang dilanggar | Punya **downstream consumer** yang mempercayai state/response tersebut |
| **Missing security header** tanpa chain | dianggap hygiene | Header itu sendiri jadi vektor (mis. CSP stuffing, framing + aksi sensitif) |
| **Version/banner disclosure** | info | CVE konkret bisa dieksploitasi di versi itu |
| **Self-XSS** | hanya.self | + CSRF auto-trigger ke victim (lihat `triage-validation`) |
| **open redirect tanpa OAuth** | informasional | `redirect_uri` OAuth ikut ada → token theft |

Aturan skip ≠ aturan buta. Semua tetap **boleh** masuk `DEADENDS.md` sebagai "sengaja dilewati, alasannya X" supaya tidak diulang.

### Write-guard (batas aksi yang mengubah data)
- Write/state-changing action (register, update profil, kirim pesan, upload, transaksi, delete) **HANYA pada akun test yang dibuat sendiri** (§1C).
- Data milik akun/user lain: **read-only**. Cukup buktikan akses baca untuk IDOR/BAC; JANGAN mengubah/menghapus data victim.
- Aksi destruktif (drop/delete massal/shutdown/defacing) dilarang mutlak.
- Uji write lintas-akun yang tak terhindarkan (mis. IDOR update): pakai 2 akun sendiri (`attacker`→`victim`), catat before/after, pulihkan kondisi semula bila memungkinkan.
- Ragu → perlakukan sebagai write dan tanya sekali (§0B).

### Penandaan write (WAJIB — awalan `poc`)
Setiap aksi write harus **eksplisit memuat kata `poc`** pada nilai yang kita kontrol:
- **Format:** `poc-security-<konteks>_<timestamp>` — contoh:
  - umum: `poc-security-test_20260925-063000`
  - IDOR/BAC: `poc-security-idor-test_20260925-063000`
  - upload file: nama file yang diunggah WAJIB pola ini (mis. `poc-security-upload-test_<ts>.txt`)
  - stored XSS/HTMLi: isi konten/field memuat `poc-security-xss-test_<ts>`
  - SSRF/OOB: host/path callback memuat `poc-<konteks>`
- `timestamp` = `YYYYMMDD-HHMMSS` (UTC) atau epoch — konsisten per sesi.
- **File bukti lokal** juga ber-prefix `poc-` (mis. `poc-security-idor_<ts>_req.txt` / `..._resp.txt`), simpan di notes sesi (§1).
- Jika target men-generate nama sendiri dan tidak bisa dikontrol: sisipkan marker di **title/description/body**; bila tetap tak mungkin → catat pengecualian + alasan di `HUNT_LOG.md`.
- **Cleanup:** setelah PoC, hapus/soft-delete artefak write milik sendiri bila API mengizinkan (hanya akun sendiri); catat di `HUNT_LOG.md`.
- Aturan ini hanya untuk aksi write — probing read-only tidak perlu penanda.

---

## §0I — Principal Engineer Overlay (WAJIB)

Overlay ini mengadopsi prompt "Principal Security Engineer + Elite Bug Hunter +
Tech Lead" **tanpa mengganti** aturan di atas. Detail lengkap:
`resources/principal-engineer.md`. Yang wajib di setiap hunt:

### §0I-1 — Phase 0 inventory
- Output `PHASE0-INVENTORY.md` (template `templates/PHASE0-INVENTORY.md`) di root
  target: inventory per kategori, tech stack, endpoint/param/JS, prioritization
  High/Medium/Low, peta hierarkis, coverage matrix, residual risk.
- Baseline + route oracle per host sebelum sweep (§0F-G/§0F-G2).

### §0I-2 — 401/403/access-denied gate
Setiap 403/401/404 mencurigakan wajib melewati **7 kategori** sebelum ditandai
"protected":
1. **Path & encoding** — jalankan `mutate_path.py` (≥40 varian; satu keluarga per baris): case per segmen & all-cap (filter case-sensitive, router tidak), percent-encode 1 segmen (`/%61pi/ws/kunden`), encode seluruh segmen (`/%61%70%69/...`), double-encode (`/%2561pi/...`), `//` prefix/suffix, `/./`, `/../`, `..;/`, `%2e%2e`, `%2f`, trailing `%20/%09/%0a/#/?/;/.`/`..`, semicolon path-param, overlong UTF-8, null byte. **Kirim path mentah** (`curl --path-as-is`, `http.client`, `diff_probe.py`) — client yang menormalisasi `..`/`//` diam-diam membuang mutasi. Bukti nyata: `/api/ws/kunden` 401, `/%61pi/ws/kunden` 200 + PII.
2. **Method** — verb tampering + `X-HTTP-Method-Override`/`X-Original-Method`.
3. **Header** — `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`,
   `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`,
   `X-Forwarded-Host`, `Referer`, `Origin`.
4. **Parameter tricks** — `?admin=true`, `?debug=1`, `?feature=x`, duplicate/array.
5. **Protocol** — HTTP/1.0 vs 1.1 vs 2, absolute-form request line, `--path-as-is`.
6. **Auth context** — unauth, low-priv, high-priv, cookie/JWT manipulation,
   expired session.
7. **Tech/WAF-specific** — Cloudflare/AWS/F5/Imperva/Envoy-Istio/Spring-Tomcat
   matrix/JWT verifier.

Catat `BYPASSED` / `FAILED` / `MUT n/N` / `AUTH-BLOCKED` + bukti di `PROBES.md`.
`401→404/405` adalah **peta**, bukan HIT; `200+data` adalah HIT. `DEAD` hanya
setelah **≥40 varian path** (`mutate_path.py`) + teknik/famili lain ditolak, dan
anotasi `MUT n/N` tertulis. `AUTH-BLOCKED` = residual (butuh akun yang tidak
diizinkan policy), bukan closed dan bukan blocker loop. Payload:
`security-arsenal`; eksekutor: `mutate_path.py` + `diff_probe.py` + skill
`hunt-parser-bypass` §1b; baris matriks: `hunt-checklist` M12.

### §0I-3 — Second-order impact & chaining
Untuk setiap finding, jawab eksplisit: chain apa, bisa jadi ATO/mass data/
priv-esc/RCE/internal pivot, siapa terdampak, preconditions. Route:
`bug-bounty` §Known A→B→C Chains; gate `triage-validation`.

### §0I-4 — Error handling, feature flag, hidden functionality
Paksa error (type confusion, oversized, null, array/object, duplikat), bandingkan
respons auth vs unauth, cari stack trace/internal path/versi/SQL error/debug/
cloud metadata hint. Cari `feature/flag/beta/test/debug/experimental` di
param/header/cookie/JS; uji fitur disabled/eksperimental (read-only dulu).

### §0I-5 — Impact maximization
Estimasi user/data terdampak, mass-exploitability, dan business impact. Dilarang
overclaim; "could potentially" tetap dilarang.

### §0I-6 — Coverage matrix & residual risk
Status: ✅ Fully covered · 🔄 In progress · ⏳ Pending · 🔥 High priority ·
⚠️ Residual risk. Kolom minimum: fully/partially/bypass result/needs deeper/
residual. Update di `PHASE0-INVENTORY.md`/`PROBES.md`; tulis residual risk
eksplisit (area belum tuntas, teknik belum dicoba, alasan berhenti, next probe).

### §0I-7 — Many roads
Prioritaskan high-impact, tapi jangan tinggalkan aset low-priority. Semua dicek
sampai selesai; area tidak "done" tanpa multi-teknik + bypass attempt.

### §0J — App-Layer DoS (WAJIB — bukan network DDoS)

Banyak program menolak "DoS" karena mengira semuanya flooding. Yang OOS adalah
**network/transport-layer DoS** (volumetric, SYN flood, packet flood, layer 4).
**Application-layer DoS hanya diuji jika `PROGRAM-RULES.md` mengizinkan**:
satu atau beberapa request yang membuat aplikasi menghabiskan CPU/memori/
koneksi/queue secara tidak proporsional. Jika policy tidak menyebut → jangan
lakukan; catat `N-A (policy silent)`.

Kelas minimum per surface input:
- **ReDoS / algorithmic complexity** — regex/parser/sort/search pada field yang divalidasi server (email, URL, slug, keyword, filename).
- **Unbounded width/pagination** — array 1k–10k+, `limit`/`pageSize` raksasa, tag/links/komentar/keranjang tanpa batas.
- **Depth/nesting** — JSON/XML 100–10k level, nested GraphQL, recursive object.
- **Type confusion / numeric edge** — `[]`/`{}`/`true`/`1e309`/`2^63` pada field yang di-parse; cari 5xx/panic/connection reset.
- **Decompression / zip bomb** — 3MF/zip/image/office yang mengembang jauh melebihi ukuran upload.
- **Shared-resource contention** — row lock, global queue, cache invalidation, worker pool, search index, export/report/3MF processing.
- **Cache stampede / expensive query** — query unik yang memaksa recompute global.

Aturan eksekusi (WAJIB):
1. **Bounded**: 1–2 request per hipotesis, timeout 10s, berhenti jika >5s. Dilarang flood/paralel massal.
2. **Baseline**: ukur TTFB vs upload (`curl -w time_starttransfer`), bukan hanya total.
3. **Cross-account/shared-resource**: A kirim payload berat; B (akun lain) kirim 1 request kecil saat A berjalan. Jika B juga lambat/5xx → shared impact (A:H). Jika B normal → self-DoS (Low/N-A).
4. **Host vs fungsi**: cek endpoint lain setelah serangan. Host tetap 200 + hanya fungsi berat yang lambat = functional DoS, bukan host-wide; jangan klaim A:H untuk seluruh host.
5. **Evidence**: status, TTFB, ukuran upload, waktu task/queue, delta B, dan catatan tidak ada flooding.
6. **PoC aman**: akun test sendiri, `poc-` marker, cleanup; jangan pernah mengirim zip bomb/huge payload yang bisa mematikan service.
7. **Routing**: `input-validation` §5, `hunt-checklist` M14, `web2-vuln-classes` §27, gate `triage-validation` DoS.
8. **Severity**: `A:H` hanya jika ada dampak lintas user/shared resource atau satu request membuat service 5xx/queue macet. Self-DoS/feature slowness = Low/N-A. Network flooding = OOS, jangan dilaporkan.

### §0K — Source/SAST Analysis (WAJIB bila source/JS/APK tersedia)

Bukan semua target punya source, tetapi bila ada — **repo publik, JS bundle/
source map, APK/IPA, CI/CD, IaC, leaked archive** — wajib dijalankan sebelum
fuzzing. Detail + command: `resources/sast.md`. Skill pendamping untuk
dataflow dalam & pemetaan source→sink→endpoint: **`source-audit`**.

Stack default (terpasang di VPS): **Semgrep 1.189.0 + gitleaks + trufflehog
3.100.1** — siap dipakai tanpa API key.
Joern/CodeQL opsional untuk dataflow dalam (Java/JS/PHP) atau public repo build.

Alur:
1. **Source inventory**: repo, JS/source map (`sourcesContent`), APK/IPA hasil decompile, CI/CD, IaC, archive.
2. **Semgrep**: `p/ci`, `p/secrets`, ruleset per stack; `--json`; `SEMGREP_SEND_METRICS=off`; batasi `--max-target-bytes` untuk bundle.
3. **Secret**: `gitleaks dir/detect`, `trufflehog --only-verified`; validasi key aktif dan in-scope sebelum klaim.
4. **Sink→source→endpoint**: map temuan ke route/request nyata; kirim PoC.
5. **Triage**: scanner hit tanpa PoC = `DEADENDS.md` "scanner lead, unproven"; bukan finding. Jangan laporkan 20 hit rule yang sama.
6. **Catat**: baris `SAST` di `PROBES.md` (HIT/DEAD/N-A) + command/rule/file/line.

### §0L — Flow abuse & source-first (WAJIB — inline, bukan fase)

Jangan hanya mengikuti alur UI. Detail + 12 mutasi BTF + negative space:
`resources/flow-abuse-and-source-first.md`. Checklist: `hunt-checklist` M16.

Alur:
1. Endpoint ber-state disentuh → batch yang sama: fungsi utama + 2–4 mutasi
   BTF relevan + 1 probe negative space (maks ~10 request). Minimum universal:
   **BTF-6** (forged state), **BTF-7** (state akun lain), **BTF-12** (tanpa
   auth) + 1 negative space.
2. Catat `BTF x/12` di `PROBES.md` (HIT/DEAD/N-A + bukti). `N-A` wajib beralasan.
3. Sink di kode/JS/spec → 1 baris `INJECTION-MAP.md` (alias `SOURCE-MAP.md`,
   `source-audit` §10) dan probe jika `Sanitizer TIDAK`/`TAK-YAKIN`.
4. Dilarang menunda BTF ke "akhir sesi". 401/403 di jalan → gate §0I-2 dulu.

---

## §1 — Tools & Environment

### Burp Suite (MCP) — opsional
- Bila Burp + ekstensi MCP Server aktif, panggil `burp_status` untuk diagnosa.
  Bila tidak terdaftar/terjangkau, jangan menunggu Burp: validasi/replay request
  dilakukan dengan `curl` + script Python (lihat §1D).
- Bridge ada di `<agent-dir>/mcp/burp-bridge/` (detail: `mcp/README.md`) dan
  reconnect otomatis bila Burp dibuka kemudian.

### Shell (ikuti harness: Linux/macOS/Windows/WSL)
- Bila tool recon ada di PATH shell agent, jalankan langsung:
  `subfinder -d target.com -silent`, `nuclei ...`, `katana ...`, dst.
- Di Windows + WSL, tool Linux dijalankan lewat `wsl -d <distro> -- <tool> [args]`
  (contoh: `wsl -d Arch -- subfinder -d target.com -silent`). Jangan install
  ulang tool yang sudah ada di WSL.
- Path umum tool: `~/.pdtm/go/bin`, `~/go/bin`, `/usr/local/bin`, `~/.local/bin`.
  Gunakan path native shell aktif; untuk file Windows dari WSL, `/mnt/c/...`
  valid. Jangan mencampur `C:\...` ke shell Linux tanpa konversi (`wslpath`).

### Wordlist
- Lokasi umum (bila terpasang): `/usr/share/seclists/` (sistem, lengkap):
  - `Discovery/Web-Content/` (`common.txt`, `raft-small-*`, `directory-list-*`,
    `api/api-endpoints.txt`)
  - `Discovery/DNS/`, `Fuzzing/`, `Passwords/`, `Usernames/`, `Payloads/`
- Tambahan: `/usr/share/mywordlists/resolvers/` (`resolvers*.txt` untuk
  puredns/massdns)
- `jwt-secrets/`, `jwks/`, `permutation/`, `tlds.txt` tidak ada; bila perlu,
  sebut gap-nya sebelum fuzzing.

### Tool pendukung
- Terpasang: `subfinder`, `httpx`, `dnsx`, `nuclei`, `katana`, `gau`, `alterx`,
  `tlsx`, `naabu`, `puredns`, `massdns`, `dalfox`, `notify`, `ffuf`, `semgrep`,
  `gitleaks`, `trufflehog`, `jq`, `curl`, `python3`, `git`, `gh`, `node`/`npm`.
- Fingerprint/browser: `curl-impersonate` (`curl_chrome*`/`curl_firefox*`/`curl_safari*`),
  `curl-cffi` (CLI), `patchright`, `camoufox`, `nodriver`, `hc` (hCaptcha).
- JS/source (lokal): `jsluice`, `sourcemapper`, `synchrony`, `js-beautify` +
  `semgrep`/`gitleaks`/`trufflehog`.
- Belum terpasang: `feroxbuster`, `sqlmap`, `hydra`, `waybackurls`, `pandoc`.

### Notes sesi
- Pilih satu lokasi yang konsisten per sesi, mis. `/tmp/opencode/bughunting/`
  (sudah ada dan diizinkan untuk akses eksternal).
- File: `<target>-notes.md` (temuan, endpoint, artefak). Jangan simpan cookie/
  kredensial mentah di notes; redact (lihat `evidence-hygiene`).

---

## §1B — Fuzzing & Manajemen Request (WAJIB)

Prinsip inti: **minimalkan fuzzing sembarangan (over-acted fuzzing)**, jangan membabi-buta memakai wordlist besar tanpa konfirmasi, dan **kelola laju request secara cerdas** agar tidak kena rate-limit / WAF ban.

### Aturan fuzzing (disiplin)
1. **Preferensi presisi > volume.** Mulai dari analisis manual (pahami param, pola, error) sebelum menembak payload massal. Gunakan payload paling kecil yang menjawab hipotesis.
2. **Konfirmasi untuk fuzzing besar.** Sebelum menjalankan fuzzing/dir-burst/brute dengan **wordlist besar** (ratusan/ribuan entri) atau **permukaan luas** (banyak endpoint), WAJIB minta konfirmasi user secara ringkas:
   - apa yang difuzz, pakai wordlist apa (ukuran), berapa kira-kira jumlah request, dan kenapa perlu.
   - **Pengecualian** (tanpa konfirmasi): probing single-shot / sedikit request (≤ ~20) untuk membuktikan hipotesis, dan pengujian terarah yang jelas-jelas dalam konteks yang baru disepakati.
3. **Wordlist kecil dulu.** Untuk discovery, pakai `Discovery/Web-Content/common.txt` / `raft-small` / list custom pendek lebih dulu; perluas bertahap hanya jika hasil memungkinkan.
4. **Jangan fuzz tanpa target jelas.** Tidak ada fuzzing "asal semua param × semua wordlist". Setiap fuzz harus punya pertanyaan spesifik (mis. "apakah param `id` rentan SQLi?").

### Manajemen request & rate-limit (cerdas)
1. **Rate & konkurensi rendah.** Default `ffuf`/`hydra`/script: `-rate`/thread rendah (mis. ffuf `-rate 20` / `-t 5-10`; hydra `-t 4`). Jangan `-t 100` tanpa alasan.
2. **Backoff & jitter.** Bila muncul `429`/`503`/`Too Many Requests` → **langsung hentikan**, tunggu (backoff eksponensial), turunkan rate, baru lanjut. Jangan terus memukul server.
3. **Delay antar request.** Sisipkan jeda kecil (mis. `0.1–0.5s`) untuk request berturut-turut ke endpoint yang sama bila perlu.
4. **Deduplikasi & resume.** Simpan progres (ffuf `-o` / file output); hindari mengulang request yang sama; lanjutkan dari posisi terakhir, bukan dari nol.
5. **Session reuse.** Pakai koneksi/cookie sesi yang sama bila memungkinkan untuk mengurangi beban handshake.
6. **Pantau respons.** Selalu perhatikan status code/body untuk deteksi rate-limit/waf sejak dini, dan kurangi agresivitas sebelum kena ban total.
7. **Hormati scope & program.** Beberapa program melarang brute-force massal — patuhi aturan program (hunt-core §0A.3).

### Aturan emas
> **Bila ragu apakah perlu fuzzing besar → tanya dulu.** Lebih baik konfirmasi singkat daripada kena ban IP atau melanggar rules of engagement.

---

## §1C — Email Bridge (Akun Test — LAST RESORT) — WAJIB baca: `resources/email-bridge.md`
### Skill pendamping: `account-provisioning` (alur registrasi → verifikasi → sesi → diff IDOR)

MCP `email-bridge` menyediakan pembuatan alamat email test + polling email verifikasi/OTP otomatis.
**Hanya dipakai setelah gate §0B-3 lulus** (`UNAUTH_EXHAUSTED: ya` tercatat di `NEXT.md`). Registrasi dini = pelanggaran flow.

1. Setelah gate §0B-3 lulus → cek `email_list` (reuse) → `email_new_address({label,target,targetDir})` → register di target. `targetDir` wajib; bridge menolak bila scope/policy/marker `UNAUTH_EXHAUSTED` belum lengkap.
   Provider email dipilih dengan fallback otomatis; domain ditolak target → `email_report_blocked` lalu alamat baru.
   **Multi-akun hanya jika `PROGRAM-RULES.md` mengizinkan** (banyak program membatasi jumlah akun). Untuk IDOR/BAC, buat ≥2 akun berlabel (`attacker`/`victim`) hanya bila diizinkan, lalu uji lintas-akun.
   Saat register, isi field nama/display dengan penanda `poc` (mis. `POC Security Test <ts>`) bila target memintanya (§0H).
2. `email_wait` (filter subject/from/contains; default timeout 120s) → `email_extract` (link + OTP).
3. Verifikasi selesai → lanjut hunting ter-autentikasi. Catat akun test (address→target) di notes sesi.
4. Timeout: kirim ulang verifikasi **sekali**, `email_wait` lagi. Gagal → `needs-auth-manual`, pivot (§0C).
5. Batasan: send/delete TIDAK ada (read-only INBOX). IMAP via app-password hanya untuk baca verifikasi.
6. Jangan spam registrasi / kirim ulang verifikasi; tetap patuhi §1B (rate-limit).

---

## §1D — Konvensi Scripting (anti-error-terminal — WAJIB)

Baca & ikuti `resources/scripting-conventions.md` sebelum menulis script
probe apa pun. Ringkas:
- Logika >3 baris (loop/parse/retry/diff) → file `.py` + `python3` — dilarang
  inline loop/glob kompleks di shell agent (terbukti rusak: glob `*/` tidak
  expand, variabel loop kosong).
- Path: native Linux (`$HOME/...`, `/tmp/opencode/...`); tidak ada `/mnt/c`
  atau `wsl`. Quote semua variabel.
- Command aneh/output kosong → retry lewat jalur alternatif (python) sebelum
  menyimpulkan "tidak ada".
- **Evidence otomatis:** plugin `hunt-evidence` menulis `evidence.jsonl` di
  direktori hunt untuk setiap shell/webfetch (cmd, exit, hash output, head).
  Baris `HIT` wajib mengutip artifact nyata (`poc-*`/file); gate memeriksa.
  Jangan edit/hapus `evidence.jsonl`; itu jejak mesin, bukan catatan agent.

---

## §2 — Alur Umum Hunting

> Alur non-linear. Base recon dari user (§0E) selalu jadi titik mulai.

1. **Setup**: policy/legal, isi `scope.json` + `PROGRAM-RULES.md`, **anonim dulu**. Jangan buat akun di langkah ini. Akun hanya setelah gate §0B-3 (`UNAUTH_EXHAUSTED`) lulus; baru pakai `email-bridge` §1C. Catat `needs-auth-manual` bila memang perlu akun khusus user (mis. peran admin) — minta sekali, ringkas.
2. **Base ingesti (§0E)**: baca direktori recon user → `surface.txt` + state. **Jangan recon ulang dari nol.** Setiap host dicek ke `scope.json`.
3. **Baseline + inventory (§0F-G, §0I-1)**: baseline per host, route oracle, `PHASE0-INVENTORY.md`, lalu tentukan `ACCESS_MODE`.
4. **Recon ringan lanjutan** (sekali, tapi dibangun dari base): endpoint baru via katana/JS/gau, subdomain baru, port; bukan mengulang yang sudah ada.
5. **Jalankan fase** sesuai kategori (`/hunt-clientside` & `/hunt-serverside`) + Non-Classic Radar (§0F) — per surface, bukan sweep kelas serial.
6. **Konfirmasi & Repeater**: tiap temuan → validasi ulang di Burp Repeater; ID global `F1..Fn`.
7. **Loop**: sampai Surface Completion Gate (§0D) lolos. Update `NEXT.md`/`DEADENDS.md`/`RADAR.md`/`surface.txt`/`HUNT_LOG.md` (template di `templates/`) di tiap siklus.
8. **Triage + chain + re-triage + independent verify**, lalu **laporan agregat**: tabel temuan (fase, severity, endpoint), status per fase (Done/Skip/Blocked/Needs-auth), prioritas perbaikan.

---

## §3 — Aturan & Constraints (WAJIB)
- Hanya dalam scope; luar scope tidak disentuh.
- No DoS jaringan/volumetrik; app-layer DoS **hanya jika `PROGRAM-RULES.md` mengizinkan**, bounded (§0J: 1–2 request, timeout pendek, tanpa flooding); no brute-force berlebihan (login) tanpa izin; hormati rate-limit & WAF.
- **Fuzzing & manajemen request wajib ikuti §1B** (minimal fuzzing sembarangan, konfirmasi untuk fuzzing besar, rate rendah + backoff).
- JANGAN eksekusi aksi merusak (delete/drop massal/shutdown/defacing) — **dilarang mutlak**, tidak pernah diperlukan untuk PoC.
- Tanpa sesi user → jangan paksa akses area ber-auth; catat `needs-auth`.
- Skip suatu fase hanya jika ada **bukti probing** (permukaan memang tidak ada).
- **Anti-berhenti (§0D):** berhenti hanya jika Surface Completion Gate lolos + ditulis buktinya. Dilarang menutup turn dengan rangkuman tanpa aksi.
- **Base recon (§0E):** selalu mulai dari recon yang diberikan user; bangun delta, jangan ulang dari nol.
- **Radar (§0F):** wajib diisi per surface (HIT/DEAD/N/A), tidak boleh kosong.
- **Routing (§0G):** muat skill/agent sesuai fase tanpa diminta user.
- **Severity & write-guard (§0H):** fokus medium+; low hanya bila impact/chain; write hanya pada akun test sendiri.
- **Bahasa Indonesia** untuk semua respons.

---

## §4 — Format Temuan (standar)
```
F<n> [medium|high|critical — CVSS 3.1 x.x] <kategori> — <endpoint>
  Bukti: <request/response ringkas>
  PoC: <langkah reproduksi>
  Rekomendasi: <perbaikan>
```

## §0M — ARTEX methodology bridge (pointer)

`artex-method.md` distills the ARTEX (AGPL) autonomous-pentest
methodology: dual graph (asset vs exploration), planner→worker→write-back loop,
evidence manifest with binding roles, autonomy-with-brakes guardrails (scope,
approval, budgets, per-host noise profile), multi-provider LLM rotation, and the
bundled skills (`api-recon`, `api-security`, `codeaudit`, `patch-diff`,
`playwright-cli`, `scopesentry`). Where our local skills overlap, prefer the
extra **3-gate codeaudit** rule, the **evidence manifest + retester loop**, and
the **3-step auth-gate SPA recon** pattern as additive rules, without removing
anything in this contract.
