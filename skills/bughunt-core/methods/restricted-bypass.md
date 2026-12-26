# restricted-bypass — uji batas 401/403/404 (inline, bounded)

**Kapan dipakai.** Setiap kali muncul batas: `401`, `403`, `405`, `406`, `429`, atau `404`
mencurigakan — **pada batch yang sama**, di fase anonim maupun setelah ada sesi. Ini bukan
fase, bukan antrian yang menunggu inventaris selesai, dan bukan syarat gate registrasi.
Route terbatas adalah surface, bukan tembok.

**Prinsip.**

- Prosedurnya **sama di semua fase**. Yang berubah hanya konteks auth yang tersedia.
- **Bounded dulu:** 2–4 varian dari ≥2 keluarga relevan + kontrol negatif. `MUT 40` bukan
  default dan bukan syarat menutup satu batas.
- Route bernilai tinggi (`admin`, `api`, `internal`, `export`, `debug`, `actuator`, `auth`,
  `graphql`) menyela antrean fitur untuk diperiksa lebih dalam; route statis/render biasa
  cukup disposisi cepat lalu lanjut fitur berikutnya.
- Jangan menutup tembok akses dengan "catat dan lanjut" tanpa `[WALL-xx]` ber-evidence.

**Langkah.**

1. **Baseline kontrol** (random path) + catat status/len/body; bandingkan tiap varian.
2. **Pilih keluarga relevan** dari tabel; tidak wajib tujuh-tujuhnya untuk setiap route.

   | # | Kategori | Yang diuji |
   |---|---|---|
   | 1 | **Path & encoding** | case per segmen/all-cap; `/%61pi/ws/kunden`; encode seluruh segmen; double `%25`; `//`; `/./`; `/../`; `..;/`; `%2e%2e`; `%2f`; trailing `%20/%09/%0a/#/?/;/.`; semicolon path-param; overlong UTF-8; null byte; static-suffix `?refID=1/.css` / `/.js` / `;.css` |
   | 2 | **Method** | GET/POST/PUT/PATCH/DELETE/TRACE + `X-HTTP-Method-Override`, `X-Original-Method` |
   | 3 | **Header** | `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`, `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Forwarded-Host`, `Referer`, `Origin`, header SSO (`X-Forwarded-User`, `X-Auth-Request-User`) |
   | 4 | **Parameter** | `?admin=true`, `?debug=1`, `?feature=x`, `?role=admin`, duplicate/array |
   | 5 | **Protocol** | HTTP/1.0 vs 1.1 vs 2, absolute-form request line, `--path-as-is` |
   | 6 | **Auth context** | unauth, low-priv, high-priv, cookie/JWT manipulation, expired/stale session |
   | 7 | **Tech/WAF** | Cloudflare/AWS/F5/Imperva/Envoy-Istio/Spring-Tomcat matrix/JWT verifier |

3. **Kirim path mentah.** Client yang menormalisasi `..`/`//`/`%` diam-diam membuang
   mutasi → pakai `curl --path-as-is`, `http.client`, atau `diff_probe.py`.
4. **Bounded pertama:** ≥2 kategori yang paling mungkin (biasanya path/encoding + method,
   atau header + auth context) + 1 kontrol negatif. `401 → 404/405` adalah **peta**, bukan
   HIT; `200 + data` adalah **HIT**.
5. **Eskalasi hanya bila** salah satu benar: (a) route bernilai tinggi, (b) ada diferensial
   status/len/body antar varian, (c) policy/klien menuntut bukti lebih dalam. Baru di sini
   `mutate_path.py` dijalankan sebagai **sweep MUT**; tulis `MUT n/N seed=<seed>` dan
   pastikan `n` = jumlah record evidence yang benar-benar ada. Tanpa itu, anotasi `MUT`
   dianggap klaim kosong oleh gate.
6. **Disposisi per tembok akses** (wajib + evidence):
   `[WALL-xx] <host><path> | BYPASSED|FAILED|WAF-WALL|AUTH-BLOCKED | families: <...> | E-<n> | <tanggal>`
   - `BYPASSED` → jalankan uji lanjutan pada data yang terbuka (IDOR/leak/action).
   - `FAILED` → batas tertutup untuk keluarga yang diuji; bukan DEAD seluruh host.
   - `WAF-WALL` → sebut vendor + gejalanya; lanjut `hunt-antibot`/`hunt-parser-bypass` +
     langkah 8 (IP origin).
   - `AUTH-BLOCKED` → residual, sah hanya dengan `AUTH-EXHAUSTED:` atau `POLICY:`.
7. **Safety.** `OPTIONS`/`HEAD` dulu; jangan kirim `DELETE`/`PUT`/`PATCH` ke route yang
   belum dipahami; write mengikuti write-guard kernel (milik sendiri, atau data baru yang
   tidak menimpa milik pihak lain) + penanda `poc-`.

8. **IP origin (tiap host ber-`edge`, bukan hanya saat diblokir).** Teknik akses, sekelas WAF
   bypass: bukan eksploitasi dan bukan temuan sendiri.
   - **Cari kandidat** (≥2 sumber, semuanya pasif): riwayat DNS, cert transparency/SAN, SPF/MX,
     subdomain yang tidak lewat CDN, favicon hash, header/pesan error. Detail: skill
     `offensive-osint` (osint-methodology §27).
   - **Buktikan & bandingkan:** `origin_probe.py . --host <host> --ip <ip,…>` — cert/title/isi
     harus cocok dulu (IP milik pihak lain dihentikan di situ), baru path yang sama diminta lewat
     CDN dan langsung ke origin dengan `Host: <domain>` serta `Host: <ip>` +
     `X-Forwarded-Host: <domain>`. Manual: `curl --resolve <host>:443:<ip>`,
     `curl -k https://<ip>/ -H 'Host: <domain>'`.
   - **Path prioritas:** yang `401/403/challenge` di CDN, `/admin`, panel, actuator, API internal,
     vhost lain di IP itu; ulangi payload yang tadinya diblokir WAF.
   - **Nilai:** dashboard admin/data/aksi terbuka → primitif `P-xx`, kejar R3–R4 (biasanya dampak
     tertinggi). Hanya halaman login, atau hanya IP-nya → `INGREDIENT`, simpan untuk chain.
   - **Catat:** `- [ORIGIN-01] <host>|*.<apex> <path> | BYPASSED|FAILED|HIT | E-<n> | <tanggal>`
     atau `- [ORIGIN-01] *.<apex> | NO-CANDIDATE | sumber: riwayat DNS, crt.sh | <tanggal>`.

**Yang dicatat di ledger.** Satu baris `[WALL-xx]` per tembok akses di `PROBES.md`
(status + families + `E-<n>`); `MUT n/N` hanya sebagai detail sweep dalam. Host-level
"blocked" tidak sah hanya dari satu path — lihat klasifikasi per path di `surface.md`.
Tag lama `[BATAS-xx]` masih diterima sebagai alias WALL satu versi (audit mencetak catatan
deprecation), tetapi tulis `[WALL-xx]`.

**Gate yang memeriksa.** `probe_audit.py --all` → item `WALL` bila baris tembok akses tidak
punya `E-<n>` yang cocok host/path, atau `MUT n/N` tanpa record evidence cukup; item `DEPTH`
hanya untuk sweep dalam yang diklaim; `ORIGIN-UNCHECKED`/`ORIGIN-MATCH` untuk langkah 8. `hunt_gate.py` menolak PASS selama ada item terbuka.

**Rujukan skill.** `mutate_path.py` + `diff_probe.py` · `hunt-parser-bypass` §1b ·
`security-arsenal` (403 quick reference + family modern) · `hunt-antibot` (WAF/challenge) ·
`surface.md` (pemetaan route & klasifikasi blokir).
