# FIELD TIPS — 2026-12 (write-up pilihan)

> **Tujuan:** menyimpan pengetahuan dari write-up publik yang sudah dibaca
> (teks + gambar), lengkap dengan **fase pemakaian**, skill tujuan, dan
> pelajaran pola pikir. Payload operasional ada di `security-arsenal` dan
> skill kelas terkait.
>
> **Diambil:** 2026-12-09. Konten sumber dapat berubah; ringkasan di bawah
> faktual, bukan reproduksi penuh.
>
> **Aturan:** hanya target authorized; PoC benign; read-only untuk data user
> lain; DoS hanya bila `PROGRAM-RULES.md` mengizinkan; jangan eksfiltrasi
> kredensial produksi.

## Peta sumber → fase → skill

| # | Sumber | Topik | Fase | Skill tujuan |
|---|---|---|---|---|
| 1 | [mushroom.cat — One Link to ATO](https://mushroom.cat/bugbounty/one-link-account-takeover-url-parser-xss) | URL parser quirk → DOM XSS → bearer token → credential-attach → permanent ATO | Phase 3–5 | `hunt-dom` Phase 7, `web2-vuln-classes` §13 Path 6, `hunt-parser-bypass` §3b |
| 2 | [Shady Farouk — XSS payload splitting](https://medium.com/@shadyfarouk1986/advanced-xss-filter-bypass-methods-using-payload-splitting-c8e32497461a) | Pecah payload agar lolos filter, browser reassembly | Phase 3–4 | `hunt-parser-bypass` §3b, `security-arsenal` |
| 3 | [Simon Koeck — Formbox Django RCE](https://simonkoeck.com/writeups/google-formbox-django-template-rce) | Django template compilation → context traversal → sys.modules → gc → Datastore → eval RCE | Phase 2–4 | **`hunt-python-web`** §3, `hunt-ssti` §4b, `web2-vuln-classes` §14 |
| 4 | [Simon Koeck — DevSite Flask pickle RCE](https://simonkoeck.com/writeups/google-devsite-flask-session-pickle-rce) | Flask signed cookie → secret recovery → forge → pickle.loads → RCE | Phase 2–4 | **`hunt-python-web`** §5, `hunt-session` Phase 11, `web2-vuln-classes` §24 |
| 5 | [Simon Koeck — React RSC DoS](https://simonkoeck.com/writeups/react-rsc-formdata-event-loop-dos) | `$K` pointer × field quadratic scan → event-loop freeze (CVE-2026-23870) | Phase 3 (policy-gated) | `hunt-nextjs` Phase 2b, `web2-vuln-classes` §27, `hunt-checklist` M14 |
| 6 | [Simon Koeck — n8n prototype pollution RCE](https://simonkoeck.com/writeups/n8n-gsuiteadmin-prototype-pollution-rce) | Dynamic key `__proto__` → `GIT_SSH_COMMAND` → Git node RCE (CVE-2026-33696) | Phase 3–4 | `hunt-nodejs` Phase 3, `hunt-parser-bypass` §5, `web2-vuln-classes` §12 |
| 7 | [Simon Koeck — h3 TE smuggling](https://simonkoeck.com/writeups/h3-transfer-encoding-request-smuggling) | `Transfer-Encoding: ChunKed` case-sensitive check → desync (CVE-2026-23527) | Phase 3–4 | `web2-vuln-classes` §17, `security-arsenal`, `hunt-checklist` M10 |
| 8 | [Simon Koeck — Tolgee XXE](https://simonkoeck.com/writeups/tolgee-xxe-translation-import) | XML importer tanpa hardening → file read/SSRF (CVE-2026-32251) | Phase 3–4 | `web2-vuln-classes` §9, `hunt-python-web` §7, `security-arsenal` |
| 10 | [mushroom.cat — write-up CTF web](https://mushroom.cat/) (diambil 2026-12-20) | Check-vs-use differential, mundur dari crown jewel, primitif Low sebagai pembuka chain, SOME, CSP CDN gadget, nginx `/api../`, NFKC+truncation, OTP array, `data:` CRLF, pdfkit meta, lodash `imports`, filter-chain oracle, DQL, S3 `?versions` | Phase 2–5 | lihat §10 |
| 11 | [simonkoeck.com — baca ulang](https://simonkoeck.com/writeups) (2026-12-20) | Cara kerja: CSP lintas host, kode pra-auth, grep guard hilang, dosis-respons, implementasi acuan, write yang menghapus diri, ukur jangkauan, laporan berkualitas | Phase 2–6 | lihat §11 |

---

## 1. mushroom.cat — URL parser quirk → DOM XSS → permanent ATO

**Sumber:** <https://mushroom.cat/bugbounty/one-link-account-takeover-url-parser-xss> (2026-12-08).

### Flow

```
login?next_url=lol:javascript:...
  → new URL(value, base).pathname  (sanitizer)
  → "javascript:..."              (satu skema dibuang, skema kedua terlihat)
  → location.href
  → DOM XSS
  → fetch /api/me/bootstrap → bearer token
  → POST /api/v4/me/accounts (addLogin, tanpa password)
  → email attacker jadi primary/recovery
  → PUT /api/account + DELETE /api/social_accounts
  → permanent ATO
```

### Parser quirk

`http:`/`https:` = special scheme, parser memisahkan host/path.
`lol:` = non-special, sisa string menjadi pathname:

```javascript
new URL("lol:javascript:alert(1)", "https://target.com").pathname
// "javascript:alert(1)"
```

Sanitizer yang hanya membuang host/protocol dan mengecek `pathname.startsWith("//")`
melewatkan ini.

### WAF bypass

Diblokir: `alert`, `confirm`, `prompt`, `fetch`, `document.write`,
`String.fromCharCode`, kurung, kurung siku, backtick, `onerror=`, `<`, `data:`.
Encoding mentah tidak membantu (WAF decode dulu). Yang bekerja:

- `window.name` sebagai carrier (`lol:javascript:name`)
- concat: `'jav'+'ascript:'`, `'dat'+'a:'`
- hex: `\x3c` untuk `<`
- remote script base64:

```javascript
a='\x3c'; b='dat';
a+'script src='+b+'a:text/javascript;base64,<B64>'+a+'/script\x3e'
```

### Impact chain (yang membuatnya Critical)

- `/api/me/bootstrap` mengembalikan `api_token` (bearer JWT) yang memang
  tersedia untuk JS halaman.
- `changeEmail` butuh `password`; `changePassword` butuh `old_password`;
  **`addLogin` tidak butuh keduanya**.
- `POST /api/v4/me/accounts {email,password}` → 201; email attacker menjadi
  `primary` → alamat recovery.
- Login langsung dengan password baru; ganti email; hapus login sosial korban.
- CVSS 9.6 (`S:C`, `C:H/I:H/A:H`), awal High karena `A:N`; availability vector
  ditemukan → Critical, bounty ~2x.

### Pelajaran

- Baca **seluruh modul account settings**, termasuk source map lama yang belum
  diminify — bukan hanya yang tampil di UI.
- Bandingkan kebutuhan re-auth antar operasi sibling.
- `alert()` bukan impact; impact = token → aksi akun.
- Agent berhenti saat WAF memblokir; jangan langsung percaya “dead”.
- Sebelum menutup severity, cari vektor availability yang terbukti.

---

## 2. Shady Farouk — payload splitting

**Sumber:** <https://medium.com/@shadyfarouk1986/advanced-xss-filter-bypass-methods-using-payload-splitting-c8e32497461a> (2025-02-15).

| Teknik | Contoh |
|---|---|
| Nested script | `<scr<script>ipt>alert('XSS')</script>` |
| Event + concat | `<svg onload='jav'+'ascript:alert(1)'></svg>` |
| Entity | `<svg/onload=&#106;&#97;&#118;...:alert(1)>` |
| HTML comment | `<script>/*<script>*/alert(1)//</script>` |
| Dynamic DOM | `<input id=x value="alert(1)"><script>eval(x.value)</script>` |

Inti: filter memeriksa **string mentah**, browser mengeksekusi **hasil
reassembly**. Petakan token yang diblokir, lalu cari representasi ekuivalen
di konteks eksekusi.

---

## 3. Simon Koeck — Formbox Django template RCE ($75k)

**Sumber:** <https://simonkoeck.com/writeups/google-formbox-django-template-rce> (2026-12-07).

### Discovery

- CSP `www.blog.youtube` memuat submission URL `services.google.com/fb/`.
- Root `services.google.com` statis, tetapi `/fb/` berasal dari App Engine lain.
- Route diff: 404 vs missing form vs live form → `GET/POST /fb/forms/<name>/`,
  tanpa auth.
- Error page mengembalikan input → test bench.

### Sink

HTML ter-escape, tetapi template dievaluasi:

```
{{ 6|add:7 }}              → 13
{% if 1 %}YES{% endif %}   → YES
```

Second render via custom tag:

```django
{% load csp_render %}{% render_csp form.data.payload %}
```

### Context traversal

```
form.renderer.engine.engine.dirs.0            → Path
  .parents / .iterdir / .read_text            → file read
form_meta.all.get.title                       → record form lain
.iterdir.gi_frame.f_globals.sys.modules       → semua modul
sys.modules["google.cloud.datastore.client"]  → Client
  .transaction.begin / .rollback              → refresh credential
gc.get_objects()                              → token
eval(form_definition)                         → RCE
```

Django hanya memblokir nama berawalan `_` dan `alters_data`; `gi_frame` dan
`f_globals` legal. RCE payload satu ekspresi (`lambda` + `__import__` + tuple
+ `[-1]`), form menghapus dirinya setelah proof.

### Pelajaran

- HTML escaping bukan proteksi SSTI.
- Custom template tag bisa menjadi second render.
- Context object adalah attack surface; `Path`, record DB, generator.
- `eval` pada data tersimpan = RCE setelah write access.
- Berhenti di proof `uid/gid`; jangan eksploitasi lebih jauh.

---

## 4. Simon Koeck — DevSite Flask pickle RCE ($90k)

**Sumber:** <https://simonkoeck.com/writeups/google-devsite-flask-session-pickle-rce> (2026-10-12).

### Cookie

```
session=<payload>.<timestamp>.<signature>
```

- Tiga bagian; signature HMAC.
- Payload diawali `.` = zlib; JSON key `" b"` = bytes → base64 → pickle.
- Isi cookie memuat `OAuth2WebServerFlow` dengan `client_id` + `client_secret`.

### Secret reuse

Client secret dipakai sebagai Flask `SECRET_KEY`:

```python
derived = hmac.digest(secret, b"cookie-session", "sha1")
expected = hmac.digest(derived, f"{payload}.{ts}".encode(), "sha1")
```

Cocok byte-per-byte → forge session. Kontrol: ubah 1 byte signature (ditolak),
tanda tangani ulang payload asli (diterima).

### Sink

Callback `pickle.loads` pada flow dari session. Forge session dengan
`state` sendiri + pickle `time.sleep(N)`:

```
sleep(0) → 0.207s
sleep(3) → 3.193s
sleep(5) → 5.194s
sleep(8) → 8.283s
```

Kontrol: tanpa cookie, signature salah, flow key tidak ada. Dampak lintas
`developers.google.com`, `firebase.google.com`, `developer.android.com`, dll.

### Pelajaran

- Signed cookie bisa dibaca; secret bocor = integritas hilang.
- Jangan pakai ulang kredensial OAuth sebagai signing key.
- Cari sink `pickle.loads` pada data cookie.
- Proof time-based cukup; jangan command di produksi.

---

## 5. Simon Koeck — React RSC quadratic DoS (CVE-2026-23870)

**Sumber:** <https://simonkoeck.com/writeups/react-rsc-formdata-event-loop-dos> (2026-10-08).

- Setiap `$K` pointer memindai seluruh field request; tidak ada cap jumlah.
- 10k pointer × 10k field ≈ 900KB → 100 juta string check, sinkron.
- Rebuild terjadi **sebelum** auth/CSRF/origin check; action ID dari HTML/JS.
- ~4 detik freeze (laptop), ~10 detik di belakang LB; 3x → 503.
- Versi rentan: React 19.0–19.2 < 19.0.6 / 19.1.7 / 19.2.6; Next.js 14+.
- Batas kedalaman/argumen tidak menutup karena pointer bisa “disembunyikan”
  satu level lebih dalam.

**Etika:** hanya 1 request, timeout 10s, dan hanya jika policy mengizinkan.
Jika tidak, catat sebagai lead.

---

## 6. Simon Koeck — n8n prototype pollution RCE (CVE-2026-33696)

**Sumber:** <https://simonkoeck.com/writeups/n8n-gsuiteadmin-prototype-pollution-rce> (2026-08-16).

Kode rentan:

```javascript
customSchemas[schemaName] ??= {};
customSchemas[schemaName][fieldName] = value;
```

`schemaName="__proto__"` → `Object.prototype`; `fieldName="GIT_SSH_COMMAND"` →
simple-git env → Node `spawn` mewarisi properti → git menjalankan command.

```
Webhook → GSuiteAdmin (pollution) → Git node (clone SSH) → RCE
```

Gadget lain: `NODE_OPTIONS`, `shell`, `env`, `outputFunctionName`.
Side effect: TypeORM `for..in` → `EntityPropertyNotFoundError` → DoS total.

**Pelajaran:** cari dynamic key `obj[userInput]`; uji `__proto__`,
`constructor`, `prototype`; chain ke child-process env.

---

## 7. Simon Koeck — h3 TE case smuggling (CVE-2026-23527)

**Sumber:** <https://simonkoeck.com/writeups/h3-transfer-encoding-request-smuggling> (2026-04-08).

- h3 memakai `.includes("chunked")` case-sensitive.
- `Transfer-Encoding: ChunKed` → h3 menganggap tidak ada body; proxy tetap
  memproses chunked → sisa byte menjadi request berikutnya.
- Oracle: kirim tanpa terminating `0\r\n\r\n`; Express hang, h3 langsung 200.
- Dampak: WAF bypass, response poisoning lintas user, auth bypass.
- Fix: regex `/\\bchunked\\b/i`.

**Pelajaran:** header HTTP case-insensitive; uji variasi casing pada
`Transfer-Encoding`, `Content-Length`, `Connection`.

---

## 8. Simon Koeck — Tolgee XXE (CVE-2026-32251)

**Sumber:** <https://simonkoeck.com/writeups/tolgee-xxe-translation-import> (2026-04-07).

- Importer Android XML/XLIFF/`.resx`/stringsdict memakai `XMLInputFactory`
  tanpa `IS_SUPPORTING_EXTERNAL_ENTITIES=false` / `SUPPORT_DTD=false`.
- Enam entry point; upload file dengan DTD entity → `/etc/passwd`.
- `http://` entity → SSRF metadata; `/proc/self/environ` → kredensial.
- Dampak: lintas tenant, low-priv authenticated, CVSS 9.3.

**Pelajaran:** setiap fitur impor XML adalah kandidat XXE; cek parser flags
di source; proof read-only.

---

## 9. Mindset & flow yang ditambahkan

1. **Chain-first, bukan alert-first.** XSS/SSRF/SSTI bukan finding sampai
   mencapai token, data, atau aksi. Petakan `bootstrap`/`me`/`token` endpoint.
2. **Error page = test bench.** Kirim satu field invalid; lihat apa yang
   dikembalikan mentah vs di-escape; ubah satu variabel per request.
3. **Route diff untuk aplikasi tersembunyi.** 404 vs missing vs live; path
   dari CSP, JS, source map, redirect.
4. **Source map lama = emas.** Versi unminified memperlihatkan seluruh modul
   (termasuk `addLogin`) dan urutan operasi.
5. **Sibling re-auth differential.** Operasi `change*` vs `add*`/`link`/
   `connect`; yang tidak minta password adalah kandidat ATO.
6. **Impact maximization + iterasi CVSS.** Cari availability vector yang
   terbukti; A:N → A:H bisa menaikkan severity dan bounty.
7. **Jangan percaya “agent bilang dead”.** WAF block/403/timeout bukan bukti;
   verifikasi manual sebelum DEADENDS.
8. **Kontrol sebelum klaim.** No-cookie, signature salah, flow key tidak ada,
   baseline path — tanpa kontrol, 200/delay bukan bukti.
9. **Bounded proof.** DoS 1 request, time-based beberapa detik, XXE read-only,
   SSTI `getuid`, pickle `sleep`.
10. **Baca patch/CVE.** Case-sensitivity, `eval`, `pickle`, dynamic key —
    pola yang berulang di banyak target.

---

## 10. mushroom.cat — pelajaran dari write-up CTF web

**Sumber:** <https://mushroom.cat/> (Omar Hasan / MushroomWasp), 18 write-up web
2024–2026 (SekaiCTF, 0xL4ugh, CyCTF, ConnectorsCTF, IEEE, HTB Uni, b01lers, Fawazeer,
CIT, IronCTF, CSAW). CTF ≠ bug bounty: yang diambil adalah **pola**, bukan asumsi
"ada flag + bot admin".

### Pola pikir

1. **Cek vs pakai.** Hampir semua bug berbentuk validator dan konsumen yang menafsirkan
   nilai berbeda: HPP (`id=33&id=1`), DNS rebinding (TOCTOU `lookup` vs `fetch`),
   filter `../` lalu `normalize('NFKC')`, cek ekstensi lalu potong 20 karakter,
   `jku.startsWith()` + open redirect, `otp.includes()` + array, `new URL().pathname`.
   → kernel THINK (d), `explore-first` HYP, `hunt-parser-bypass` §6c–6e.
2. **Mundur dari crown jewel.** Cari aset tujuan dulu (di CTF: `flag.txt`; di bounty:
   transfer, ubah login, API key admin), daftar penghalangnya, uji satu per satu.
   → `explore-first` HYP.
3. **Primitif Low = bahan bakar.** Open redirect membuka `jku`; self-XSS + login CSRF +
   SOME mencuri data; CSS injection membocorkan API key; misconfig nginx membuka
   `/report` lokal. → tabel `/hunt-chain`.
4. **Tulis semua ide dulu, uji berurutan.** Daftar hipotesis (ATO? SQLi? XSS? JWT?
   versi API? race?) sebelum menguji; versi lama (`/api/v2/gift` → `/api/v1/gift`)
   sering bebas kontrol baru. Sudah tercakup HYP ≥3 + `hunt-shadow-api`.
5. **Header = input.** SQLi lewat `Date` (`$_SERVER['HTTP_DATE']`); logika waktu dari
   header `Date` klien. → `input-and-dos`, `sqli` root cause 9.
6. **Komentar `TODO: is this secure enough?`** di source menunjuk langsung bug-nya.

### Teknik → skill

| Teknik | Skill |
|---|---|
| SOME (`window.opener`) + self-XSS lewat login CSRF | `hunt-dom` Phase 8 |
| CSP bypass: jsDelivr `gh/`, AlpineJS `x-init` dari cdnjs | `hunt-dom` Phase 9, `security-arsenal` |
| CSS injection breakout di nilai properti → bocor `data-*` | `hunt-dom` Phase 4 |
| `pushState` + `popstate` merender route klien yang 404 di server | `hunt-spa-api` §6 |
| nginx off-by-slash `/api../`, `path.posix.normalize` di URL bot | `hunt-parser-bypass` §6c |
| Sanitasi sebelum NFKC (`..／`), truncation setelah cek ekstensi | `hunt-parser-bypass` §6d |
| HPP, OTP array `includes()`, `startsWith` + open redirect | `hunt-parser-bypass` §6e, `mfa-bypass` P8 |
| Race file OTP kosong → `{"data": null}` | `mfa-bypass` P9 |
| Python `urllib` `data:` CRLF (CVE-2025-15282), meta `pdfkit-*` → argumen CLI | `hunt-ssrf` §3b, `hunt-python-web` §8 |
| Next.js `/_next/image` + `rbndr.us` rebinding | `hunt-ssrf` §3 |
| lodash.template `imports` key berkoma → default param RCE | `hunt-nodejs` Sink 2b |
| PHP filter-chain **oracle** di `sha1_file`/`md5_file` | `web2-vuln-classes` lfi Phase 4b |
| DQL/HQL boolean subquery | `web2-vuln-classes` sqli root cause 10 |
| S3 `?versions` + `versionId`, commit lama | `hunt-source-leak` Phase 5 |
| `jku` + open redirect, alg confusion RS/ES→HS256 | sudah ada; dirangkum di `/hunt-chain` |

**Tidak diambil:** XS-Leak via oracle Range 206/416 + Service Worker (CVE-2026-1504,
spesifik Chrome lama) dan response desync `CL:0` di proxy Node — dicatat di sini saja;
pwn, OSINT, forensik pcap, shell tanpa huruf.

### Pelajaran dari write-up bounty-nya (sudah di §1, ditegaskan)

- Agent berhenti saat kena WAF padahal instruksinya "coba bypass" → awasi agent; kandidat
  yang "dibunuh" agent pernah terbukti valid dan dibayar.
- Map **semua** fungsi akun dan iterasi vektor CVSS (A:N → A:H menggandakan bounty).

---

## 11. Simon Koeck — cara kerja (baca ulang 2026-12-20)

**Sumber:** <https://simonkoeck.com/writeups> — 6 write-up yang sama dengan §3–8 (belum ada
yang baru; blog hanya PGP email dan radio ELRS, di luar web). Teknik sudah terserap; yang
ditambahkan sekarang adalah **kebiasaan kerjanya**:

| Kebiasaan | Contoh di write-up | Masuk ke |
|---|---|---|
| Ikuti CSP/integrasi ke host lain | CSP `blog.youtube` → `services.google.com/fb/` | `explore-first` (baris CSP lintas host) |
| Path prefix dengan backend berbeda = unit baru | `/fb/` menjawab header App Engine lain | `explore-first` (Error & header) |
| Ukuran tak wajar → decode | cookie 1.2 KB untuk CSRF + return URL | `explore-first` (Error & header) |
| Baca kode yang memproses input sebelum auth | RSC `$K`, h3 `readRawBody` | `source-sast` |
| Grep guard yang hilang di seluruh paket | `__proto__` di node n8n, 6 parser XML Tolgee | `source-sast` |
| Gadget dipakai ulang lintas laporan | `GIT_SSH_COMMAND` dari laporan XML node | `source-sast` → `PRIMITIVES.md` |
| Batas yang tidak menutup | cap argumen dilewati satu level lebih dalam | `source-sast` (kompleksitas) |
| Implementasi acuan sebagai oracle | Express hang vs h3 200 | `exploit-completion` #7 |
| Dosis-respons + tangga kontrol | `sleep 0/3/5/8`; 5 kontrol cookie | `exploit-completion` #6, `report-writing` |
| Write yang menghapus dirinya | form Datastore acak, hapus setelah render, `finally` | `exploit-completion` #8 |
| Ukur jangkauan, bukan pakai | key sama di 5 host DevSite; 58 izin SA | `/hunt-chain` |
| Laporan berkualitas | bonus ×1.2 "exceptional report quality" | `report-writing` |

**Batas pack vs write-up:** Formbox memakai token yang bocor untuk **menulis** ke Datastore
demi bukti RCE. Pack ini tetap: kredensial temuan hanya divalidasi read-only/introspeksi;
memakai kredensial untuk write butuh izin program eksplisit — tanpa itu, laporkan rantai
sampai token + daftar izin + jalur `eval` dari source, dan biarkan triager memutuskan.

---

## Penempatan fase (ringkas)

| Fase | Yang dipakai dari file ini |
|---|---|
| Phase 0–2 (recon & inventory) | CSP/JS/source map → route tersembunyi; fingerprint Django/Flask/Werkzeug; action ID RSC |
| Phase 3 (sweep) | URL parser ladder; payload splitting; Django `|add`; Flask cookie decode; XXE importer; TE casing; `$K` DoS (policy-gated) |
| Phase 4 (validasi/exploit) | XSS → token → addLogin → ATO; Django context → credential → eval; Flask forge → pickle; n8n gadget; XXE file read |
| Phase 5 (report) | kontrol vs exploit, CVSS iterasi (A:H), batas proof, redaksi |

## Caveat

- Write-up publik = lead/teknik, bukan finding. Wajib control → exploit → bukti.
- Jangan klaim mekanisme internal tanpa source; cukup perilaku + kontrol.
- Jangan eksfiltrasi kredensial/data produksi; berhenti di proof minimum.
- DoS hanya dengan izin policy; XXE read-only; pickle proof time-based.
