---
description: Bangun chain A→B→C dari primitif/temuan yang sudah ada untuk menaikkan impact (IDOR→ATO, SSRF→metadata, XSS→ATO, open redirect→OAuth, S3→bundle→secret). Usage: /hunt-chain <dir-target> [P-xx|F-xx]
---

# /hunt-chain

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).

Muat `../skills/bughunt-core/contract.md` lalu `../skills/bughunt-core/methods/validation.md`
(§eskalasi & chain). Tabel sinyal A→B lengkap ada di skill `bug-bounty` (references chain) dan
`../skills/bughunt-core/resources/exploit-completion.md`.

$ARGUMENTS

## Langkah

1. Ambil A dari `PRIMITIVES.md` (`P-xx`) atau `findings/F-xx.md`. A harus nyata: request +
   response + evidence ber-ID. Belum nyata → `methods/exploit-completion.md` dulu.
2. Untuk A, daftarkan kandidat B/C (tulis ke `NEXT.md`), contoh:
   - IDOR GET → PUT/DELETE path sama → endpoint saudara · `/v2/` → `/v1/` (fix yang terlewat)
   - Stored XSS → dilihat admin? → render email/ekspor/PDF · XSS + CSRF aksi sensitif
   - SSRF DNS → layanan internal → metadata cloud (read-only, tanpa memakai kredensial)
   - Open redirect → `redirect_uri` OAuth → pencurian code · takeover subdomain → `redirect_uri`
   - Listing bucket → bundle JS → secret → panggilan API (catat kemampuan, jangan dipakai lebih jauh)
   - Prompt injection LLM → akses data user lain → exfil markdown (marker sendiri saja)
   **Primitif Low sebagai pembuka jalan** (jangan tutup sebagai N/A sebelum dicoba dirangkai):

   | Primitif "Low" | Membuka | Contoh rantai |
   |---|---|---|
   | Open redirect di host target | allowlist `startsWith`/host pada URL yang di-fetch server | `jku`/`x5u` JWT → `/redirect?url=` → JWKS attacker → token palsu; SSRF allowlist → redirect ke internal |
   | Self-XSS | korban login ke akun attacker (login CSRF) | SOME: jendela induk buka halaman rahasia korban dulu, anak login-CSRF ke akun attacker → XSS membaca `window.opener.document` |
   | CSS injection (tanpa JS) | atribut rahasia di DOM | `[data-api-key^="sk_a"]{background:url(OOB)}` → API key → endpoint privileged |
   | XSS dengan CSP ketat | CDN yang di-allowlist | `cdn.jsdelivr.net/gh/<repo>`; AlpineJS/AngularJS dari cdnjs → `x-init`/`{{}}` |
   | XSS tanpa cookie (HttpOnly) | token di endpoint bootstrap / aksi same-origin | baca `/api/me` → bearer → operasi yang tak minta password (`addLogin`/link) |
   | Path normalisasi/misconfig proxy | endpoint yang hanya untuk localhost/internal | nginx `location /api` + `proxy_pass …/auth/` → `/api../report` |
   | Upload terbatas ekstensi | path file / nama file | sanitasi lalu NFKC (`..／`) + potong panjang → timpa template → SSTI |
   | Race kecil | state kosong/null sesaat | file/record OTP dibuat kosong dulu → kirim `null` di jendela itu |
   | Info leak versi / public key | crypto confusion | public key RS/ES → HS256 alg confusion |

   **Ukur jangkauan sebelum menulis impact:**
   - **Host saudara:** primitif yang bergantung pada secret/stack bersama (signing key, OAuth
     client, framework) diuji ulang di host satu cluster `hosts.tsv` (DevSite: key yang sama
     sah di `firebase.google.com`, `developer.android.com`, …). Tiap host in-scope = baris
     bukti sendiri.
   - **Kredensial yang terekspos** (milik aset/akun cloud program, in-scope): ukur dengan
     panggilan **introspeksi read-only** saja — scope (`oauth2/v3/tokeninfo`), daftar izin
     (`testIamPermissions`, `get-caller-identity`). Bila akun cloud-nya tidak jelas in-scope,
     cukup klaim/scope dari isi token (decode offline). Tulis "identitas ini punya N izin: Datastore, Storage, …"; jangan memakai izin itu untuk
     membaca/menulis data kecuali program mengizinkan eksplisit (`POLICY:` kutipan).
   - **Impact = apa yang bisa dilakukan identitas server**, bukan host tempat bug muncul
     (Google menilai RCE Formbox per izin service account-nya).

3. Setiap B harus bug **berbeda** (endpoint/mekanisme/impact) dan lolos Gate 0 sendiri.
4. Rotasi, bukan menyerah: B tidak terbukti dalam ±20 menit kerja → kembali ke antrean dengan
   catatan sumbu yang sudah dicoba (B tetap `OPEN`, bukan DEAD). Cluster dinyatakan kering hanya
   bila ≥3 kandidat B gagal **dan** tiap kandidat sudah divariasikan (`exploit-completion.md` #5:
   encoding, method, content-type, lokasi parameter, urutan, akun). A+B+C terbukti → triage.
5. Chain tetap **non-destruktif** dan dalam scope; hasil chain lewat triage klaim →
   `/hunt-verify` → `/hunt-report`.
