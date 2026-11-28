# FlareSolverr — Solver Cloudflare Challenge untuk Bug Hunting

FlareSolverr (Docker, `http://localhost:8191/v1`, API v3) menjalankan browser
Chromium asli untuk melewati Cloudflare challenge (Managed Challenge / "Just a
moment" / `cf-mitigated`) lalu mengembalikan cookie clearance (`cf_clearance`)
+ UA browser yang bisa dipakai ulang oleh probe biasa (curl/python). Dipakai
ketika curl/python mentok 403 padahal endpoint valid — **bukan** untuk
menyerang WAF, melainkan agar request test terlihat seperti browser sungguhan.

## Kapan dipakai (trigger)

- Response `403` + header `cf-mitigated: challenge`, title `Just a moment...`
  atau `Attention Required!`, padahal path valid.
- Spoofing UA (Chrome/Firefox lengkap) tetap 403 → blokir bukan soal UA,
  melainkan tidak adanya token challenge. Jangan buang waktu gonta-ganti UA.
- Endpoint sensitif (OTP, login, refresh-token) yang butuh cookie clearance.

## Cara pakai (pola baku, via HTTP POST JSON ke /v1)

```
sessions.create  {"cmd":"sessions.create","session":"<nama>"}
request.get      {"cmd":"request.get","session":"<nama>","url":"<URL>","maxTimeout":90000}
  → solution.cookies (ambil cf_clearance), solution.userAgent (pakai untuk probe berikut)
request.post     {"cmd":"request.post","session":"<nama>","url":"<URL>","postData":"{...}","maxTimeout":90000}
sessions.delete  {"cmd":"sessions.delete","session":"<nama>"}   # bersih-bersih
```

Probe lanjutan memakai `Cookie: cf_clearance=<nilai>` + UA dari solution.
Cek kesehatan: `{"cmd":"sessions.list"}`.

## Batasan yang TERBUKTI di lapangan (jangan diulang)

1. **`cf_clearance` terikat IP.** Berlaku untuk egress yang menyelesaikannya;
   tidak bisa ditempel ke request dari IP lain (mis. via API Gateway).
2. **Egress datacenter (AWS API Gateway dkk) selalu di-challenge.** IP rotate
   memindahkan IP tapi tidak menyelesaikan challenge — kombinasi rotate +
   clearance tidak valid lintas-IP.
3. **FlareSolverr TIDAK memberi `x-aws-waf-token`** (AWS WAF Bot Control).
   Token itu lahir dari interaksi JS di halaman (`awswaf.com` challenge) dan
   tidak selalu muncul di cookie session. Endpoint yang mensyaratkannya tetap
   butuh browser interaktif.
4. **Path sensitif (OTP/register) bisa kena IP-ban sementara** setelah
   beberapa hit automation (`request.post` → "Probably your IP is banned").
   Cooldown ±30 menit, coba lagi MAKSIMAL 1×. Masih gagal → catat
   `needs-browser-manual`, pivot (§0C), jangan perang dengan WAF.
5. `request.get` halaman biasa biasanya tetap OK saat path API di-ban —
   ban-nya spesifik path, bukan host.

## iprotate-helper (opsional, bukan pengganti)

`<path-lokal>/iprotate-helper` (butuh kredensial AWS): `enable <host>` membuat
API Gateway per region, `rewrite <url>` / `endpoint` memberi URL egress
berganti. Fungsinya **rotasi IP terhadap rate-limit**, bukan bypass challenge —
dan hanya jika `PROGRAM-RULES.md` mengizinkan. Jangan pakai untuk menghindari
ban setelah melanggar rate limit.
Dua bug yang pernah ditemui & cara verifikasi:

- Race `create-resource` → `put-method` bisa gagal diam-diam: cek
  `get-resources` (pastikan method ANY ada di `/{proxy+}`).
- Mapping path hilang (`Endpoint request URI` literal `{proxy}` di
  `test-invoke-method`): tambahkan `method.request.path.proxy=true` +
  `integration.request.path.proxy=...`, lalu `create-deployment` ulang.

## Aturan (wajib)

- Hanya terhadap target dalam scope program (§0A hunt-core). Challenge-solver
  bukan izin mengabaikan scope/rate-limit.
- Jangan hammer endpoint OTP/auth: 1 request sesudah clearance, cooldown bila
  di-ban. Melindungi IP sendiri adalah bagian hunt (§1B).
- Catat di state: session dipakai, cookie diperoleh (redacted), hasil per
  endpoint — supaya sesi berikut reuse tanpa solve ulang bila masih valid.
