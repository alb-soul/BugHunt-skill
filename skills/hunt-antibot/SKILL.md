---
name: hunt-antibot
description: Bypass anti-bot / bot-management selain Cloudflare — DataDome, Akamai Bot Manager, Kasada, PerimeterX/HUMAN, Imperva/Incapsula, AWS WAF, Fastly, plus CAPTCHA (hCaptcha, Turnstile, reCAPTCHA) dan TLS/HTTP2 fingerprint (JA3/JA4). Menyediakan tangga bertahap dari ganti client TLS sampai solver token vendor, cara mengenali vendor dari cookie/header, perintah instalasi tool, verifikasi bahwa bypass benar-benar berhasil, dan aturan berhenti (scope/ToS/rate limit). Dipakai saat request kena 403 challenge, "Access Denied", halaman interstisial, cookie bot-management, atau saat curl biasa gagal padahal endpoint jelas publik. Untuk Cloudflare managed challenge pakai resource `flaresolverr.md`.
---

# hunt-antibot — Anti-bot & Fingerprint Bypass (selain Cloudflare)

Tujuan: membuat request **sah** bisa mengakses endpoint yang dilindungi bot-management, tanpa merusak target. Urutannya selalu **dari paling murah ke paling mahal** — jangan langsung buka browser atau beli solver.

## §0 Prinsip

1. **Diagnosa dulu, baru bypass.** 403 belum tentu bot-block: bisa WAF rule, geo-block, auth, atau route mati. Baseline: bandingkan status/body dengan request bersih (§1).
2. **Bypass ≠ curang.** Tujuannya menguji logika aplikasi di balik layer bot. Kalau target menolak lewat ToS/scope, itu keputusan program, bukan tantangan teknis.
3. **Verifikasi keberhasilan**: bukan "dapat 200 sekali", tapi **N request berturut** dengan token/cookie yang dipakai ulang, dan body benar-benar data aplikasi (bukan halaman challenge).
4. **Hemat**: satu teknik per hipotesis, catat hasil di `PROBES.md` (HIT/DEAD) supaya tidak mengulang.

## §1 Fingerprint & identifikasi vendor

| Sinyal | Vendor |
|---|---|
| `cf_clearance`, `__cf_bm`, `cf-mitigated: challenge`, "Just a moment..." | **Cloudflare** → `flaresolverr.md` |
| `_abck`, `bm_sz`, `ak_bmsc`, `sec-*` sensor, 403 dengan body kosong/JS | **Akamai Bot Manager** |
| `datadome`, `x-dd-b`, `dd_*` | **DataDome** |
| `x-kpsdk-ct`, `x-kpsdk-cd`, `x-kpsdk-v` | **Kasada** |
| `_px3`, `_pxhd`, `pxcts`, `collector` endpoint | **PerimeterX / HUMAN** |
| `incap_ses_*`, `visid_incap_*`, `nlbi_*`, `___utmvc` | **Imperva / Incapsula** |
| `aws-waf-token`, `challenge.js`, `AwsWafIntegration` | **AWS WAF Bot Control** |
| `x-fastly-*`, `Fastly-Request-ID` + 403 challenge | **Fastly bot management** |
| `incap`/`sucuri` cloudproxy, `X-Sucuri-*` | **Sucuri** |
| `h-captcha`, `cf-turnstile`, `g-recaptcha` di HTML | **CAPTCHA** (lihat §4) |

Cara cepat: `curl -sI` lalu cocokkan cookie/header di atas; kalau kosong tapi body berisi JS obfuscated (`<script>` besar, meta refresh), curigai challenge JS (Akamai/Kasada/AWS WAF).

## §2 Tangga bypass (naik satu per satu, catat hasil)

**L0 — Baseline bersih.** `curl -s -o /dev/null -w "%{http_code} %{size_download}"` ke path random dan path target. Kalau keduanya 403 → kemungkinan IP/WAF, bukan fingerprint.

**L1 — TLS/HTTP2 fingerprint (paling sering cukup).**
```bash
# curl-impersonate (wrapper sudah di PATH)
curl_chrome152 -s -o /dev/null -w "%{http_code} %{size_download}\n" https://TARGET/path
curl_firefox147 -i https://TARGET/path | head -20

# curl_cffi (CLI, output JSON)
curl-cffi https://TARGET/path --impersonate chrome136 --json
```
Profil curl_cffi: `chrome`, `chrome124`, `chrome136`, `safari17_0`, `firefox133`.
Banyak Imperva/Cloudflare-basic/Fastly lolos di sini karena header + JA3 + h2
settings konsisten. Bandingkan dengan `curl` biasa sebagai kontrol negatif.

**L2 — Browser asli tanpa flag otomasi.** Sudah terpasang: `patchright`
(Chromium + headless shell), `camoufox` (Firefox anti-detect), `nodriver`.
```bash
patchright install chromium     # sudah dilakukan; ulangi bila cache hilang
camoufox fetch                  # unduh build Firefox anti-detect
```
Pada host headless (tanpa X), mode headed perlu Xvfb. Pakai untuk vendor yang
menjalankan sensor JS (`_abck`, `x-kpsdk-*`, `datadome`). Setelah halaman
termuat, ambil cookie hasil eksekusi lalu **replay via `curl-cffi`/
`curl_chrome*`** dengan cookie + UA yang sama — jauh lebih cepat daripada
menjalankan browser tiap request.

**L3 — Challenge solver siap pakai.**
- Cloudflare managed challenge → solver Cloudflare (`flaresolverr.md`, Docker `:8191`).
- Vendor lain jarang punya solver umum yang tahan lama. Yang realistis: browser (L2) untuk menyelesaikan challenge, lalu ekstrak cookie/token.

**L4 — Reverse token vendor (paling mahal).** Kalau token dihitung client-side (`x-kpsdk-ct`, sensor Akamai, `datadome` payload), pakai skill `client-reverse`: hook fungsi yang menghasilkan header, cari input yang bisa diubah (timestamp/nonce/body) vs konstanta (secret), lalu reproduksi. Ini pekerjaan berjam-jam; hanya kalau L1–L3 gagal dan endpoint bernilai tinggi.

**L5 — CAPTCHA solver (paling akhir).** Periksa dulu apakah CAPTCHA-nya
benar-benar memblokir endpoint yang jadi target, atau hanya di halaman signup
yang bisa dilewati.
- MCP `captcha-bridge` — `captcha_solve({type:"recaptcha_v2|recaptcha_v3|hcaptcha|turnstile|image", url, sitekey, targetDir})`;
  provider berbayar via API key (CapSolver/2Captcha/Anti-Captcha/CapMonster/YesCaptcha/NopeCHA).
  Cek `captcha_ready` dulu. `targetDir` wajib dan `url` harus in-scope. Cloudflare:
  `captcha_solve({type:"cloudflare", url, targetDir})`.
- hCaptcha lokal (gratis): `hc` / `hcaptcha_challenger.AgentV` (model diunduh saat run pertama).
- Token/cookie hasil solver harus direplay dari IP + UA yang sama; token biasanya single-use.

## §2b WAF normalization & parser differential (bukan bot-management)

Kadang yang memblokir bukan bot-management, melainkan WAF signature. Sebelum
naik ke solver/browser, coba differential encoding:

- Command injection: `e\c\h\o$IFS-e$IFS'\x63...'|/???/\b**\h` →
  `echo -e 'cat /etc/passwd' | /bin/bash` (detail: `hunt-parser-bypass` §3).
- Static-extension auth: `?refID=1/.css`; dot-segment: `/.&./.&./`.
- Decode berulang sampai stabil; WAF yang hanya match raw string akan lolos.
- Ganti UA saja bukan solusi — normalisasi/encoding adalah sumbu berbeda.
- Catat layer yang menolak (WAF vs auth vs app) dan payload yang lolos.

## §3 Playbook per vendor (ringkas)

| Vendor | Yang biasanya bekerja | Catatan |
|---|---|---|
| Akamai | L2 browser → ambil `_abck`/`bm_sz` → replay L1 | sensor terikat TLS + waktu; cookie cepat kedaluwarsa |
| DataDome | L2 browser; cookie `datadome` per-IP | sering ada rate limit per IP → gabung rotasi |
| Kasada | L4 reverse `x-kpsdk-*` | token berotasi; tanpa reverse biasanya mentok |
| PerimeterX | L2 browser (`_px3`) | ada `px-captcha` interaktif di beberapa situs |
| Imperva | L1 curl_cffi sering cukup; jika tidak, L2 | `incap_ses` biasanya cukup direplay |
| AWS WAF | L2 browser untuk `aws-waf-token` | token terikat domain + waktu; challenge JS kecil |
| Fastly | L1 + header konsisten | jarang butuh JS |
| CAPTCHA | L5, atau lewati lewat endpoint alternatif | cek dulu apakah benar-benar blocking |

## §4 Setelah tembus: yang wajib dicatat

- Profil/teknik yang berhasil + cookie/token yang dipakai (redaksi nilainya, simpan di `poc-*` lokal).
- Berapa request berturut berhasil (stabilitas), dan apakah token perlu refresh.
- Lanjutkan ke pengujian aplikasi di baliknya: IDOR/BOLA, authz per-endpoint, mass assignment, business logic — endpoint yang "dilindungi bot" sering lupa diauthorisasi.
- Kalau bypass memerlukan akun/identitas, ingat gate `gate akses anonim` (`hunt-core` §0B-3).

## §5 Aturan berhenti (jangan dilewati)

1. Scope & ToS program dulu: kalau bypass bot dilarang eksplisit, **berhenti** dan catat di `DEADENDS.md`.
2. Jangan melakukan flooding, credential stuffing, atau scraping massal — ini bukan tujuan bypass.
3. Jangan membeli/menggunakan CAPTCHA farm untuk aksi yang menciptakan akun massal atau transaksi.
4. Rate limit: 1–2 request per hipotesis; kalau dapat 429/IP-ban, cooldown, jangan ganti-ganti UA sebagai "solusi".
5. Jangan menandai "blocked/hardened" sebelum minimal **dua lapis** (L1 dan L2) benar-benar dicoba dan dicatat buktinya — sejalan dengan gate M12/§0I-2.

## §6 Routing

| Kebutuhan | Ke |
|---|---|
| Cloudflare challenge | `../bughunt-core/resources/flaresolverr.md` |
| Reverse JS/token/sensor | `client-reverse` |
| Bypass 401/403 (bukan bot) | `hunt-checklist` M12 + `hunt-parser-bypass` + `security-arsenal` |
| Endpoint di balik bot | `web2-vuln-classes`, `input-validation`, `hunt-shadow-api` |
| Rotasi IP | `iprotate-helper` (lihat `flaresolverr.md`) |
