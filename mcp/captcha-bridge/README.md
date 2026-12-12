# captcha-bridge (MCP)

Solver token CAPTCHA multi-provider + jembatan FlareSolverr untuk Cloudflare
managed challenge. Tanpa dependency npm (Node.js >= 18.17, hanya `fetch`).

| Provider | Env key | Tipe |
|---|---|---|
| CapSolver | `CAPSOLVER_API_KEY` | reCAPTCHA v2/v3, hCaptcha, Turnstile, image |
| 2Captcha | `TWOCAPTCHA_API_KEY` | reCAPTCHA v2/v3, hCaptcha, Turnstile, image |
| Anti-Captcha | `ANTICAPTCHA_API_KEY` | reCAPTCHA v2/v3, hCaptcha, Turnstile, image |
| CapMonster Cloud | `CAPMONSTER_API_KEY` | reCAPTCHA v2/v3, hCaptcha, Turnstile, image |
| YesCaptcha | `YESCAPTCHA_API_KEY` | reCAPTCHA v2/v3, hCaptcha, Turnstile, image |
| NopeCHA | `NOPECHA_API_KEY` | reCAPTCHA v2/v3, hCaptcha, Turnstile, image (token langsung) |
| FlareSolverr | `FLARESOLVERR_URL` | Cloudflare challenge → cookies + UA + HTML |

Provider berbayar (kecuali FlareSolverr lokal). Tanpa API key bridge tetap
jalan: `captcha_ready` akan melaporkan provider mana yang belum siap.

## Config

`~/.config/bughunt/captcha-bridge/config.json` (contoh:
[`config.example.json`](config.example.json)). API key juga bisa lewat env.
`order` menentukan provider pertama yang dicoba bila `provider` tidak diisi.

```json
{
  "providers": { "capsolver": { "apiKey": "CAP-..." } },
  "flaresolverr": { "url": "http://127.0.0.1:8191" },
  "order": ["capsolver", "twocaptcha", "anticaptcha", "capmonster", "yescaptcha", "nopecha"]
}
```

## Tool

| Tool | Fungsi |
|---|---|
| `captcha_ready` | provider terkonfigurasi + status FlareSolverr |
| `captcha_providers` | tabel provider, endpoint, tipe, status |
| `captcha_solve` | `type`: `recaptcha_v2`/`recaptcha_v3`/`hcaptcha`/`turnstile`/`image`/`cloudflare`; default menunggu token (120s) |
| `captcha_task` | cek hasil untuk `wait:false` |
| `captcha_balance` | saldo provider |

Contoh alur: `captcha_solve({type:"turnstile", url, sitekey, targetDir})` → token
`cf-turnstile-response`; untuk Cloudflare:
`captcha_solve({type:"cloudflare", url, targetDir})` → `cookies`, `userAgent`,
`cookieHeader`, `htmlPreview`. `targetDir` wajib; URL non-image harus in-scope.

## Diagnosa

```bash
node server.mjs --doctor        # status config + FlareSolverr
npm test                        # unit test offline (tanpa jaringan)
```

## Batasan

- Proxyless: IP solver yang dipakai provider. Untuk target yang mengikat token
  ke IP/sesi (DataDome, PX), jalankan request dari IP yang sama atau gunakan
  browser anti-detect.
- Token bisa single-use dan berumur pendek; submit segera setelah terbit.
- `cf_clearance` dari FlareSolverr terikat IP + UA; pakai `cookieHeader` dan
  `userAgent` yang dikembalikan, jangan mencampur UA lain.
- Gunakan hanya pada target yang authorized; solver bukan alat untuk
  menembus rate-limit/ToS di luar scope program.
