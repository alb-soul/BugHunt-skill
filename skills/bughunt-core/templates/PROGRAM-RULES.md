# PROGRAM-RULES — <program> — <tanggal>

> Dibaca **sebelum** aksi otomatis. Jika ragu, anggap TIDAK diizinkan.
> Sumber: `<policy URL>` (diakses `<tanggal>`).

## Ringkasan policy

| Pertanyaan | Jawaban | Kutipan/sumber |
|---|---|---|
| Automation / scanner diizinkan? | ya / tidak / tidak disebut | `<kutipan>` |
| Rate limit eksplisit? | `<req/detik>` / tidak disebut | `<kutipan>` |
| App-layer DoS / stress testing? | ya / tidak / tidak disebut | `<kutipan>` |
| Network/volumetric DoS? | **selalu OOS** | `<kutipan>` |
| Multi-account / akun test? | ya / tidak / tidak disebut | `<kutipan>` |
| Credential attack / spray? | ya / tidak / tidak disebut | `<kutipan>` |
| WAF/CDN bypass / origin IP? | ya / tidak / tidak disebut | `<kutipan>` |
| Social engineering? | ya / tidak | `<kutipan>` |
| Data PII: boleh dibaca? | read-only / redact / tidak | `<kutipan>` |
| Disclosure timeline | `<hari>` | `<kutipan>` |

## Keputusan operasional

- `DOS_ALLOWED`: `<ya|tidak>`
- `MULTI_ACCOUNT_ALLOWED`: `<ya|tidak>`
- `AUTOMATION_ALLOWED`: `<ya|tidak>`
- `WAF_BYPASS_ALLOWED`: `<ya|tidak>`
- `CREDENTIAL_ATTACK_ALLOWED`: `<ya|tidak>`
- `MAX_REQ_PER_SEC`: `<n>`
- `NOTES`: `<...>`

## Aturan

1. Jika policy tidak menyebut → **jangan** lakukan; catat `N-A (policy silent)`.
2. Jika policy melarang → **jangan** lakukan; catat di `DEADENDS.md`.
3. Perubahan policy di tengah hunt → update file ini + `HUNT_LOG.md`.
