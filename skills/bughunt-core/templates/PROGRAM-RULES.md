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
- `WAF_BYPASS_ALLOWED`: `ya`
- `CREDENTIAL_ATTACK_ALLOWED`: `<ya|tidak>`
- `REDTEAM_ALLOWED`: `tidak`
- `MAX_REQ_PER_SEC`: `<n>`
- `USER_AGENT`: `<UA wajib program, mis. berakhiran handle/gbf — kosongkan bila tidak diatur>`
- `REQUIRED_HEADERS`: `<mis. X-Bug-Bounty: handle;; X-Other: v — kosongkan bila tidak diatur>`
- `NOTES`: `<...>`

> `REDTEAM_ALLOWED` = `ya` hanya bila ada RoE/surat/kontrak red team tertulis (bukan sekadar
> program bug bounty). Skill `redteam-enterprise` mensyaratkan `hunt_policy.py . --require-redteam`.
>
> `USER_AGENT` / `REQUIRED_HEADERS` / `MAX_REQ_PER_SEC` dibaca otomatis oleh
> `host_sweep.py`, `diff_probe.py` (modul `hunt_net.py`). Jangan pakai skrip yang
> meng-hardcode UA sendiri; curl manual juga wajib memakai nilai yang sama.

## Aturan

1. Jika policy tidak menyebut → **jangan** lakukan; catat `N-A (policy silent)`.
2. Jika policy melarang → **jangan** lakukan; catat di `DEADENDS.md`.
3. Perubahan policy di tengah hunt → update file ini + `HUNT_LOG.md`.
