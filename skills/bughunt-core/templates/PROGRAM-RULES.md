# PROGRAM-RULES — <program> — <tanggal>

> Dibaca **sebelum** aksi otomatis. Yang tidak dilarang program = boleh (dalam batas keras
> kernel); default-tolak saat policy diam hanya untuk aksi berisiko (lihat §Aturan).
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
| Port scan / cek layanan? | ya / tidak / tidak disebut | `<kutipan>` |
| Social engineering? | ya / tidak | `<kutipan>` |
| Data PII: boleh dibaca? | read-only / redact / tidak | `<kutipan>` |
| Disclosure timeline | `<hari>` | `<kutipan>` |

## Keputusan operasional

- `DOS_ALLOWED`: `tidak`
- `MULTI_ACCOUNT_ALLOWED`: `ya`
- `MAX_TEST_ACCOUNTS`: `3`
- `AUTOMATION_ALLOWED`: `<ya|tidak>`
- `WAF_BYPASS_ALLOWED`: `ya`
- `PORT_SCAN_ALLOWED`: `ya`
- `CREDENTIAL_ATTACK_ALLOWED`: `tidak`
- `REDTEAM_ALLOWED`: `tidak`
- `MAX_REQ_PER_SEC`: `<n>`
- `USER_AGENT`: `<UA wajib program, mis. berakhiran handle/gbf — kosongkan bila tidak diatur>`
- `REQUIRED_HEADERS`: `<mis. X-Bug-Bounty: handle;; X-Other: v — kosongkan bila tidak diatur>`
- `NOTES`: `<...>`

> `REDTEAM_ALLOWED` = `ya` hanya bila ada RoE/surat/kontrak red team tertulis (bukan sekadar
> program bug bounty). Hanya lapis 2 (mode red team) skill `redteam-enterprise` yang mensyaratkan
> `hunt_policy.py . --require-redteam`; lapis 1 (teknik aset enterprise) boleh di bug bounty.
>
> `USER_AGENT` / `REQUIRED_HEADERS` / `MAX_REQ_PER_SEC` dibaca otomatis oleh
> `host_sweep.py`, `diff_probe.py` (modul `hunt_net.py`). Jangan pakai skrip yang
> meng-hardcode UA sendiri; curl manual juga wajib memakai nilai yang sama.

## Aturan

1. **Policy melarang** → jangan lakukan; isi keputusan `tidak` + kutipan, catat di `DEADENDS.md`.
2. **Policy diam** → isi keputusan menurut tabel ini, bukan menurut tebakan:

   | Keputusan | Bila policy diam | Alasan |
   |---|---|---|
   | `AUTOMATION_ALLOWED` | `ya` (rate rendah, `MAX_REQ_PER_SEC` konservatif) | teknik standar |
   | `MULTI_ACCOUNT_ALLOWED` | `ya`, `MAX_TEST_ACCOUNTS: 3` | 2 akun IDOR + 1 akun RBAC/privilege |
   | `WAF_BYPASS_ALLOWED` | `ya` | teknik (origin IP, Host↔XFH, encoding), bukan aksi berisiko |
   | `PORT_SCAN_ALLOWED` | `ya` (connect ke ±45 port, laju rendah) | recon standar |
   | `DOS_ALLOWED` | `tidak` | aksi berisiko |
   | `CREDENTIAL_ATTACK_ALLOWED` | `tidak` | aksi berisiko |
   | `REDTEAM_ALLOWED` | `tidak` | butuh RoE tertulis |

   Teknik/multi-akun/port = `tidak` hanya sah dengan kutipan: `POLICY: "<kalimat program>"` di
   baris keputusannya. Tanpa itu preflight menolak ("tidak disebut" bukan larangan).

3. Aksi lain yang tidak disebut di file ini dan tidak dilarang program → **boleh**, dalam batas
   keras kernel (scope, write-guard, tanpa destruktif). Jangan mencatat `N-A (policy silent)`
   untuk teknik biasa; pembatasan wajib punya kutipan `POLICY: …`.
4. Perubahan policy di tengah hunt → update file ini + `HUNT_LOG.md`.
