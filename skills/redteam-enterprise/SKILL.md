---
name: redteam-enterprise
description: Teknik aset enterprise eksternal (diadopsi dari Claude-BugHunter) — VPN/edge appliance, vCenter, SharePoint, NTLM info leak, pipeline APK/iOS, supply-chain recon, exploit research — dipakai juga di bug bounty dengan gate kernel biasa. Lapisan mode red team (mindset operator, deteksi IR, dispatch, laporan red team, phishing/spray/persistence/lateral) HANYA untuk engagement ber-RoE yang lulus hunt_policy.py --require-redteam.
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Batas keras kernel (scope,
> policy, write-guard, PII, tanpa DoS, tanpa aksi destruktif) berlaku di atas semua referensi ini.
> Konten diadopsi dari Claude-BugHunter — Sachin Sharma / elementalsouls, CC BY 4.0,
> https://github.com/elementalsouls/Claude-BugHunter (lihat `bughunt-core/THIRD-PARTY-NOTICE.md`).

# redteam-enterprise — router

Skill ini punya dua lapis. Lapis **teknik** boleh dipakai di hunt bug bounty biasa; lapis **mode
red team** hanya untuk pentest/red team resmi yang dikontrak.

## Lapis 1 — teknik aset enterprise (bug bounty + red team)

Gate: gate kernel biasa (`scope_check.py` per host, `hunt_policy.py`, `PROGRAM-RULES.md`). Tidak
butuh `REDTEAM_ALLOWED`. Muat SATU referensi sesuai fingerprint aset in-scope:

| Situasi | Baca |
|---|---|
| VPN/edge appliance (Fortinet, Pulse/Ivanti, Citrix, Palo Alto, Cisco) | `references/vpn.md` |
| VMware vCenter / ESXi | `references/vcenter.md` |
| SharePoint on-prem | `references/sharepoint.md` |
| Header `WWW-Authenticate: NTLM/Negotiate` anonim | `references/ntlm-info.md` |
| APK Android target | `references/apk-pipeline.md` (+ skill `mobile-pentest`) |
| IPA iOS target | `references/ios-pipeline.md` (+ skill `mobile-pentest`) |
| Dependency confusion, repo/CI publik, vendor pihak ketiga | `references/supply-chain-recon.md` (+ `cicd-security`) |
| Versi produk diketahui → cari CVE/PoC publik | `references/exploit-research.md` (+ `/hunt-intel`) |

**Penyesuaian saat dipakai di bug bounty** (menang atas isi referensi yang ditulis untuk red team):

- **Credential:** default credential, spray, brute-force, dan login dengan kredensial bocor = credential
  attack → hanya bila `CREDENTIAL_ATTACK_ALLOWED: ya`. Tanpa itu, buktikan permukaannya saja:
  rate-limit/lockout diuji dengan user fiktif (bounded, mis. 10 request), lalu laporkan
  "unbounded credential validation" tanpa menebak password akun nyata. Kredensial hardcoded di
  APK/JS: validasi read-only sekali di aset in-scope, jangan dipakai untuk pivot.
- **Exploit/CVE:** bukti berhenti di primitif non-destruktif — version/endpoint fingerprint,
  respons pembeda, OOB callback, atau perintah read-only (`id`, `hostname`). PoC yang menulis
  webshell/`authorized_keys`, mengubah konfigurasi, atau crash service (mis. RCE memory
  corruption) → jangan dijalankan; laporkan dengan bukti versi + jalur reachable, atau minta izin
  program.
- **Supply-chain:** recon (paket internal yang belum diklaim, workflow publik, secret di log) boleh.
  Mendaftarkan paket di registry publik, membuka PR/issue berisi payload, atau memicu workflow →
  hanya bila program mengizinkan eksplisit; paket klaim berisi callback benign tanpa eksfiltrasi.
- **NTLM/topologi internal:** temuan topologi saja = Low/Info; naikkan hanya lewat chain yang
  terbukti (`methods/validation.md`). Jangan pakai domain/UPN hasil decode untuk spray kecuali
  `CREDENTIAL_ATTACK_ALLOWED: ya`.
- Saran "pivot ke spray" atau "lateral movement" di dalam referensi diabaikan di bug bounty.

## Lapis 2 — mode red team (hanya engagement ber-RoE)

Gerbang aktivasi (wajib, fail-closed):

1. `scope.json` → `authorization_note` menyebut **RoE/surat/kontrak red team** (bukan "program publik").
2. `PROGRAM-RULES.md` → `REDTEAM_ALLOWED`: `ya`, plus `NOTES` berisi jendela waktu, kontak darurat
   klien, dan aksi yang dikecualikan (mis. phishing, credential spray, persistence).
3. `python3 ../bughunt-core/scripts/hunt_policy.py . --require-redteam --require-automation` → exit 0.

Salah satu gagal → **jangan** muat referensi lapis 2; tetap boleh lapis 1 dengan aturan bug bounty.
Program bug bounty dengan klausul "all assets" tetap **bukan** otorisasi red team.

Yang berubah dibanding mode bug bounty:

- Target dipilih per **jalur serangan ke aset kritis** (identity, edge, virtualisasi, kolaborasi),
  bukan per kelas bug. Severity dinilai dari jarak ke tujuan engagement.
- **Tidak berhenti** di target yang dipertahankan: rotasi teknik, bukan rotasi target
  (`references/mindset.md`).
- Tetap **non-destruktif**: tanpa persistence, lateral movement, atau eksekusi di host internal
  kecuali RoE menyebut eksplisit. Bukti RCE = perintah read-only (`id`, `hostname`) + artifact
  ber-penanda write-guard kernel, lalu berhenti dan lapor ke kontak klien.
- Credential spray/phishing hanya bila `CREDENTIAL_ATTACK_ALLOWED`: `ya` + RoE mengizinkan
  (skill `credential-attack`, `m365-entra-attack`, `okta-attack`).

| Situasi | Baca |
|---|---|
| Awal engagement / merasa stuck / tergoda berhenti | `references/mindset.md` |
| Tanda blue team bereaksi (blokir IP, reset akun, WAF berubah) | `references/ir-detection.md` |
| Fingerprint target → muat set skill red team | `references/dispatch.md` |
| Laporan akhir engagement | `references/report-template.md` (+ skill `report-writing`) |

Rujukan lintas skill memakai notasi `redteam-enterprise:<ref>` = `references/<ref>.md`, dan
`web2-vuln-classes:<kelas>` = `web2-vuln-classes/references/classes/<kelas>.md`.

## Bukti & siklus temuan

Sama dengan kernel: HIT butuh evidence ber-ID, kontrol negatif, 4 rung, `findings/F-xx.md`,
`/hunt-verify` sebelum klaim. Pustaka pola publik untuk SharePoint ada di
`web2-vuln-classes/references/patterns/sharepoint.md`.
