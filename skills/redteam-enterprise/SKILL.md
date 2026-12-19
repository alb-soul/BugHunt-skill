---
name: redteam-enterprise
description: Lapisan red team enterprise eksternal (diadopsi dari Claude-BugHunter) — mindset operator, deteksi IR di tengah engagement, VPN/edge appliance, vCenter, SharePoint, NTLM info leak, pipeline APK/iOS, supply-chain recon, exploit research, template laporan red team. HANYA untuk engagement red team bertanda tangan (RoE/kontrak) — wajib lulus hunt_policy.py --require-redteam. Bukan untuk program bug bounty biasa.
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Batas keras kernel (scope,
> policy, write-guard, PII, tanpa DoS, tanpa aksi destruktif) berlaku di atas semua referensi ini.
> Konten diadopsi dari Claude-BugHunter — Sachin Sharma / elementalsouls, CC BY 4.0,
> https://github.com/elementalsouls/Claude-BugHunter (lihat `bughunt-core/THIRD-PARTY-NOTICE.md`).

# redteam-enterprise — router

## Gerbang aktivasi (wajib, fail-closed)

1. `scope.json` → `authorization_note` menyebut **RoE/surat/kontrak red team** (bukan "program publik").
2. `PROGRAM-RULES.md` → `REDTEAM_ALLOWED`: `ya`, plus `NOTES` berisi jendela waktu, kontak darurat
   klien, dan aksi yang dikecualikan (mis. phishing, credential spray, persistence).
3. `python3 ../bughunt-core/scripts/hunt_policy.py . --require-redteam --require-automation` → exit 0.

Salah satu gagal → **jangan** muat referensi di bawah; kembali ke alur bug bounty (`/hunt-full`).
Program bug bounty dengan klausul "all assets" tetap **bukan** otorisasi red team.

## Yang berubah dibanding mode bug bounty

- Target dipilih per **jalur serangan ke aset kritis** (identity, edge, virtualisasi, kolaborasi),
  bukan per kelas bug. Severity dinilai dari jarak ke tujuan engagement.
- **Tidak berhenti** di target yang dipertahankan: rotasi teknik, bukan rotasi target
  (`references/mindset.md`).
- Tetap **non-destruktif**: tanpa persistence, lateral movement, atau eksekusi di host internal
  kecuali RoE menyebut eksplisit. Bukti RCE = perintah read-only (`id`, `hostname`) + artifact
  ber-penanda write-guard kernel, lalu berhenti dan lapor ke kontak klien.
- Credential spray/phishing hanya bila `CREDENTIAL_ATTACK_ALLOWED`: `ya` + RoE mengizinkan
  (skill `credential-attack`, `m365-entra-attack`, `okta-attack`).

## Referensi (muat SATU sesuai situasi)

| Situasi | Baca |
|---|---|
| Awal engagement / merasa stuck / tergoda berhenti | `references/mindset.md` |
| Tanda blue team bereaksi (blokir IP, reset akun, WAF berubah) | `references/ir-detection.md` |
| Fingerprint target → pilih referensi/skill | `references/dispatch.md` |
| VPN/edge appliance (Fortinet, Pulse/Ivanti, Citrix, Palo Alto, Cisco) | `references/vpn.md` |
| VMware vCenter / ESXi | `references/vcenter.md` |
| SharePoint on-prem | `references/sharepoint.md` |
| Header `WWW-Authenticate: NTLM/Negotiate` anonim | `references/ntlm-info.md` |
| APK Android milik klien | `references/apk-pipeline.md` (+ skill `mobile-pentest`) |
| IPA iOS milik klien | `references/ios-pipeline.md` (+ skill `mobile-pentest`) |
| Dependency confusion, repo/CI publik, vendor pihak ketiga | `references/supply-chain-recon.md` (+ `cicd-security`) |
| Versi produk diketahui → cari CVE/PoC publik | `references/exploit-research.md` (+ `/hunt-intel`) |
| Laporan akhir engagement | `references/report-template.md` (+ skill `report-writing`) |

Rujukan lintas skill memakai notasi `redteam-enterprise:<ref>` = `references/<ref>.md`, dan
`web2-vuln-classes:<kelas>` = `web2-vuln-classes/references/classes/<kelas>.md`.

## Bukti & siklus temuan

Sama dengan kernel: HIT butuh evidence ber-ID, kontrol negatif, 4 rung, `findings/F-xx.md`,
`/hunt-verify` sebelum klaim. Pustaka pola publik untuk SharePoint ada di
`web2-vuln-classes/references/patterns/sharepoint.md`.
