---
description: Hunting lengkap — clientside + serverside sekaligus. Tambahkan kata `auto` untuk mode otomatis penuh (default auto bila ditulis /hunt-all auto <target>).
---

# /hunt-all — Hunting Lengkap (Clientside + Serverside)

Baca & ikuti: prompt `bughunting` (file `prompts/bughunting.md` di paket), `../skills/bughunt-core/resources/hunt-core.md`, dan overlay `../skills/bughunt-core/resources/principal-engineer.md`.

$ARGUMENTS

## Mode eksekusi (hunt-core §0B)
- **Interactive (default):** tanya-lanjut per kategori/fase.
- Tambahkan kata `auto` → **auto penuh**: buat agenda lengkap (clientside + serverside), eksekusi berurutan, pivot otomatis (§0C), selesaikan semua fase, laporan agregat otomatis.

## Tujuan
Jalankan **seluruh hunting** (clientside + serverside) pada satu target, sekali jalan.

## Alur
> **Gate overlay `principal-engineer`:** Phase 0 inventory (`PHASE0-INVENTORY.md`),
> 401/403 7-kategori, second-order/chain, coverage matrix + residual risk,
> source/SAST (`resources/sast.md`), dan app-layer DoS bounded —
> detail di `resources/principal-engineer.md`; baris matriks di `hunt-checklist`
> M12/M13/M14/M15.
1. **Setup + Phase 0 inventory** (hunt-core §0–1, `principal-engineer` §2): scope, dasar legal, sesi/kredensial (minta sekali), catat `needs-auth`; bangun `PHASE0-INVENTORY.md` dari template.
2. **Recon ringan** (sekali): peta permukaan (Burp history, curl, gau/waybackurls, JS).
2b. **Source/SAST + app-layer DoS** (bila applicable): Semgrep + gitleaks/trufflehog pada repo/JS/source map/APK/CI-CD/IaC; map sink→source→endpoint; M14 bounded 1–2 request, cross-account A/B.
3. **Clientside** — ikuti `/hunt-clientside` fase 1–14 (XSS → HTML-Inj → CSPP → Open Redirect → Cache Poisoning → Cache Deception → AI chatbot → Broken Link → Sensitive Disclosure → Parameter Pollution → Hidden Param → GTM → dsb.).
4. **Serverside** — ikuti `/hunt-serverside` fase 1–14 (SSRF → Unauthorized → IDOR → SQLi → SSPP → Request Smuggling → XXE → Path Traversal → Cmd Inj → Auth Bypass → Mass Assignment → Race → NoSQL/GraphQL).
5. **Konfirmasi & Repeater**: validasi tiap temuan; ID global `F1..Fn`.
6. **Laporan agregat akhir**: tabel temuan, status per fase, daftar yang butuh input user (sesi/2-akun), prioritas perbaikan.

## Auto-pivot (hunt-core §0C)
- Blockir ≠ stop; no surface → skip dengan bukti; satu temuan bukan akhir; reuse recon; CF/origin bypass bila ada.

## Constraints
- Hanya dalam scope; **no DoS jaringan/volumetrik**; app-layer DoS diuji bounded (hunt-core §0J); no brute-force berlebihan; no aksi merusak tanpa izin; hormati rate-limit; Bahasa Indonesia.
