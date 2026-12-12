---
description: Hunting lengkap — clientside + serverside sekaligus. Tambahkan kata `auto` untuk mode otomatis penuh (default auto bila ditulis /hunt-all auto <target>).
---

# /hunt-all — Hunting Lengkap (Clientside + Serverside)

> **Lokasi skill:** path `../skills/...` relatif ke folder prompt ini (layout
> repo/pi/claude). Bila tidak ditemukan, cari `bughunt-core/SKILL.md` di
> `~/.pi/agent/skills`, `~/.claude/skills`, `~/.config/opencode/skills`,
> `~/.hermes/skills`, atau `skills/` repo, lalu pakai path itu untuk semua
> rujukan di bawah.

Baca & ikuti: prompt `bughunting` (file `prompts/bughunting.md` di paket), `../skills/bughunt-core/resources/hunt-core.md`, dan overlay `../skills/bughunt-core/resources/principal-engineer.md`.

> **Bila mode `auto`:** dari `bughunting` hanya Persona & Constraints yang dipakai —
> Step 0 bootstrap / "berhenti dan ngobrol" TIDAK berlaku. Jalankan Operating Loop
> (`contract.md`): `host_sweep.py --merge` → `probe_audit.py . --all --next 15` →
> **explore-first per host** (`resources/explore-first.md`: OBSERVE view-source/JS/source map/
> GTM/flow/spec → `MODEL:` → ≥3 `[HYP-xx] (dari: …)` → `[ANOM-xx]`) + playbook teknologi
> (`resources/tech-playbooks.md`) → baru lantai kelas (daftar = minimum, bukan batas) → probe. Berhenti hanya
> `hunt_gate.py .` → `GATE: PASS`. Tidak ada budget probe/waktu.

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
> M12/M13/M14/M15. Depth 401/403 wajib `MUT n/N` (≥40 varian) +
> open-set `NOVELTY: 20/20` sebelum exhausted (`hunt-core` §0D-2/§0I-2).
1. **Setup + Phase 0 inventory** (hunt-core §0–1, `principal-engineer` §2): scope, dasar legal, sesi/kredensial (minta sekali), catat `needs-auth`; bangun `PHASE0-INVENTORY.md` dari template.
2. **Recon ringan** (sekali): peta permukaan (Burp history, curl, gau/waybackurls, JS).
2b. **Source/SAST + app-layer DoS** (bila applicable): Semgrep + gitleaks/trufflehog pada repo/JS/source map/APK/CI-CD/IaC; map sink→source→endpoint; M14 bounded 1–2 request, cross-account A/B.
3. **Clientside** — ikuti `/hunt-clientside` fase 1–14 (XSS → HTML-Inj → CSPP → Open Redirect → Cache Poisoning → Cache Deception → AI chatbot → Broken Link → Sensitive Disclosure → Parameter Pollution → Hidden Param → GTM → dsb.).
4. **Serverside** — ikuti `/hunt-serverside` fase 1–14 (SSRF → Unauthorized → IDOR → SQLi → SSPP → Request Smuggling → XXE → Path Traversal → Cmd Inj → Auth Bypass → Mass Assignment → Race → NoSQL/GraphQL).
5. **Konfirmasi & Repeater**: validasi tiap temuan; ID global `F1..Fn`.
6. **Depth + open-set sebelum closeout**: route 401/403 `MUT n/N` (≥40 varian `mutate_path.py`/`diff_probe.py`); `NOVELTY: 20/20 seed=…`; audit `--coverage --depth --min-mut 40`.
7. **Laporan agregat akhir**: tabel temuan, status per fase, daftar yang butuh input user (sesi/2-akun), prioritas perbaikan.

## Auto-pivot (hunt-core §0C)
- Blockir ≠ stop; no surface → skip dengan bukti; satu temuan bukan akhir; reuse recon; CF/origin bypass bila ada.

## Constraints
- Hanya dalam scope; **no DoS jaringan/volumetrik**; app-layer DoS diuji bounded (hunt-core §0J); no brute-force berlebihan; no aksi merusak tanpa izin; hormati rate-limit; Bahasa Indonesia.
