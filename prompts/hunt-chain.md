---
description: Bangun chain A→B→C dari primitif/temuan yang sudah ada untuk menaikkan impact (IDOR→ATO, SSRF→metadata, XSS→ATO, open redirect→OAuth, S3→bundle→secret). Usage: /hunt-chain <dir-target> [P-xx|F-xx]
---

# /hunt-chain

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).

Muat `../skills/bughunt-core/contract.md` lalu `../skills/bughunt-core/methods/validation.md`
(§eskalasi & chain). Tabel sinyal A→B lengkap ada di skill `bug-bounty` (references chain) dan
`../skills/bughunt-core/resources/exploit-completion.md`.

$ARGUMENTS

## Langkah

1. Ambil A dari `PRIMITIVES.md` (`P-xx`) atau `findings/F-xx.md`. A harus nyata: request +
   response + evidence ber-ID. Belum nyata → `methods/exploit-completion.md` dulu.
2. Untuk A, daftarkan kandidat B/C (tulis ke `NEXT.md`), contoh:
   - IDOR GET → PUT/DELETE path sama → endpoint saudara · `/v2/` → `/v1/` (fix yang terlewat)
   - Stored XSS → dilihat admin? → render email/ekspor/PDF · XSS + CSRF aksi sensitif
   - SSRF DNS → layanan internal → metadata cloud (read-only, tanpa memakai kredensial)
   - Open redirect → `redirect_uri` OAuth → pencurian code · takeover subdomain → `redirect_uri`
   - Listing bucket → bundle JS → secret → panggilan API (catat kemampuan, jangan dipakai lebih jauh)
   - Prompt injection LLM → akses data user lain → exfil markdown (marker sendiri saja)
3. Setiap B harus bug **berbeda** (endpoint/mekanisme/impact) dan lolos Gate 0 sendiri.
4. Batas waktu: B tidak terbukti dalam ±20 menit kerja → kembali ke antrean; 3 kandidat B gagal
   berturut → cluster kering. A+B+C terbukti → berhenti, triage.
5. Chain tetap **non-destruktif** dan dalam scope; hasil chain lewat triage klaim →
   `/hunt-verify` → `/hunt-report`.
