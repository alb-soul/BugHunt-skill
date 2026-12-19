---
description: Tulis draf laporan siap-submit (H1/Bugcrowd/Intigriti/Immunefi) untuk temuan yang sudah TRIAGED + VERIFIED. Usage: /hunt-report <dir-target> F-xx [platform]
---

# /hunt-report

> Path `../skills/...` relatif ke folder prompt (fallback: `~/.claude/skills`, `skills/` repo).

Muat skill `report-writing` (Bugcrowd: `references/bugcrowd.md`) dan `evidence-hygiene`.

$ARGUMENTS

## Prasyarat (fail-closed)

- `findings/F-xx.md` berstatus `TRIAGED` dan `VERIFY.md` menandai temuan itu `VERIFIED`
  (`/hunt-verify`). Selain itu → **jangan** menulis laporan; kembali ke
  `../skills/bughunt-core/methods/validation.md`.
- Dedupe dulu: `web2-vuln-classes/references/patterns/<kelas>.md` + Hacktivity publik
  (MCP `hackerone` bila terpasang: `search_disclosed_reports`).

## Langkah

1. Draf ke `findings/F-xx/<platform>-report.md`; catatan submit ke `findings/F-xx/submission-notes.md`.
2. Judul: `[Kelas] di [endpoint] memungkinkan [aktor] [impact]`. Kalimat pertama = apa yang
   didapat penyerang. Tanpa "could potentially/may allow".
3. Langkah reproduksi copy-paste (request + response), dua akun milik sendiri bila lintas user,
   CVSS 3.1 + vektor, impact terkuantifikasi, saran fix 1–2 kalimat, < 600 kata.
4. Redaksi PII/cookie/token sesuai `evidence-hygiene` sebelum menyalin bukti.
5. Laporan **tidak** dikirim otomatis — user yang submit. Setelah submit, status → `REPORTED`.
