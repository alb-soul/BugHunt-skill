---
id: F-01
status: LEAD   # LEAD | CANDIDATE | TRIAGED | VERIFIED | REPORTED | INGREDIENT | NA | STOP-HARD
primitives: [P-01]
claim: "<kalimat klaim tanpa kata severity sebelum TRIAGED>"
boundary: "aktor X seharusnya tidak bisa Y terhadap Z"
legit_path: "<dicek: ya/tidak + bukti>"
intent: {class: UNCLEAR, sources: []}
victim: "<siapa selain penyerang>"
controls: {normal: null, test: null, negative: null}
rungs: {R1: null, R2: null, R3: null, R4: null}
escalation: []
replay: null
corroborate: null   # opsional: {class: lfi|sqli|open-redirect|xss, request: "GET https://…"} → hunt_verify.py --corroborate
severity: null      # diisi hanya saat TRIAGED, dengan vektor CVSS
verified_by: null   # konteks/model verifikator
closed_reason: null # wajib bila status INGREDIENT/NA/STOP-HARD: kenapa turun + E-<n>
---

# F-01 — <judul kandidat>

## Klaim
<1–3 kalimat; tanpa kata severity sebelum TRIAGED>

## Bukti
- Primitif: P-01 (`PRIMITIVES.md`)
- Eskalasi: ESC-01-1, ESC-01-2 (`PRIMITIVES.md`)
- Kontrol: normal E-_, uji E-_, negatif E-_
- Artifact: `poc-F01-*.txt`

## Replay
`poc-F01-replay.sh` — wajib berisi `# READ-ONLY` di baris pertama agar boleh dijalankan
dengan `hunt_verify.py --replay`.

## Status
LEAD/CANDIDATE menahan gate. Jalan keluarnya hanya dua: rung kosong dibuktikan → TRIAGED, atau
eskalasi & chain habis → INGREDIENT/NA + `closed_reason:`.

## Catatan
Triage 5 pertanyaan + Q1–Q8: lihat `../methods/validation.md` §4.
