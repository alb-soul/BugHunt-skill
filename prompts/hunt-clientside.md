---
description: Fokus kelas klien — /hunt-full fokus clientside. Usage: /hunt-clientside <target> [base-recon]
---

# /hunt-clientside

Sama dengan `/hunt-full fokus clientside $ARGUMENTS`. Muat kernel
`../skills/bughunt-core/contract.md`, mulai **BOOT**, lalu jalankan loop kernel.

- Lantai kelas klien: `../skills/bughunt-core/methods/floor-matrix.md` (DOM XSS, postMessage,
  prototype pollution, client redirect, token storage, source map, CSP) — **lantai, bukan batas**.
- Pahami dulu: `../skills/bughunt-core/methods/explore-first.md` (`MODEL:` + `[HYP-xx]` dari
  view-source/JS/source map/GTM), baru uji.
- **Satelit rule:** tiap unit surface yang disentuh tetap dapat probe silang singkat
  (ID objek → 1× IDOR/pemetaan route; input → 1 sumbu input-validation), dicatat `SATELIT`.
- Gate, batas keras, dan larangan pipe ada di kernel; klaim severity di `methods/validation.md`.
