---
description: Fokus kelas server — /hunt-full fokus serverside. Usage: /hunt-serverside <target> [base-recon]
---

# /hunt-serverside

Sama dengan `/hunt-full fokus serverside $ARGUMENTS`. Muat kernel
`../skills/bughunt-core/contract.md`, mulai **BOOT**, lalu jalankan loop kernel.

- Lantai kelas server: `../skills/bughunt-core/methods/floor-matrix.md` (SQLi/NoSQLi, SSTI,
  CMDi, XXE, SSRF, LFI, deserialization, smuggling, host-header/cache, authz) — **lantai, bukan batas**.
- Pahami dulu: `../skills/bughunt-core/methods/explore-first.md` (endpoint/spec, sink,
  `INJECTION-MAP.md`), baru uji; input 12 sumbu di `methods/input-and-dos.md`.
- **Satelit rule:** tiap unit surface yang disentuh tetap dapat probe silang singkat, dicatat `SATELIT`.
- Gate, batas keras, dan larangan pipe ada di kernel; klaim severity di `methods/validation.md`.
