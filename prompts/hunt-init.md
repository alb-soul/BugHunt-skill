---
description: Scaffold ledger hunt baru + preflight scope/policy. Usage: /hunt-init <dir-target>
---

# /hunt-init

1. `python3 ../skills/bughunt-core/scripts/hunt_init.py <dir-target>` — menulis template state
   (`PROBES.md`, `NEXT.md`, `DEADENDS.md`, `RADAR.md`, `HUNT_LOG.md`, `surface.txt`,
   `scope.json`, `PROGRAM-RULES.md`, `PRIMITIVES.md`, `findings/`).
2. Isi `scope.json` dari halaman policy target (allow/deny eksplisit) dan `PROGRAM-RULES.md`
   (`USER_AGENT`, `REQUIRED_HEADERS`, `MAX_REQ_PER_SEC`, izin automation/DoS/multi-akun/WAF).
3. Jalankan `python3 ../skills/bughunt-core/scripts/hunt_policy.py <dir-target> --require-automation`.
   Target yang ditulis di CLI **tidak otomatis in-scope**.
4. Setelah preflight lulus: BOOT → `host_sweep.py . --from <file host> --merge` → baseline +
   pemetaan route per host (`methods/surface.md`) → `probe_audit.py . --all --next 15`.

Jangan registrasi akun di fase ini; akun test hanya setelah gate akses anonim lulus
(`methods/access.md`).
