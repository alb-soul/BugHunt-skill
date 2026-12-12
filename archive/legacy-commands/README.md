# archive/legacy-commands — LEGACY, tidak terpasang (sejak v2.0.0)

38 command toolkit lama dari proyek Agentic-Bug-Hunter (script-based; CWD
`~/Tools/Agentic-Bug-Hunter`, butuh tool bash yang tidak ikut paket). Diarsipkan
agar rujukan lama tetap terbaca, **bukan** bagian instalasi: `install.sh` tidak
menyalin folder ini.

Pengganti di v2:

- aturan & alur → kernel `AGENTS.md` + `skills/bughunt-core/methods/*.md`
- eksekusi gate/audit → `skills/bughunt-core/scripts/` (`hunt_gate.py`,
  `probe_audit.py`, `hunt_verify.py`, `host_sweep.py`, `mutate_path.py`,
  `diff_probe.py`, …)
- payload/bypass/wordlist → skill `security-arsenal`
- source/SAST → `methods/source-sast.md` + skill `source-audit`

Jangan menambah command baru di sini; tambahkan metode/script ke lokasi v2.
