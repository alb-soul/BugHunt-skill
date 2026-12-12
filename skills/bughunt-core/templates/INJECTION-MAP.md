# INJECTION-MAP — <target>

Alias `SOURCE-MAP.md` (`source-audit` §10). **Satu file.** Overlay:
`methods/flow-abuse.md` §3. Baris `Sanitizer = TIDAK` /
`TAK-YAKIN` yang `UNTESTED` = gate skills/bughunt-core/methods/flow-abuse.md belum lolos.

| # | Entrypoint | Param | Sink | Sanitizer | Reachability | Runtime endpoint | Status | Bukti |
|---|---|---|---|---|---|---|---|---|

Status: `HIT` · `LEAD` · `DEAD` · `N-A` · `UNTESTED`.
Sinkronkan ke `PROBES.md` (SAST / BTF) dan `DEADENDS.md`.

Tambahkan hanya baris nyata dari source/SAST. Contoh format (fenced, tidak
dihitung audit):

```text
| 1 | POST /api/v2/reports/:id/export | format | fs.readFile | TIDAK | auth | POST /api/v2/reports/17/export | UNTESTED | |
| 2 | POST /api/search | q | db.query(str) | TAK-YAKIN | unauth | POST /api/search | UNTESTED | |
```
