# hackerone — MCP server data HackerOne (stdio, Python stdlib)

> Diadopsi dari Claude-BugHunter — Sachin Sharma / elementalsouls, MIT,
> https://github.com/elementalsouls/Claude-BugHunter. Memakai klien GraphQL bersama di
> `skills/offensive-osint/scripts/h1_reference.py` (path relatif: `mcp/` dan `skills/` harus
> bersaudara — benar di repo ini maupun di `~/.claude`).

Tanpa dependency (Python ≥ 3.9). **Read-only**: tidak ada tool yang mengirim atau mengubah apa pun
di HackerOne.

| Tool | Butuh key | Isi |
|---|:---:|---|
| `search_disclosed_reports` | tidak | Laporan Hacktivity terbuka (judul, URL, severity, CWE, bounty, vote) — dedupe sebelum lapor |
| `get_program` | tidak | Statistik program publik (bounty dasar/rata-rata, laporan resolved, tanggal launch) |
| `get_program_scope` | tidak | Scope terstruktur + policy; `scope_total`/`scope_returned`/`scope_truncated` |
| `get_report` | tidak | Isi write-up laporan terbuka (id numerik atau URL) |
| `list_my_programs` | ya | Program yang bisa dilihat akun Anda (termasuk undangan privat) |
| `get_my_program` | ya | Policy + scope lengkap satu program dari sudut akun Anda |
| `list_my_reports` | ya | Laporan milik Anda dan statusnya |

Tool ber-login hanya muncul bila `HACKERONE_API_USERNAME` + `HACKERONE_API_TOKEN` di-set (token
dari HackerOne **Settings → API Token**). Simpan token di config harness/env, **jangan** di repo.

## Pemakaian di alur pack

- `/hunt-intel` dan `/hunt-report` (dedupe) → `search_disclosed_reports`, `get_report`.
- `/hunt-scope-import` → `get_program_scope` / `get_my_program`, simpan JSON-nya lalu
  `scope_import.py --json <file> --out <dir>/scope.json` (ekspor terpotong ditolak kecuali
  `--allow-partial`).

## Daftarkan

Claude Code (Linux/macOS/WSL):

```bash
claude mcp add --scope user hackerone -- python3 ~/.claude/mcp/hackerone/server.py
```

Dengan tool ber-login:

```bash
claude mcp add --scope user hackerone \
  -e HACKERONE_API_USERNAME=<username> -e HACKERONE_API_TOKEN=<token> \
  -- python3 ~/.claude/mcp/hackerone/server.py
```

Windows: pakai path lengkap `python.exe` (alias `python3` dari Microsoft Store sering tidak
menjalankan Python). Harness lain: entri stdio dengan command/args yang sama
(`mcp/examples/`).

Sintaks pencarian: `query` diteruskan ke pencarian HackerOne (`AND`/`OR`), `program` menambah
`team_handle:<handle>`, `sort` = `relevance`/`votes`/`bounty`, maksimal 50 hasil per panggilan.
