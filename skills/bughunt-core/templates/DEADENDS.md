# DEADENDS — <target>

> Hipotesis dianggap mati HANYA setelah >=2 tes independen.
> Tujuan file ini: mencegah agent berhenti dini ("kelihatan tidak ada bug")
> dengan memperlihatkan berapa banyak yang sudah benar-benar dibunuh.

Format: `hipotesis | tes1 | tes2 | verdict`

| # | Hipotesis | Tes 1 | Tes 2 | Verdict |
|---|-----------|-------|-------|---------|
| 1 | open redirect callbackURL | evil.com → 400 | %2e/@/scheme bypass → 400 | DEAD |
| 2 | user enumeration Okta authn | uniform E0000004 | timing sama | DEAD |
| ... | | | | |

## Ringkasan
- Total hipotesis mati: <n>
- Terakhir diperbarui: <tanggal>
- Surface dengan DEADENDS terbanyak: <...> (kandidat "sudah benar-benar habis")