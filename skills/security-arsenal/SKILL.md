---
name: security-arsenal
description: Indeks payload, tabel bypass, dan tabel triage. Muat SATU file di references/ saat butuh payload konkret untuk kelas yang sedang diuji, atau saat memeriksa apakah temuan layak lapor. Jangan muat skill ini utuh.
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`).

# Security arsenal — indeks

Baca **satu** file. Payload tanpa bukti request/response bukan temuan.

| Butuh | Baca |
|---|---|
| Payload XSS, SSRF, SQLi, XXE, path traversal | `references/payloads-web.md` |
| Payload IDOR, auth bypass, NoSQLi, command injection, SSTI, prototype pollution, HTTP smuggling | `references/payloads-auth.md` |
| Tabel bypass WAF | `references/waf-bypass.md` |
| Payload WebSocket, MFA, SAML | `references/payloads-session.md` |
| Apa yang tidak boleh disubmit, temuan yang butuh chain, gf, wordlist | `references/triage-tables.md` |
| Framework 1-day quick wins | `references/framework-a.md` lalu `references/framework-b.md` |
