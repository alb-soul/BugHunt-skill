---
name: web2-vuln-classes
description: Indeks 27 kelas bug web2. Muat SATU file di references/ sesuai kelas yang sedang diuji (access, injection, upload, api-ai, server, client-crypto). Jangan muat skill ini utuh.
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`).

# Kelas bug web2 — indeks

Baca **satu** file yang cocok dengan kelas yang sedang diuji. Jangan baca semuanya.

| Sedang menguji | Baca |
|---|---|
| IDOR, broken access control | `references/access.md` |
| XSS, SSRF, SQLi, OAuth/OIDC | `references/injection.md` |
| File upload | `references/upload.md` |
| GraphQL, LLM/AI, API misconfig, ATO | `references/api-ai.md` |
| Business logic, race, SSTI, takeover, cloud, smuggling, cache, MFA, SAML, error disclosure, CSS injection | `references/server.md` |
| LFI, deserialization, dependency confusion, padding oracle, app-layer DoS | `references/client-crypto.md` |

Payload konkret ada di skill `security-arsenal`, bukan di sini. Gate dan bukti ada di `bughunt-core`.
