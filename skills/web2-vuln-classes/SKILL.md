---
name: web2-vuln-classes
description: Indeks kelas bug web2 — 6 ringkasan grup (27 kelas) + 41 playbook per-kelas dan 49 pustaka pola laporan publik (diadopsi dari Claude-BugHunter). Muat SATU file di references/ sesuai kelas yang sedang diuji. Jangan muat skill ini utuh.
---

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`).

# Kelas bug web2 — indeks

Baca **satu** file yang cocok dengan kelas yang sedang diuji. Jangan baca semuanya.

## 1. Ringkasan grup (cepat, mulai dari sini)

| Sedang menguji | Baca |
|---|---|
| IDOR, broken access control | `references/access.md` |
| XSS, SSRF, SQLi, OAuth/OIDC | `references/injection.md` |
| File upload | `references/upload.md` |
| GraphQL, LLM/AI, API misconfig, ATO | `references/api-ai.md` |
| Business logic, race, SSTI, takeover, cloud, smuggling, cache, MFA, SAML, error disclosure, CSS injection | `references/server.md` |
| LFI, deserialization, dependency confusion, padding oracle, app-layer DoS | `references/client-crypto.md` |

## 2. Playbook per-kelas (dalam, satu kelas satu file)

`references/classes-index.md` memetakan kelas → `references/classes/<kelas>.md` +
`references/patterns/<kelas>.md`. Notasi `web2-vuln-classes:<kelas>` di skill lain = file
`references/classes/<kelas>.md`. Kelas yang tersedia:

api-misconfig · ato · auth-bypass · brute-force · business-logic · cache-poison · captcha-bypass ·
cicd · clickjacking · cloud-misconfig · cors · csrf · deserialization · file-upload ·
fintech-graphql · forgot-password · graphql · grpc · html-injection · http-smuggling · idor ·
jwt-crypto · k8s · ldap · lfi · llm-ai · mfa-bypass · misc · nosqli · oauth · open-redirect ·
race-condition · rag-vector · rce · saml · sqli · ssrf · subdomain · tls-network · xss · xxe

Bila pack punya skill dedicated (mis. `hunt-idor-bac`, `hunt-ssrf`, `hunt-oauth-oidc`,
`graphql-audit`, `cicd-security`), skill itu **menang**; playbook per-kelas dipakai sebagai
pelengkap (payload/variasi tambahan).

## 3. Pustaka pola laporan publik

`references/patterns/<kelas>.md` = laporan HackerOne publik yang dikutip per kelas — dipakai
untuk ide varian, dedupe sebelum lapor, dan argumen severity. Kutipan membuktikan kelasnya
nyata, **bukan** bahwa instance Anda rentan; bukti tetap lewat `bughunt-core/methods/validation.md`.

Payload konkret ada di skill `security-arsenal`. Gate dan bukti ada di `bughunt-core`.
Konten §2–§3: Claude-BugHunter — Sachin Sharma / elementalsouls, CC BY 4.0.
