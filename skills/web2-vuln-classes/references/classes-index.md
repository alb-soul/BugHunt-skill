# Indeks kelas per-file (diadopsi dari Claude-BugHunter)

> Kontrak, gate & validasi: `bughunt-core` (AGENTS.md + `methods/`). Notasi `web2-vuln-classes:<kelas>` = `classes/<kelas>.md`; pustaka pola laporan publik = `patterns/<kelas>.md`. Konten CC BY 4.0 — Claude-BugHunter — Sachin Sharma / elementalsouls, CC BY 4.0, https://github.com/elementalsouls/Claude-BugHunter.

| Kelas | File | Pola publik | Ringkas |
|---|---|---|---|
| api-misconfig | `classes/api-misconfig.md` | — | Hunt API security misconfiguration — mass assignment, prototype pollution, HTTP verb tampering. Mass assignment: send {is_admin:true, role:admin, veri… |
| ato | `classes/ato.md` | `patterns/ato.md` | Hunt account takeover taxonomy — 9 distinct paths to ATO, plus chains. Paths: (1) password reset flaws (host-header injection redirects token, predict… |
| auth-bypass | `classes/auth-bypass.md` | `patterns/auth-bypass.md` | Hunting skill for auth bypass vulnerabilities. Built from 12 public disclosures (5 cited report URLs) across SAML XSW / parser-differential (GitHub En… |
| brute-force | `classes/brute-force.md` | `patterns/brute-force.md` | Hunt Missing/Weak Rate Limiting — login brute force, OTP/2FA brute force (10^6 keyspace), password-reset-token brute, credential stuffing, username/em… |
| business-logic | `classes/business-logic.md` | `patterns/business-logic.md` | Hunting skill for business logic vulnerabilities. Built from 25 cited public bug bounty reports. Covers coupon-race-stacking (Instacart, Stripe, Rever… |
| cache-poison | `classes/cache-poison.md` | `patterns/cache-poison.md` | Hunting skill for cache poison vulnerabilities. Built from 8 cited public bug bounty reports including X-Forwarded-Host poisoning, X-HTTP-Method-Overr… |
| captcha-bypass | `classes/captcha-bypass.md` | `patterns/captcha-bypass.md` | Hunt CAPTCHA Bypass — 6 distinct patterns: (1) CAPTCHA field simply omitted from the request (server-side validation absent), (2) CAPTCHA token replay… |
| cicd | `classes/cicd.md` | `patterns/cicd.md` | Hunt CI/CD pipeline vulnerabilities — GitHub Actions workflow injection (pull_request_target Pwnrequest + ${{ }}-into-shell), self-hosted runner poiso… |
| clickjacking | `classes/clickjacking.md` | `patterns/clickjacking.md` | Hunt Clickjacking — missing X-Frame-Options / CSP frame-ancestors lets an attacker embed the target page in an invisible iframe and trick victims into… |
| cloud-misconfig | `classes/cloud-misconfig.md` | `patterns/cloud-misconfig.md` | Hunt cloud / infrastructure misconfigurations. AWS: public S3 buckets (s3:GetObject anonymous), permissive bucket policies (PutObjectAcl public-write)… |
| cors | `classes/cors.md` | `patterns/cors.md` | Hunt CORS Misconfiguration — origin-reflection with credentials, null-origin trust, subdomain-regex bypass (unanchored vs unescaped-dot vs prefix-only… |
| csrf | `classes/csrf.md` | `patterns/csrf.md` | Hunting skill for csrf vulnerabilities. Built from 18 cited public bug bounty reports including modern variants — SameSite=Lax sibling-subdomain bypas… |
| deserialization | `classes/deserialization.md` | `patterns/deserialization.md` | Hunt Insecure Deserialization — Java gadget chains (ysoserial), PHP object injection (phpggc), Python pickle RCE, .NET BinaryFormatter, Ruby Marshal.l… |
| file-upload | `classes/file-upload.md` | `patterns/file-upload.md` | Hunt file upload bugs — RCE via webshell, XSS via SVG/HTML, SSRF via XXE in DOCX, path traversal via filename. Bypass tables (10 techniques): double e… |
| fintech-graphql | `classes/fintech-graphql.md` | — | Hunt fintech-specific GraphQL vulnerabilities: money-movement mutations (transfers, redemptions, withdrawals, card top-ups), ledger/balance/portfolio … |
| forgot-password | `classes/forgot-password.md` | `patterns/forgot-password.md` | Hunt Forgot Password / Account Recovery Authentication Flaws — 5 distinct patterns: (1) username enumeration via different responses for valid vs inva… |
| graphql | `classes/graphql.md` | `patterns/graphql.md` | Hunting skill for graphql vulnerabilities. Built from 26 cited public bug bounty reports across IDOR via node() / GID, mutation IDOR including AI/LLM … |
| grpc | `classes/grpc.md` | `patterns/grpc.md` | Hunt gRPC vulnerabilities — server reflection enabled (enumerate all services/methods), missing authentication / metadata-stripping on internal endpoi… |
| html-injection | `classes/html-injection.md` | `patterns/html-injection.md` | Hunt HTML Injection — user-supplied input is rendered as raw HTML in the response without sanitisation, allowing an attacker to inject arbitrary HTML … |
| http-smuggling | `classes/http-smuggling.md` | `patterns/http-smuggling.md` | Hunt HTTP request smuggling (CL.TE, TE.CL, H2.CL, H2.TE). Cause: front-end proxy and back-end server disagree on where one request ends and the next b… |
| idor | `classes/idor.md` | `patterns/idor.md` | Hunting skill for idor vulnerabilities. Built from 39 cited public bug bounty reports. Use when hunting idor on any target. |
| jwt-crypto | `classes/jwt-crypto.md` | `patterns/jwt-crypto.md` | Hunt JWT cryptographic failures — alg:none signature-stripping and RS256→HS256 key-confusion that let an attacker forge a token for any identity (e.g.… |
| k8s | `classes/k8s.md` | `patterns/k8s.md` | Hunt Kubernetes & Docker — API anonymous access, kubelet 10250 exec (SPDY/WebSocket, NOT plain POST) and the simpler /run primitive, etcd 2379 unauth,… |
| ldap | `classes/ldap.md` | `patterns/ldap.md` | Hunt LDAP Injection and XPath Injection — authentication bypass, blind char-by-char attribute exfiltration, AD user/group enumeration, XML-store XPath… |
| lfi | `classes/lfi.md` | `patterns/lfi.md` | Hunt Local File Inclusion (LFI), Remote File Inclusion (RFI), and Path Traversal — /etc/passwd read, log poisoning → RCE, PHP filter-chain RCE (no upl… |
| llm-ai | `classes/llm-ai.md` | `patterns/llm-ai.md` | Hunt LLM/AI feature bugs — prompt injection, indirect injection, exfiltration via tool-use/markdown, ASCII smuggling, agentic AI security (OWASP Agent… |
| mfa-bypass | `classes/mfa-bypass.md` | `patterns/mfa-bypass.md` | Hunt MFA / 2FA bypass — 9 patterns (incl. OTP array, empty-storage race). (1) MFA not enforced on sensitive endpoints (password change, email change accept without MFA challenge),… |
| misc | `classes/misc.md` | — | Hunting skill for misc vulnerabilities. Built from public bug bounty reports. Use when hunting misc on any target. |
| nosqli | `classes/nosqli.md` | `patterns/nosqli.md` | Hunt NoSQL Injection — MongoDB operator injection ($where, $regex, $gt, $ne), CouchDB, Redis command injection, auth bypass via NoSQLi, data dump. Use… |
| oauth | `classes/oauth.md` | `patterns/oauth.md` | Hunting skill for oauth vulnerabilities. Built from 22 cited public bug bounty reports. Use when hunting oauth on any target. |
| open-redirect | `classes/open-redirect.md` | `patterns/open-redirect.md` | Hunt Open Redirect — all types including low-impact, chained to OAuth token theft → ATO, phishing chains. URL parameter manipulation, JavaScript redir… |
| race-condition | `classes/race-condition.md` | `patterns/race-condition.md` | Hunting skill for race condition vulnerabilities. Built from 10 cited public bug bounty reports including modern HTTP/2 single-packet attack cases (Ja… |
| rag-vector | `classes/rag-vector.md` | — | Hunt vector-store / embedding-layer weaknesses in RAG pipelines (OWASP LLM08 Vector and Embedding Weaknesses) — persistent corpus poisoning that survi… |
| rce | `classes/rce.md` | `patterns/rce.md` | Hunting skill for rce vulnerabilities. Built from 87 cited public bug bounty reports. Use when hunting rce on any target. |
| saml | `classes/saml.md` | `patterns/saml.md` | Hunt SAML / SSO attacks. Patterns: XML Signature Wrapping (XSW) — modify Assertion while keeping Signature valid by relocating signed element, comment… |
| sqli | `classes/sqli.md` | `patterns/sqli.md` | Hunting skill for sqli vulnerabilities. Built from 29 cited public bug bounty reports including modern NoSQL injection (Rocket.Chat CVE-2021-22911 Mon… |
| ssrf | `classes/ssrf.md` | `patterns/ssrf.md` | Hunting skill for ssrf vulnerabilities. Built from 34 cited public bug bounty reports including AWS metadata SSRF (HackerOne $25k Analytics PDF, Shopi… |
| subdomain | `classes/subdomain.md` | `patterns/subdomain.md` | Hunting skill for subdomain takeover vulnerabilities. Includes modern provider fingerprints — Microsoft Azure DevOps `cloudapp.azure.com` regional-poo… |
| tls-network | `classes/tls-network.md` | `patterns/tls-network.md` | Hunt TLS/SSL and DNS misconfigurations — missing HSTS (downgrade attack), weak cipher suites, expired/invalid certificates, mTLS bypass, missing SPF/D… |
| xss | `classes/xss.md` | `patterns/xss.md` | Hunting skill for xss vulnerabilities. Built from 29 cited public bug bounty reports. Use when hunting xss on any target. For markup injection that re… |
| xxe | `classes/xxe.md` | `patterns/xxe.md` | Hunting skill for xxe vulnerabilities. Built from 21 cited public bug bounty reports including SVG-upload XXE, Office-doc (PPTX/DOCX) XXE, SOAP XXE, S… |

**Pola publik untuk skill yang sudah ada di pack** (muat bersama skill-nya):

- `patterns/README.md` → README
- `patterns/aspnet.md` → `hunt-aspnet`
- `patterns/dom.md` → `hunt-dom`
- `patterns/host-header.md` → `hunt-host-header`
- `patterns/laravel.md` → `hunt-laravel`
- `patterns/nodejs.md` → `hunt-nodejs`
- `patterns/session.md` → `hunt-session`
- `patterns/sharepoint.md` → `redteam-enterprise:sharepoint`
- `patterns/source-leak.md` → `hunt-source-leak`
- `patterns/springboot.md` → `hunt-springboot`
- `patterns/ssti.md` → `hunt-ssti`
- `patterns/websocket.md` → `hunt-websocket`
