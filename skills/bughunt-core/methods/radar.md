# radar — Non-Classic Radar A–G, skip-list, error/flag

**Kapan dipakai.** Setiap surface, paralel dengan kelas lain — bukan hanya scanner. Radar
menangkap yang tidak punya signature: cache, misconfig, unauth/PII, client-side logic,
server-side logic, infra.

**Langkah.** Isi `RADAR.md` per surface. Baris applicable **wajib** berstatus `HIT`/`DEAD`/
`N-A (alasan)`; minimal 1 hipotesis diuji per baris applicable.

| Baris | Cakupan |
|---|---|
| **A. Cache** | unkeyed header, cache deception (`.css` di endpoint sensitif), parameter cloaking, X-Forwarded-Host refleksi, origin bypass |
| **B. Misconfig & exposure** | debug endpoint, `.git`/`.env`/backup, CORS (credentialed read), security header yang jadi vektor, default creds, object storage |
| **C. Unauth & PII** | endpoint JS 200 vs 401, verb tampering, field over-fetching, GraphQL, error leak, objek ID tanpa auth |
| **D. Client-side** | DOM XSS sink, postMessage origin, prototype pollution/clobbering, client redirect, token storage, source map |
| **E. Server-side logic & app-layer DoS** | ReDoS/kompleksitas, array/pagination tanpa batas, deep nesting, type confusion/5xx, decompression, lock/queue/cache contention, race, mass assignment, IDOR H+V, smuggling, SSRF metadata |
| **F. Network/infra** | takeover/dangling DNS, service non-web, CI/CD, IaC leak, host-header/cache |
| **G. kalibrasi baseline** | wajib — prosedur di `surface.md` langkah 3 |

**Error handling, feature flag, hidden functionality** (bagian dari radar, bukan baris
terpisah):
- Paksa error di setiap endpoint menarik: type confusion, oversized, karakter khusus, null,
  array/object, duplikat. Bandingkan auth vs unauth. Cari stack trace, internal path, versi,
  SQL error, debug info, cloud metadata hint.
- Cari `feature`/`flag`/`beta`/`test`/`debug`/`experimental` di param, header, cookie, JS.
  Analisis fitur disabled/hidden di bundle; uji mengaktifkan fitur eksperimental **read-only
  dulu** (write mengikuti write-guard kernel + penanda `poc-`).

**Skip-list eksplisit** — default `N-A`, hemat probe; pengecualian hanya bila ada consumer/
chain:

| Kelas | Kenapa skip | Baru diuji bila |
|---|---|---|
| CORS wildcard/reflected tanpa ACAC | tidak mencuri PII | ada credentialed read (ACAO reflect + ACAC true) yang mengembalikan PII |
| Oracle low-impact (username/email enum, timing) | tidak ada batas dilanggar | ada downstream consumer yang mempercayai state/response |
| Missing security header tanpa chain | hygiene | header jadi vektor (CSP stuffing, framing + aksi sensitif) |
| Banner/version disclosure | info | CVE konkret dapat dieksploitasi di versi itu |
| Self-XSS | hanya self | + CSRF auto-trigger ke victim |
| Open redirect tanpa OAuth | informasional | `redirect_uri` OAuth ikut → token theft |

Skip ≠ buta: tetap catat di `DEADENDS.md` ("sengaja dilewati, alasan X").

**Yang dicatat di ledger.** `RADAR.md` A–G per surface; `DEADENDS.md` untuk skip/dead;
`PROBES.md` untuk hipotesis yang diuji.

**Gate yang memeriksa.** `probe_audit.py --all` (baris `OPEN`/`COVERAGE-GAP`) dan gate
closeout: Radar A–G applicable terisi HIT/DEAD/N-A, tidak boleh kosong.

**Rujukan skill.** `web2-vuln-classes` (cache, CORS, host-header, smuggling) ·
`hunt-dom` · `hunt-websocket` · `hunt-exceptional-conditions` · `hunt-spa-api` ·
`argus` · `security-arsenal`.
