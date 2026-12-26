# RADAR — <target>

> Non-Classic Bug Radar. Diisi per-surface. Setiap baris yang applicable
> harus punya hasil: HIT / DEAD / N/A (dengan alasan). Dilarang dibiarkan kosong.

## A. Cache layer
- [ ] unkeyed header (X-Forwarded-Host / X-Host / X-Original-URL / X-Rewrite-URL / X-Forwarded-Scheme)
- [ ] cache deception (/account.css / ;.css / %00.css pada endpoint ber-auth)
- [ ] parameter cloaking (&a=1&a=2), Vary misconfig, Age/CF-Cache-Status analysis
- [ ] IP origin tiap host ber-CDN/WAF (teknik akses): kandidat dari riwayat DNS/cert → `origin_probe.py`

## B. Misconfig & exposure
- [ ] debug endpoint (actuator/debug/console/graphiql/phpinfo)
- [ ] .git/config, .env, backup.sql, robots, sitemap, .well-known
- [ ] CORS (ACAO reflection + ACAC true + null origin)
- [ ] security headers (CSP/HSTS/X-Frame) — klikjacking
- [ ] default creds panel (1x coba, bukan brute)
- [ ] S3/GCS/Azure blob (list, ACL, signed URL)

## C. Unauth & PII
- [ ] endpoint JS yang 200 tanpa auth vs 401
- [ ] verb tampering (GET→POST→OPTIONS→HEAD)
- [ ] field over-fetching (email/phone/NIK/token/internalId di respons)
- [ ] GraphQL (introspection, field suggestion, aliasing IDOR)
- [ ] error leak (stack/SQL/path/internal host)

## D. Client-side
- [ ] DOM XSS sink (innerHTML/eval/document.write/location.hash)
- [ ] postMessage origin check
- [ ] prototype pollution (__proto__/constructor.prototype)
- [ ] open redirect di client router (redirect/next/returnTo)
- [ ] token di localStorage/sessionStorage (XSS→ATO)
- [ ] source map terbuka (.map) → source disclosure

## E. Server-side logic
- [ ] ReDoS (input panjang berulang ke validator email/URL/phone)
- [ ] race condition (saldo/kupon/limit, single-packet)
- [ ] mass assignment (role/isAdmin/balance/verified)
- [ ] IDOR horizontal + vertikal
- [ ] request smuggling CL.TE/TE.CL/H2.CL
- [ ] SSRF + cloud metadata (169.254.169.254)

## E2. Input validation — 12 sumbu (WAJIB, skill `input-validation`)
> Setiap param/ID/body/header yang diuji dicatat. Tidak boleh berhenti di 1 variasi.

- [ ] 1 type (scalar↔object↔array) — sumbu
- [ ] 2 coercion (null/""/0/false/" ") — sumbu
- [ ] 3 numeric edge (-1, 1e309, overflow int32/int64) — sumbu
- [ ] 4 boundary (0/1/max/max+1/min-1, off-by-one) — sumbu
- [ ] 5 size (""/1KB/64KB/1MB) — sumbu
- [ ] 6 struktur (nested object 50–100 level, prototype pollution) — sumbu
- [ ] 7 lebar array (1k–10k elemen, resource) — sumbu
- [ ] 8 encoding (double-encode, NFC/NFD, zero-width, homoglyph) — sumbu
- [ ] 9 whitespace/case (`" x"`, `"x\n"`, `X` vs `x` vs `is-admin`) — sumbu
- [ ] 10 duplicate (`?X=1&X=2`, JSON key kembar) — sumbu
- [ ] 11 nama field (`is_admin` vs `isAdmin` vs `IS_ADMIN`) — sumbu
- [ ] 12 Content-Type (JSON vs form vs XML vs multipart) — sumbu
- [ ] ID matrix (leading zero, `6.5e19`, desimal, bool, `[]`, `{"$ne":null}`, tenant, identifier lain) — <N> ID diuji
- [ ] mass assignment (20–40 field tak terduga; verifikasi state berubah) — <N> field diuji

## F. Network / infra (fase lanjut)
- [ ] subdomain takeover (CNAME claimable)
- [ ] dangling DNS
- [ ] service non-web / panel di port lain (redis/es/mongo/k8s/docker) → `port_check.py`
- [ ] CI/CD (workflow injection, secret di artifact/log)
- [ ] IaC leak (tfstate, docker-compose, k8s manifest)

## G. Baseline calibration (WAJIB — isi SEBELUM sweep, bukan sesudah)
- [ ] baseline probe tiap host yang disweep: `GET /oc-cal-<random>` + `/<random>/oc-cal` → catat <kode> <len>
- [ ] bandingkan: target `200 JSON` vs baseline `404/502/503/500` → HIT
- [ ] host dengan `502/503` seragam di semua path → DEAD (upstream mati, bukan temuan)
- [ ] target `200` tapi body identik dengan baseline → bukan surface
- [ ] `500` di path random = service hidup; `500` di target ≠ bypass kecuali body bocorkan data
- [ ] route oracle: sweep `GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD` → `405 Allow:` = route ada
- [ ] ACCESS_MODE: <RICH | PARTIAL | UNAUTH> → konsekuensi sweep: <...>
- [ ] skip-list (§0H): CORS tanpa ACAC, enum/timing oracle, missing header, banner, self-XSS, open redirect tanpa OAuth → N-A

---
## Log per surface
| Surface | Baris applicable | HIT | DEAD | N/A | Tuntas? |
|---------|------------------|-----|------|-----|---------|
| <host>  |                  |     |      |     |         |