# restricted-bypass — gate 401/403/404 (kategori bypass + sweep MUT)

**Kapan dipakai.** Setiap kali muncul `401`, `403`, `404` mencurigakan, atau
"access denied" — **sebelum** endpoint ditandai "protected"/DEAD. Route terbatas adalah
target prioritas tinggi, bukan tembok.

**Langkah.**

1. **Baseline kontrol** (random path) + catat status/len/body; bandingkan tiap varian.
2. **Uji 7 kategori, satu keluarga per baris:**

   | # | Kategori | Yang diuji |
   |---|---|---|
   | 1 | **Path & encoding** | case per segmen/all-cap; `/%61pi/ws/kunden`; encode seluruh segmen; double `%25`; `//`; `/./`; `/../`; `..;/`; `%2e%2e`; `%2f`; trailing `%20/%09/%0a/#/?/;/.`; semicolon path-param; overlong UTF-8; null byte; static-suffix `?refID=1/.css` / `/.js` / `;.css` |
   | 2 | **Method** | GET/POST/PUT/PATCH/DELETE/TRACE + `X-HTTP-Method-Override`, `X-Original-Method` |
   | 3 | **Header** | `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`, `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Forwarded-Host`, `Referer`, `Origin`, header SSO (`X-Forwarded-User`, `X-Auth-Request-User`) |
   | 4 | **Parameter** | `?admin=true`, `?debug=1`, `?feature=x`, `?role=admin`, duplicate/array |
   | 5 | **Protocol** | HTTP/1.0 vs 1.1 vs 2, absolute-form request line, `--path-as-is` |
   | 6 | **Auth context** | unauth, low-priv, high-priv, cookie/JWT manipulation, expired/stale session |
   | 7 | **Tech/WAF** | Cloudflare/AWS/F5/Imperva/Envoy-Istio/Spring-Tomcat matrix/JWT verifier |

3. **Kirim path mentah.** Client yang menormalisasi `..`/`//`/`%` diam-diam membuang
   mutasi → pakai `curl --path-as-is`, `http.client`, atau `diff_probe.py`.
4. **Minimal 40 varian path** (`mutate_path.py`) + famili lain sebelum menyimpulkan
   `FAILED`/DEAD. Tulis anotasi `MUT n/N` (N≥40) di baris `PROBES.md`.
5. **Status per baris** (wajib + bukti):
   `BYPASSED` · `FAILED` · `MUT n/N` · `AUTH-BLOCKED` · `NOT TESTED`.
   `401 → 404/405` adalah **peta**, bukan HIT; `200 + data` adalah **HIT**.
6. **`AUTH-BLOCKED`** = residual (butuh akun/izin policy), bukan closed dan bukan blocker
   loop; sah hanya dengan `AUTH-EXHAUSTED:` atau `POLICY:` (lihat `access.md`).
7. **Safety.** `OPTIONS`/`HEAD` dulu; jangan kirim `DELETE`/`PUT`/`PATCH` ke route yang
   belum dipahami; write hanya objek/akun sendiri + marker `poc-`.

**Yang dicatat di ledger.** Baris `PROBES.md` per route: status + `MUT n/N` + bukti
(request/response atau nama file). Host-level "blocked" tidak sah hanya dari satu path —
lihat klasifikasi per path di `surface.md`.

**Gate yang memeriksa.** `probe_audit.py --all` → item `DEPTH` bila route 401/403 tanpa
`MUT n/N` (atau `AUTH-BLOCKED` ber-bukti); `hunt_gate.py` menolak PASS selama ada `DEPTH`.

**Rujukan skill.** `mutate_path.py` + `diff_probe.py` · `hunt-parser-bypass` §1b ·
`security-arsenal` (403 quick reference + family modern) · `hunt-antibot` (WAF/challenge) ·
`surface.md` (pemetaan route & klasifikasi blokir).
