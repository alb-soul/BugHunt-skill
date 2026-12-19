# surface — recon, ingest, host sweep, baseline, pemetaan route

**Kapan dipakai.** BOOT target baru, resume sesi, dan setiap kali harvest menemukan
host/endpoint baru. Menutup "recon sekali lalu berhenti".

**Langkah.**

1. **Ingest base recon user** (jangan recon ulang dari nol):
   baca semua file di direktori base → klasifikasi (host/url/endpoint/param/js/secrets/
   nuclei/cname) → bangun `surface.txt`. Data lama jangan dihapus; host mati ditandai
   `000/NO-DNS`. Bangun **delta** (endpoint baru via katana/gau/JS/robots, subdomain CT,
   port, re-fetch JS berubah) + provenance (sumber + tanggal). Recon ulang penuh hanya
   bila base >30 hari atau user minta.
2. **Scope check.** Setiap host/endpoint baru lolos `scope_check.py <dir> <host>` sebelum
   probe. Discovery ≠ authorization; host baru tidak mengubah scope.
3. **Baseline calibration per host, sebelum menyimpulkan apa pun.** Probe 2 path acak:
   `GET /poc-calibration-<random8>` dan `GET /<random8>/poc-calibration`. Bandingkan:

   | Path acak | Path target | Kesimpulan |
   |---|---|---|
   | 200/HTML sama | 200/HTML sama | tidak ada surface — jangan lapor |
   | 502/503 seragam | 502/503 seragam | upstream mati — DEAD |
   | 404 | 404 | route tidak ada — DEAD |
   | 404/502 | 200/JSON/data | **HIT** (verifikasi isi body, bukan status) |
   | 401/403 | 200 tanpa auth | **HIT — unauth exposure** |
   | 405 | 200 dengan verb lain | **HIT — route oracle** |

   Catat di `RADAR.md` baris G. `ffuf` wajib `-ac`; kalibrasi lintas host tetap manual.
   `500` bukan bypass kecuali ada perbedaan isi body yang membocorkan data/internal state.
4. **Route oracle.** Sweep `GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD` per endpoint.
   `405` + `Allow:` = route ADA → uji tiap verb di `Allow`; `401/403` di verb itu = route
   protected (catat); `200` di verb tak terduga = kandidat authz. Catat `Allow` di
   `surface.txt`. Safety: `OPTIONS`/`HEAD` dulu; jangan `DELETE`/`PUT`/`PATCH` ke route yang
   belum dipahami; write mengikuti write-guard kernel (milik sendiri, atau data baru yang
   tidak menimpa milik pihak lain) + penanda `poc-`.
5. **Host sweep.** `host_sweep.py . --from <tiap file host> --from <file lain> --merge`
   (scope diterapkan; out-of-scope tidak ditulis). Hasil `hosts.tsv`: disposisi
   `LIVE/NO-DNS/NO-HTTP/OUT-OF-SCOPE`, status, title, server, `tech` (→ playbook), `block`,
   baseline acak, `cluster`, skor `priority`, `tier` P1/P2/P3/C. Host fingerprint identik
   dikelompokkan; anggota `*` = representatif wajib dihunt, tier C tercakup — pecah cluster
   bila probe menunjukkan respons berbeda. Urut kerja P1→P2→P3 (skor = urutan, bukan alasan
   melewatkan P3). Host ber-`tech` → jalankan set minimal `resources/tech-playbooks.md`
   **sebelum** wordlist generik. Re-sweep setiap ≥10 host baru dan saat resume.
6. **Phase 0 inventory.** Tulis `PHASE0-INVENTORY.md`: kategori host (main/api/staging/
   admin/CDN/auth/data/legacy), teknologi, endpoint/param/JS, prioritas High/Medium/Low,
   peta hierarkis (apex → kategori → host → app → endpoint → param → trust boundary),
   coverage matrix + residual risk.
7. **Continuous expansion.** Tiap probe ikut memanen: body (host/URL/path/ID/JSON),
   header (`Location`/`Link`/CORS), JS (fetch/axios/WS/base/key/route), source map,
   error/stack, robots/sitemap/.well-known, OAuth issuer/JWKS/redirect, form/link.
   Intake **dalam siklus yang sama**: scope check → `surface.txt` + provenance → baseline
   (bila host) → minimal 1 vuln class → masuk antrean. Rekursi: host baru (baseline + isi),
   endpoint ber-ID (IDOR + route oracle), JS baru (analisis penuh), key baru (valid? scope?),
   subdomain baru (resolve/scope/liveness/baseline). Loop berhenti hanya bila **2 round
   berturut-turut 0 host dan 0 endpoint baru** — konvergensi surface ≠ konvergensi depth.
8. **Klasifikasi blokir per path, bukan per host.** Label host-level
   `blocked/AUTH-BLOCKED/IP allowlist` sah hanya bila ≥3 path berbeda (root, API, acak) +
   1 method lain + 1 variasi header/UA app memberi blokir sama, dan vendor disebut
   (`aws-waf`, `cloudfront-geo`, `cloudflare-challenge`, `akamai`, `airlock`, `imperva`,
   `f5-asm`, app-403, basic/NTLM = auth bukan blokir). WAF berbasis path → uji varian
   case/`;`/encoding (`mutate_path.py`, `hunt-parser-bypass`). Geo hanya dengan pesan geo
   eksplisit atau uji egress lain.
9. **Recon lanjutan.** Passive: Wayback/URLScan/Common Crawl/OTX, certificate transparency,
   DNS history/permutation, GitHub/GitLab/Pastebin/job posting, deep JS, APK/IPA, integrasi
   pihak ketiga, cloud storage. Active: bruteforce cerdas + rekursif pada path menarik,
   parameter discovery, API enum (REST/GraphQL/gRPC/SOAP/WS), vhost/takeover, auth-flow
   mapping, role surface, upload/import/export. Tiap aset menarik = mini-target, direkursi.
10. **Disiplin request.** Presisi > volume; wordlist kecil dulu; fuzzing ratusan/ribuan
    entri minta konfirmasi; rate rendah (`ffuf -rate 20`, `-t 5–10`), backoff eksponensial
    pada 429/503, delay 0.1–0.5s bila perlu, dedupe/resume, reuse session, pantau respons,
    hormati policy.

**Yang dicatat di ledger.** `surface.txt` (+provenance), `hosts.tsv`, `RADAR.md` baris G,
`PHASE0-INVENTORY.md`, `NEXT.md` (antrean + "Butuh user").

**Gate yang memeriksa.** `host_sweep.py` (disposisi + tier), `probe_audit.py --all`:
`HOST-SWEEP`/`HOST-UNSWEPT`/`HOST-UNTOUCHED` (host LIVE unik tanpa status tertutup),
`COVERAGE-GAP`, `UNDERSTAND` (MODEL/HYP), `QUEUE-STARVED`.

**Rujukan skill.** `explore-first.md` · `resources/tech-playbooks.md` ·
`resources/environment.md` · `web2-recon` · `hunt-spa-api` · `hunt-shadow-api` ·
`hunt-source-leak` · `mobile-pentest` · `cicd-security`.
