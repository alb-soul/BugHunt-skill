# hunt-news — Feed Knowledge Bug Hunting

Diisi oleh `/update-bughunting-skills` (manual on-demand) DAN oleh hunt yang
menemukan teknik baru. Tiap batch = seksi `## YYYY-MM-DD` berisi teknik/pola
konkret siap uji. Hunt berikutnya disarankan membaca batch terakhir sebelum
memilih teknik bypass.

Status: terisi (batch manual pertama dari engagement internal 2026-11-05; overlay flow-abuse 2026-11-14).

## 2026-12-20 — v2.4.1 Simon Koeck (cara kerja)

1. **Bukti blind = dosis-respons + tangga kontrol**; **implementasi acuan** (Express vs h3) sebagai oracle; **write yang menghapus dirinya** dengan tabel before/after. Detail: `methods/exploit-completion.md` #6–8.
2. **Source:** baca kode pra-auth yang memproses input attacker; grep guard yang hilang di seluruh paket; gadget terbukti → cari jalur lain. Detail: `methods/source-sast.md`.
3. **Recon:** CSP lintas host, path prefix dengan backend berbeda, ukuran cookie/token tak wajar. Detail: `methods/explore-first.md`.
4. **Impact:** uji di host saudara; kredensial diukur lewat introspeksi read-only (scope, jumlah izin). Detail: `/hunt-chain`, `report-writing` (laporan kualitas tinggi). Ringkasan: `field-tips-2026-12.md` §11.

## 2026-12-20 — v2.4.0 mushroom.cat (write-up CTF web)

1. **Cek vs pakai** jadi pertanyaan THINK (d) di kernel: validator dan konsumen nilai yang sama (param duplikat, DNS dua kali, sanitasi→NFKC→potong, `startsWith`/`includes`, header dipercaya). Detail: `hunt-parser-bypass` §6c–6e.
2. **Mundur dari crown jewel** + **primitif Low sebagai pembuka chain** (open redirect→`jku`, self-XSS→SOME, CSS injection→API key, nginx `/api../`). Detail: `explore-first` HYP, `/hunt-chain`.
3. Teknik baru: SOME + login CSRF, CSP gadget jsDelivr/AlpineJS, CSS breakout, route klien `pushState`, OTP array/`null` race, `urllib` `data:` CRLF (CVE-2025-15282), meta `pdfkit-*`, lodash `imports` key injection, filter-chain oracle, DQL, S3 `?versions`, header `Date` sebagai input. Ringkasan: `field-tips-2026-12.md` §10.

## 2026-12-12 — v1.8 explore-first (daftar kelas = lantai, bukan batas)

- **Gejala:** hunt mengisi baris INJ-CLIENT/INJ-SERVER/IV-12/U1–U8 lalu merasa tuntas, tanpa pernah memahami target; lead yang hanya muncul dari view-source/JS/source map/GTM/flow terlewat.
- **Akar:** template `PROBES.md` dimulai dari baris kelas; §0B-3 menyebut daftar kelas tanpa langkah pemahaman; open-set pass baru di akhir.
- **Perbaikan:** `explore-first.md` (OBSERVE → MODEL → HYP → TEST → ANOM → RE-MODEL), kontrak §25, Operating Loop langkah 3, template PROBES (MODEL/HYP/ANOM dulu, lantai belakangan), gate `UNDERSTAND`, metrik `HIT-ORIGIN`.

## 2026-12-10 — v1.6 retrospektif lintas-sesi (kenapa agent buntu/berhenti)

Diambil dari ledger nyata (Swissbankers, Bentley, Route, CyberGhost, Jagoanhosting, BMKG, Hookdeck):
- **Host coverage 1–20%** → `host_sweep.py` + gate `--hosts` (HOST-UNTOUCHED). Contoh host tak tersentuh: `admin-v2-api`, `dev-cms`, `internal-privacyhub`, `sentry`, `api-stage`, `claims-stage`.
- **Budget 90m/40 probe** membuat sesi menulis `BUDGET HABIS` → dihapus, diganti checkpoint ±25 probe.
- **Bootstrap `bughunting` "berhenti dan ngobrol"** ikut terbaca saat `/hunt-full` → di-override untuk mode auto.
- **COVERAGE-GAP tidak memengaruhi verdict** (bug `probe_audit.py`) → sekarang memblokir.
- **Antrean lapar**: NEXT.md isinya hanya "butuh device/akun/VPN" → `QUEUE-STARVED`.
- **Label blokir prematur** (`/snap/` diblok → host dicap IP allowlist; API terbuka anonim) → kontrak §19, skills/bughunt-core/methods/surface.md.
- **Host ADFS diuji path generik** → `tech-playbooks.md` (fingerprint → playbook).
- **Overclaim tanpa kontrol negatif** (captcha) → `triage-validation` Q6b.
- **Low yang diremehkan** (custom domain member → pembajakan URL webhook) → Q6c escalation pass.
- **Bug skrip**: `scope_check.py` me-lowercase path pola (aset `/SBPS...` dianggap OOS); `diff_probe.py` UA hardcode melanggar aturan UA program → `hunt_net.py`.

## 2026-12-09 — Write-up batch (URL parser XSS→ATO, Django/Flask RCE)

Sumber lengkap + peta fase: `field-tips-2026-12.md`. Skill baru: `hunt-python-web`.

1. **URL parser quirk → DOM XSS → ATO** — sanitizer `new URL(v, base).pathname` membuang satu skema dan memperlihatkan skema kedua: `lol:javascript:alert(1)` → pathname `javascript:alert(1)`. WAF blokir `alert`/`(`/`<`/`data:` → concat + `\x3c` + split `'dat'+'a:'` + remote base64 script. Setelah XSS: baca `/api/me/bootstrap` → bearer token → `addLogin` tanpa password → email attacker jadi primary → hapus login sosial → permanent ATO. Detail: `hunt-dom` Phase 7, `web2-vuln-classes` §13 Path 6.
2. **XSS payload splitting** — nested `<scr<script>ipt>`, `'jav'+'ascript:'`, entity encoding, HTML comment, dynamic DOM `eval`; filter match raw string, browser reassembly. Detail: `hunt-parser-bypass` §3b.
3. **Django template → RCE** — `{{6|add:7}}` = 13; HTML escape tidak menutup template eval. Second render via custom tag `{% render_csp form.data.payload %}`; context `Path` → `iterdir` → `gi_frame.f_globals.sys.modules` → Datastore client → `gc.get_objects()` token → `eval(form_definition)`. Detail: `hunt-python-web` §3, `hunt-ssti` §4b.
4. **Flask signed cookie → pickle RCE** — `session=payload.timestamp.sig` signed not encrypted; `" b"` = bytes → pickle. OAuth client secret dipakai sebagai `SECRET_KEY`; verifikasi `hmac(secret, b"cookie-session", sha1)`. Forge → `pickle.loads` → RCE; proof `time.sleep(N)`. Detail: `hunt-python-web` §5, `hunt-session` Phase 11.
5. **React RSC quadratic DoS** — `$K` pointer × field, 10k×10k ~900KB, sinkron sebelum auth check (CVE-2026-23870). Policy-gated, 1 request. Detail: `hunt-nextjs` Phase 2b.
6. **n8n prototype pollution → RCE** — dynamic key `schemaName="__proto__"` + `fieldName="GIT_SSH_COMMAND"` → simple-git env → Git node (CVE-2026-33696). Detail: `hunt-nodejs` Phase 3.
7. **h3 TE case smuggling** — `.includes("chunked")` case-sensitive; `Transfer-Encoding: ChunKed` → desync (CVE-2026-23527). Oracle: tanpa terminating `0`, h3 langsung 200. Detail: `web2-vuln-classes` §17.
8. **XML importer XXE** — Android XML/XLIFF/.resx/stringsdict tanpa hardening → `/etc/passwd`/metadata (CVE-2026-32251). Detail: `web2-vuln-classes` §9, `hunt-python-web` §7.
9. **Mindset** — chain-first (bukan alert-first), error page sebagai test bench, route diff, source map lama untuk modul account, sibling re-auth differential, iterasi CVSS (cari `A:H`), dan jangan percaya "agent bilang dead" tanpa verifikasi.

## 2026-11-21 — Field tips X batch (SSTI, parser bypass, GTM)

Sumber lengkap + peta fase: `field-tips-2026-11.md`. Skill baru: `hunt-ssti`, `hunt-parser-bypass`.

1. **SSTI recon→RCE** — jangan semprot search bar. High-value sink: email/notification builder (invite subject, signature, campaign body), PDF/invoice/report exporter (billing address, company name, receipt note), legacy SSR/CMS (theme, bio, 404), webhook/workflow formatter (Slack/Jira, CSV header), AI prompt wrapper (Jinja2/Liquid). Recon signal: UI hint "Use {{first_name}} to personalize". Polyglot `${{<%[%'"}}%\`; `{{7*'7'}}`→7777777 = Jinja2, →49 = Twig. Async worker: OOB/time/error oracle, bukan body 202. Jinja2 sandbox: `{{cycler|attr('\x5f\x5finit\x5f\x5f')|...}}` + request-arg pivot `?c=__init__`. Detail: `hunt-ssti`.
2. **Command injection WAF obfuscation** — `e\c\h\o$IFS-e$IFS'\x63\x61\x74...'|/???/\b**\h` → `echo -e 'cat /etc/passwd' | /bin/bash`; WAF match raw string, shell merekonstruksi. Varian: `c'a't`, `c\at`, `/???/c?t`, `${IFS}`, `$'\x20'`. Detail: `hunt-parser-bypass` §3.
3. **WAF detection-side** — normalisasi/decode berulang sampai stabil sebelum signature; flag mixed-encoding/escape berulang. Alasan encoding variants masih layak dicoba.
4. **OTP lockout via email normalization** — limiter hitung string mentah, lookup menormalkan: `victim(1)@`, `victim(x9)@`, `victim+1@`, `v.i.c.t.i.m@`, `VICTIM@` → kuota baru untuk akun sama. Bounded; buktikan counter terpisah. Detail: `hunt-parser-bypass` §4.
5. **Static-extension 401 bypass** — `/UserInfo.aspx?refID=1` 401 → `?refID=1/.css` 200 + mass PII. Varian `.js/.ico/.png`, `;.css`, `%2e.css`. Verdict: 200 + data ≠ baseline = HIT. Detail: `hunt-parser-bypass` §1.
6. **`/.&./` traversal** — `/../../etc/passwd` 400 → `/.&./.&./.&./etc/passwd` 200 (Apache). Empirical bypass; uji `%26`, `%2e`, `..;/`, `....//`. Detail: `hunt-parser-bypass` §2.
7. **SS prototype pollution polyglot** — `{"__proto__":{...},"constructor":{"prototype":{...}}}` dengan `path` (cookie Path), junk key `brutepp`, `isAdmin`/`role`, `sessions[token]` forgery. Dua jalur tulis; filter biasanya hanya blokir satu. Detail: `hunt-parser-bypass` §5, `hunt-nodejs`.
8. **RCE via PDF metadata** — validasi ekstensi saja; metadata/description/filename masuk PDF engine (Gotenberg). `n-Title":${PDFVersion};${_=qx(id)}` → `uid=1001(...)`. Error-based/blind OOB. Detail: `hunt-parser-bypass` §6.
9. **GTM recon** — `GTM-XXXXXXX` di HTML → `googletagmanager.com/gtm.js?id=...` → hidden subdomain, path internal, endpoint, kadang secret. Detail: `web2-recon` (GTM), `hunt-source-leak` Phase 8.
10. **SSRF localhost encodings** — selain dotted: packed `2130706433` / `017700000001` / `0x7f000001`, `127.1`, `127.0.0.0`. Detail: `web2-vuln-classes` §4, `hunt-parser-bypass` §6b.
11. **nip.io wildcard DNS** — `<anything>.<IP>.nip.io` → IP. Hostname allowlist vs IP blocklist. Varian sslip.io/xip.io. Detail: `hunt-parser-bypass` §6b.
12. **Indirect PI → generated-file XSS** — host JSON XSS → agent korban buat PPT → alert(). ASI09. Self-inject = N/A. Detail: `web2-vuln-classes` §11.
13. **Google `AIza` key ≠ selalu Low** — Identity Toolkit `accounts:signUp`; bila app percaya domain email tanpa verify → unauth registration / internal (P1, contoh $4,500). Key Maps = Low. Detail: `hunt-source-leak` Phase 9.


## 2026-11-14 — Overlay flow-abuse / source-first (port dari DeepAI)

1. **Break-the-flow inline** — jangan hanya ikut alur UI. Endpoint ber-state: batch yang sama berisi fungsi utama + mutasi BTF. Minimum universal: tiga mutasi inti (forged state, cross-account, unauth) + 1 negative space — detail `methods/flow-abuse.md`. Counter `BTF x/12` di `PROBES.md`. Checklist M16.
2. **INJECTION-MAP** — alias `SOURCE-MAP.md`. Baris `Sanitizer TIDAK`/`TAK-YAKIN` yang `UNTESTED` = gate belum lolos. Ditumbuhkan saat sink ketemu, bukan fase terpisah.
3. **Hemat konteks** — jangan dump `bug-bounty` / `web2-vuln-classes` / `security-arsenal` penuh di awal sesi. Baca per section saat kelas itu diuji (skills/bughunt-core/methods/routing.md aturan 7).

## 2026-11-05 — Batch dari engagement (target di-redact)

1. **F5 LTM/ASM oversize-param XSS bypass** — pad `A`×6000 di depan nilai param membuat ASM stop sig-scan sebelum payload; pola `"><svg onload=top.alert(1)>` yang 403 pada URL pendek terekko utuh di HTML. Threshold terbukti: pad 4000 masih blok, 5000–6000 lolos. Detail + tabel karakterisasi penuh: skill `security-arsenal` (Vendor-Specific Bypass Table, F5 section).
2. **De-fang regex event-handler** — `top.alert(1)` / `window.alert` / `document.title` tidak menandai regex tipe `=alert(` milik F5; valid JS dan tetap dieksekusi di browser.
3. **Diagnostic F5 dua-mode**: 403 block-page (sig biasa `on\w+\s*=` / `<script>` / `javascript:`) vs **koneksi putus/hang ±25 detik** (sig `alert(` bersifat drop). Pakai untuk membedakan dua kelompok rule saat karakterisasi; batasi retry karena semua drop habiskan timeout.
4. **Encoding sudah tampak F5**: `%3D` tunggal, `%253D` ganda, `&#61;` entitas, `onload =` / `%09=` / `%0A=` whitespace — semuanya tetap terdeteksi (F5 mendekode URL multi-lapis + entitas HTML). Skip itu; mulai dari oversize + prefix-object. Catatan bonus: entitas HTML pada **attribute NAME** memang tidak pernah di-decode parser HTML (spec) → `onload&#61;` dead di browser, terlepas dari WAF.
4b. **Model dua-lapis F5 (update bukti)**: pad oversize hanya melewati sig `on\w+\s*=`; sig `=alert(` **masih aktif** setelah pad, dan baru luruh dengan objek-prefix (`top.alert`). `document.cookie` juga ber-sig drop dan juga luruh dengan `top.document.cookie` — tapi hasilnya kosong saat semua cookie penting HttpOnly; cek `localStorage`/`sessionStorage` sebelum menyimpulkan cookie-berita (banyak app taruh prefs, bukan token).
4c. **Form-hijack self-test recipe** (ROE-safe, tanpa POST server): payload `<svg onload='…addEventListener("submit",e=>…preventDefault())…'>` — atribut pakai delimiter `'`, string dalam JS pakai `"`, hindari `=alert(`/`alert(` polos/`cookie`/`<script` — untuk demo cara menggodok kredensial dummy sendiri di halaman login SSO.
5. **PoC URL panjang (6 KB)** melewati limit schema 2048-char pada banyak tool (browser.tabs.open/navigate MCP). Solusi: launcher file HTML yang men-set `location.href` sesuai klik user, atau tulis URL ke file txt siap copy-paste.
6. **F5 rate policing**: burst ±20–30 request cepat dapat memblokir IP beberapa menit (semua di-drop, termasuk benign). Cooldown >= 15 menit + jeda >= 1.2 detik antar request.
7. **SVG injection menelan elemen berikutnya (foreign content)** — tag `<svg onload=...>` tanpa penutup membuat parser memperlakukan markup setelahnya sebagai elemen SVG-namespace: bukti nyata `<input type=submit>` di belakangnya hilang dari render di sebuah target pemerintah daerah (2026-11-05). Selalu tutup dengan `</svg>`, atau pakai elemen void seperti `<img onerror>` agar konteks asli tidak tertelan.
