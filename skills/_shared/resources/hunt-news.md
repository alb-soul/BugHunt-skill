# hunt-news — Feed Knowledge Bug Hunting

Diisi oleh `/update-bughunting-skills` (manual on-demand) DAN oleh hunt yang
menemukan teknik baru. Tiap batch = seksi `## YYYY-MM-DD` berisi teknik/pola
konkret siap uji. Hunt berikutnya disarankan membaca batch terakhir sebelum
memilih teknik bypass.

Status: terisi (batch manual pertama dari hunt BPS 2026-11-05; overlay flow-abuse 2026-11-14).

## 2026-11-14 — Overlay flow-abuse / source-first (port dari DeepAI)

1. **BTF-12 inline** — jangan hanya ikut alur UI. Endpoint ber-state: batch yang sama berisi fungsi utama + mutasi BTF. Minimum universal BTF-6 (forged state), BTF-7 (cross-account), BTF-12 (unauth) + 1 negative space. Counter `BTF x/12` di `PROBES.md`. Resource: `flow-abuse-and-source-first.md`; checklist M16; hunt-core §0L.
2. **INJECTION-MAP** — alias `SOURCE-MAP.md`. Baris `Sanitizer TIDAK`/`TAK-YAKIN` yang `UNTESTED` = gate belum lolos. Ditumbuhkan saat sink ketemu, bukan fase terpisah.
3. **Hemat konteks** — jangan dump `bug-bounty` / `web2-vuln-classes` / `security-arsenal` penuh di awal sesi. Baca per section saat kelas itu diuji (hunt-core §0G aturan 7).

## 2026-11-05 — Batch dari hunt BPS (kalsel.web.bps.go.id/sultan)

1. **F5 LTM/ASM oversize-param XSS bypass** — pad `A`×6000 di depan nilai param membuat ASM stop sig-scan sebelum payload; pola `"><svg onload=top.alert(1)>` yang 403 pada URL pendek terekko utuh di HTML. Threshold terbukti: pad 4000 masih blok, 5000–6000 lolos. Detail + tabel karakterisasi penuh: skill `security-arsenal` (Vendor-Specific Bypass Table, F5 section).
2. **De-fang regex event-handler** — `top.alert(1)` / `window.alert` / `document.title` tidak menandai regex tipe `=alert(` milik F5; valid JS dan tetap dieksekusi di browser.
3. **Diagnostic F5 dua-mode**: 403 block-page (sig biasa `on\w+\s*=` / `<script>` / `javascript:`) vs **koneksi putus/hang ±25 detik** (sig `alert(` bersifat drop). Pakai untuk membedakan dua kelompok rule saat karakterisasi; batasi retry karena semua drop habiskan timeout.
4. **Encoding sudah tampak F5**: `%3D` tunggal, `%253D` ganda, `&#61;` entitas, `onload =` / `%09=` / `%0A=` whitespace — semuanya tetap terdeteksi (F5 mendekode URL multi-lapis + entitas HTML). Skip itu; mulai dari oversize + prefix-object. Catatan bonus: entitas HTML pada **attribute NAME** memang tidak pernah di-decode parser HTML (spec) → `onload&#61;` dead di browser, terlepas dari WAF.
4b. **Model dua-lapis F5 (update bukti)**: pad oversize hanya melewati sig `on\w+\s*=`; sig `=alert(` **masih aktif** setelah pad, dan baru luruh dengan objek-prefix (`top.alert`). `document.cookie` juga ber-sig drop dan juga luruh dengan `top.document.cookie` — tapi hasilnya kosong saat semua cookie penting HttpOnly; cek `localStorage`/`sessionStorage` sebelum menyimpulkan cookie-berita (banyak app taruh prefs, bukan token).
4c. **Form-hijack self-test recipe** (ROE-safe, tanpa POST server): payload `<svg onload='…addEventListener("submit",e=>…preventDefault())…'>` — atribut pakai delimiter `'`, string dalam JS pakai `"`, hindari `=alert(`/`alert(` polos/`cookie`/`<script` — untuk demo cara menggodok kredensial dummy sendiri di halaman login SSO.
5. **PoC URL panjang (6 KB)** melewati limit schema 2048-char pada banyak tool (browser.tabs.open/navigate MCP). Solusi: launcher file HTML yang men-set `location.href` sesuai klik user, atau tulis URL ke file txt siap copy-paste.
6. **F5 rate policing**: burst ±20–30 request cepat dapat memblokir IP beberapa menit (semua di-drop, termasuk benign). Cooldown >= 15 menit + jeda >= 1.2 detik antar request.
7. **SVG injection menelan elemen berikutnya (foreign content)** — tag `<svg onload=...>` tanpa penutup membuat parser memperlakukan markup setelahnya sebagai elemen SVG-namespace: bukti nyata `<input type=submit>` di belakangnya hilang dari render di halaman Sultan BPS Kalsel (2026-11-05). Selalu tutup dengan `</svg>`, atau pakai elemen void seperti `<img onerror>` agar konteks asli tidak tertelan.
