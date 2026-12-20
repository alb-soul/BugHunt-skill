# input-and-dos — 12 sumbu input & app-layer DoS (bounded)

**Kapan dipakai.** Setiap menguji parameter, ID, body, header, atau path (12 sumbu), dan
setiap kali mempertimbangkan celah “resource habis” (app-layer DoS).

**Langkah — input 12 sumbu.** Jangan berhenti di "ganti 1 jadi 2". Untuk tiap nilai uji:

| # | Sumbu | Contoh |
|---|---|---|
| 1 | type/coercion | string vs number vs bool vs null; `"1"` vs `1` |
| 2 | numeric edge | 0, -1, `1e309`, `2^63`, desimal, pembulatan |
| 3 | boundary | tepat di batas min/max/panjang; off-by-one |
| 4 | size | payload besar/terlalu kecil, field panjang |
| 5 | struktur | JSON→array/object, XML nesting, form-urlencoded vs multipart |
| 6 | array width | 1k–10k elemen, `id[]=`, duplicate key |
| 7 | encoding | URL/double-encode, Unicode, overlong, null byte |
| 8 | whitespace/case | spasi, tab, newline, `ADMIN` vs `admin` |
| 9 | duplicate | param/field berulang; first vs last wins |
| 10 | nama field | rename (`account_id`→`album_id`), tambah field tersembunyi |
| 11 | Content-Type | json↔form↔xml↔multipart; parser differential |
| 12 | mass assignment | 20–40 field, `role`/`is_admin`/`tenant_id`/`balance` |

- **ID juga format confusion:** leading zero, scientific, desimal, bool, `[]`,
  `{"$ne":null}`, tenant lain, identifier berbeda (numeric vs UUID vs slug).
- **Header = input.** Uji header yang dibaca server sebagai data, bukan hanya param:
  `Date` (`$_SERVER['HTTP_DATE']` → SQLi; `new Date(req.headers.date)` → logika waktu),
  `X-Forwarded-*`, `Referer`, `User-Agent`, `X-File-Name`, header custom dari JS.
- **Pola yang dicari:** 5xx/panic/stack trace, data bocor, state berubah, respons berbeda
  dari baseline, atau kontrol yang seharusnya ada tetapi tidak ada.

**Langkah — app-layer DoS (hanya bila `PROGRAM-RULES.md` mengizinkan).** Network/transport
DoS (flooding, volumetric, SYN/packet flood) **OOS — jangan dilakukan**. App-layer:
ReDoS/kompleksitas algoritma (email/URL/slug/keyword/filename), array/pagination tanpa batas,
deep nesting (JSON/XML/GraphQL rekursif), type confusion/numeric edge (`[]`/`{}`/`1e309`),
decompression/zip bomb, shared-resource contention (row lock, queue, worker pool, cache,
search index, export/report processing), cache stampede/query mahal.

Aturan eksekusi:
1. **Bounded:** 1–2 request per hipotesis, timeout 10s, berhenti jika >5s. Dilarang
   flood/paralel massal.
2. **Ukur TTFB** (`time_starttransfer`) vs upload — bukan hanya total.
3. **Cross-account/shared:** A kirim payload berat; B (akun lain) kirim 1 request kecil.
   B ikut lambat/5xx → shared (`A:H`); B normal → self-DoS (Low/N-A).
4. **Host vs fungsi:** endpoint lain tetap 200 + hanya fungsi berat lambat = functional DoS,
   bukan host-wide.
5. **Evidence:** status, TTFB, ukuran upload, waktu queue/task, delta B, catatan tanpa flooding.
6. **PoC aman:** akun test sendiri, marker `poc-`, cleanup; jangan kirim zip bomb/huge payload
   yang bisa mematikan service.
7. **Severity:** `A:H` hanya dengan dampak lintas user/shared atau satu request membuat
   service 5xx/queue macet; self-DoS/feature slowness = Low/N-A. DoS murni di luar kebijakan
   submission → jangan dilaporkan.

**Yang dicatat di ledger.** Baris `PROBES.md` per sumbu/kelas (HIT/DEAD/N-A + bukti),
`IV-12`/`DOS-APP` applicable, `RADAR.md` baris E.

**Gate yang memeriksa.** `probe_audit.py --all` (baris `IV-12`/`DOS-APP` OPEN) dan gate
closeout; `hunt_gate.py` menolak PASS selama item OPEN.

**Rujukan skill.** `input-validation` (12 sumbu, wajib dimuat saat menguji input) ·
`web2-vuln-classes` §27 · `security-arsenal` (payload) · `validation.md` (gate DoS sebelum
klaim `A:H`).
