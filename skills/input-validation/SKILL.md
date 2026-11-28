---
name: input-validation
description: Systematic improper input validation hunter — test every input axis (type confusion/coercion, numeric boundary & overflow, ID format confusion, mass assignment, null/empty/missing/duplicate, array & nested-object injection, NoSQL operator injection on ID fields, encoding & Unicode normalization, Content-Type parser differentials, bounded ReDoS & deep-nesting DoS) instead of only swapping one value for another. Use when testing any parameter, JSON body field, header, path segment, or ID on an endpoint — especially IDOR, mass assignment, price/balance/quantity fields, and any "improper input validation" or "unexpected value" bug class.
---

# INPUT VALIDATION HUNTER

Doktrin: **"ganti 1 jadi 2" bukan tes.** Nilai yang valid→invalid hanya
menguji **satu sumbu**. Server biasanya memvalidasi *range* tapi*tidak*
memvalidasi *tipe*, *format*, atau *struktur*. Bugs hampir selalu ada di sumbu
yang tidak Anda ubah.

Untuk setiap endpoint/parameter, jalankan **12 sumbu** di bawah. Sumbu yang tidak
relevan → tandai `N-A (alasan)`. **Tidak boleh ada sumbu yang diam-diam dilewati.**

---

## 0. Aturan paling penting

| Jerat | Kenapa gagal |
|---|---|
| IDOR = ganti `id=1` → `id=2` | Hanya tes *existence*. Menembak ownership model tanpa abuso format |
| "Tipe-nya jelas string" | Justru di situ: backend sering `parseInt`/coerce tanpa validasi |
| "Field ini pastinyang_CLIENT controlled" | Justru di situ: mass assignment paling sering terjadi di field yang dianggap client-controlled |
| "Sudahgue validasi di frontend" | Frontend bukan kontrol keamanan |
| "Cuma error 400, jadi aman" | 400 di satu sumbu ≠ 400 di semua; backend sering validasi lalu tetap pakai |

**Kapan selesai?** Setelah **12 sumbu** selesai untuk param itu **dan** setiap
respons anomali (tidak 400 / tidak 422 / format berbeda) telah di-*differential
terhadap baseline* (§0F-G hunt-core). Target response anomali itu, bukan 400-nya.

---

## 1. Sumbu 12 — matriks inti

Untuk param `X`, uji semua sumbu ini. Baseline dulu (`<nilai valid>`), lalu varyasi.

| # | Sumbu | Varian wajib | Yang dicari |
|---|---|---|---|
| 1 | **Type** | scalar↔object↔array | `X=1`, `X={}`, `X=[]`, `X=[[]]` |
| 2 | **Coercion** | `null` `""` `0` `"0"` `false` `true` `" "` `"0e0"` | nilai yang lolos validasi tapi berarti berbeda |
| 3 | **Numeric edge** | `-1` `-0` `NaN` `1e309` `1e-9` `2147483648` `9223372036854775808` `1.7976931348623157e308` | overflow → wrap ke negatif, NaN, atau lolos ke kalkulasi |
| 4 | **Boundary** | `0` `1` `max` `max+1` `min-1` | off-by-one,-inclusive/exclusive |
| 5 | **Size** | `""` `1KB` `64KB` `1MB` string | buffer/validation regex stack, storage |
| 6 | **Structure** | nested object `{"a":{"b":{...}}}` 50–100 level | parser depth, prototype pollution |
| 7 | **Width** | array 1k–10k elemen | DoS, resource exhaustion |
| 8 | **Encoding** | `%2e%2e%2f`, double-encode, unicode NFC/NFD, zero-width, homoglyph, `İ`/`i` | filter bypass, canonicalization gap |
| 9 | **Whitespace/Case** | `" x"`, `"x "`, `"x\n"`, `X` vs `x` vs `X ` | trim/case normalization gap |
| 10 | **Duplicate** | `?X=1&X=2`, JSON `{"X":1,"X":2}` | parser disagreement (WAF vs app) |
| 11 | **Field name** | `is_admin` vs `isAdmin` vs `IS_ADMIN` vs `is-admin` vs `isadmin` | backend baca satu nama, attacker kirim yang lain |
| 12 | **Content-Type** | JSON vs form vs XML vs multipart vs text, param sama | parser differential, param jadiignored |

### 1b. Normalization identity (email/phone)

Rate limiter dan account lookup bisa memakai representasi berbeda:

```
victim(1)@example.com   victim(x9)@example.com   victim+1@example.com
v.i.c.t.i.m@example.com   VICTIM@example.com
+1 555..., 001 555..., spasi/dash/leading zero (SMS)
```

Yang dicari: counter rate-limit terpisah untuk akun yang sama (OTP/reset/
signup). Bounded; buktikan counter terpisah, bukan brute-force massal.
Detail: `hunt-parser-bypass` §4.

### 1c. File metadata / description / filename

Jangan hanya uji ekstensi. Field `filename`, `description`, `alt_text`,
EXIF, PDF metadata, SVG/DOCX XML, dan `Content-Disposition` bisa masuk ke
PDF engine/template. Uji error-based + blind OOB. Detail:
`hunt-parser-bypass` §6, `web2-vuln-classes` §9.

### 1d. Serialization keys (prototype pollution)

Field `__proto__`, `constructor.prototype`, `prototype` di JSON/form/query;
lihat `hunt-parser-bypass` §5 dan `hunt-nodejs` Phase 2–3.

---

## 2. Sumbu ID — format confusion (WAJIB untuk IDOR)

Untuk **setiap** ID yang bisaMilik user lain (path, query, body, header), uji
seluruhnya. **Bukan cuma angka bertetangga.**

| Varian | Contoh (untuk id valid `650f...01`) | Yang diuji |
|---|---|---|
| angka bertetangga | `650f...02` | ownership baseline |
| **ObjectId leading zero** | `000000000000000000000001` | parsing hex vs string |
| **scientific notation** | `6.5e+19` | float→int coercion |
| **desimal** | `650f...01.0` | numeric cast |
| **whitespace** | `" 650f...01"`, `"650f...01 "` | trim |
| **boolean** | `true` `false` | field int menerima bool |
| **array** | `[]` `[650f...02]` `["650f...02"]` | type juggling |
| **null/empty** | `null` `""` `"null"` | null handling |
| **NoSQL operator** | `{"$ne":null}` `{"$gt":""}` `{"$regex":".*"}` | **injection on ID field** |
| **SQL-ish** | `650f...01 OR 1=1`, `650f...01'--` | concat tanpa parameterisasi |
| **alternate identifier** | `userId` vs `internalId` vs `email` vs `uuid` | **IDOR via beda identifier space** |
| **tenant mismatch** | ID valid milik tenant lain | horizontal → cross-tenant |
| **path vs query vs body** | ID di query padahal path lain | server baca yang tidak divalidasi |
| **case** | `650F...01` uppercase hex | hex case-insensitive collision |

> NoSQL `$ne`/`$gt` pada field ID adalah **jalur IDOR paling umum**. Kalau
> MongoDB dan JSON body diterima → wajib dicoba, bukan dilewati.

---

## 3. Mass assignment — "field tak terduga"

Ambil **request normal** dari Burp/mitm, lalu **tambah field**. Jangan pernah
menghapus field asli (tetap pertahankan perilaku normal).

```bash
# 1. baseline: replay request asli → simpan response
# 2. tambahkan field satu per satu (bounded, ~20–40 field)
```

Kandidat yang paling sering berhasil:

| Field | Umpan efek |
|---|---|
| `role` `isAdmin` `admin` `is_admin` `isadmin` `is_staff` `privilege` | eskalasi priv |
| `verified` `is_verified` `email_verified` `kyc_status` `age_verified` `is_adult` | bypass verifikasi |
| `balance` `credits` `wallet` `points` `discount` `credit` | manipulasi saldo |
| `price` `amount` `total` `unit_price` `cost` `fee` | manipulasi harga |
| `quantity` `qty` `count` `limit` `seats` `seats_count` | bypass limit |
| `user_id` `userId` `owner_id` `account_id` `tenant_id` `org_id` | **IDOR via mass assignment** |
| `status` `state` `type` `plan` `tier` `subscription` `is_paid` | bypass state machine |
| `_id` `id` `__v` `created_at` | override identifier/p versioning |
| `null`/`empty` pada field wajib | Menembus jalur kode berbeda (branch lain dari validasi) |

**Sinyal HIT:** response `200` + **state benar-benar berubah** (verifikasi lewat
GET/`/me`/response kedua) → itu bug. `200` tapi state tidak berubah → bukan
finding (dari daftar ini).

Pencarian field*: dari JS bundle (`grep` nama field), dari docs API, dari
response error yang menyebut nama field, dari inferensi nouns domain.

---

## 4. Type confusion per bahasa

| Runtime | Root cause | Uji |
|---|---|---|
| **PHP** | loose `==`, juggling `"0e"` | `X=0e12345`, `X=true`, `X=[]`, `X="1"` vs `1`, `X=0` vs `"0"` |
| **Node/Express** | `req.body` jadi array, `Number()` coercion | `X=[]`, `X=["1","2"]`, `X={}`, `X=null`, `X=0x1`, `X=1e3` |
| **Python** | `int()`/Pydantic coercion, `eval` | `X=1_000`, `X=0x10`, `X=True`, `X=[1]`, `X=""` |
| **Java/Jackson** | polymorphic deserialization, BigDecimal | `X=1.0`, `X=1E3`, `X=0x0F`, `X=""` |
| **Go** | `strconv.Atoi` error diabaikan, zero-value | `X=abc` (→0), `X=`, `X=+1`, `X= 1` |
| **Ruby** | `YAML.load`, params jadi symbol | `X[]=1&X[]=2`, `X[foo]=bar` |
| **.NET** | `ViewState`, type binder | `X=1.0`, `X=2147483648` |

---

## 5. App-Layer DoS (bounded — WAJIB, bukan network DDoS)

**Network/transport-layer DoS** (flooding, volumetric, SYN/packet flood) = OOS.
**Application-layer DoS** = IN SCOPE: satu/beberapa request yang menghabiskan CPU/
memori/koneksi/queue secara tidak proporsional.

Kelas minimum (uji per input/surface yang applicable):
- **ReDoS/algorithmic complexity** — regex/parser/sort/search pada field yang divalidasi server (email, URL, phone, slug, keyword, filename). Payload `(a+)+$`, `a@a!`, 10k `a`, wildcard/regex.
- **Unbounded width/pagination** — array 1k–10k+, `limit`/`pageSize`/`offset` raksasa/negatif; tag/links/images/ids/keranjang.
- **Depth/nesting** — JSON/XML 100–10k level, nested GraphQL/recursive object.
- **Type confusion/numeric edge** — `[]`/`{}`/`true`/`null`/`1e309`/`2^63`/`-1`/string pada field angka/ID; cari 5xx/panic/reset (bukan 400).
- **Decompression/zip bomb** — 3MF/zip/image/office kecil yang mengembang besar; bounded.
- **Shared-resource contention** — row lock, global queue, cache invalidation, worker pool, search index, export/report/3MF processing.
- **Cache stampede/expensive query** — query unik/regex/wildcard yang memaksa recompute global.

Bounded rules:
- 1–2 request per hipotesis, timeout 10s, stop jika >5s; dilarang flood/paralel massal.
- Ukur **TTFB vs upload** (`curl -w time_starttransfer`), bukan hanya total.
- Cross-account/shared-resource: A kirim payload berat; B (akun lain) kirim 1 request kecil saat A berjalan. B lambat/5xx = shared (A:H); B normal = self-DoS (Low/N-A).
- Host vs fungsi: cek endpoint lain. Host tetap 200 + hanya fungsi berat lambat = functional DoS, bukan host-wide.
- Evidence: status, TTFB, ukuran request, waktu task/queue, delta B, catatan tidak flooding; PoC akun sendiri + cleanup.
- Jangan pernah mengirim zip bomb/huge payload yang bisa mematikan service; berhenti di threshold.

Contoh bounded ReDoS:
```bash
curl -sk --max-time 10 -o /dev/null -w "%{time_starttransfer} %{time_total}\n" \
  -d "email=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!" "https://TARGET/login"
```

Severity: `A:H` hanya dengan dampak lintas user/shared/queue macet. Self-DoS/
feature slowness = Low/N-A. Network flooding = OOS, jangan dilaporkan.

---

## 6. Differential response — cara membaca hasil

Setelah tiap probe, bandingkan ** terhadap response valid:

| Field response | Changed? | Arti |
|---|---|---|
| status | berubah | biasanya validasi working |
| **status tetap 200 + body identik** | tidak berubah | parameter **diabaikan** → cek apakah ada jalur lain |
| **status 200 + body beda** | berubah | **HIT — nilai diproses tanpa validasi** |
| 200 + field muncul/t Ellenpadam | berubah | **HIT — over-fetching / field tak terfilter** |
| 400/422 | menolak | validasi ada → coba sumbu lainny a |
| **500** | **internal error** | **HIT — input tak ter-handle.** T jangan lapor langsung; cek apakah bocor data/path/stack (§0F-G hunt-core). Kalau 500 di path random juga → bukan temuan |

**"Diabaikan" ≠ aman.** Kalau body identik, cari jalur yang **menggunakan**
param itu — mungkin harus nested, atau nama berbeda, atau di body bukan query.

---

## 7. Prosedur wajib per endpoint

```
1. Tangkap request NORMAL (Burp Repeater / mitm). Ini baseline.
2. Baseline host probe dulu (§0F-G hunt-core).
3. Jalankan 12 sumbu (§1). Untuk ID: matriks §2. Untuk body JSON: §3 + §4.
4. Setiap anomali → probe ulang 2× (determinisme), bandingkan body.
5. ReDoS/depth hanya bounded (§5).
6. Yang HIT → PoC lengkap (curl + request + response), bandingkan vs baseline.
7. Yang N-A → catat alasannya di HUNT_LOG.md. Tidak boleh kosong.
8. Status/settlement berubah → tulis report (bukan "param bisa diubah").
```

---

## 8. Stub response (siap pakai)

```bash
# ganti BASE_URL/PARAM
BASE="https://TARGET/api"; P="user_id"; V="650f3f4c1a2b3c4d5e6f7a8b"

for v in "$V" "$((1))" "" "null" "0" "true" "false" "[]" "{}" "[[]]" \
         "-1" "-0" "1e309" "0x1" "1.0" "  $V" "$V " "1 OR 1=1" "1'--" \
         '{"$ne":null}' '{"$gt":""}' "000000000000000000000001"; do
  code=$(curl -sk -o /tmp/iv.out -w '%{http_code}' -G "$BASE" --data-urlencode "$P=$v")
  size=$(wc -c </tmp/iv.out)
  echo "$code $size  <- $P=[$v]"
  sleep 0.3
done
```

> Bandingkan `code`/`size` dengan baseline. Perbedaan yang konsisten = kandidat.
> Ganti `-G` dengan `-d` atau JSON body untuk endpoint POST.

---

## 9. Hard rules

- **Tidak ada stopping setelah 1 variasi.** Satu param = 12 sumbu, atau alasan N-A.
- **Tidak ada temuan tanpa PoC** yang menunjukkan **dampak nyata** (state berubah,
  data Bocor, kontrol hilang). "Server menerima nilai weird" = bukan temuan.
- **Tidak ada yang merusak**: read-only, no delete/transfer, no rate-limit abuse.
- ReDoS/depth probes **bounded** — 1–2 request, timeout pendek, tidak diulang banyak.
- Semua probe **harus punya baseline** (§0F-G). Status code tanpa baseline = noise.
- Intent research wajib sebelum severity (`triage-validation` Q5) — cek apakah
  field `balance` sengaja memang client-controllable.

## Prasyarat

- Semua teknik http agnostic, jalan di bash/curl atau Burp Repeater.
- Kalau butuh klasifikasi/urutan temuan → `triage-validation`.
- Kalau temuan butuh chain (mis. mass-assign + downstream payout) → `bug-bounty` §Conditionally Valid With Chain + `triage-validation`.

## FlareSolverr (kalibrasi vs challenge)
Baseline §0F-G tidak sah bila responsnya halaman challenge (403 `Just a moment...`): itu bukan perilaku aplikasi. Selesaikan dulu via FlareSolverr (`cf_clearance`), baru jalankan 12 sumbu. Gonta-ganti UA tidak menembus managed challenge. Prosedur + batasan: `../bughunt-core/resources/flaresolverr.md`.