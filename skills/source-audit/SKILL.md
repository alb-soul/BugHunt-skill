---
name: source-audit
description: Audit source code sampai level dataflow — petakan entrypoint/route, source input user, propagasi, sanitizer, sink berbahaya, lalu buktikan aliran taint sampai request nyata. Menangani source kompleks (monorepo, framework magic, JS bundle/source map, APK/IPA decompile, jar/.NET, Python .pyc, CI/CD, IaC) dan menjawab "input ini sampai ke sink mana". Dipakai saat ada repo publik/leaked archive/JS/APK/source lokal, saat Semgrep/gitleaks/trufflehog/Joern/CodeQL menghasilkan lead yang harus di-trace, atau saat butuh memetakan attack surface dari kode sebelum fuzzing. Scanner hit tanpa PoC runtime = DEADENDS, bukan finding.
---

# Source Audit — dari kode ke aliran taint, dari taint ke PoC

Skill ini menjawab satu pertanyaan: **input mana yang bisa mencapai sink berbahaya, lewat jalur apa, dan request apa yang membuktikannya.**

Bukan "jalankan Semgrep lalu tempel hasil". Scanner hanya menghasilkan lead. Nilai ada di rantai:

```
entrypoint (route/handler)  ->  source (input user)  ->  propagator  ->  sanitizer?  ->  sink  ->  reachability runtime  ->  PoC
```

## §0 Posisi, gate, dan batas

- Dipakai di **Phase 2 MAPPING** (setelah recon/JS harvest) dan **Phase 3** (targeted trace saat ada hipotesis). Rujukan tool & command dasar: `../bughunt-core/methods/source-sast.md` (§0K hunt-core).
- **Gate finding**: source-only tanpa request nyata = `DEADENDS.md` baris `scanner lead, unproven`. Tidak boleh masuk laporan (`triage-validation`).
- **Read-only**: jangan ubah source target, jangan eksekusi build script asing tanpa izin, jangan upload source/secret ke layanan eksternal.
- **Scope**: hanya source dalam scope program (repo publik target, bundle target, APK target, leaked archive target). Source pihak ketiga/library hanya untuk memahami perilaku, bukan target uji.
- **Secret**: validasi aktif + in-scope sebelum diklaim; redact di laporan (`evidence-hygiene`).
- **Bounded**: scan per-directory, batasi `--max-target-bytes`/`--max-files`; jangan scan seluruh disk atau mount jaringan.

## §1 Model mental (wajib dipakai, jangan skip)

Untuk setiap kandidat, isi 6 kolom ini. Kalau ada kolom kosong, itu bukan finding.

| Kolom | Isi | Contoh |
|---|---|---|
| Entrypoint | route/handler/job/message consumer | `POST /api/v2/reports/:id/export` |
| Source | asal input yang dikontrol attacker | `req.body.filter`, `req.query.q`, header, `postMessage`, file upload, webhook body |
| Propagator | fungsi/variabel yang membawa nilai | `params` -> `buildQuery()` -> `opts.filter` |
| Sanitizer | validasi/encoding/parameterisasi di jalur | `zod.parse`, `parseInt`, prepared statement, `DOMPurify`, allowlist map |
| Sink | operasi berbahaya | `db.query(str)`, `eval`, `child_process.exec`, `innerHTML`, `fs.readFile`, `deserialize` |
| Reachability | auth level + kondisi yang harus benar | route butuh login user biasa, tenant dari JWT |

**Aturan taint**: source dan sink harus terhubung lewat jalur yang benar-benar ada di kode (bukan "kemungkinan"). Kalau ada sanitizer yang efektif, taint mati — catat sebagai DEAD, jangan paksakan.

## §2 Langkah 0 — Inventory & stack detect

```bash
# struktur & ukuran (jangan dump seluruh tree ke chat)
python3 - <<'PY'
import os, collections
root = "."
skip = {".git","node_modules","vendor","dist","build","target",".venv",
        "__pycache__",".next","coverage","test","tests","spec"}
ext = collections.Counter(); files = 0
for dp, dns, fns in os.walk(root):
    dns[:] = [d for d in dns if d not in skip]
    for f in fns:
        e = os.path.splitext(f)[1].lower()
        if e: ext[e] += 1; files += 1
print("files:", files)
for e, n in ext.most_common(15): print(f"  {e:10} {n}")
PY
```

Yang dicari: bahasa dominan, framework, entrypoint framework, file config/env, folder auth, folder upload, folder template, worker/queue, cron, GraphQL schema, OpenAPI spec.

Deteksi cepat framework:

```bash
rg -l --hidden -g '!node_modules' -g '!vendor' \
  -e 'express\(|fastify\(|nestjs|@Controller|@RequestMapping|Route::|urlpatterns|@app\.(route|get|post)|\[ApiController\]|MapGet\(' .
rg -l --hidden -g '!node_modules' -g '!vendor' \
  -e 'graphql|type Query|type Mutation' -e 'openapi|swagger' .
```

## §3 Langkah 1 — Peta cepat entrypoint × sink

Jalankan helper bawaan (deterministik, read-only, tanpa network):

```bash
python3 <skill-dir>/scripts/code_map.py <path> --json /tmp/code_map.json
python3 <skill-dir>/scripts/code_map.py <path> --top 30
```

Dari PowerShell: ganti prefix dengan
`./scripts/code_map.py`.

Output: bahasa, jumlah file, entrypoint per framework, sink per kelas, kandidat "sink tanpa sanitizer di sekitarnya", dan file terpadat. Ini **peta awal**, bukan verdict — verifikasi manual tiap kandidat.

Pola grep manual (fallback bila helper tidak cocok): lihat `references/taint-sinks.md` §grep. Minimal per kelas:

```bash
# JS/TS: route + sink
rg -n --glob '!node_modules' -e 'app\.(get|post|put|patch|delete)\(|router\.(get|post|put|patch|delete)\(' .
rg -n --glob '!node_modules' -e 'eval\(|new Function\(|child_process|exec\(|execSync|spawn\(|innerHTML|dangerouslySetInnerHTML|document\.write|deserialize|jwt\.verify|fs\.(read|write)|path\.join' .

# Python: route + sink
rg -n -e '@app\.(route|get|post)|@router\.|path\(' -e 'render_template_string|eval\(|exec\(|os\.system|subprocess|pickle\.loads|yaml\.load\(|open\(|\.raw\(|\.extra\(' .

# Java: route + sink
rg -n -e '@(Get|Post|Put|Delete|Request)Mapping|@RequestParam|@PathVariable|@RequestBody' \
      -e 'Runtime\.getRuntime|ProcessBuilder|Statement|createQuery|readObject|SpelExpressionParser|FileInputStream' .
```

## §4 Langkah 2 — Scanner sweep (lead generation)

Ikuti `../bughunt-core/methods/source-sast.md` §3. Ringkas:

```bash
SEMGREP_SEND_METRICS=off semgrep scan --config p/ci --config p/secrets --json \
  --output semgrep.json --timeout 30 --max-target-bytes 2000000 \
  --exclude node_modules --exclude vendor --exclude dist --exclude tests <path>

gitleaks dir <path> --report-format json --report-path gitleaks.json --no-banner
trufflehog filesystem <path> --json --only-verified > trufflehog.jsonl
```

Triage hasil scanner dengan python (jangan dump ribuan baris):

```bash
python3 - <<'PY'
import json
d = json.load(open("semgrep.json"))
for x in d.get("results", [])[:80]:
    print(x["check_id"], x["path"], x["start"]["line"],
          x["extra"].get("message", "")[:120])
PY
```

Aturan: satu root cause = satu kandidat. Scanner finding yang sama di 20 file bukan 20 finding.

## §5 Langkah 3 — Deep dataflow (saat grep/Semgrep tidak cukup)

Naik level hanya bila ada hipotesis yang tidak terjawab: framework magic, banyak layer service, dependency injection, deserialization gadget, atau aliran lintas file.

- **Semgrep taint mode** — paling murah, multi-bahasa, tanpa build. Template rule:

```yaml
rules:
  - id: poc-taint-sqli-js
    mode: taint
    languages: [javascript, typescript]
    message: User input reaches SQL string
    severity: ERROR
    pattern-sources:
      - pattern: $REQ.query.$P
      - pattern: $REQ.body.$P
      - pattern: $REQ.params.$P
    pattern-sinks:
      - pattern: $DB.query($SQL, ...)
      - pattern: $DB.raw($SQL, ...)
    pattern-sanitizers:
      - pattern: parseInt(...)
      - pattern: $DB.query($SQL, $PARAMS)
```

- **Joern (CPG)** — Java/JS/PHP/TS, query aliran lintas fungsi.
- **CodeQL** — public repo dengan build; JS/Python/Java paling matang.

Command, query siap pakai, dan cara baca hasil: `references/deep-dataflow.md`.

## §6 Langkah 4 — Triage (WAJIB, ini yang menentukan nilai)

Untuk tiap kandidat, jawab berurutan:

1. **Source benar-benar attacker-controlled?** Bukan konstanta, bukan admin-only, bukan nilai yang di-set server.
2. **Propagasi nyata?** Tunjukkan rantai variabel/fungsi, bukan asumsi.
3. **Sanitizer efektif?** Cek encoding di titik pakai (bukan di titik masuk), parameterisasi query, allowlist, `parseInt`, template auto-escape.
4. **Sink benar berbahaya di konteks itu?** `innerHTML` di elemen yang tidak pernah dirender = bukan XSS. `exec` dengan argumen array = bukan shell injection.
5. **Reachability**: route hidup, auth level, feature flag, tenant check.
6. **Dampak**: apa yang bisa dibaca/diubah/dieksekusi, milik siapa.

Status tiap kandidat: `HIT` (ada rantai + PoC), `LEAD` (rantai plausible, belum PoC), `DEAD` (sanitizer/ tidak reachable), `N-A`.

## §7 Langkah 5 — Reachability runtime

Source audit tidak selesai di editor. Buktikan route-nya ada:

1. **pemetaan route** (skills/bughunt-core/methods/surface.md): sweep `GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD`; `405 + Allow:` = route ada.
2. **kalibrasi baseline**: bandingkan dengan path random; 200 shell SPA bukan bukti route.
3. **Auth level**: tanpa sesi, sesi user biasa, sesi kedua (lihat `account-provisioning`).
4. **Feature flag**: cek response/JS untuk flag yang mematikan fitur.
5. **Request nyata**: susun request minimal yang memicu aliran (bukan seluruh payload).

## §8 Langkah 6 — PoC & bukti

- PoC harus menunjukkan **efek**, bukan hanya 200: data user lain, output command, file terbaca, query error yang membocorkan, eksekusi JS di browser.
- Tulis artefak: `poc-<target>-<kelas>-<ts>.{txt,json,har}` (write-guard `poc-`, skills/bughunt-core/methods/validation.md).
- Redact cookie/PII sebelum menempel di laporan (`evidence-hygiene`).
- Gagal PoC → pindahkan ke `DEADENDS.md` dengan alasan spesifik (sanitizer apa, route mana yang mati).

## §9 Kelas sink yang wajib dicek

Ringkas; tabel lengkap + regex per bahasa di `references/taint-sinks.md`.

| Kelas | Sink khas | Yang sering salah |
|---|---|---|
| SQL/NoSQLi | string concat ke `query`/`raw`/`$where`, `OrderBy` dinamis | ORM aman kecuali `raw`/`extra`/`whereRaw`/`orderByRaw` |
| Command injection | `exec`, `system`, `Runtime.exec`, `ProcessBuilder`, backtick | `exec` array vs shell string; `shell=True` |
| SSTI | `render_template_string`, `Template()`, `eval` template, `SpEL` | autoescape framework ≠ aman untuk template dinamis |
| SSRF | HTTP client dengan URL user (`requests`, `axios`, `fetch`, `okhttp`) | allowlist domain lemah, redirect follow, DNS rebinding |
| Path traversal | `open`, `sendFile`, `readFile`, `path.join`, `File(` | `..` filter naif, symlink, double-decode |
| Deserialization | `pickle.loads`, `yaml.load`, `readObject`, `unserialize`, `node-serialize` | `yaml.safe_load` aman; signed ≠ aman |
| XSS/DOM | `innerHTML`, `dangerouslySetInnerHTML`, `document.write`, `eval` | sanitizer di hilir, `href=javascript:` |
| AuthZ/IDOR | lookup by ID tanpa tenant/owner check | filter ada di UI, bukan server |
| File upload | ekstensi/MIME dari client, path dari nama file | validasi hanya di frontend, race saat rename |
| Crypto/JWT | `alg` dari token, `verify` tanpa algorithm, secret hardcoded | `none`, HS/RS confusion, `jku`/`kid` injection |
| Secret | key di bundle/config/CI | key mati vs aktif, scope |
| Business logic | harga/qty/role dari body, state machine | mass assignment, urutan langkah |

## §10 Artefak `SOURCE-MAP.md` / `INJECTION-MAP.md` (di direktori target)

Satu file. Overlay flow-abuse memakai nama `INJECTION-MAP.md` — **jangan
duplikasi**. Prefer `INJECTION-MAP.md` bila overlay §0L aktif.

```markdown
# INJECTION-MAP — <target>

| # | Entrypoint | Auth | Source | Sink | Sanitizer | Status | Bukti |
|---|-----------|------|--------|------|-----------|--------|-------|
| 1 | POST /api/v2/reports/:id/export | user | body.filter | db.query(str) | tidak ada | LEAD | code_map + semgrep |
| 2 | GET /api/files?path= | anon | query.path | fs.readFile | replace("..","") | HIT | poc-files-20261112.txt |
```

Status: `HIT` / `LEAD` / `DEAD` / `N-A` / `UNTESTED`. Baris `Sanitizer = TIDAK`
atau `TAK-YAKIN` yang masih `UNTESTED` = gate §0L belum lolos. Sinkronkan ke
`PROBES.md` baris `SAST` (skills/bughunt-core/methods/source-sast.md) / `BTF` (M16) dan `DEADENDS.md`.

## §11 Kasus sulit

| Kasus | Pendekatan |
|---|---|
| **Monorepo** | scan per package; cari boundary auth di gateway/middleware dulu, baru handler |
| **Framework magic** | cari dekorator/annotation/middleware; entrypoint = yang didaftarkan framework, bukan nama fungsi |
| **Minified JS** | `npx prettier --parser babel` / `js-beautify`; ambil `sourcesContent` dari `.map` dulu (source asli lebih akurat) |
| **Next.js/webpack** | route di `pages/`/`app/`; API route = file; server action = `"use server"`; cek middleware matcher |
| **Java jar/class** | `cfr`/`procyon` decompile; cari `web.xml`, `@Path`, `@RequestMapping`; Joern untuk dataflow |
| **.NET** | `ilspycmd`; cari controller/`[Http*]`, `ViewState`, `BinaryFormatter` |
| **Python .pyc** | `decompyle3`/`pycdc`; entrypoint dari `urls.py`/dekorator |
| **Go binary** | `strings`, `go version -m`, symbol table; source publik lebih baik |
| **APK/IPA** | `jadx`/`apktool` (lihat `mobile-pentest`), lalu scan; fokus WebView bridge + hardcoded API |
| **Dynamic/reflection** | grep nama string lalu cari pemakaian; `getattr`/`call_user_func`/`Invoke` = sink tidak langsung |
| **Generated code** | tandai `generated`/`DO NOT EDIT`, jangan audit dua kali; trace ke sumber generator |

## §12 Routing

| Situasi | Lanjut ke |
|---|---|
| Sink SQLi/XSS/SSRF/SSTI/deserialization | `web2-vuln-classes` kelas terkait + `security-arsenal` (payload) |
| Butuh validasi banyak nilai/tipe di satu param | `input-validation` |
| Route belum jelas/hidden | `hunt-shadow-api`, `hunt-spa-api`, `web2-recon` |
| Source dari APK/IPA | `mobile-pentest` |
| Source dari CI/CD/IaC | `cicd-security` |
| Signed/anti-bot JS | `client-reverse` |
| Secret ditemukan | `cloud-iam-deep` (apa yang di-grant) + `cicd-security` |
| Sebelum lapor | `triage-validation` → `evidence-hygiene` → `report-writing` |

## §13 Larangan

- Melaporkan hit scanner tanpa rantai source→sink dan tanpa PoC.
- Mengklaim "RCE" dari `eval` yang argumennya konstanta.
- Menyalin source target ke tempat publik / layanan scan online.
- Mengedit source target agar "bisa dieksploitasi".
- Menjalankan `npm install`/`mvn`/build script target tanpa izin (supply-chain risk).
- Menghitung 20 hit rule yang sama sebagai 20 finding.

## ARTEX codeaudit gates (additive bridge, see `../bughunt-core/resources/artex-method.md`)

Borrowed from ARTEX `skills/codeaudit`. Adopt these three hard gates before any
candidate becomes a finding, plus the shared-defense step:

1. **Reachable in production** — route registration is not reachability; a
   dev-only guard inside the handler's own source removes reachability.
2. **Attacker-controlled data reaches the sink** — a value only the server
   writes is not attacker-controlled unless *all* its write paths are
   attacker-influenced.
3. **New capability for the attacker** — privilege they lack, another user's
   data, code execution, or a state change beyond their rights.

Any candidate failing a gate is a **hardening note**, never a finding. Additional
rules from upstream worth keeping:

- Build a **shared-defense catalog** per repo (middleware, auth wrappers,
  sanitizers, ORM base classes, framework validators) before tracing; verify
  each defense actually blocks the attack by reading it.
- **Never stop at an abstraction boundary**: a router/dispatch/middleware chain,
  data fetcher, strategy selector, or callback is a fork into more traces.
- **Audit all parameters at every outbound call site** — a validated scoping
  parameter (tenant/user/account id) that is dropped, defaulted, or replaced by
  a wildcard ("~", "*", -1, "all") between validation and the call is a
  candidate authorization bypass (high).
- **Follow through stores and responses**; the response body of an attacker-
  selected resource is attacker-influenced.
- **Zero-silent-drop rule**: every Phase-2 candidate appears exactly once as
  confirmed / eliminated-cited / downgraded; a sink is only cleared when *all*
  call sites are checked; a property is only server-controlled when *all*
  writers are.
- **Executed beats static**: prefer running the PoC end-to-end in a lab.
