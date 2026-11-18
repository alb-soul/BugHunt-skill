# Deep Dataflow — Semgrep taint, Joern CPG, CodeQL

Dipakai saat grep + rule generik tidak cukup: aliran lintas file, framework
magic, dependency injection, deserialization gadget, atau banyak layer service.
Prinsip: **naik level hanya jika ada hipotesis spesifik** yang belum terjawab.
Joern/CodeQL mahal (waktu, RAM, build) — jangan jadi default.

## 0. Urutan eskalasi

```
grep/ripgrep  ->  code_map.py  ->  Semgrep rule generik  ->  Semgrep taint  ->  Joern / CodeQL
   (menit)        (menit)            (menit)                  (menit)            (puluhan menit)
```

Berhenti begitu rantai source→sink terbukti atau terbukti mati. Jangan lanjut
hanya karena "biar lengkap".

## 1. Semgrep taint mode (default untuk deep-ish)

Kelebihan: tanpa build, multi-bahasa, cepat, path terlihat. Kekurangan: kurang
paham reflection/DI berat.

### Rule: SQLi (JS/TS)

```yaml
rules:
  - id: poc-taint-sqli-js
    mode: taint
    languages: [javascript, typescript]
    message: User input reaches SQL execution
    severity: ERROR
    pattern-sources:
      - pattern: $REQ.query.$P
      - pattern: $REQ.body.$P
      - pattern: $REQ.params.$P
      - pattern: $REQ.headers.$P
    pattern-sinks:
      - pattern: $DB.query($SQL, ...)
      - pattern: $DB.raw($SQL, ...)
      - pattern: $DB.execute($SQL, ...)
    pattern-sanitizers:
      - pattern: parseInt(...)
      - pattern: Number(...)
      - pattern: $DB.query($SQL, $PARAMS)
```

### Rule: command injection (Python)

```yaml
rules:
  - id: poc-taint-cmdi-py
    mode: taint
    languages: [python]
    message: Request data reaches shell
    severity: ERROR
    pattern-sources:
      - pattern: flask.request.$ANY
      - pattern: request.args.get(...)
      - pattern: request.form.get(...)
      - pattern: request.json[...]
    pattern-sinks:
      - pattern: os.system(...)
      - pattern: os.popen(...)
      - pattern: subprocess.$F(..., shell=True, ...)
    pattern-sanitizers:
      - pattern: shlex.quote(...)
      - pattern: int(...)
      - pattern: $ALLOWLIST[$X]
```

### Rule: SSRF (Java)

```yaml
rules:
  - id: poc-taint-ssrf-java
    mode: taint
    languages: [java]
    message: Request param reaches outbound URL
    severity: WARNING
    pattern-sources:
      - pattern: (HttpServletRequest $R).getParameter(...)
      - pattern: (HttpServletRequest $R).getHeader(...)
      - pattern: "@RequestParam(...) $T $V"
    pattern-sinks:
      - pattern: new URL(...).openConnection()
      - pattern: $C.execute(new HttpGet(...))
    pattern-sanitizers:
      - pattern: InetAddress.getByName(...)
      - pattern: $ALLOWLIST.contains(...)
```

### Jalankan & baca path

```bash
SEMGREP_SEND_METRICS=off semgrep scan --config ./rules.yml \
  --json --output taint.json --timeout 60 --max-target-bytes 2000000 \
  --exclude node_modules --exclude vendor --exclude dist <path>

# bila versi mendukung, tampilkan jalur taint di terminal:
SEMGREP_SEND_METRICS=off semgrep scan --config ./rules.yml --dataflow-traces <path>
```

Yang dibaca dari hasil: `path`, `start`/`end`, `extra.lines`, dan (bila ada)
`extra.dataflow_trace`. Rantai itu yang dipakai mengisi kolom `SOURCE-MAP.md`.

**Jebakan umum**
- `pattern-sources` terlalu luas → semua hal jadi finding. Mulai sempit.
- Sanitizer yang tidak berada di jalur data yang sama tetap dianggap source.
- Inter-procedural lintas file bisa terputus pada pola OO/DI; verifikasi manual.
- Taint di framework route (dekorator) kadang tidak terdeteksi → tambahkan
  pattern source eksplisit untuk framework itu.

## 2. Joern CPG (Java/JS/TS/PHP)

Kelebihan: graph penuh (AST+CFG+PDG), query Scala, bagus untuk Java/JS besar.
Kekurangan: instalasi berat (JVM, ~1 GB), butuh waktu parse, sintaks query
bervariasi antar versi.

### Setup

```bash
# Arch: yay -S joern   (atau unduh release joern-cli)
joern-parse <src-dir> --output cpg.bin
# cek versi & shell:
joern --version
```

### Query siap pakai (`taint.sc`)

```scala
// joern --script taint.sc --params cpgFile=cpg.bin
val cpg = io.shiftleft.semanticcpg.CpgLoader.load("cpg.bin")

// 1) kandidat source HTTP
val sources = cpg.call.name(
  "(getParameter|getHeader|getQueryString|getInputStream|body|query|params)"
).argument

// 2) kandidat sink berbahaya
val sinks = cpg.call.name(
  "(execute|executeQuery|executeUpdate|exec|eval|readObject|deserialize|openConnection|readFile)"
)

// 3) aliran source -> sink
sinks.reachableBy(sources).l.foreach { call =>
  val m = call.method
  println(s"${m.filename.getOrElse("?")}:${call.lineNumber.getOrElse(-1)}  ${call.code}")
  println("  in method: " + m.fullName)
}
```

Varian berguna:

```scala
// semua route/handler yang tidak memanggil auth check
cpg.method.name(".*(Controller|Resource|Handler).*").filterNot(_.call.name(".*(auth|authorize|checkPermission).*")).l

// parameter yang sampai ke sink tanpa sanitizer
val src = cpg.parameter.name("(id|path|url|file|name|q|query)")
val snk = cpg.call.name("(open|readFile|sendFile|execute)")
snk.reachableBy(src).l.foreach(c => println(s"${c.method.filename}:${c.lineNumber} ${c.code}"))
```

Catatan versi: API `reachableBy` ada di semanticcpg; bila error, cek
`joern --version` dan sesuaikan import (`io.shiftleft.semanticcpg.language._`).
Jalankan query kecil dulu (`cpg.method.name("main").l`) untuk memastikan CPG
terbaca.

### Kapan Joern menang
- Java/Spring dengan banyak layer `Service`/`Repository`.
- Deserialization gadget (`readObject` → `Runtime.exec`).
- PHP `unserialize` POP chain.
- Butuh bukti "tidak ada jalur" (bukan hanya "tidak ketemu grep").

## 3. CodeQL (public repo + build)

Kelebihan: query pack resmi sangat matang untuk JS/Python/Java; dataflow
inter-procedural akurat. Kekurangan: butuh build untuk bahasa compiled, DB besar,
setup lebih lama.

```bash
# JS/TS (tanpa build)
codeql database create db-js --language=javascript --source-root=<repo>

# Python
codeql database create db-py --language=python --source-root=<repo>

# Java (butuh build tool; sesuaikan)
codeql database create db-java --language=java --command="./gradlew clean compileJava" --source-root=<repo>

# jalankan suite keamanan resmi
codeql database analyze db-js \
  codeql/javascript-queries:codeql-suites/javascript-security-extended.qls \
  --format=sarif-latest --output=js.sarif

codeql database analyze db-py \
  codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest --output=py.sarif
```

Baca SARIF (ringkas):

```bash
python3 - <<'PY'
import json
d = json.load(open("js.sarif"))
for run in d.get("runs", []):
    for r in run.get("results", [])[:60]:
        loc = r["locations"][0]["physicalLocation"]
        print(r["ruleId"], loc["artifactLocation"]["uri"], loc["region"]["startLine"])
PY
```

### Query custom
Tulis QL hanya bila query pack tidak menjawab. Skeleton berbeda antar versi
pack, jadi ambil contoh dari query bawaan yang paling dekat lalu ubah
source/sink-nya:

```bash
codeql resolve queries codeql/javascript-queries --format=json | head
# buka file .ql yang relevan (mis. SQLi, XSS, SSRF, path-injection)
```

Jangan mengarang API QL dari ingatan — salin dari pack yang terpasang.

## 4. Membaca hasil & menetapkan status

| Kondisi | Status |
|---|---|
| Rantai source→sink nyata, sanitizer tidak efektif, route hidup, PoC berhasil | `HIT` |
| Rantai nyata, route hidup, belum PoC (butuh akun/flag) | `LEAD` |
| Sanitizer efektif di jalur yang sama | `DEAD` |
| Route tidak ada / fitur mati / kode tidak dipakai | `DEAD` |
| Butuh akses yang tidak bisa dibuat (admin internal) | `N-A` + alasan |

Setiap `HIT`/`LEAD` wajib mencatat: file:line, method/route, auth level, dan
command/query yang menghasilkannya (reproducible).

## 5. Aturan aman & hemat

- Parse/scan **salinan** source, jangan repo kerja user.
- Jangan jalankan build script asing tanpa izin (supply-chain).
- Batasi RAM/waktu: Joern pada repo raksasa bisa OOM — scan submodul dulu.
- Jangan upload source/secret ke layanan scan eksternal.
- Simpan artefak di `%LOCALAPPDATA%\Temp\opencode\` atau `/tmp/`, bukan di repo target.
- Hapus DB/CPG sementara setelah selesai (bisa ratusan MB).
