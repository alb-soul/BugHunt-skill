# SAST & Source Analysis — resource global (WAJIB bila source/JS/APK tersedia)

> Posisi di flow: **Phase 2 MAPPING** (setelah recon/JS harvest, sebelum fuzzing)
> dan **Phase 3** (targeted sink-to-source saat ada hipotesis). Scanner bukan
> pengganti probe; scanner menghasilkan **lead**, bukan finding.

## 1. Tool selection (keputusan)

| Tool | Peran | Kenapa | API key? |
|---|---|---|---|
| **Semgrep OSS** | Default SAST multi-language | Cepat, rules registry + custom YAML, JSON/SARIF, tidak perlu build, support JS/TS/Python/Java/PHP/Go/Ruby/C#/Kotlin/Swift/Scala | **Tidak** untuk scan lokal. Hanya Semgrep AppSec Platform/Pro yang butuh token |
| **gitleaks** | Secret scanning git/dir | Cepat, default rules (AWS/GCP/Azure/JWT/private key), JSON | Tidak |
| **trufflehog** | Verified secret scan | `--only-verified` mengurangi false positive; git/filesystem | Tidak |
| **Joern** | Deep CPG/dataflow (opsional) | Java/JS/PHP/Scala; taint sink→source lebih dalam dari Semgrep | Tidak; instalasi berat (JVM + ~1 GB) |
| **CodeQL** | Deep semantic (opsional) | Public repo dengan build; query packs | CLI butuh lisensi GitHub untuk private; public OK |

**Default stack**: Semgrep + gitleaks + trufflehog. Joern/CodeQL hanya bila
source lengkap, build memungkinkan, dan Semgrep tidak cukup (mis. Java
deserialization/SSTI dataflow kompleks).

Status di VPS ini (2026-12): `semgrep`, `gitleaks`, `trufflehog` **belum
terpasang**. Pasang dulu sebelum menjalankan SAST, mis.
`python3 -m pip install semgrep`, `go install github.com/gitleaks/gitleaks/v8@latest`,
`go install github.com/trufflesecurity/trufflehog/v3@latest`. Tanpa itu, lewati
langkah SAST dan sebutkan gap-nya — jangan mengarang hasil scan.

## 2. Target scan (pilih yang tersedia)

1. **Repo publik target** (GitHub/GitLab) — clone shallow, scan.
2. **JS bundle / source map** — `sourcesContent` di `.map`, chunk Next.js/webpack.
3. **APK/IPA hasil decompile** — `jadx`/`apktool` output, `Payload/*.app`.
4. **CI/CD & IaC** — `.github/workflows`, GitLab CI, Jenkinsfile, Terraform, K8s YAML, Dockerfile.
5. **Leaked source/archive** — zip/tar di CDN, S3, backup, `.git`.
6. **Local source** bila user/pemilik menyediakan.

## 3. Commands (copy-paste)

### Semgrep — default
```bash
# scan cepat, rules komunitas + secrets, tanpa metrik
SEMGREP_SEND_METRICS=off semgrep scan \
  --config p/ci --config p/secrets \
  --json --output semgrep.json \
  --timeout 30 --max-target-bytes 2000000 \
  --exclude node_modules --exclude vendor --exclude dist \
  <path>
```

```bash
# per stack
semgrep scan --config p/javascript --config p/typescript --config p/nodejs --json <jsdir>
semgrep scan --config p/python --json <pydir>
semgrep scan --config p/java --config p/spring --json <javadir>
semgrep scan --config p/php --json <phpdir>
semgrep scan --config p/golang --json <godir>
semgrep scan --config p/owasp-top-ten --json <path>
```

```bash
# triage hasil: rule, file, line, message
python3 - <<'PY'
import json
d=json.load(open('semgrep.json'))
for x in d.get('results',[]):
    print(x['check_id'], x['path'], x['start']['line'], x['extra'].get('message','')[:140])
PY
```

### Semgrep — custom rule (contoh sink)
```yaml
rules:
  - id: poc-innerhtml-user-input
    languages: [javascript, typescript]
    message: User input reaches innerHTML
    severity: WARNING
    patterns:
      - pattern: $EL.innerHTML = $SRC
      - pattern-inside: |
          function $F(...) { ... }
```
Jalankan `semgrep scan --config ./rules.yml --json <dir>`.

### gitleaks
```bash
gitleaks dir <path> --report-format json --report-path gitleaks.json --no-banner
gitleaks detect --source <repo> --report-format json --report-path gitleaks.json --no-banner
```
Gitleaks `dir` untuk folder, `detect` untuk git history.

### trufflehog (verified only)
```bash
trufflehog filesystem <path> --json --only-verified > trufflehog.jsonl
trufflehog git file://<repo> --json --only-verified > trufflehog_git.jsonl
```

### Joern (opsional, deep)
```bash
# contoh Java/JS; butuh joern-cli di PATH
joern-parse <src> --output cpg.bin
joern --script query.sc --params cpgFile=cpg.bin
```
Gunakan hanya bila ada source lengkap dan hipotesis dataflow yang tidak
terjawab Semgrep. Jangan install default di hunt cepat.

## 4. Minified JS / source map

- Cari `//# sourceMappingURL=` di chunk; download `.map`; ambil `sourcesContent`.
- Beautify: `npx prettier --parser babel <file>` atau `js-beautify`.
- Semgrep pada bundle besar: batasi `--max-target-bytes`, scan per-chunk.
- Fokus sink: `eval`, `Function`, `innerHTML`, `dangerouslySetInnerHTML`,
  `postMessage`, `location.*`, `fetch/axios`, `child_process`, `exec/spawn`,
  `deserialize`, `jwt.verify`, `crypto`, `document.write`, `setTimeout(string)`.
- Secret di bundle: `gitleaks dir`, `trufflehog filesystem --only-verified`;
  validasi apakah key **aktif dan in-scope** sebelum klaim.

## 5. Triage (WAJIB — scanner bukan finding)

1. **Sink → source**: tunjukkan aliran dari input user (request/param/header/
   postMessage) ke sink berbahaya.
2. **Reachability**: endpoint/route yang bisa diakses, auth level, dan request
   nyata yang memicu.
3. **Runtime PoC**: kirim request/curl atau browser PoC. Tanpa PoC, simpan
   sebagai `DEADENDS.md` "scanner lead, unproven".
4. **False positive**: cek sanitizer/encoding/allowlist di antara source-sink.
5. **Dedupe**: satu root cause = satu finding; jangan laporkan 20 hits rule sama.
6. **Severity**: ikuti `triage-validation`; scanner-only tidak boleh `A:H`/`Critical`.

## 6. Integrasi per skill

| Situasi | Aksi |
|---|---|
| Recon/JS harvest selesai | `web2-recon`: download JS + source map, jalankan Semgrep/gitleaks, catat endpoint/secret |
| APK/IPA sudah decompile | `mobile-pentest`: Semgrep + gitleaks/trufflehog pada `jadx`/`apktool` output |
| Repo publik/CI-CD | `cicd-security`: Semgrep `p/github-actions` + gitleaks |
| Signed/anti-bot JS | `client-reverse`: Semgrep/grep untuk crypto/sign/nonce/timestamp |
| Ada kandidat source-level | `web2-vuln-classes` kelas terkait + `input-validation` |
| Sebelum lapor | `triage-validation` SAST gate → `report-writing` |

## 7. Setup & verifikasi

```bash
semgrep --version
gitleaks version
trufflehog --version
# test cepat
mkdir -p /tmp/sast_test && printf 'eval(req.query.q)\n' > /tmp/sast_test/a.js
SEMGREP_SEND_METRICS=off semgrep scan --config p/javascript --json /tmp/sast_test
```

Jika `semgrep` belum ada: `pacman -S semgrep` atau `pipx install semgrep`.
Gitleaks: `pacman -S gitleaks`; trufflehog: `pacman -S trufflehog`.
Joern: AUR/`yay -S joern` (berat, opsional). CodeQL: AUR `codeql` (lisensi).

## 8. Aturan aman

- Scan read-only; jangan ubah source.
- Jangan upload source/secret ke layanan eksternal tanpa izin.
- `SEMGREP_SEND_METRICS=off`; `--metrics off` bila perlu.
- Secret yang ditemukan: jangan dipakai di luar scope; redact di laporan.
- Scanner findings tanpa PoC = `DEADENDS`, bukan report.
