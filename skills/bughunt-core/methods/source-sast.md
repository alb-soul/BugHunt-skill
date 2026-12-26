# source-sast — source, JS, APK, CI/CD (scanner = lead)

**Kapan dipakai.** Bila tersedia repo publik, JS bundle/source map, APK/IPA, CI/CD, IaC,
atau source lokal. Jalankan **sebelum** fuzzing; scanner bukan pengganti probe.

**Langkah.**

1. **Source inventory.** Repo (clone shallow), JS + `sourcesContent` di `.map`, hasil
   decompile APK/IPA, `.github/workflows`/GitLab CI/Jenkinsfile/Terraform/K8s/Dockerfile,
   leaked archive/`.git`/backup, source dari user.
2. **Stack default:** Semgrep OSS + gitleaks + trufflehog (tanpa API key). Joern/CodeQL hanya
   bila source lengkap, build memungkinkan, dan butuh dataflow dalam (Java/JS/PHP).
   `command -v` dulu; bila belum ada, catat gap dan jangan menganggap scan sudah jalan.
3. **Scan & secret:**
   - `SEMGREP_SEND_METRICS=off semgrep scan --config p/ci --config p/secrets --json
     --output semgrep.json --timeout 30 --max-target-bytes 2000000 --exclude node_modules
     --exclude vendor --exclude dist <path>` (+ ruleset per stack: `p/javascript`,
     `p/typescript`, `p/nodejs`, `p/python`, `p/java`/`p/spring`, `p/php`, `p/golang`,
     `p/owasp-top-ten`).
   - `gitleaks dir <path> --report-format json --report-path gitleaks.json --no-banner`
     (atau `detect` untuk git history).
   - `trufflehog filesystem <path> --json --only-verified` (atau git).
   - Validasi key: aktif? in-scope? Jangan pakai di luar scope.
4. **JS/source map.** Mulai dari `recon_routes.py js .`: bundle dari base recon + halaman tiap
   host diunduh ke `js/<ID>.js`, path API baru masuk `ROUTES.tsv`, sink dekat source/secret/
   listener tanpa cek origin → `JS-LEAD`. Itu **peta, bukan audit**: tiap `JS-LEAD` ditelusuri
   sampai putus — source (`location.*`, `postMessage`, storage, param, respons API) → transformasi/
   sanitizer → sink → request/DOM nyata di browser; tulis `INJECTION-MAP.md` + baris ber-ID.
   Bundle tanpa lead tetap dibaca untuk route admin, feature flag, cek role di klien. Cari `//# sourceMappingURL=` → unduh `.map` → `sourcesContent`;
   beautify (`js-beautify`/prettier); scan per-chunk dengan `--max-target-bytes`. Fokus sink:
   `eval`, `Function`, `innerHTML`, `dangerouslySetInnerHTML`, `postMessage`, `location.*`,
   `fetch/axios`, `child_process`, `exec/spawn`, `deserialize`, `jwt.verify`, `crypto`,
   `document.write`, `setTimeout(string)`.
   **Prioritas baca:** kode yang memproses data attacker **di setiap request, sebelum
   auth** (body parser, decoder form/RSC, guard `Transfer-Encoding`, deserializer cookie).
   **Grep guard yang hilang** di seluruh paket, bukan satu file: key dinamis
   `obj[userInput] ??= {}` tanpa cek `__proto__`/`constructor`/`prototype`;
   `XMLInputFactory`/`DocumentBuilderFactory` tanpa `SUPPORT_DTD`/`disallow-doctype-decl`;
   pembandingan header case-sensitive (`.includes("chunked")`); loop bersarang atas field
   request tanpa batas (kompleksitas kuadrat); `pickle.loads`/`eval` atas data tersimpan atau
   cookie. Satu pola ketemu → cari semua kemunculannya (Tolgee: 6 parser); gadget yang terbukti
   (mis. `GIT_SSH_COMMAND`) dicatat di `PRIMITIVES.md` lalu dicari jalur lain yang mencapainya.
5. **Ekstraksi penuh artefak besar.** APK/IPA/JS bundle/source map: ekstrak **SEMUA** URL,
   host, path API, key, deeplink dari seluruh hasil dekompilasi (`rg`/`semgrep` di semua file)
   → `surface.txt` → `host_sweep.py --merge` → baseline + minimal 1 vuln class. Membaca 10
   kelas dari 29k file bukan analisis.
6. **Triage (scanner bukan finding).** Tunjukkan sink→source (input user: param/header/body/
   postMessage → sink), reachability (endpoint/route/auth level + request pemicu), lalu
   runtime PoC (curl/browser). Tanpa PoC → `DEADENDS.md` "scanner lead, unproven", bukan
   laporan. Cek sanitizer/allowlist/encoding; dedupe satu root cause = satu finding; scanner
   saja tidak boleh `A:H`.
7. **Aturan aman.** Scan read-only, jangan ubah source; jangan upload source/secret ke
   layanan eksternal; metrics off; secret diredaksi di laporan dan tidak dipakai di luar scope.
8. **Tambahan ARTEX (additive, jangan menghapus aturan lain).** 3-gate codeaudit
   (source → sink → runtime), evidence manifest + retester loop, dan 3-step auth-gate SPA
   recon — detail `resources/artex-method.md`.

**Yang dicatat di ledger.** Baris `<R-id>` per `JS-LEAD`, baris `SAST` di `PROBES.md` (HIT/DEAD/N-A + command/rule/file/
line), baris `INJECTION-MAP.md` untuk sink yang reachable, host/endpoint baru di `surface.txt`
+ provenance.

**Gate yang memeriksa.** `probe_audit.py --all` (`JS-OPEN`/`JS-INVENTORY`/`JS-LEAD`, baris `SAST`/`INJECTION-MAP` OPEN) dan gate
closeout: source/JS/APK/CI-CD yang tersedia wajib sudah di-SAST; 0 baris `INJECTION-MAP`
`UNTESTED` untuk sanitizer TIDAK/TAK-YAKIN.

**Rujukan skill.** `methods/source-sast.md` (command lengkap) · `source-audit` (dataflow
source→sink→endpoint) · `web2-recon` (JS harvest) · `mobile-pentest` (APK/IPA) ·
`cicd-security` (CI/CD) · `hunt-source-leak` (source map/.env/.git).
