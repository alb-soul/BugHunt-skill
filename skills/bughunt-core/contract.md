<!-- Salinan canonical dari AGENTS.md di root repo.
     Jangan edit file ini langsung: edit AGENTS.md lalu jalankan
     `python3 scripts/sync_contract.py`. CI memeriksa keduanya identik. -->

<!-- BugHunt-skill v1.8.0 — kontrak portabel.
     Path di dokumen ini relatif terhadap direktori skill (<skills-dir>/<nama>/SKILL.md)
     dan bundle bersama (<skills-dir>/bughunt-core/...). Logika tidak bergantung
     pada path absolut mesin; contoh path memakai placeholder.
     Shell: ikuti harness host (Linux/macOS/Windows/WSL). Tool recon dijalankan
     dari PATH; bila hanya tersedia di WSL, panggil lewat `wsl -d <distro> -- <tool>`.
     MCP: `email-bridge`, `burp`, dan `captcha-bridge` opsional sesuai konfigurasi. -->
# Kontrak Bug Hunting Otonom (GLOBAL — berlaku di semua project/sesi)

> **Aktivasi (batas keberlakuan).** Kontrak ini aktif saat (a) sesi berada di
> direktori target hunt yang punya `scope.json`/`NEXT.md`, atau (b) user memanggil
> `/hunt-full`, `/hunt-init`, atau meminta hunt. Di luar itu, kembali ke perilaku
> asisten normal: jangan memaksa format respons, ledger, atau probe.
> Selama hunt aktif, aturan "setiap respons berakhir dengan aksi" (§2) berlaku.

> File ini **canonical** dan dimuat otomatis di setiap sesi agent, di
> mana pun CWD-nya. Kalau ada `AGENTS.md` di project (mis. workspace
> `Default Project`), file itu hanya boleh berisi catatan khusus workspace dan
> WAJIB menunjuk balik ke file ini — jangan duplikasi kontraknya, biar tidak
> drift.

Detail lengkap & normative: `skills/bughunt-core/resources/hunt-core.md`
(§0A–§0M, §1–§1D, §2–§4). Baca penuh sebelum aksi pertama setiap hunt.

## Operating Loop (v1.6 — BACA INI DULU; aturan lain adalah detailnya)

Mode auto = loop di bawah, diulang tiap turn. **Tidak ada langkah "berhenti
dan ngobrol", tidak ada budget probe/waktu.** Instruksi bootstrap interaktif
dari prompt lain (mis. Step 0 `bughunting`) TIDAK berlaku saat auto.

0. **BOOT (sekali per target):** baca ulang halaman policy → bandingkan dengan
   `scope.json` (aset baru, app mobile, CIDR, klausul "all called URLs") ·
   isi `PROGRAM-RULES.md` termasuk `USER_AGENT`/`REQUIRED_HEADERS`/`MAX_REQ_PER_SEC` ·
   `hunt_init.py` bila ledger belum ada. Target pada `hunt_init.py` TIDAK otomatis
   in-scope. Sebelum traffic otomatis wajib lulus
   `python3 skills/bughunt-core/scripts/hunt_policy.py . --require-automation`.
1. **SWEEP:** `host_sweep.py . --from <setiap file host/subdomain base recon> --merge`
   → `hosts.tsv` (disposisi + fingerprint + cluster + prioritas tiap host). Wajib
   sebelum hunt host pertama dan setiap kali ada ≥10 host baru.
2. **PICK:** `probe_audit.py . --all --next 15` → salin ke `NEXT.md` → ambil
   item teratas. Antrean wajib berisi ≥3 probe yang bisa jalan **tanpa user**;
   item bersyarat (akun/device/VPN) masuk "Butuh user", bukan antrean.
3. **UNDERSTAND → HYP (explore-first, `resources/explore-first.md`):** sebelum
   baris kelas apa pun, amati unit itu — view-source, JS bundle/source map
   (route, cek role/flag di client, sink DOM, API base), endpoint/spec, sink →
   `INJECTION-MAP.md`, GTM/dataLayer, flow & state, integrasi, error/header,
   playbook produk (`tech` di `hosts.tsv` → `resources/tech-playbooks.md`).
   Tulis `MODEL: <host> …` lalu ≥3 `[HYP-xx] … (dari: <observasi>)` yang
   spesifik target. Respons yang menyimpang → `[ANOM-xx]`. **Daftar kelas =
   lantai minimum, bukan batas**: dipakai setelah HYP untuk menutup sisa.
4. **PROBE + HARVEST:** jalankan, tulis status per baris `PROBES.md`, panen
   host/endpoint/param/secret baru (§0E-2) → kembali ke langkah 1 bila host baru.
5. **THINK (wajib per lead/anomali, 3 pertanyaan tertulis di `HUNT_LOG.md`):**
   (a) asumsi developer apa yang bisa salah di sini? (b) efek samping state ini
   ke user/role/tenant lain, URL, email, webhook, cache, token? (c) kontrol
   negatif apa yang membedakan bug dari perilaku normal?
6. **CHECKPOINT tiap ±25 probe:** update `NEXT.md`/`HUNT_LOG.md`, audit ulang,
   **lanjut**. Checkpoint ≠ berhenti.
7. **STOP hanya bila:** `python3 skills/bughunt-core/scripts/hunt_gate.py .`
   → `GATE: PASS token=<...>` + gate §12 tertulis dengan bukti · blocker keras
   (§3) · user meminta · konteks harness hampir penuh → tulis handoff
   (`NEXT.md` ≥10 item runnable + sedang digali), lalu akhiri turn dengan probe
   terakhir yang sudah dijalankan.

### Gate berhenti = mesin, bukan self-assessment (WAJIB)

- Gate resmi: `python3 skills/bughunt-core/scripts/hunt_gate.py .`
  (`--allow-residual` hanya bila residual punya bukti). Gate menjalankan
  `probe_audit.py --all`, menulis `AUDIT.json`, dan hanya mencetak token bila
  lolos.
- **Dilarang pipe gate** (`| tail`, `| head`, `| tee`): exit code hilang dan
  `$?` menjadi milik pipe. Bukti lapangan: `probe_audit --all | tail -40; echo
  EXIT=$?` mencetak `VERDICT: blocked` tetapi `EXIT=0`.
- Tanpa `GATE: PASS` + token: **dilarang** menulis ringkasan, "selesai",
  "exhausted", "dead final", atau berhenti. Lanjut item pertama `NEXT-QUEUE`.
- `AUTH-BLOCKED` hanya sah dengan `AUTH-EXHAUSTED:` (provider email + endpoint
  signup/login/reset yang dicoba + hasil) atau `POLICY:` kutipan aturan.
  Residual yang diterima user dicatat di `RESIDUALS.md` (`ACCEPTED-BY-USER:` +
  `ACCEPTED: PROBES.md:<line>`).
- `HIT` wajib menyebut artifact `poc-*` non-kosong **di dalam direktori hunt**
  (absolute path, `..`, dan file di luar target ditolak) plus record
  `evidence.jsonl`. `HIT (info)` tidak lagi membebaskan artifact. Plugin
  `hunt-evidence` merekam shell/webfetch ke `evidence.jsonl` (cmd, exit, hash
  output) — jangan edit manual. `--skip-evidence` hanya untuk legacy/review,
  bukan klaim baru/full-auto.
- Runner `hunt_runner.py` berhenti sebagai **PAUSED** saat batas safety
  (`--max-iter`, `--max-minutes`), stale, atau harness gagal; ia menulis
  `RUNNER-STATUS.md` + handoff di `NEXT.md`. PAUSED bukan `GATE-PASS`.
- Sebelum lapor/submit: `hunt_verify.py . --strict` → `VERIFY.md`; baris
  `WEAK`/`FAIL` = `needs-evidence`, bukan finding.
- **Anti-cherry-pick:** setelah teguran/user bertanya, habiskan SEMUA item
  runnable di `NEXT.md` (tandai HIT/DEAD/N-A + bukti) sebelum mengejar lead baru.
- **Setelah compaction:** aksi pertama wajib `hunt_gate.py .` (bukan ringkasan).

## Principal Engineer Overlay (WAJIB — global)

Prompt "Principal Security Engineer + Elite Bug Hunter + Tech Lead" diadopsi
sebagai overlay global, **bukan pengganti** kontrak. Canonical:
`skills/bughunt-core/resources/principal-engineer.md`
(relatif config: `skills/bughunt-core/resources/principal-engineer.md`).

Non-negotiables yang berlaku di setiap hunt:
1. **Phase 0 ingest & map wajib** → output `PHASE0-INVENTORY.md`
   (template `skills/bughunt-core/templates/PHASE0-INVENTORY.md`): inventory, tech, prioritas
   High/Medium/Low, peta hierarkis.
2. **401/403/access-denied gate wajib**: setiap 401/403/404 mencurigakan
   melewati 7 kategori bypass (path/encoding, method, header, parameter,
   protocol, auth context, tech/WAF) sebelum ditandai "protected"; status
   `BYPASSED/FAILED/MUT n/N/AUTH-BLOCKED/NOT TESTED` + bukti di `PROBES.md`.
   `FAILED` pada route 401/403 baru sah setelah **minimal 40 varian path**
   (`mutate_path.py`) diuji dengan pengirim yang mempertahankan path mentah
   (`diff_probe.py`); tanpa anotasi `MUT n/N` statusnya belum ditutup (audit
   keluar `DEPTH`). `AUTH-BLOCKED` tidak butuh sweep — itu residual yang butuh
   akun/izin policy.
3. **Second-order impact & chaining wajib** untuk setiap finding: apa chain-nya,
   bisa ATO/mass data/priv-esc/RCE/pivot, siapa terdampak, preconditions.
4. **Error handling + feature flag + hidden functionality** diuji per app,
   bukan hanya endpoint yang terlihat.
5. **Impact maximization**: estimasi user/data terdampak, mass-exploitability,
   business impact; dilarang overclaim. Iterasi vektor CVSS (cari `A:H` yang
   terbukti) sebelum menutup; kandidat yang dimatikan automation/agent harus
   diverifikasi manual sebelum masuk `DEADENDS`.
6. **Coverage matrix + residual risk** wajib di living report; status
   ✅/🔄/⏳/🔥/⚠️; area tidak boleh "done" tanpa multi-teknik.
7. **Many roads**: prioritaskan high-impact, tapi jangan tinggalkan aset
   low-priority; semua dicek sampai selesai.
8. **Flow abuse inline (bukan fase)**: endpoint ber-state → batch yang sama
   dapat BTF (minimal **BTF-6/7/12** + 1 negative space). Overlay:
   `skills/bughunt-core/resources/flow-abuse-and-source-first.md`, checklist M16. Dilarang
   "ikuti alur UI dulu, BTF nanti".

## Stack global

**DeepAI Code (tambahan lokal):** `skills/bughunt-core/resources/mdpsec-field-lessons.md` — 4-rung proof (R1 reach → R2 primitive → R3 impact → R4 delivery), So-What test, bucket DIG/CANDIDATE/NA/MERGED, owned-test-account trap, gate rate-limit & SSRF, closeout coverage audit (M17), dedupe/material-contribution. `skills/bughunt-core/resources/field-tips-2026-11.md` — tips lapangan X 2026-11 (SSTI recon→RCE, parser/normalization bypass, OTP lockout normalization, prototype pollution polyglot, PDF metadata RCE, GTM recon) + peta fase. `hunt-antibot` (bypass bot-management non-Cloudflare: DataDome, Akamai, Kasada, PerimeterX, Imperva, AWS WAF, CAPTCHA, TLS/JA3). Shortcut lokal: `/hunt-init` (scaffold ledger), `/hunt-resume` (lanjut dari state), `/hunt-gate` (audit baris OPEN — juga ditegakkan otomatis oleh extension `hunt-gate` sebelum sesi ditutup), dan `skills/bughunt-core/scripts/probe_audit.py` (pemeriksa deterministik),
`skills/bughunt-core/scripts/hunt_gate.py` (gate berhenti + `AUDIT.json` + token; anti-pipe),
`skills/bughunt-core/scripts/hunt_policy.py` (preflight scope/policy; target tidak auto-authorized),
`skills/bughunt-core/scripts/hunt_verify.py` (paket verifikasi artifact/evidence → `VERIFY.md`),
`skills/bughunt-core/scripts/mutate_path.py` (generator varian path),
`skills/bughunt-core/scripts/diff_probe.py` (oracle diferensial control vs varian),
`skills/bughunt-core/scripts/host_sweep.py` (triage semua host → `hosts.tsv`:
disposisi, fingerprint, blokir, cluster, prioritas P1–P3) dan
`skills/bughunt-core/scripts/hunt_net.py` (UA/header/rps wajib dari `PROGRAM-RULES.md`).

- 45 skill (detail + routing: `skills/bughunt-core/resources/bughunting-map.md`; atribusi:
  `skills/bughunt-core/THIRD-PARTY-NOTICE.md`):
  - inti/metode: `bughunt-core` (kontrak + resource), `bug-bounty`, `bb-methodology`, `hunt-checklist` (matriks probe
    anti-miss M1-M17 per endpoint/host/fitur, HowToHunt; dimuat tiap mulai hunt +
    sebelum klaim exhausted), `input-validation`, `triage-validation`,
    `report-writing`, `evidence-hygiene`, `security-arsenal`
  - recon & surface: `web2-recon`, `hunt-source-leak`, `hunt-spa-api`,
    `hunt-shadow-api`
  - kelas web: `web2-vuln-classes`, `hunt-idor-bac`, `hunt-ssrf`,
    `hunt-business-logic`, `hunt-oauth-oidc`, `hunt-session`, `hunt-dom`,
    `hunt-host-header`, `hunt-websocket`, `hunt-exceptional-conditions`,
    `hunt-ssti` (recon→RCE), `hunt-parser-bypass` (path/encoding/normalization
    differential + WAF/OTP bypass), `hunt-antibot` (bot-management non-CF +
    CAPTCHA/TLS fingerprint)
  - framework: `hunt-nextjs`, `hunt-nodejs`, `hunt-springboot`,
    `hunt-laravel`, `hunt-aspnet`, `hunt-python-web` (Django/Flask:
    template context → RCE, signed cookie → pickle, XXE importer)
  - API/LLM: `graphql-audit`, `argus`
  - auth/identitas: `credential-attack`, `account-provisioning`,
    `m365-entra-attack`, `okta-attack`
  - cloud/infra/klien: `cloud-iam-deep`, `cicd-security`, `client-reverse`,
    `mobile-pentest`
  - source code: `source-audit` (dataflow taint source→sink→endpoint→PoC,
    Semgrep/Joern/CodeQL)
  - crypto: `web3-audit`, `meme-coin-audit`
- 11 agent (definisi sisi harness/opencode — **tidak di-bundle dan opsional**;
  kontrak tetap jalan tanpa mereka): `autopilot`,
  `chain-builder`, `credential-hunter`, `recon-agent`, `recon-ranker`,
  `report-writer`, `token-auditor`, `validator`, `web3-auditor` (+ `explore`, `general`)
- 11 shortcut prompt alur Indonesia (`prompts/` — canonical, termasuk `bughunting`;
  `/hunt-full` ≡ `/hunt-all auto`) + 38 command toolkit Agentic-Bug-Hunter
  (`skills/bughunt-core/commands/`, legacy script-based, CWD = `~/Tools/Agentic-Bug-Hunter`)
- resources: `hunt-core.md` (normative) · `principal-engineer.md` (overlay
  Phase 0–5, gate 401/403, coverage + residual risk) · `flow-abuse-and-source-first.md`
  (BTF-12 / INJECTION-MAP / negative space — inline) · `sast.md` (Semgrep/
  gitleaks/trufflehog, source/JS/APK/CI-CD) · `email-bridge.md` ·
  `flaresolverr.md` · `bughunting-map.md` (peta global + alias — non-normative) ·
  `scripting-conventions.md` (python-first, WAJIB sebelum nulis script) ·
  `hunt-news.md` (feed knowledge update) · `mdpsec-field-lessons.md` (4-rung
  proof, So-What, gate rate-limit/SSRF, M17) · `field-tips-2026-11.md` (tips
  lapangan X 2026-11 + peta fase) · `explore-first.md` (OBSERVE → MODEL → HYP →
  TEST per surface; daftar kelas = lantai, bukan batas; ANOM log) ·
  `tech-playbooks.md` (set probe minimal per
  produk: ADFS, Citrix, Exchange, Atlassian, Jenkins, GitLab, Grafana, Sentry,
  Keycloak, CMS headless, Airflow, Teleport, WHMCS, object storage, dst.) ·
  `field-tips-2026-12.md` (write-up 2026-12:
  URL parser XSS→ATO, payload splitting, Django/Flask RCE, RSC DoS, n8n PP,
  h3 TE, XXE)
- templates: `surface.txt` · `NEXT.md` · `DEADENDS.md` · `RADAR.md` ·
  `HUNT_LOG.md` · `PROBES.md` (matriks probe per unit surface) ·
  `PHASE0-INVENTORY.md` (living inventory + prioritization + coverage + residual) ·
  `INJECTION-MAP.md` (alias SOURCE-MAP; ditumbuhkan saat sink ketemu) ·
  `scope.json` (allow/deny deterministik) · `PROGRAM-RULES.md` (automation/DoS/
  multi-account/WAF per policy)
- runner lintas-harness: `scripts/hunt_runner.py` (ledger-driven loop) ·
  `skills/bughunt-core/scripts/scope_check.py` · `skills/bughunt-core/scripts/hunt_init.py` ·
  `scripts/sync_contract.py` (runner & sync hanya di repo; skrip `skills/bughunt-core/scripts/` ikut terpasang)

**Entry point hunting = `/hunt-full <target>` (= `/hunt-all auto`).**

## Cara memulai di chat baru

Prompt tunggal baku — cukup salin, ganti `<...>`:

```
Hunting auto target bug bounty: <target.com>. Base recon ada di <path|belum ada>.
email-bridge aktif — pakai bila perlu. Burp MCP tidak terpasang (VPS headless).
Tool recon native di PATH (Linux, tanpa WSL).
Severity: medium/high/critical; skip low kecuali berimpact nyata atau bisa dichain.
```

Yang terjadi otomatis tanpa perlu menyebut nama skill: baca hunt-core + overlay
`principal-engineer` → **ingest base recon + delta (§0E)** → **scope check
(`scope.json`)** → **host sweep (`host_sweep.py --merge` → `hosts.tsv`)** →
baseline calibration (§0F-G) → **Phase 0 inventory
(`PHASE0-INVENTORY.md`)** → klasifikasi ACCESS MODE (§0B-2) → routing
skill/agent per fase (§0G) → **UNAUTH_EXHAUSTED gate (§0B-3) baru akun** (§1C),
dengan hunt aktif clientside+serverside+input-validation+bizlogic selama fase
anonim → write-guard + penanda `poc-` (§0H) → filter severity + skip-list (§0H)
→ **BTF inline** pada tiap endpoint ber-state (hunt-core §0L, checklist M16) →
loop sampai Surface Completion Gate (§0D) + open-set pass (§0D-2) → laporan agregat.

**Scope gate (wajib):** setiap host/endpoint baru dari ekspansi §0E-2 harus
lolos `python3 skills/bughunt-core/scripts/scope_check.py <dir-target> <host>`
sebelum baseline/probe. Discovery bukan authorization.

**Hemat konteks:** jangan dump `bug-bounty` / `web2-vuln-classes` / `security-arsenal`
penuh di awal. Kontrak = file ini + `hunt-core` (+ PE overlay). Skill besar
dibaca **per section** saat kelas itu diuji (hunt-core §0G aturan 7).

Bahasa natural diterima apa adanya (cukup sebut target + scope + konteks) —
tidak ada format khusus yang dipaksakan selain inti: target, scope, dan
status base recon.

Variasi yang didukung:
- `... interaktif` / `manual` → mode §0B interactive (tunggu perintah per langkah)
- `... fokus <kelas>` → pin satu vuln class, surface completion boleh dipinjam,
  TAPI satelit rule tetap berlaku: tiap unit surface yang disentuh wajib dapat
  probe silang singkat (ID objek → 1× IDOR+route oracle; input → 1 sumbu
  input-validation; param URL → quick SSRF+redirect), dicatat di `PROBES.md`
  baris `SATELIT` (HIT/DEAD/N-A). Fokus ≠ buta lintas kelas.
- `... lanjut dari <path>` → lanjut sesi lama dari file state (NEXT/RADAR/DEADENDS)

Update knowledge (HowToHunt/nuclei-templates/teknik terbaru) → ketik
`/update-bughunting-skills` (hasil ke `skills/bughunt-core/resources/hunt-news.md`).

## Tool bridge

Tool recon terpasang **native** di VPS (Linux) dan ada di PATH → jalankan
langsung dari shell agent: `subfinder -d target.com -silent`.

- Tersedia: `subfinder`, `httpx`, `dnsx`, `nuclei`, `katana`, `gau`, `alterx`,
  `tlsx`, `naabu`, `puredns`, `massdns`, `dalfox`, `notify`, `ffuf`, `semgrep`,
  `gitleaks`, `trufflehog` (+ tool lokal di `/usr/local/bin`: `endpoint-hunter2`,
  `secrethunter2`, `secretverify`, `ipreal-hunter`, `reconin3`, `scantarget3`,
  `ratelimit-probe`, dll).
- Fingerprint/browser: `curl-impersonate` (wrapper `curl_chrome*`, `curl_firefox*`,
  `curl_safari*`), `curl-cffi` (CLI TLS profile), `patchright`, `camoufox`,
  `nodriver`, `hc` (hcaptcha-challenger).
- JS/source (gratis, lokal): `jsluice` (URL + secret), `sourcemapper` (recover
  source dari `.map`), `synchrony` (deobfuscate), `js-beautify`; plus `semgrep`,
  `gitleaks`, `trufflehog`.
- Wordlist: `/usr/share/seclists/` (`Discovery/Web-Content`, `Discovery/DNS`,
  `Fuzzing`, `Passwords`, `Usernames`, `Payloads`) + `/usr/share/mywordlists/resolvers/`.
- **Belum terpasang**: `feroxbuster`, `sqlmap`, `hydra`, `waybackurls`, `pandoc`.
  Cek `command -v` sebelum memakai; bila langkah butuh tool yang tidak ada,
  sebut gap-nya ke user alih-alih mengarang output.
- Tidak ada WSL/Windows di mesin ini: **jangan** pakai `wsl`, `wsl.exe`,
  `curl.exe`, atau path `C:\`/`/mnt/c`.

## MCP

- `burp` — opsional. Bila Burp + ekstensi MCP Server aktif, pakai `burp_status`
  untuk diagnosa; bila tidak terjangkau, validasi request pakai `curl`/script.
  Bridge ada di `<agent-dir>/mcp/burp-bridge/` dan reconnect otomatis.
- `email-bridge` — akun test **last resort**
  (`email_new_address({label,target,targetDir})` → `email_wait` →
  `email_extract`), fallback otomatis antar-provider email; domain ditolak target →
  `email_report_blocked`. **Hanya setelah gate `UNAUTH_EXHAUSTED` (§0B-3) lulus**,
  jangan dipakai di fase setup/recon. Bridge menolak tanpa `targetDir`, scope,
  policy lengkap, dan `MULTI_ACCOUNT_ALLOWED: ya`.
- `captcha-bridge` — solver token (`captcha_solve`): reCAPTCHA v2/v3, hCaptcha,
  Turnstile, image. Provider berbayar via API key (CapSolver, 2Captcha,
  Anti-Captcha, CapMonster, YesCaptcha, NopeCHA); Cloudflare pakai
  `type:"cloudflare"` (FlareSolverr → cookies+UA). **Selalu cek `captcha_ready`**
  dulu; tanpa key hanya Cloudflare yang siap. `captcha_solve` wajib `targetDir`
  dan URL non-image harus in-scope.
- `jsmon` — opsional. Alternatif lokal: `jsluice` (endpoint + secret),
  `sourcemapper` (recover source dari `.map`), `synchrony` (deobfuscate),
  `js-beautify`, ditambah `semgrep`/`gitleaks`/`trufflehog` dan skill
  `source-audit`/`hunt-source-leak`.
- `flaresolverr` — solver Cloudflare challenge (bukan MCP; default
  `http://127.0.0.1:8191`). Pakai saat probe mentok 403 `cf-mitigated` /
  `Just a moment...`. Gonta-ganti UA tidak menembus managed challenge.
  Detail + batasan (clearance IP-bound, tanpa `x-aws-waf-token`, cooldown OTP):
  `skills/bughunt-core/resources/flaresolverr.md`.

## Aturan

Hanya test target authorized / dalam scope bounty. Jalankan `triage-validation`
sebelum menulis laporan. Bahasa Indonesia.

---

# Kontrak Hunting Otonom (WAJIB selama hunt aktif)

**1. Mode default = AUTO.** Berjalan mandiri sampai Surface Completion Gate
(§0D) lolos. Jangan berhenti karena "kelihatan tidak ada bug".

**2. Selama hunt aktif, setiap respons HARUS berakhir dengan aksi yang dieksekusi** (probe +
hasilnya), BUKAN rangkuman. Dilarang menutup dengan "mau lanjut ke mana?".
Selama masih ada probe feasible, lanjutkan probe berikutnya di turn yang sama;
ringkasan hanya saat Surface Completion Gate lolos, blocker valid, atau user
bertanya. Auto-hunt tidak berhenti karena "sudah banyak probe".

**3. Tanya HANYA untuk:** kredensial/akun khusus (peran admin/internal), scope
ambigu, aksi destruktif, fuzzing besar (wordlist ratusan/ribuan). Akun test
self-service → **hanya setelah gate `UNAUTH_EXHAUSTED` (§0B-3) lulus dan
`PROGRAM-RULES.md` mengizinkan**; baru buat sendiri via `email-bridge`.
Registrasi dini = pelanggaran flow.

**4. Base recon dari user = titik mulai.** Jika user diberi direktori recon,
INGESTI dulu, bangun `surface.txt`, lalu eksplor aktif (§0E). JANGAN recon ulang
dari nol kecuali base >30 hari atau diminta.

**4b. Continuous surface expansion — otomatis, tidak perlu diminta (§0E-2).**
Recon itu **loop sampai konvergen**, bukan langkah sekali jalan. Setiap probe
wajib ikut memanen: host/subdomain, endpoint, parameter, API key, path dari
response/header/JS/source-map/error/robots/OAuth. Item baru masuk `surface.txt`
+ provenance, dapat baseline, dapat minimal 1 vuln class, dan masuk antrean hunt
dalam siklus yang sama. Loop berhenti hanya bila **2 round berturut-turut nol
item baru**. Contoh yang wajib dibaca: `PATCH /v1/users/{id}` pada sebuah target
tidak pernah muncul di recon awal — ia ketemu dari JS bundle + route-oracle sweep
ketika sedang hunting. Jangan ulang kesalahan itu.

**4c. Secret/token mati tetap peta.** API key, JWT, basic-auth, atau token
yang ditemukan di JS/source/response wajib dicatat **endpoint pemakainya**
(host + path) dan diuji minimal 1 request — walau token sudah expired/401.
Token mati bukan DEAD untuk endpoint; ia hanya DEAD untuk nilai itu. Endpoint
yang baru diketahui dari secret masuk `surface.txt` + baseline + 1 vuln class.

**5. File state wajib** di direktori target (template di
`skills/bughunt-core/templates/`): `NEXT.md` · `DEADENDS.md` · `RADAR.md` ·
`surface.txt` · `HUNT_LOG.md`. Update tiap 5 siklus; sesi baru harus bisa lanjut
hanya dengan membaca file ini.

**6. ACCESS MODE wajib (§0B-2).** Tentukan `RICH` / `PARTIAL` / `UNAUTH` dari
bukti, tulis di `NEXT.md`. Gagal akses = **reprioritaskan**, jangan berhenti dan
jangan bubble up kecuali butuh kredensial yang tak bisa dibuat sendiri.
`AUTH-BLOCKED` = residual (butuh akun yang tidak diizinkan policy), bukan
"closed" dan bukan blocker yang menghentikan sesi; catat di coverage matrix.

**7. Baseline calibration wajib (§0F-G).** Probe random path per host SEBELUM
sweep. Status code tanpa baseline = noise. Host dengan 502/503 seragam = DEAD
(upstream mati), bukan temuan. `500` ≠ bypass authz.

**8. Route oracle wajib (§0F-G2).** Sweep `GET, POST, PUT, PATCH, DELETE,
OPTIONS, HEAD`. `405` + `Allow:` = route ADA (bukan dead end) — wajib diuji
setiap verb di Allow. Wajib di ACCESS_MODE=UNAUTH.

**9. Skip-list eksplisit (§0H).** Default N-A: CORS tanpa ACAC, enum/timing
oracle, missing security header, banner/version, self-XSS, open redirect tanpa
OAuth. Skip ≠ buta — tetap boleh masuk `DEADENDS.md` sebagai "sengaja dilewati".
Pengecualian hanya bila ada downstream consumer atau chain.

**10. Intent research wajib sebelum severity (`triage-validation` Q5).**
Riset 5 sumber (policy → docs target → kode publik → disclosure program → riset
publik), lalu klasifikasi `SECURITY BUG` / `INTENDED-BUT-OVEREXPOSED` /
`BUSINESS-DECISION` / `UNCLEAR` beserta kutipan sumber. Tidak ada larangan di ToS
BUKAN bukti aman. Biznis yang memang akan melakukan hal itu → REJECT.

**11. Self-only bypass butuh downstream consumer.** State yang bisa kamu buat
sendiri (KYC, age, verified-flag, cart sendiri) BUKAN finding, kecuali ada
consumer yang mempercayainya → jadi chain.

**12. Surface Completion Gate** — hanya boleh klaim "exhausted" jika semua:
>=1 vuln class per host · 0 param ID belum dites · 0 JS belum di-analyze ·
0 subdomain baru belum dicek · Radar **A–G** applicable terisi HIT/DEAD/N-A ·
semua hipotesis Tier-1 punya status + bukti (bukan target jumlah baris) ·
0 host tanpa status scope · **setiap unit 401/403 punya `MUT n/N` (N≥40), atau
`AUTH-BLOCKED` dengan `AUTH-EXHAUSTED:`/`POLICY:`** · **open-set pass §0D-2
selesai (`NOVELTY: 20/20 seed=<n>`, 20 probe yang tidak disalin dari skill)**.
Jika belum → LANJUT.

Gate §12 juga wajib: `hunt_gate.py .` → `GATE: PASS token=<...>`
(`AUDIT.json` tersimpan) — artinya 0 `HOST-SWEEP`/`HOST-UNSWEPT`/
`HOST-UNTOUCHED` (setiap host LIVE unik di `hosts.tsv` punya status tertutup;
anggota cluster tercakup representatif), 0 `COVERAGE-GAP`, 0 `QUEUE-STARVED`,
0 `OPEN` (termasuk `[HYP-xx]`/`[ANOM-xx]`), 0 `DEPTH`, 0 `UNDERSTAND` (host
P1/P2 tersentuh punya `MODEL:` + ≥3 HYP berasal-observasi), dan residual
`AUTH-BLOCKED` punya bukti. Gate yang
di-pipe ke `tail`/`head` tidak sah.

**12b. Checkpoint, BUKAN budget (v1.6).** Tidak ada batas "90 menit / 40
probe". Batas lama itu terbukti membuat sesi berhenti dengan >90% host belum
disentuh. Tiap ±25 probe: checkpoint (update ledger + audit) lalu lanjut.
Satu-satunya batas sumber daya yang sah: konteks harness hampir penuh, rate
limit/policy, atau user meminta berhenti → tulis handoff (§Operating Loop 7).
`hunt_runner.py` default `--max-iter 30 --max-minutes 360`.

**13. Non-Classic Radar (§0F) wajib per surface** — jangan hanya main scanner.
Radar A cache · B misconfig · C unauth/PII · D client-side · E server-side
logic · F network/infra · **G baseline calibration**.

**14. Finding tanpa PoC = bukan finding.** "Could potentially" dilarang.

**14b. Input validation = 12 sumbu, bukan 1 variasi (WAJIB).** Setiap kali
menguji nilai param/ID/body/header, skill `input-validation` WAJIB dimuat: type,
coercion, numeric edge, boundary, size, struktur, array width, encoding,
whitespace/case, duplicate, nama field, Content-Type. Untuk ID: format confusion
(leading zero, scientific notation, desimal, bool, `[]`, `{"$ne":null}`, tenant
lain, identifier berbeda). Untuk JSON body: mass assignment 20–40 field. Dilarang
berhenti di "ganti 1 jadi 2". ReDoS/depth probing WAJIB bounded (1–2 request) **dan hanya jika `PROGRAM-RULES.md` mengizinkan**. **App-layer DoS (ReDoS, array/pagination tanpa batas, depth, type confusion, decompression, queue/lock) hanya diuji bounded bila policy mengizinkan; network/volumetric flooding OOS — hunt-core §0J, hunt-checklist M14.**

**14c. Source/SAST = langkah wajib bila source/JS/APK/CI-CD tersedia.** Jalankan Semgrep + gitleaks + trufflehog (resource `sast.md`, hunt-core §0K, hunt-checklist M15) sebelum fuzzing. Scanner hit = lead, wajib sink→source→endpoint→PoC; tanpa PoC masuk `DEADENDS.md` sebagai "scanner lead, unproven". Joern/CodeQL opsional untuk dataflow dalam atau public repo dengan build.

**14d. Flow abuse = inline, bukan fase (WAJIB).** Endpoint ber-state (uang,
identitas, role, kuota, upload, MFA, checkout) → dalam batch yang sama kirim
fungsi utama + mutasi BTF. Minimum universal: **BTF-6** forged state, **BTF-7**
state akun lain, **BTF-12** tanpa auth, + 1 probe negative space. Counter
`BTF x/12` di `PROBES.md`. Sink di kode/JS → 1 baris `INJECTION-MAP.md` dan
probe jika sanitizer `TIDAK`/`TAK-YAKIN`. Overlay:
`skills/bughunt-core/resources/flow-abuse-and-source-first.md`, checklist M16, hunt-core §0L.
Dilarang "sudah dicoba di UI" sebagai bukti.

**15. Routing skill/agent otomatis (§0G).** Muat skill sebelum fase terkait.
Urutan sebelum lapor: `triage-validation` → (chain: `bug-bounty` §A→B→C bila perlu) → **re-triage** →
**independent verify** (`/hunt-verify`) → `report-writing`.

**16. Severity & write-guard (§0H).** Target medium/high/critical. Write HANYA
pada akun test sendiri; data user lain read-only. Setiap write diberi penanda
`poc-security-<konteks>_<timestamp>`, termasuk nama file upload dan file bukti
lokal.

**17. Scope & policy gate (WAJIB).** Sebelum probe host/endpoint baru:
`python3 skills/bughunt-core/scripts/scope_check.py <dir-target> <host>`.
Sebelum aksi berisiko (DoS, multi-akun, WAF/origin bypass, automation):
baca `PROGRAM-RULES.md`. Jika policy tidak menyebut → anggap tidak diizinkan.

**18. Scope dibaca ulang dari sumber, bukan diwarisi.** Sesi baru / resume
wajib membuka halaman policy lagi dan mendiff `scope.json`: aset baru, path
ber-huruf besar, app iOS/Android, CIDR, dan klausul seperti "all other called
URLs in scope". Kasus nyata: 5 aset in-scope terlewat karena `scope.json`
disalin dari sesi lama.

**19. Blokir diklasifikasi per path, bukan per host.** Label `403/IP
allowlist/geo/AUTH-BLOCKED` untuk satu HOST baru sah bila ≥3 path berbeda
(root, path API, path acak) + 1 method lain + 1 host header/UA app memberi
blokir yang SAMA, dan vendor blokir disebut (`hosts.tsv` kolom `block`:
aws-waf, airlock, akamai, cloudfront-geo, ...). Kasus nyata: hanya `/snap/`
diblok, tetapi host ditandai "IP allowlist" — API-nya terbuka anonim.
"Request blocked" AWS WAF ≠ geo-block; geo hanya dengan pesan geo eksplisit
atau uji dari egress lain.

**20. Kontrol negatif wajib sebelum `CONFIRMED`.** Setiap klaim bypass/leak
butuh pasangan pembeda: request normal vs request uji, DAN kontrol yang
membuktikan respons "sukses" bukan respons generik (mis. akun fiktif, token
acak, ID tidak ada). Kasus nyata: "captcha bypass CONFIRMED" padahal akun
fiktif juga dapat pesan sukses identik → overclaim.

**21. Buntu = cari jalur lain dulu (≥2 alternatif) sebelum `BLOCKED`.** Email
tidak datang → mailbox/provider lain, resend, flow lain (invite vs reset vs
magic link). WAF → `hunt-parser-bypass`/`hunt-antibot` sesuai policy. Login
gagal → endpoint lama/mobile/API versi lain. Tulis alternatif yang dicoba di
`DEADENDS.md`; "butuh user" hanya setelah itu.

**22. Artefak besar = ekstraksi penuh, bukan sampel.** APK/IPA/JS bundle/
source map: ekstrak SEMUA URL, host, path API, key, deeplink dari seluruh hasil
dekompilasi (`rg`/`semgrep` di semua file), masukkan ke `surface.txt` →
`host_sweep.py --merge`. Membaca 10 kelas dari 29k file ≠ analisis APK.

**23. Escalation pass untuk setiap Low/Info/BFLA (wajib sebelum DEADENDS).**
Tanyakan: apa yang BERUBAH bagi pihak lain bila primitif ini dipakai — URL yang
ditampilkan ke tim, email yang dikirim, webhook yang dirutekan, cache yang
dibagi, token yang dicetak, data setelah pelaku dikeluarkan? Kasus nyata:
"member bisa set custom domain (Low)" ternyata mengalihkan URL webhook semua
source ke domain pelaku dan bertahan setelah pelaku dikeluarkan.

**24. Ledger state host wajib lengkap.** Host yang ditemukan di file mana pun
(subdomain list, crt.sh, JS, APK, error) masuk `surface.txt` via
`host_sweep.py --merge`. File host "di samping" ledger (mis. `new-subs-all.txt`)
yang tidak di-merge = host yang tak pernah diaudit gate.

**25. Daftar kelas = lantai, bukan batas; pemahaman dulu (WAJIB, v1.8).**
Semua daftar di paket ini (U1–U8, matriks kelas §0B-3, M1–M17, playbook,
BTF) adalah cakupan **minimum** yang diaudit gate — bukan ruang lingkup
eksplorasi. Temuan bernilai biasanya spesifik target dan tidak ada di daftar
mana pun. Karena itu per unit surface:
- **OBSERVE → MODEL → HYP → TEST** dulu (`resources/explore-first.md`):
  baris `MODEL: <host> …` + ≥3 `[HYP-xx]` dengan `(dari: <observasi>)`;
  HYP generik ("cek XSS di search") tidak dihitung.
- Setiap anomali (header/timing/error/panjang/field/perilaku tak terduga) →
  `[ANOM-xx]` sampai HIT/DEAD/N-A; ANOM `OPEN` menahan gate.
- HIT/ANOM yang mengubah pemahaman → perbarui `MODEL:` + HYP baru (chain).
- Gate: `probe_audit.py --understand` (bagian dari `--all`) → item
  `UNDERSTAND` untuk host P1/P2 tersentuh tanpa `MODEL:` atau <3 HYP. Audit
  mencetak `HIT-ORIGIN` (HYP/ANOM/NOV vs lantai) sebagai sinyal kekakuan.
