# BugHunt-skill

**Versi: v2.5.0** (STABLE terakhir: v2.4.3) · portable bug-hunting & security-research skill pack for AI agent harnesses.

47 skills (termasuk `bughunt-core`) + shared resources/templates/scripts + prompt shortcuts + adapter hook/plugin opsional + runner lintas-harness + 4 MCP server bawaan (email-bridge multi-provider, burp-bridge lintas-platform, captcha-bridge multi-solver + solver Cloudflare, hackerone read-only) + eval harness + plugin manifest Claude Code. Sejak v2.3.0 mengadopsi konten & alat [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (atribusi: `skills/bughunt-core/THIRD-PARTY-NOTICE.md`). Bisa dipasang ke DeepAI Code (pi), OpenCode, Claude Code, Hermes Agent, Command Code, DeepSeek Harness, atau harness lain yang mendukung `SKILL.md` (Agent Skills) — instalasi utama lewat prompt AI, lihat [`INSTALL.md`](INSTALL.md).

```
BugHunt-skill/
├── AGENTS.md              kontrak canonical (tanpa path absolut mesin)
├── INSTALL.md             prompt installer universal (cara utama, berbasis AI)
├── VERSION               2.5.0
├── .claude-plugin/       plugin.json + marketplace.json (pasang sebagai plugin Claude Code)
├── .githooks/pre-commit  leak guard identifier klien (`git config core.hooksPath .githooks`)
├── eval/                 ablation skills-on/off + benchmark false-positive (tidak terpasang)
├── install.sh            installer skrip (fallback/legacy + CI)
├── mcp/
│   ├── email-bridge/     MCP akun test: fallback 13 provider otomatis + 10 manual, cooldown, blocked-domain
│   ├── burp-bridge/      MCP ke Burp: Windows/Linux/macOS/WSL, /mcp + SSE, reconnect, burp_status
│   ├── captcha-bridge/   MCP solver token (reCAPTCHA/hCaptcha/Turnstile/image) + solver Cloudflare
│   ├── hackerone/        MCP Python read-only: Hacktivity (dedupe), program, scope, report
│   └── examples/         contoh format config per harness (pi, claude, opencode, hermes)
├── scripts/
│   ├── hunt_runner.py    loop otonom: ledger → harness → audit → ulangi
│   ├── measure_pack.py   ukur boot/kernel/metode/duplikasi frasa
│   ├── gen_map.py        generate resources/bughunting-map.md dari frontmatter
│   ├── scope_check.py    shim → skills/bughunt-core/scripts/scope_check.py (gate scope, ikut terpasang)
│   ├── make_hermes_skills.py  wrapper prompt → skill Hermes
│   ├── sync_contract.py  sinkron AGENTS.md ↔ bughunt-core/contract.md
│   ├── lint_skills.py    lint skill (fence, control char, secret, denylist)
│   ├── scan_identifiers.py  leak guard identifier klien (hashed denylist, fail-closed)
│   ├── refresh_cve_index.py  cakupan CISA KEV vs pack
│   └── validate_pack.py  CI statis (frontmatter, link, kontrak, anggaran/duplikasi)
├── skills/
│   ├── bughunt-core/     kernel (contract.md) + methods/ (14) + resources/ + templates/ + scripts/
│   └── <47 skill>/SKILL.md   (+ references/, scripts/ bila ada)
├── prompts/              18 shortcut: hunt-full, hunt-all, hunt-clientside,
│                         hunt-serverside, hunt-init, hunt-resume, hunt-verify,
│                         hunt-intake, hunt-scope-import, hunt-chain, hunt-report,
│                         hunt-intel, hunt-diff, hunt-pickup,
│                         bughunting, account, mapping, update-bughunting-skills
├── adapters/             pembungkus hook/plugin per harness (opsional, tidak masuk skills/)
│   ├── pi/ · opencode/ · commandcode/ · claude/
│   └── README.md         kontrak adapter (gate JSON → continue/block)
├── archive/
│   └── legacy-commands/  38 command toolkit lama — tidak terpasang (v2.0.0)
```


## Stack (47 skill + resource bersama)

- **inti/metode:** `bughunt-core` (kernel + methods) · `bug-bounty` · `bb-methodology` ·
  `hunt-checklist` (alias lantai) · `input-validation` · `triage-validation` ·
  `report-writing` · `evidence-hygiene` · `security-arsenal`
- **recon & surface:** `web2-recon` · `hunt-source-leak` · `hunt-spa-api` · `hunt-shadow-api`
- **kelas web:** `web2-vuln-classes` · `hunt-idor-bac` · `hunt-ssrf` ·
  `hunt-business-logic` · `hunt-oauth-oidc` · `hunt-session` · `hunt-dom` ·
  `hunt-host-header` · `hunt-websocket` · `hunt-exceptional-conditions` · `hunt-ssti` ·
  `hunt-parser-bypass` · `hunt-antibot`
- **framework:** `hunt-nextjs` · `hunt-nodejs` · `hunt-springboot` · `hunt-laravel` ·
  `hunt-aspnet` · `hunt-python-web`
- **API/LLM:** `graphql-audit` · `argus`
- **auth/identitas:** `credential-attack` · `account-provisioning` · `m365-entra-attack` ·
  `okta-attack`
- **cloud/infra/klien:** `cloud-iam-deep` · `cicd-security` · `client-reverse` ·
  `mobile-pentest`
- **OSINT & aset enterprise (v2.3.0):** `offensive-osint` · `redteam-enterprise` (lapis teknik
  VPN/vCenter/SharePoint/NTLM/APK/iOS/supply-chain/CVE dipakai juga di bug bounty; lapis mode
  red team hanya dengan RoE tertulis: `REDTEAM_ALLOWED` + `hunt_policy.py --require-redteam`)
- **source code:** `source-audit` · **crypto:** `web3-audit` · `meme-coin-audit`

Agent harness = opsional, tidak di-bundle: `autopilot`, `chain-builder`,
`credential-hunter`, `recon-agent`, `recon-ranker`, `report-writer`, `token-auditor`,
`validator`, `web3-auditor` (+ `explore`, `general`). Command legacy 38 file
(script-based `~/Tools/Agentic-Bug-Hunter`) diarsipkan di `archive/legacy-commands/`
sejak v2.0.0 dan tidak terpasang.

## Kenapa isinya disusun begini

- **Adopsi Claude-BugHunter (v2.3.0).** Kelas tanpa skill dedicated kini punya playbook per-kelas (41) + pustaka pola laporan publik (49) di `web2-vuln-classes/references/` — tetap satu skill, jadi deskripsi yang dimuat di setiap sesi tidak bertambah 58 entri. Red team enterprise jadi satu skill ber-gerbang RoE. Alat deterministik baru: `scope_import.py` (fail-closed), `surface_map.py`, `hunt_diff.py`, `hunt_verify.py --corroborate`, `hunt_memory.py` (opt-in); `scope_check.py` diperkeras terhadap bypass parser-differential. Command baru: `/hunt-intake`, `/hunt-scope-import`, `/hunt-chain`, `/hunt-report`, `/hunt-intel`, `/hunt-diff`, `/hunt-pickup`.
- **Instalasi universal berbasis prompt (v2.2.0).** Inti (`skills/`, `prompts/`, `scripts/`, `mcp/`) tidak bergantung harness; yang khas harness hanya `adapters/` (pi, OpenCode, Command Code, Claude — opsional). Instalasi utama lewat [`INSTALL.md`](INSTALL.md): AI mendeteksi harness, menyalin paket, menyisipkan pointer kontrak, lalu memasang adapter/MCP bila relevan. `install.sh` menjadi fallback/legacy untuk CI.
- **Struktur v2 (v2.0.0).** Satu pemilik per aturan: kernel `AGENTS.md` (≤5k tok) →
  `methods/` (12 file saat itu, ≤2.5k tok) → skill spesialis → `resources/`. Boot `/hunt-full`
  turun dari ~58k ke ~4k tok karena detail hanya dimuat saat dipicu. Path lama
  (`resources/hunt-core.md`, `principal-engineer.md`, dll.) menjadi stub 1 versi.
  Command legacy 38 file diarsipkan di `archive/legacy-commands/`.
- **Fitur ter-render + uji batas inline (v2.1.0).** Dua lensa: DOM ter-render (`FEATURES.md`, `feature_harvest.py`) dan JS/spec. `AUTH-GATED` dicatat, bukan alasan registrasi. Batas 401/403 diuji pada batch yang sama, bounded, dengan disposisi ber-evidence; sweep 40 varian bukan default dan tidak lagi syarat gate registrasi. Open-set pass turun menjadi sinyal. Gate menambah `FEATURE-GAP` dan `WALL`.
- **Explore-first, daftar = lantai (v1.8.0).** Daftar kelas (U1–U8, matriks §0B-3, M1–M17, playbook) diam-diam menjadi batas eksplorasi: agent mengisi baris status tanpa pernah memahami target. Sekarang per unit surface: OBSERVE (view-source, JS/source map, spec, sink, GTM, flow, integrasi) → `MODEL:` → ≥3 `[HYP-xx] (dari: …)` → uji → `[ANOM-xx]`, baru lantai kelas. Gate `probe_audit --understand` (bagian `--all`/`hunt_gate`) menahan host P1/P2 tersentuh tanpa MODEL/HYP berasal-observasi; audit mencetak `HIT-ORIGIN` sebagai sinyal kekakuan. Resource: `explore-first.md`.
- **Fail-closed autonomy (v1.7.0).** `hunt_gate.py` menolak ledger kosong/tidak lengkap, scope/policy placeholder, NEXT runnable, fenced template, artifact di luar direktori, dan HIT tanpa `poc-*` + `evidence.jsonl`. `hunt_runner.py` punya preflight `AUTOMATION_ALLOWED`, lock, PAUSED/handoff, dan tidak lagi mencetak `CLEAN` palsu. `hunt_policy.py` memusatkan validasi scope/policy.
- **Operating Loop + host coverage (v1.6.0).** Retrospektif ledger nyata: hanya 1–20% host yang ditemukan pernah disentuh, sesi berhenti karena budget "90 menit / 40 probe", dan bootstrap interaktif ikut terbaca di mode auto. Sekarang: loop 7 langkah di atas kontrak (tanpa budget, checkpoint ±25 probe), `host_sweep.py` (semua host → `hosts.tsv`: disposisi, fingerprint, blokir, cluster, prioritas), `probe_audit.py --all --next` (gate HOST-*/COVERAGE/QUEUE-STARVED + antrean deterministik), `tech-playbooks.md` (fingerprint → set probe per produk), kontrol negatif + escalation pass di triage, dan UA/header program via `hunt_net.py`.
- **Evidence-first.** Setiap baris kerja berakhir sebagai status di `PROBES.md` (`HIT`/`DEAD`/`N-A`/`AUTH-BLOCKED`/`OPEN`) dengan bukti — bukan "sudah dicek" tanpa jejak. Plugin `hunt-evidence` merekam otomatis semua shell/webfetch ke `evidence.jsonl` (cmd + exit + hash output), dan `hunt_gate.py` menolak klaim `HIT` tanpa artifact nyata.
- **Anti-miss.** Matriks M1–M17 (bypass 401/403 kategori bypass, 12 sumbu input validation, BTF inline, closeout coverage audit) supaya tidak cuma menguji "titik akhir alur".
- **Depth + open-set (v1.4.0, diganti v2.1).** Dulu route 401/403 wajib sweep 40 varian dan klaim selesai wajib open-set 20/20. Sejak v2.1 keduanya bukan syarat: uji batas bounded + evidence, open-set hanya sinyal.
- **Scope-first.** `scope.json` + `scope_check.py` memastikan host hasil ekspansi tidak otomatis dianggap boleh diuji (discovery ≠ authorization).
- **Policy-first, tanpa larangan karangan.** `PROGRAM-RULES.md` mencatat keputusan program; yang tidak dilarang = boleh. Default-tolak saat policy diam hanya untuk aksi berisiko (DoS, credential attack, social engineering, red team). WAF/origin bypass = teknik, akun uji default ≤3 peran.
- **Anti-overclaim.** 4-rung proof (R1 reach → R2 primitive → R3 impact → **R4 delivery**), So-What test, bucket DIG/CANDIDATE/NA/MERGED, gate rate-limit & SSRF, dedupe/material contribution.
- **Field-proven 2026-11.** `hunt-ssti` (SSTI recon→RCE), `hunt-parser-bypass` (static-extension 401, `/.&./`, command WAF obfuscation, OTP email normalization, prototype pollution polyglot) + `field-tips-2026-11.md`.
- **Field-proven 2026-12.** `hunt-python-web` (Django template context → RCE, Flask signed cookie → pickle RCE, XML importer XXE) + URL-parser XSS→ATO, payload splitting, RSC DoS, n8n PP, h3 TE di `field-tips-2026-12.md`.
- **Portabel.** Rujukan relatif terhadap skill (`../bughunt-core/...`). Contoh path environment boleh ada di dokumentasi, tetapi logika tidak bergantung pada path mesin.

## Instalasi (prompt AI — cara utama)

Clone atau tunjukkan repo ini ke AI, lalu beri perintah natural:

> **install dan pasang skill dari repo ini**

AI membaca [`INSTALL.md`](INSTALL.md), mendeteksi harness yang dipakai, menyalin
`skills/` + `prompts/`, menyisipkan pointer kontrak ke file instruksi, dan bila
relevan memasang adapter/MCP. Bila harness atau path ambigu, AI akan bertanya.
Tidak ada skrip yang harus dijalankan manual.

### Instalasi skrip (fallback/legacy)

`install.sh` dipertahankan untuk CI dan instalasi deterministik tanpa AI:

```bash
git clone https://github.com/alb-soul/BugHunt-skill.git
cd BugHunt-skill

./install.sh pi          # DeepAI Code / pi (butuh PI_CODING_AGENT_DIR atau ~/.pi/agent)
./install.sh opencode    # ~/.config/opencode (commands/ plural)
./install.sh claude      # ~/.claude (skills/ + commands/)
./install.sh hermes      # ~/.hermes (skills + generated prompt wrappers)
./install.sh commandcode # ~/.commandcode (skills + commands + Stop hook)
./install.sh /custom/agent/dir

# opsi
./install.sh opencode --dry-run     # lihat rencana
./install.sh opencode --force       # timpa HANYA file paket (skill lain aman)
./install.sh opencode --check       # bandingkan instalasi vs repo
./install.sh opencode --no-instructions
```

`--force` membuat backup semua direktori yang disentuh (skills, prompts/commands,
hooks, plugins, MCP) ke `~/.cache/bughunt/backup-<ts>-<label>.tar.gz`; bila backup
gagal, instalasi berhenti sebelum menghapus apa pun. Hanya file milik paket yang
ditimpa — bukan seluruh isi direktori.

### Catatan WSL/Windows

`install.sh` memakai `$HOME` shell yang menjalankannya. Jika OpenCode/Hermes berjalan
di Windows tetapi shell Anda WSL, arahkan eksplisit:

```bash
XDG_CONFIG_HOME=/mnt/c/Users/<user>/.config ./install.sh opencode
HERMES_HOME=/mnt/c/Users/<user>/.hermes ./install.sh hermes
COMMANDCODE_DIR=/mnt/c/Users/<user>/.commandcode ./install.sh commandcode
```

Atau gunakan path target langsung: `./install.sh /mnt/c/Users/<user>/.config/opencode`.
Untuk Command Code, installer menulis `hooks/hooks.generated.json`; gabungkan isinya
ke `settings.json` (jangan timpa hook lain).

### Pemetaan per harness

| Harness | skills | prompts/commands | instruksi global | adapter (opsional) |
|---|---|---|---|---|
| DeepAI Code / pi | `<agent-dir>/skills/` | `<agent-dir>/prompts/` | `<agent-dir>/AGENTS.md` | `adapters/pi/` → `<agent-dir>/extensions/` |
| OpenCode | `~/.config/opencode/skills/` | `~/.config/opencode/commands/` | `~/.config/opencode/AGENTS.md` | `adapters/opencode/` → `<opencode>/plugins/` |
| Claude Code | `~/.claude/skills/` | `~/.claude/commands/` | `~/.claude/CLAUDE.md` | `adapters/claude/` (evidence) |
| Hermes Agent | `~/.hermes/skills/` | di-generate sebagai skill wrapper | `<target>/.hermes.md` (via `/hunt-init`) | — |
| Command Code | `~/.commandcode/skills/` | `~/.commandcode/commands/` | `~/.commandcode/AGENTS.md` | `adapters/commandcode/` → `<commandcode>/hooks/` |
| DeepSeek Harness (DSH) | `~/.dsh/skills/` | `~/.dsh/command/` atau `~/.dsh/prompts/` | `~/.dsh/AGENTS.md` | verifikasi API extension DSH |
| Harness lain | `<skills-dir>/<nama>/SKILL.md` | sesuai mekanisme prompt-nya | sesuai kontrak instruksinya | — (lewati bila tidak yakin) |

> `install.sh <path>` juga menyalin `prompts/*.md` ke folder slash command **hanya bila
> folder itu sudah ada** — `command/` (DeepAI Code global: `~/.dsh/command/`) atau
> `commands/` (opencode/Claude). Dengan begitu `/hunt-full`, `/bughunting`, dll. tetap
> tersedia; bila tidak ada folder command, prompt tetap terpasang di `<path>/prompts/`.

**Catatan Claude Code.** `CLAUDE.md` global user tidak memuat kontrak ini. Instalasi
prompt menyisipkan pointer kontrak; bila memakai `./install.sh claude`, tambahkan
patch berikut di `~/.claude/CLAUDE.md` (atau `.claude/CLAUDE.md` project):

```text
Untuk sesi hunt: muat ~/.claude/skills/bughunt-core/contract.md (kernel) lebih dulu,
lalu methods/ sesuai tabel routing di kernel. Jangan menyalin aturan kontrak ke file
ini — kontrak menang atas instruksi lain.
```

Tanpa patch itu, sesi baru bisa melewati kernel. Perekam evidence Claude dipasang
terpisah lewat hook `PostToolUse` (lihat "Perekam evidence per harness").

## Hermes Agent

Hermes memuat skill **on-demand** dan hanya membaca `AGENTS.md` dari direktori kerja.
Karena itu, untuk sesi hunt:

1. Install: `./install.sh hermes` (atau `skills.external_dirs: ["<repo>/skills"]` di `~/.hermes/config.yaml`).
2. Di direktori target, jalankan `/hunt-init` (wrapper dibuat installer) — ia menulis
   `.hermes.md` + `AGENTS.md` pointer, `scope.json`, dan `PROGRAM-RULES.md`.
3. Jalankan `/hunt-full <target>` atau loop deterministik:

```bash
python3 scripts/hunt_runner.py <dir-target> --harness hermes --max-iter 10
```

Catatan:
- `hermes skills install <repo>/skills/<x>` hanya menyalin satu skill; selalu sertakan
  `bughunt-core` (atau pakai `external_dirs` / `install.sh hermes`) karena skill lain
  merujuk `../bughunt-core/...`.
- Pemindai skill Hermes bisa memberi verdict `caution` pada instruksi keamanan
  ofensif; tinjau sebelum install. Jangan aktifkan `inline_shell`.
- Blueprint/cron tidak disertakan secara default. Jika menambah, jadikan opt-in.

## MCP (opsional)

`install.sh` memasang tiga server MCP bawaan ke `<agent-dir>/mcp/` dan menulis snippet
config siap-tempel dengan path ter-resolve (`mcp.generated.json` / `.yaml`; untuk Claude Code
juga dicetak perintah `claude mcp add`). Butuh Node.js ≥ 18.17. Lewati dengan `--no-mcp`.

- **`burp`** → `mcp/burp-bridge`: tersambung ke ekstensi MCP Server Burp di mana pun agent
  berjalan (Windows, Linux, macOS, WSL NAT/mirrored — Burp Windows dijangkau dari WSL lewat relay
  `node.exe`), tidak gagal saat Burp belum dibuka, dan menyambung ulang otomatis. Diagnosa:
  tool `burp_status` atau `node <agent-dir>/mcp/burp-bridge/server.mjs --doctor`.
- **`email-bridge`** → `mcp/email-bridge`: alamat burner dengan fallback otomatis antar-provider
  (Mail.tm, Mail.gw, Temp-Mail.io, Guerrilla, Maildrop, Mailinator; FreeCustom/Boomlify/
  Temp-Mail.org via API key; addy.io/SimpleLogin/Firefox Relay + IMAP) dan daftar provider
  manual ber-captcha. Hanya dipakai pada fase akun uji (last resort) setelah gate
  `gate akses anonim` + `PROGRAM-RULES.md`. Sejak v1.7.0 `email_new_address` wajib
  menerima `targetDir` + `target` dan menolak akun bila scope/policy/marker
  `gate akses anonim` belum lengkap; inbox publik harus opt-in eksplisit.
- **`captcha-bridge`** → `mcp/captcha-bridge`: solver token reCAPTCHA v2/v3, hCaptcha,
  Turnstile, dan image lewat provider berbayar (CapSolver, 2Captcha, Anti-Captcha,
  CapMonster, YesCaptcha, NopeCHA), plus Cloudflare managed challenge lewat solver Cloudflare
  (`type:"cloudflare"`). Sejak v1.7.0 `captcha_solve` wajib `targetDir` dan menolak
  URL di luar `scope.json`. Tanpa API key tetap jalan untuk Cloudflare + status provider.

Detail, env, dan matriks platform: [`mcp/README.md`](mcp/README.md). Contoh manual per harness:
[`mcp/examples/`](mcp/examples/) (`pi.json`, `claude.json`, `opencode.json`, `hermes.yaml`).
`solver Cloudflare` bukan MCP.

## Cara pakai

| Mau apa | Perintah | Di harness lain |
|---|---|---|
| pipeline penuh | `/hunt-full <path-recon>` | minta "jalankan hunt-full sesuai `prompts/hunt-full.md`" |
| scaffold ledger + scope | `/hunt-init <dir>` | `python3 skills/bughunt-core/scripts/hunt_init.py <dir> <target>` |
| lanjut sesi lama | `/hunt-resume <dir>` | baca `NEXT.md` + `PROBES.md` |
| verifikasi temuan | `/hunt-verify <path>` | rujuk `prompts/hunt-verify.md` |
| audit baris terbuka | `/hunt-gate` | `python3 skills/bughunt-core/scripts/probe_audit.py . --coverage` |
| paksa satu skill | `/skill:<nama>` | rujuk `skills/<nama>/SKILL.md` |
| loop otonom | — | `python3 scripts/hunt_runner.py <dir> --harness <h>` |

Alur ringkas v2: **BOOT (policy/scope) → SWEEP → PICK → UNDERSTAND/HYP → PROBE+HARVEST →
THINK → CHECKPOINT → `hunt_gate.py` PASS → triage klaim → verify → laporan**.

Prompt tunggal untuk sesi baru (ganti `<...>`):

```
Hunting auto target bug bounty: <target.com>. Base recon ada di <path|belum ada>.
Tool recon via <WSL Arch|native>. MCP burp/email-bridge/captcha-bridge: <aktif|tidak>.
Severity: medium/high/critical; skip low kecuali berimpact nyata atau bisa dichain.
```

Mulai dari kernel otomatis: `bughunt-core` → BOOT → ledger. Variasi: `interaktif`/`manual`,
`fokus <kelas>`, `lanjut dari <path>`.

## Perekam evidence (per harness)

`evidence.jsonl` adalah jejak mesin: setiap record punya `id` (`E-<n>`), `cmd`, `exit`,
`out_sha256`, dan `out_head` yang diredaksi. Baris `HIT` wajib mengutip ID ini
(gate memeriksa ID ada + host/path cocok).

- **OpenCode:** plugin `adapters/opencode/hunt-evidence.ts` menulis otomatis
  (shell/webfetch) ke direktori hunt.
- **Claude Code:** salin `adapters/claude/hunt-evidence.py` ke
  `<project>/.claude/hunt-evidence.py`, lalu tambahkan hook `PostToolUse` dari
  `adapters/claude/hunt-evidence.settings.json`:

  ```json
  {
    "hooks": {
      "PostToolUse": [
        {"matcher": "Bash|WebFetch",
         "hooks": [{"type": "command",
                    "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/hunt-evidence.py\""}]}
      ]
    }
  }
  ```

  Perekam hanya menulis bila CWD berisi `scope.json` (direktori hunt), tidak pernah
  menggagalkan tool call, dan tidak menyentuh `CLAUDE.md` global.
- **Harness lain:** panggil skrip yang sama dari hook pasca-tool; format record sama.

Uji cepat:

```bash
echo '{"cwd":".","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_response":{"stdout":"hi","exit_code":0}}' \
  | python3 .claude/hunt-evidence.py && tail -1 evidence.jsonl
```

## Update & sinkron

Cara utama: minta AI lagi *"update/pasang ulang skill dari repo ini"* — AI
mengikuti bagian **Upgrade** di [`INSTALL.md`](INSTALL.md).

Fallback skrip (legacy/CI):

```bash
# OpenCode di VPS ini: satu perintah (pull + install + cek + reload)
hunt-update

# atau manual
git pull && ./install.sh opencode --force

# cek drift tanpa menulis
./install.sh opencode --check

# kontrak harus identik dengan salinan skill
python3 scripts/sync_contract.py --check

# tes (dua suite: skill terpasang + runner repo-only)
python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"
python3 -m unittest discover -s scripts/tests -p "test_*.py"

# regenerasi peta + ukur paket (dipakai CI)
python3 scripts/gen_map.py
python3 scripts/measure_pack.py
```

`hunt-update` ada di `scripts/hunt-update.sh` (di-install ke `~/.local/bin`).
Hook `post-merge` repo juga bisa dipasang agar `git pull` manual otomatis
menjalankan `./install.sh opencode --force`.

Skill aktif dibaca saat harness start; setelah menyalin ulang, mulai sesi baru
(pi: `/reload`; OpenCode/Claude/Hermes: sesi baru).

## Atribusi & lisensi

Kode (`.py`, `.sh`, `.ts`) = MIT. **Konten skill yang diport dari Claude-BugHunter =
CC BY 4.0** dengan atribusi di `skills/bughunt-core/THIRD-PARTY-NOTICE.md`; lisensi
MIT di root tidak menggantikan lisensi konten upstream. Materi field-proven diringkas
dari `github.com/mdpsec/bug-bounty-hunting-prompts` (MIT) dan `blackboxarena.ai`;
tips lapangan 2026-11 dari thread X masing-masing penulis (lihat tabel sumber).
`skills/bughunt-core/resources/artex-method.md` adalah ringkasan metodologi
(AGPL-3.0 upstream, tanpa kode yang disalin) dan bersifat non-normative.

## Penggunaan yang sah

Gunakan hanya pada target yang **authorized** dan sesuai scope program. Isi
`scope.json` dan `PROGRAM-RULES.md` sebelum testing. Jangan menyerang aset pihak
ketiga, jangan melakukan DoS jaringan/volumetrik, jangan mengeksfiltrasi data
massal, dan jangan meninggalkan perubahan state pada target. PoC minimal; data
pengguna diredaksi.
