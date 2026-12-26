# INSTALL — pasang BugHunt-skill di harness mana pun (berbasis prompt)

> **Untuk AI yang membaca file ini.** User baru saja meminta: *"install dan pasang
> skill dari repo ini"*. Tugas Anda: pasang paket ini ke harness yang dipakai user
> dengan **menyesuaikan diri**, bukan menjalankan satu skrip kaku. Jangan mengarang
> path: deteksi dulu, atau tanya user bila ambigu.
>
> Repo ini **universal**: inti (`skills/`, `prompts/`, `scripts/`, `mcp/`) tidak
> bergantung harness. Yang khas harness hanya `adapters/` (opsional).

## Prinsip wajib

1. **Jangan menimpa file milik user.** Salin hanya file paket; bila file sudah ada
   dan berbeda, beri tahu user dan minta izin sebelum menimpa. Backup bila ragu.
2. **Jangan menyentuh state hunt** (`PROBES.md`, `NEXT.md`, `scope.json`, dll.).
3. **Skills = universal.** Salin seluruh `skills/` ke folder skills yang dikenali
   harness. Setiap skill ada di `<skills-dir>/<nama>/SKILL.md`.
4. **Prompts = opsional/adaptif.** Salin `prompts/*.md` ke folder prompts harness;
   bila harness memakai folder command (`commands/` atau `command/`), salin juga
   ke sana. Bila harness tidak punya konsep slash command, cukup simpan di
   `<agent-dir>/prompts/` dan beri tahu user cara memanggilnya.
5. **Instruksi global = pointer pendek**, bukan salinan kontrak. Sisipkan blok
   penanda `<!-- BEGIN BugHunt-skill contract --> … <!-- END BugHunt-skill contract -->`
   ke file instruksi harness (append/merge; jangan replace isi lain).
6. **Adapter = opsional.** Pasang hanya bila harness punya API hook/plugin dan
   user mau penegakan otomatis. Tanpa adapter, aturan gate tetap berlaku lewat
   kernel; agent menjalankan `hunt_gate.py` sendiri.
7. **MCP = opsional.** Tanya user sebelum memasang tiga server MCP (email-bridge,
   burp-bridge, captcha-bridge); jangan pasang paksa.
8. **Tunda pertanyaan.** Hanya tanya bila path/harness ambigu atau ada konflik
   file. Selebihnya kerjakan lalu laporkan.

## Langkah 1 — deteksi harness dan tujuan

Cari bukti di lingkungan (jangan menebak):

- env yang relevan: `PI_CODING_AGENT_DIR`, `XDG_CONFIG_HOME`, `HERMES_HOME`,
  `COMMANDCODE_DIR`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `DSH_HOME` (bila ada)
- folder yang sudah ada: `~/.claude`, `~/.config/opencode`, `~/.commandcode`,
  `~/.hermes`, `~/.pi/agent`, `~/.codex`, `~/.dsh`, atau folder project
  (`.claude/`, `.codex/`, `.opencode/`, `.dsh/`)
- petunjuk dari user (nama harness / folder target)

Tabel **contoh default** (verifikasi dengan dokumentasi/struktur harness yang
benar-benar ada di mesin; jangan menganggap semua harness persis sama):

| Harness | skills | prompts / commands | instruksi | adapter |
|---|---|---|---|---|
| Claude Code | `~/.claude/skills/` | `~/.claude/commands/` | `~/.claude/CLAUDE.md` | `adapters/claude/` |
| OpenCode | `~/.config/opencode/skills/` | `~/.config/opencode/commands/` | `~/.config/opencode/AGENTS.md` | `adapters/opencode/` |
| Command Code | `~/.commandcode/skills/` | `~/.commandcode/commands/` | `~/.commandcode/AGENTS.md` | `adapters/commandcode/` |
| Hermes Agent | `~/.hermes/skills/` | wrapper skill (lihat langkah 3) | `<target>/.hermes.md` | — |
| DeepAI Code / pi | `${PI_CODING_AGENT_DIR:-~/.pi/agent}/skills/` | `prompts/` (+ `command/` bila ada) | `AGENTS.md` | `adapters/pi/` |
| DeepSeek Harness (DSH) | `~/.dsh/skills/` | `~/.dsh/command/` atau `~/.dsh/prompts/` | `~/.dsh/AGENTS.md` | verifikasi API extension DSH |
| Codex | `~/.codex/` (verifikasi dukungan skill/prompt) | sesuai versi | `~/.codex/AGENTS.md` atau instruksi project | verifikasi hook/notify |
| Lain / tidak dikenal | tanya user | tanya user | tanya user | lewati bila tidak yakin |

Bila bukti bertentangan atau tidak ada, **tanya user** satu pertanyaan singkat:
*"Harness apa yang dipakai, dan di folder mana skill serta file instruksinya?"*

## Langkah 2 — pasang inti universal

Salin (jangan menghapus isi lain di folder tujuan):

```text
skills/                     -> <skills-dir>/           (47 skill, termasuk bughunt-core)
prompts/*.md                -> <prompts-dir>/          (+ <commands-dir>/ bila harness memakai command)
```

- Jangan menyalin `scripts/tests/`, `archive/`, atau repo root lain ke folder skills.
- Jangan menaruh `adapters/` atau `INSTALL.md` di dalam `<skills-dir>/`.

## Langkah 3 — prompts / commands

- **Claude Code / OpenCode / Command Code:** salin `prompts/*.md` ke folder
  commands yang sudah ada (atau prompts). Bila folder belum ada dan harness
  memang mendukung custom prompt, buat foldernya.
- **Hermes:** tidak membaca `prompts/` sebagai slash command. Jalankan
  `python3 scripts/make_hermes_skills.py <repo>/prompts <skills-dir>` untuk membuat
  wrapper skill.
- **pi / DeepAI Code / DSH:** salin ke `<agent-dir>/prompts/`; bila
  `<agent-dir>/command/` atau `<agent-dir>/commands/` **sudah ada**, salin juga
  ke sana.
- **Harness lain:** bila tidak ada mekanisme prompt/command, simpan di
  `<agent-dir>/prompts/` dan sebutkan path-nya di laporan.

## Langkah 4 — pointer instruksi global

Append blok berikut ke file instruksi harness (buat file hanya bila harness
memang membacanya; jangan membuat file instalasi liar):

```text
<!-- BEGIN BugHunt-skill contract -->
Untuk sesi hunt (direktori berisi scope.json/NEXT.md atau user meminta hunt):
muat <skills-dir>/bughunt-core/contract.md lebih dulu, lalu methods/ sesuai tabel
routing di kernel. Jangan menyalin aturan kontrak ke file ini — kontrak menang.
Gate berhenti resmi: python3 <skills-dir>/bughunt-core/scripts/hunt_gate.py .
<!-- END BugHunt-skill contract -->
```

Bila file instruksi sudah berisi blok yang sama, perbarui blok itu saja.

## Langkah 5 — adapter opsional (hook/plugin)

Adapter hanya pembungkus tipis; logika gate tetap di
`skills/bughunt-core/scripts/hunt_gate.py`. Pasang **hanya** bila harness punya
mekanisme hook/plugin dan user tidak keberatan.

| Adapter di repo | Dipasang ke | Fungsi |
|---|---|---|
| `adapters/pi/hunt-gate.ts` | `<agent-dir>/extensions/hunt-gate.ts` | settle hook pi: minta lanjut selama gate belum PASS |
| `adapters/opencode/hunt-gate.ts` | `<opencode>/plugins/hunt-gate.ts` | plugin OpenCode: prompt sesi idle selama gate belum PASS |
| `adapters/opencode/hunt-evidence.ts` | `<opencode>/plugins/hunt-evidence.ts` | rekam shell/webfetch ke `evidence.jsonl` |
| `adapters/commandcode/hunt-gate.mjs` | `<commandcode>/hooks/hunt-gate.mjs` + gabungkan `hooks.generated.json` ke settings | Stop hook: block sampai gate PASS |
| `adapters/claude/hunt-gate.py` + `hunt-gate.settings.json` | `~/.claude/hooks/hunt-gate.py` + **gabungkan** hook `Stop` ke `~/.claude/settings.json` | menahan sesi hunt auto sampai gate PASS; diam di sesi lain |
| `adapters/claude/hunt-evidence.py` + `hunt-evidence.settings.json` | `~/.claude/hooks/hunt-evidence.py` + hook `PostToolUse` | rekam Bash/PowerShell/WebFetch ke `evidence.jsonl` |

- **Harness tanpa adapter yang teruji:** jangan memaksakan. Lewati langkah ini
  dan catat di laporan: "tanpa adapter — gate dijalankan manual oleh agent/CI".
- Jangan menyalin adapter ke `<skills-dir>/`.
- Claude Code di Windows: pakai `"command": "<path python.exe>"`, `"args": ["<path hook>"]`.
- Claude Code melepas sesi setelah 8 kali ditahan berturut-turut tanpa memanggil tool; naikkan lewat
  env `CLAUDE_CODE_STOP_HOOK_BLOCK_CAP` bila perlu. Matikan sementara: `BUGHUNT_STOP_GATE=0`.
- Adapter yang bergantung pada lokasi `hunt_gate.py` mengharapkan
  `<skills-dir>/bughunt-core/scripts/` berada di bawah folder agent; verifikasi
  dengan sekali menjalankan gate pada direktori hunt atau `--help`.

## Langkah 6 — MCP (opsional)

Tanya user: *"Pasang 3 MCP server bawaan (email-bridge, burp-bridge,
captcha-bridge)? Butuh Node.js ≥ 18.17."* Bila ya, salin `mcp/` ke folder MCP
harness dan gabungkan snippet config sesuai format harness (lihat `mcp/README.md`;
contoh format per harness ada di `mcp/examples/pi.json`, `claude.json`,
`opencode.json`, `hermes.yaml` — ganti `{{HOME}}` dengan path nyata). Bila tidak,
lewati tanpa mengubah config user.

## Langkah 7 — verifikasi dan laporan

Wajib:

1. Pastikan `<skills-dir>/bughunt-core/SKILL.md` ada dan seluruh skill tersalin.
2. Jalankan pemeriksaan ringan dari Python yang dipakai user:

   ```bash
   python3 <skills-dir>/bughunt-core/scripts/hunt_gate.py --help
   ```

   Bila repo masih tersedia:

   ```bash
   python3 scripts/validate_pack.py
   ```

3. Laporkan ke user:
   - harness & path yang dipakai,
   - file/folder yang dibuat, disalin, atau dilewati (karena sudah ada),
   - adapter yang dipasang atau alasan dilewati,
   - MCP dipasang/dilewati,
   - satu baris status: adakah hook otomatis atau hanya aturan kernel.

Jangan menulis ringkasan panjang tentang isi skill; cukup status pemasangan.

## Upgrade

Untuk memperbarui: jalankan prompt ini lagi. Timpa hanya file paket (skill &
prompt) setelah konfirmasi; state hunt di direktori target tidak pernah disentuh.
Bila user tidak ingin ada yang tertimpa, mode aman: hanya tambah file yang belum
ada dan laporkan yang berbeda.

## Catatan

`install.sh` di root repo adalah **fallback/legacy** (untuk CI dan instalasi
non-AI). Cara utama tetap prompt ini. Adapter harness tertentu bisa berubah
mengikuti API harness; jangan mengklaim adapter berfungsi tanpa verifikasi.
