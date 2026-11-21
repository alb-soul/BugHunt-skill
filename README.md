# BugHunt-skill

**Status: STABLE — v1.1.0** · portable bug-hunting & security-research skill pack for AI agent harnesses.

39 skills + shared resources/templates/commands + prompt shortcuts + one enforcement extension. Satu sumber kebenaran, bisa dipasang ke DeepAI Code (pi), OpenCode, Claude Code, atau harness lain yang mendukung format skill `SKILL.md` (Agent Skills).

```
BugHunt-skill/
├── AGENTS.md              kontrak global (tanpa path absolut mesin)
├── VERSION               1.1.0
├── install.sh            pemasang multi-harness
├── mcp.example.json      contoh MCP (email-bridge, burp, jsmon) — ganti {{HOME}}
├── skills/
│   ├── <39 skill>/SKILL.md   (+ references/, scripts/ bila ada)
│   └── _shared/
│       ├── resources/    hunt-core, principal-engineer, flow-abuse-and-source-first,
│       │                 mdpsec-field-lessons, field-tips-2026-11, sast,
│       │                 bughunting-map, email-bridge, flaresolverr, hunt-news,
│       │                 scripting-conventions
│       ├── templates/    surface, PROBES, INJECTION-MAP, RECON-NOTES, NEXT, DEADENDS,
│       │                 RADAR, HUNT_LOG, PHASE0-INVENTORY
│       ├── commands/     38 command toolkit Agentic-Bug-Hunter (legacy, script-based;
│       │                 butuh ~/Tools/Agentic-Bug-Hunter)
│       ├── scripts/      probe_audit.py (pemeriksa ledger OPEN/coverage)
│       ├── opencode-ops-agents.md
│       └── THIRD-PARTY-NOTICE.md
├── prompts/              11 shortcut: hunt-full, hunt-all, hunt-clientside,
│                         hunt-serverside, hunt-init, hunt-resume, hunt-verify,
│                         bughunting, account, mapping, update-bughunting-skills
└── extensions/hunt-gate.ts   penegak "jangan berhenti sebelum semua probe dijalankan" (pi)
```

## Kenapa isinya disusun begini

- **Evidence-first.** Setiap baris kerja berakhir sebagai status di `PROBES.md` (`HIT`/`DEAD`/`N-A`/`OPEN`) dengan bukti — bukan "sudah dicek" tanpa jejak.
- **Anti-miss.** Matriks M1–M17 (bypass 401/403 7 kategori, 12 sumbu input validation, BTF inline, closeout coverage audit) supaya tidak cuma menguji "titik akhir alur".
- **Anti-overclaim.** 4-rung proof (R1 reach → R2 primitive → R3 impact → **R4 delivery**), So-What test, bucket DIG/CANDIDATE/NA/MERGED, gate rate-limit & SSRF, dedupe/material contribution.
- **Field-proven 2026-11.** `hunt-ssti` (SSTI recon→RCE) dan `hunt-parser-bypass` (static-extension 401, `/.&./`, command WAF obfuscation, OTP email normalization, prototype pollution polyglot) + `field-tips-2026-11.md` dengan sitasi thread X.
- **Portabel.** Semua rujukan relatif terhadap direktori skill (`../_shared/...`). Tidak ada path absolut mesin di dalam skill.

## Instalasi

```bash
git clone https://github.com/alb-soul/BugHunt-skill.git
cd BugHunt-skill
./install.sh pi          # DeepAI Code / pi  (butuh PI_CODING_AGENT_DIR atau ~/.pi/agent)
./install.sh opencode    # ~/.config/opencode
./install.sh claude      # ~/.claude  (skills/ + commands/)
./install.sh /custom/agent/dir
```

`install.sh` menolak menimpa target non-kosong kecuali `--force`. Tambahkan `--dry-run` untuk melihat rencana.

### Pemetaan per harness

| Harness | skills | prompts/commands | instruksi global | extension |
|---|---|---|---|---|
| DeepAI Code / pi | `<agent-dir>/skills/` | `<agent-dir>/prompts/` | `<agent-dir>/AGENTS.md` | `<agent-dir>/extensions/` |
| OpenCode | `~/.config/opencode/skills/` | `~/.config/opencode/command/` | `~/.config/opencode/AGENTS.md` | — |
| Claude Code | `~/.claude/skills/` | `~/.claude/commands/` | `~/.claude/CLAUDE.md` | — |
| Harness lain | `<skills-dir>/<nama>/SKILL.md` | sesuai mekanisme prompt-nya | sesuai kontrak instruksinya | — |

Untuk harness yang tidak mendukung extension, aturan anti-berhenti tetap jalan lewat `AGENTS.md` + `probe_audit.py` yang dipanggil manual (`/hunt-gate` di pi, atau langsung `python skills/_shared/scripts/probe_audit.py . --coverage`).

### MCP (opsional)

`mcp.example.json` adalah contoh untuk pi (`mcp.json` di agent dir) dan klien lain dengan format `mcpServers`. Ganti `{{HOME}}` dan path Burp sesuai mesinmu. `email-bridge` hanya dipakai pada fase akun uji (last resort) setelah gate `UNAUTH_EXHAUSTED`; `flaresolverr` bukan MCP (Docker `:8191`, lihat `skills/_shared/resources/flaresolverr.md`).

## Cara pakai

| Mau apa | Perintah (pi) | Di harness lain |
|---|---|---|
| pipeline penuh | `/hunt-full <path-recon>` | minta "jalankan hunt-full sesuai `prompts/hunt-full.md`" |
| scaffold ledger | `/hunt-init <dir>` | idem |
| lanjut sesi lama | `/hunt-resume <dir>` | idem |
| verifikasi temuan | `/hunt-verify <path>` | idem |
| audit baris terbuka | `/hunt-gate` | `python skills/_shared/scripts/probe_audit.py . --coverage` |
| paksa satu skill | `/skill:<nama>` | rujuk `skills/<nama>/SKILL.md` |

Alur ringkas: **recon → access → sweep → closeout (coverage) → critical → triage (So-What + 4-rung) → validate/escalate → independent verify → triage gate → dedupe**.

## Update & sinkron

```bash
git pull
./install.sh pi --force
```

Skill aktif dibaca saat harness start; setelah menyalin ulang, mulai sesi baru (pi: `/reload` di TUI; DeepAI Code: New chat; Claude Code: sesi baru).

## Atribusi & lisensi

Sebagian skill diturunkan dari koleksi publik; lihat `skills/_shared/THIRD-PARTY-NOTICE.md` untuk daftar upstream, padanan nama, dan catatan routing. Materi field-proven diringkas di `skills/_shared/resources/mdpsec-field-lessons.md` dengan atribusi ke `github.com/mdpsec/bug-bounty-hunting-prompts` (MIT) dan `blackboxarena.ai`. Tips lapangan 2026-11 diringkas di `skills/_shared/resources/field-tips-2026-11.md` dengan atribusi ke thread X masing-masing penulis (lihat tabel sumber di file).

## Penggunaan yang sah

Gunakan hanya pada target yang **authorized** dan sesuai scope program bug bounty. Jangan menyerang aset pihak ketiga, jangan melakukan DoS jaringan/volumetrik, jangan mengeksfiltrasi data massal, dan jangan meninggalkan perubahan state pada target. PoC minimal; data pengguna diredaksi.
