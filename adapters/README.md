# adapters — pembungkus khas harness (opsional)

Adapter **tidak** berisi logika hunt. Semua keputusan ada di
`skills/bughunt-core/scripts/probe_audit.py` / `hunt_gate.py`; adapter hanya
memanggil gate dan menerjemahkan hasilnya ke API hook/plugin harness.

Pasang hanya bila harness punya API hook/plugin dan user mau penegakan otomatis.
Tanpa adapter, kernel tetap mewajibkan agent menjalankan `hunt_gate.py`; yang
hilang hanyalah penahan otomatis saat sesi mau ditutup.

| Folder | Isi | Dipasang ke (contoh) |
|---|---|---|
| `pi/` | `hunt-gate.ts` — settle hook (`agent_before_settle`) | `<agent-dir>/extensions/` |
| `opencode/` | `hunt-gate.ts` (plugin idle) + `hunt-evidence.ts` | `<opencode>/plugins/` |
| `commandcode/` | `hunt-gate.mjs` — Stop hook | `<commandcode>/hooks/` |
| `claude/` | `hunt-gate.py` + `hunt-gate.settings.json` — hook `Stop` (menahan sesi auto sampai gate PASS); `hunt-evidence.py` + `hunt-evidence.settings.json` — hook `PostToolUse` | `~/.claude/hooks/` + gabungkan ke `~/.claude/settings.json` |

Kontrak adapter:

1. Panggil `hunt_gate.py <dir> --json --no-write` (atau `--allow-residual` bila
   kebijakan residual diizinkan).
2. `gate == "PASS"` → izinkan sesi selesai.
3. `gate != "PASS"` → keluarkan pesan singkat berisi item yang tersisa dan minta
   agent lanjut; jangan pernah menulis ringkasan/selesai.
4. Gagal menjalankan Python/gate = **tidak lolos** (fail-closed), bukan bersih.
   Pengecualian: hook `Stop` Claude terpasang global, jadi saat error ia diam (tidak mengunci sesi
   lain); ia juga tidak pernah menulis PASS.
5. Hanya aktif di sesi hunt mode auto; sesi biasa, `/bughunting` interaktif, permintaan berhenti,
   dan pertanyaan user tidak ditahan.

Hasil gate bisa berubah antar versi (lihat `probe_audit.py --json`). Bila API
harness berubah, perbaiki adapter-nya saja; core tidak perlu disentuh. Adapter
baru untuk harness lain cukup mengikuti kontrak di atas.
