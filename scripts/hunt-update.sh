#!/usr/bin/env bash
# hunt-update — tarik update repo + reinstall skill/plugin/command OpenCode.
# Pemakaian: hunt-update   (bisa dari mana saja)
set -euo pipefail

REPO="${HUNT_REPO:-$HOME/Tools/BugHunt-skill}"
cd "$REPO"

echo "[hunt-update] repo: $REPO"
if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "[hunt-update] WARN: ada perubahan lokal yang belum di-commit; pull mungkin gagal."
fi

# Hindari instalasi ganda bila post-merge hook aktif.
HUNT_UPDATE=1 git pull --ff-only

echo "[hunt-update] install opencode"
./install.sh opencode --force

echo "[hunt-update] verifikasi"
./install.sh opencode --check
python3 scripts/sync_contract.py --check
python3 scripts/validate_pack.py >/dev/null

echo "[hunt-update] reload OpenCode"
opencode reload >/dev/null 2>&1 || true

echo "[hunt-update] selesai. Sesi hunt yang sedang berjalan: /reload atau mulai sesi baru."
