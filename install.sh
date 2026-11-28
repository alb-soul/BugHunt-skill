#!/usr/bin/env bash
# BugHunt-skill installer v1.2.1
# Pemakaian:
#   ./install.sh pi|opencode|claude|hermes|<path-agent-dir> [--force] [--dry-run] [--check] [--no-instructions]
#
# Aman: --force hanya menghapus skill/prompt yang memang milik paket ini,
# bukan seluruh isi direktori target.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "$SRC/VERSION" 2>/dev/null || echo "dev")"
TARGET_MODE="${1:-}"
[ "$#" -gt 0 ] && shift || true

FORCE=0
DRY=0
CHECK=0
WRITE_INSTRUCTIONS=1
for a in "$@"; do
  case "$a" in
    --force) FORCE=1 ;;
    --dry-run) DRY=1 ;;
    --check) CHECK=1 ;;
    --no-instructions) WRITE_INSTRUCTIONS=0 ;;
    *) echo "argumen tidak dikenal: $a" >&2; exit 2 ;;
  esac
done

if [ -z "$TARGET_MODE" ]; then
  cat >&2 <<'USAGE'
Gunakan: ./install.sh <target> [opsi]

  pi         DeepAI Code / pi  -> $PI_CODING_AGENT_DIR atau ~/.pi/agent
  opencode   -> ${XDG_CONFIG_HOME:-$HOME/.config}/opencode
  claude     -> ~/.claude
  hermes     -> ${HERMES_HOME:-$HOME/.hermes}   (skills + prompt wrappers)
  <path>     direktori agent gaya pi (skills/ prompts/ extensions/ AGENTS.md)

Opsi:
  --force             timpa hanya file milik paket (bukan seluruh direktori)
  --dry-run           lihat rencana
  --check             bandingkan instalasi dengan repo (tidak menulis)
  --no-instructions   jangan sentuh AGENTS.md/CLAUDE.md global
USAGE
  exit 2
fi

SKILLS_DIR=""; PROMPTS_DIR=""; AGENTS_PATH=""; EXT_DIR=""; HERMES_MODE=0
case "$TARGET_MODE" in
  pi)
    AGENT="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
    SKILLS_DIR="$AGENT/skills"; PROMPTS_DIR="$AGENT/prompts"
    AGENTS_PATH="$AGENT/AGENTS.md"; EXT_DIR="$AGENT/extensions"
    ;;
  opencode)
    OC="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
    SKILLS_DIR="$OC/skills"; PROMPTS_DIR="$OC/commands"
    AGENTS_PATH="$OC/AGENTS.md"; EXT_DIR=""
    ;;
  claude)
    CL="$HOME/.claude"
    SKILLS_DIR="$CL/skills"; PROMPTS_DIR="$CL/commands"
    AGENTS_PATH="$CL/CLAUDE.md"; EXT_DIR=""
    ;;
  hermes)
    H="${HERMES_HOME:-$HOME/.hermes}"
    SKILLS_DIR="$H/skills"; PROMPTS_DIR="$H/skills"
    AGENTS_PATH=""; EXT_DIR=""; HERMES_MODE=1
    ;;
  *)
    AGENT="$TARGET_MODE"
    SKILLS_DIR="$AGENT/skills"; PROMPTS_DIR="$AGENT/prompts"
    AGENTS_PATH="$AGENT/AGENTS.md"; EXT_DIR="$AGENT/extensions"
    ;;
esac

hint() { printf '  %s\n' "$1"; }

echo "BugHunt-skill v$VERSION -> $TARGET_MODE"
hint "skills   : $SKILLS_DIR"
hint "prompts  : $PROMPTS_DIR"
[ -n "$AGENTS_PATH" ] && hint "instruksi: $AGENTS_PATH"
[ -n "$EXT_DIR" ] && hint "extension: $EXT_DIR"
[ "$HERMES_MODE" -eq 1 ] && hint "mode     : Hermes (skills + generated prompt wrappers)"

# Daftar file milik paket (jangan pernah menghapus isi direktori lain).
PACK_SKILLS="$(cd "$SRC/skills" && find . -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort)"
PACK_PROMPTS="$(cd "$SRC/prompts" && find . -maxdepth 1 -type f -name '*.md' -printf '%f\n' | sort)"

backup_target() {
  [ -d "$1" ] || return 0
  [ -n "$(ls -A "$1" 2>/dev/null || true)" ] || return 0
  command -v tar >/dev/null 2>&1 || { echo "  (tar tidak ada; backup dilewati)"; return 0; }
  local dir="$HOME/.cache/bughunt"
  mkdir -p "$dir"
  local ts; ts="$(date -u +%Y%m%d-%H%M%S)"
  tar -czf "$dir/backup-$ts.tar.gz" -C "$1" . 2>/dev/null || true
  echo "  backup: $dir/backup-$ts.tar.gz"
}

# --check: bandingkan isi paket dengan instalasi, tanpa menulis.
if [ "$CHECK" -eq 1 ]; then
  if [ ! -d "$SKILLS_DIR" ]; then
    echo "!! $SKILLS_DIR tidak ada" >&2; exit 1
  fi
  echo
  echo "== drift check =="
  rc=0
  for d in $PACK_SKILLS; do
    if [ ! -d "$SKILLS_DIR/$d" ]; then
      echo "MISSING  skills/$d"; rc=1; continue
    fi
    if ! diff -rq "$SRC/skills/$d" "$SKILLS_DIR/$d" >/dev/null 2>&1; then
      echo "DRIFT    skills/$d"; rc=1
    fi
  done
  for f in $PACK_PROMPTS; do
    if [ -f "$PROMPTS_DIR/$f" ] && ! cmp -s "$SRC/prompts/$f" "$PROMPTS_DIR/$f"; then
      echo "DRIFT    prompts/$f"; rc=1
    fi
  done
  if [ "$HERMES_MODE" -eq 1 ]; then
    for f in $PACK_PROMPTS; do
      n="${f%.md}"
      if [ ! -f "$SKILLS_DIR/$n/SKILL.md" ]; then
        echo "MISSING  skills/$n (wrapper Hermes)"; rc=1
      fi
    done
  fi
  if [ -d "$SKILLS_DIR/_shared" ]; then
    echo "STALE    skills/_shared (layout v1.1.x) — hapus manual: rm -rf \"$SKILLS_DIR/_shared\""
  fi
  [ "$rc" -eq 0 ] && echo "OK: instalasi identik dengan repo (v$VERSION)"
  exit "$rc"
fi

# Refuse overwrite only when our own pack is already installed.
if [ "$FORCE" -eq 0 ] && [ -d "$SKILLS_DIR/bughunt-core" ]; then
  echo "!! $SKILLS_DIR sudah berisi BugHunt-skill. Jalankan ulang dengan --force (file paket ditimpa; skill lain tetap aman)." >&2
  exit 1
fi

run() {
  if [ "$DRY" -eq 1 ]; then echo "  [dry-run] $*"; else "$@"; fi
}

run mkdir -p "$SKILLS_DIR" "$PROMPTS_DIR"

if [ "$FORCE" -eq 1 ] && [ "$DRY" -eq 0 ]; then
  backup_target "$SKILLS_DIR"
  for d in $PACK_SKILLS; do rm -rf "${SKILLS_DIR:?}/$d"; done
  for f in $PACK_PROMPTS; do rm -f "${PROMPTS_DIR:?}/$f"; done
  if [ "$HERMES_MODE" -eq 1 ]; then
    for f in $PACK_PROMPTS; do
      n="${f%.md}"
      rm -rf "${SKILLS_DIR:?}/$n"
    done
  fi
fi

run cp -R "$SRC/skills/." "$SKILLS_DIR/"

if [ "$HERMES_MODE" -eq 1 ]; then
  # Hermes tidak membaca prompts/ sebagai slash command. Generate satu skill
  # tipis per prompt agar /hunt-full, /hunt-init, dst. benar-benar ada.
  if [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] generate Hermes skill wrappers dari prompts/*.md"
  else
    python3 "$SRC/scripts/make_hermes_skills.py" "$SRC/prompts" "$SKILLS_DIR"
  fi
else
  run cp -R "$SRC/prompts/." "$PROMPTS_DIR/"
fi

if [ -n "$EXT_DIR" ]; then
  run mkdir -p "$EXT_DIR"
  run cp -R "$SRC/extensions/." "$EXT_DIR/"
fi

# Instruksi global (append penanda agar tidak menimpa instruksi lain).
if [ "$WRITE_INSTRUCTIONS" -eq 1 ] && [ -n "$AGENTS_PATH" ]; then
  if [ -f "$AGENTS_PATH" ] && grep -q "BugHunt-skill" "$AGENTS_PATH" 2>/dev/null; then
    echo "  instruksi global sudah memuat BugHunt-skill, dilewati"
  elif [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] tulis $AGENTS_PATH (append)"
  else
    mkdir -p "$(dirname "$AGENTS_PATH")"
    {
      [ -f "$AGENTS_PATH" ] && { echo; echo "---"; echo; }
      echo "<!-- BugHunt-skill v$VERSION (portable). Skills: $SKILLS_DIR . Kontrak lengkap: $SRC/AGENTS.md -->"
      cat "$SRC/AGENTS.md"
    } >> "$AGENTS_PATH"
  fi
fi

echo
echo "Selesai. Langkah berikut:"
if [ "$HERMES_MODE" -eq 1 ]; then
  echo "  1) Mulai sesi baru di direktori target, lalu jalankan /hunt-init."
  echo "     hunt-init menulis .hermes.md/AGENTS.md di target supaya kontrak ikut terbaca."
  echo "  2) Atau daftarkan repo sebagai external dir:"
  echo "     skills: { external_dirs: [\"$SRC/skills\"] }"
  echo "  3) Cek drift kapan saja: ./install.sh hermes --check"
else
  echo "  1) (opsional) MCP: lihat mcp.example.json / mcp.opencode.json / mcp.hermes.yaml."
  echo "  2) Mulai sesi baru supaya skill terbaca."
  echo "  3) Cek: /hunt-full, /hunt-init, /hunt-gate (pi) atau rujuk skills/<nama>/SKILL.md."
fi
echo "  Probe audit manual: python3 \"$SKILLS_DIR/bughunt-core/scripts/probe_audit.py\" . --coverage"
