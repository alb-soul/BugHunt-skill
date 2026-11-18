#!/usr/bin/env bash
# BugHunt-skill installer v1.0.0-stable
# Pemakaian:
#   ./install.sh pi|opencode|claude|<path-agent-dir> [--force] [--dry-run]
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_MODE="${1:-}"
shift || true

FORCE=0
DRY=0
for a in "$@"; do
  case "$a" in
    --force) FORCE=1 ;;
    --dry-run) DRY=1 ;;
    *) echo "argumen tidak dikenal: $a" >&2; exit 2 ;;
  esac
done

if [ -z "$TARGET_MODE" ]; then
  cat >&2 <<'USAGE'
Gunakan: ./install.sh <target>

  pi         DeepAI Code / pi  -> $PI_CODING_AGENT_DIR atau ~/.pi/agent
  opencode   -> ${XDG_CONFIG_HOME:-$HOME/.config}/opencode
  claude     -> ~/.claude
  <path>     direktori agent gaya pi (skills/ prompts/ extensions/ AGENTS.md)

Opsi: --force (timpa), --dry-run (lihat rencana)
USAGE
  exit 2
fi

SKILLS_DIR=""; PROMPTS_DIR=""; AGENTS_PATH=""; EXT_DIR=""; PROMPTS_SUB=""
case "$TARGET_MODE" in
  pi)
    AGENT="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
    SKILLS_DIR="$AGENT/skills"; PROMPTS_DIR="$AGENT/prompts"; PROMPTS_SUB="prompts"
    AGENTS_PATH="$AGENT/AGENTS.md"; EXT_DIR="$AGENT/extensions"
    ;;
  opencode)
    OC="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
    SKILLS_DIR="$OC/skills"; PROMPTS_DIR="$OC/command"; PROMPTS_SUB="command"
    AGENTS_PATH="$OC/AGENTS.md"; EXT_DIR=""
    ;;
  claude)
    CL="$HOME/.claude"
    SKILLS_DIR="$CL/skills"; PROMPTS_DIR="$CL/commands"; PROMPTS_SUB="commands"
    AGENTS_PATH="$CL/CLAUDE.md"; EXT_DIR=""
    ;;
  *)
    AGENT="$TARGET_MODE"
    SKILLS_DIR="$AGENT/skills"; PROMPTS_DIR="$AGENT/prompts"; PROMPTS_SUB="prompts"
    AGENTS_PATH="$AGENT/AGENTS.md"; EXT_DIR="$AGENT/extensions"
    ;;
esac

hint() { printf '  %s\n' "$1"; }

echo "BugHunt-skill -> $TARGET_MODE"
hint "skills   : $SKILLS_DIR"
hint "prompts  : $PROMPTS_DIR"
hint "instruksi: $AGENTS_PATH"
[ -n "$EXT_DIR" ] && hint "extension: $EXT_DIR"

if [ -d "$SKILLS_DIR" ] && [ -n "$(ls -A "$SKILLS_DIR" 2>/dev/null)" ] && [ "$FORCE" -eq 0 ]; then
  echo "!! $SKILLS_DIR sudah berisi. Jalankan ulang dengan --force untuk menimpa (isi lama akan dihapus)." >&2
  exit 1
fi

run() {
  if [ "$DRY" -eq 1 ]; then echo "  [dry-run] $*"; else "$@"; fi
}

run mkdir -p "$SKILLS_DIR" "$PROMPTS_DIR"
if [ "$FORCE" -eq 1 ] && [ "$DRY" -eq 0 ]; then
  rm -rf "$SKILLS_DIR"/* "$PROMPTS_DIR"/* 2>/dev/null || true
fi

run cp -R "$SRC/skills/." "$SKILLS_DIR/"
run cp -R "$SRC/prompts/." "$PROMPTS_DIR/"

if [ -n "$EXT_DIR" ]; then
  run mkdir -p "$EXT_DIR"
  run cp -R "$SRC/extensions/." "$EXT_DIR/"
fi

# instruksi global (append penanda agar tidak menimpa instruksi lain)
if [ -f "$AGENTS_PATH" ] && grep -q "BugHunt-skill" "$AGENTS_PATH" 2>/dev/null; then
  echo "  instruksi global sudah memuat BugHunt-skill, dilewati"
else
  if [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] tulis $AGENTS_PATH (append)"
  else
    mkdir -p "$(dirname "$AGENTS_PATH")"
    {
      [ -f "$AGENTS_PATH" ] && { echo; echo "---"; echo; }
      echo "<!-- BugHunt-skill v1.0.0-stable (portable). Skills: $SKILLS_DIR . Kontrak lengkap ada di file ini juga: $SRC/AGENTS.md -->"
      cat "$SRC/AGENTS.md"
    } >> "$AGENTS_PATH"
  fi
fi

echo
echo "Selesai. Langkah berikut:"
echo "  1) (opsional) MCP: salin mcp.example.json -> mcp.json di agent dir, ganti {{HOME}}."
echo "  2) Mulai sesi baru supaya skill terbaca (pi: /reload di TUI; DeepAI Code: New chat)."
echo "  3) Cek: /hunt-full, /hunt-init, /hunt-gate (pi) atau rujuk skills/<nama>/SKILL.md (harness lain)."
echo "  Probe audit manual: python \"$SKILLS_DIR/_shared/scripts/probe_audit.py\" . --coverage"
