#!/usr/bin/env bash
# BugHunt-skill installer (versi mengikuti file VERSION)
# CATATAN: ini installer SKRIP (fallback/legacy + dipakai CI). Cara utama yang
# direkomendasikan: minta AI membaca INSTALL.md dan memasang sesuai harness.
# Pemakaian:
#   ./install.sh pi|opencode|claude|hermes|<path-agent-dir> [--force] [--dry-run] [--check] [--no-instructions] [--no-mcp]
#
# Aman: --force hanya menghapus skill/prompt yang memang milik paket ini,
# bukan seluruh isi direktori target.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "$SRC/VERSION" 2>/dev/null || echo "dev")"
TARGET_MODE=""
FORCE=0
DRY=0
CHECK=0
WRITE_INSTRUCTIONS=1
INSTALL_MCP=1

usage() {
  cat >&2 <<'USAGE'
Gunakan: ./install.sh <target> [opsi]

  INSTALLER SKRIP (fallback/legacy). Cara utama: beri AI prompt "install dan
  pasang skill dari repo ini" — AI membaca INSTALL.md dan menyesuaikan harness.
  Skrip ini dipertahankan untuk CI dan instalasi non-AI yang deterministik.

  pi         DeepAI Code / pi  -> $PI_CODING_AGENT_DIR atau ~/.pi/agent
  opencode   -> ${XDG_CONFIG_HOME:-$HOME/.config}/opencode
  claude     -> ~/.claude
  hermes     -> ${HERMES_HOME:-$HOME/.hermes}   (skills + prompt wrappers)
  commandcode -> ${COMMANDCODE_DIR:-$HOME/.commandcode} (skills + commands + Stop hook)
  <path>     direktori agent gaya pi (skills/ prompts/ extensions/ AGENTS.md)
             bila <path>/commands ada, prompts juga disalin ke sana (slash command)

Opsi:
  -h, --help          tampilkan bantuan ini
  --force             timpa hanya file milik paket (bukan seluruh direktori)
  --dry-run           lihat rencana
  --check             bandingkan instalasi dengan repo (tidak menulis)
  --no-instructions   jangan sentuh AGENTS.md/CLAUDE.md global
  --no-mcp            jangan pasang MCP server (email-bridge, burp-bridge, captcha-bridge, hackerone)
USAGE
}

for a in "$@"; do
  case "$a" in
    -h|--help) usage; exit 0 ;;
    --force) FORCE=1 ;;
    --dry-run) DRY=1 ;;
    --check) CHECK=1 ;;
    --no-instructions) WRITE_INSTRUCTIONS=0 ;;
    --no-mcp) INSTALL_MCP=0 ;;
    --*) echo "argumen tidak dikenal: $a" >&2; usage; exit 2 ;;
    *)
      if [ -z "$TARGET_MODE" ]; then
        TARGET_MODE="$a"
      else
        echo "target ganda: $TARGET_MODE dan $a" >&2
        exit 2
      fi
      ;;
  esac
done

if [ -z "$TARGET_MODE" ]; then usage; exit 2; fi

SKILLS_DIR=""; PROMPTS_DIR=""; COMMANDS_DIR=""; AGENTS_PATH=""; EXT_DIR=""; PLUGINS_DIR=""; HOOKS_DIR=""; HERMES_MODE=0; MCP_DIR=""; MCP_FORMAT="mcpServers"
case "$TARGET_MODE" in
  pi)
    AGENT="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
    SKILLS_DIR="$AGENT/skills"; PROMPTS_DIR="$AGENT/prompts"
    AGENTS_PATH="$AGENT/AGENTS.md"; EXT_DIR="$AGENT/extensions"; MCP_DIR="$AGENT/mcp"
    if [ -d "$AGENT/command" ]; then COMMANDS_DIR="$AGENT/command"
    elif [ -d "$AGENT/commands" ]; then COMMANDS_DIR="$AGENT/commands"; fi
    ;;
  opencode)
    OC="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
    SKILLS_DIR="$OC/skills"; PROMPTS_DIR="$OC/commands"
    AGENTS_PATH="$OC/AGENTS.md"; EXT_DIR=""; PLUGINS_DIR="$OC/plugins"; MCP_DIR="$OC/mcp"; MCP_FORMAT="opencode"
    ;;
  claude)
    CL="$HOME/.claude"
    SKILLS_DIR="$CL/skills"; PROMPTS_DIR="$CL/commands"
    AGENTS_PATH="$CL/CLAUDE.md"; EXT_DIR=""; MCP_DIR="$CL/mcp"; MCP_FORMAT="claude"
    ;;
  hermes)
    H="${HERMES_HOME:-$HOME/.hermes}"
    SKILLS_DIR="$H/skills"; PROMPTS_DIR="$H/skills"
    AGENTS_PATH=""; EXT_DIR=""; HERMES_MODE=1; MCP_DIR="$H/mcp"; MCP_FORMAT="hermes"
    ;;
  commandcode)
    CC="${COMMANDCODE_DIR:-$HOME/.commandcode}"
    SKILLS_DIR="$CC/skills"; PROMPTS_DIR="$CC/commands"
    AGENTS_PATH="$CC/AGENTS.md"; HOOKS_DIR="$CC/hooks"; MCP_DIR="$CC/mcp"; MCP_FORMAT="mcpServers"
    ;;
  *)
    AGENT="$TARGET_MODE"
    SKILLS_DIR="$AGENT/skills"; PROMPTS_DIR="$AGENT/prompts"
    AGENTS_PATH="$AGENT/AGENTS.md"; EXT_DIR="$AGENT/extensions"; MCP_DIR="$AGENT/mcp"
    # Harness seperti DeepAI Code (/commands) dan opencode memakai folder commands/.
    # Pasang hanya ke folder yang MEMANG SUDAH ADA; jangan bikin folder baru.
    if [ -d "$AGENT/command" ]; then COMMANDS_DIR="$AGENT/command"
    elif [ -d "$AGENT/commands" ]; then COMMANDS_DIR="$AGENT/commands"; fi
    ;;
esac
MCP_SERVERS="email-bridge burp-bridge captcha-bridge hackerone"
[ -d "$SRC/mcp" ] || INSTALL_MCP=0

hint() { printf '  %s\n' "$1"; }

echo "BugHunt-skill v$VERSION -> $TARGET_MODE"
hint "skills   : $SKILLS_DIR"
hint "prompts  : $PROMPTS_DIR"
[ -n "$AGENTS_PATH" ] && hint "instruksi: $AGENTS_PATH"
[ -n "$EXT_DIR" ] && hint "extension: $EXT_DIR"
[ -n "$PLUGINS_DIR" ] && hint "plugin   : $PLUGINS_DIR (hunt-evidence)"
[ -n "$HOOKS_DIR" ] && hint "hooks    : $HOOKS_DIR (hunt-gate)"
[ -n "$COMMANDS_DIR" ] && hint "commands : $COMMANDS_DIR (slash command)"
[ "$INSTALL_MCP" -eq 1 ] && hint "mcp      : $MCP_DIR ($MCP_SERVERS)"
[ "$HERMES_MODE" -eq 1 ] && hint "mode     : Hermes (skills + generated prompt wrappers)"

# Daftar file milik paket (jangan pernah menghapus isi direktori lain).
PACK_SKILLS="$(cd "$SRC/skills" && for d in */; do printf '%s\n' "${d%/}"; done | sort)"
PACK_PROMPTS="$(cd "$SRC/prompts" && for f in *.md; do [ -f "$f" ] && printf '%s\n' "$f"; done | sort)"

backup_target() {
  [ -d "$1" ] || return 0
  [ -n "$(ls -A "$1" 2>/dev/null || true)" ] || return 0
  command -v tar >/dev/null 2>&1 || { echo "  !! tar tidak ada; backup gagal" >&2; return 1; }
  local dir="$HOME/.cache/bughunt"
  mkdir -p "$dir"
  local label ts
  label="$(basename "$1")"
  ts="$(date -u +%Y%m%d-%H%M%S)-$$-$label"
  if ! tar --exclude=node_modules -czf "$dir/backup-$ts.tar.gz" -C "$1" . 2>/dev/null; then
    echo "  !! backup gagal: $1" >&2
    return 1
  fi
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
  if [ "$HERMES_MODE" -eq 0 ]; then
    for f in $PACK_PROMPTS; do
      if [ ! -f "$PROMPTS_DIR/$f" ]; then
        echo "MISSING  prompts/$f"; rc=1
      elif ! cmp -s "$SRC/prompts/$f" "$PROMPTS_DIR/$f"; then
        echo "DRIFT    prompts/$f"; rc=1
      fi
    done
  fi
  if [ "$HERMES_MODE" -eq 1 ]; then
    for f in $PACK_PROMPTS; do
      n="${f%.md}"
      if [ ! -f "$SKILLS_DIR/$n/SKILL.md" ]; then
        echo "MISSING  skills/$n (wrapper Hermes)"; rc=1
      fi
    done
  elif [ -n "$COMMANDS_DIR" ]; then
    for f in $PACK_PROMPTS; do
      if [ ! -f "$COMMANDS_DIR/$f" ]; then
        echo "MISSING  commands/$f"; rc=1
      elif ! cmp -s "$SRC/prompts/$f" "$COMMANDS_DIR/$f"; then
        echo "DRIFT    commands/$f"; rc=1
      fi
    done
  fi
  if [ "$INSTALL_MCP" -eq 1 ]; then
    for m in $MCP_SERVERS; do
      if [ ! -d "$MCP_DIR/$m" ]; then
        echo "MISSING  mcp/$m"; rc=1; continue
      fi
      if ! diff -rq -x node_modules "$SRC/mcp/$m" "$MCP_DIR/$m" >/dev/null 2>&1; then
        echo "DRIFT    mcp/$m"; rc=1
      fi
    done
  fi
  if [ -n "$PLUGINS_DIR" ]; then
    for f in "$SRC"/adapters/opencode/*; do
      [ -f "$f" ] || continue
      b="$(basename "$f")"
      if [ ! -f "$PLUGINS_DIR/$b" ]; then
        echo "MISSING  plugins/$b"; rc=1
      elif ! cmp -s "$f" "$PLUGINS_DIR/$b"; then
        echo "DRIFT    plugins/$b"; rc=1
      fi
    done
  fi
  if [ -n "$HOOKS_DIR" ]; then
    for f in "$SRC"/adapters/commandcode/*.mjs; do
      [ -f "$f" ] || continue
      b="$(basename "$f")"
      if [ ! -f "$HOOKS_DIR/$b" ]; then
        echo "MISSING  hooks/$b"; rc=1
      elif ! cmp -s "$f" "$HOOKS_DIR/$b"; then
        echo "DRIFT    hooks/$b"; rc=1
      fi
    done
  fi
  if [ -d "$SKILLS_DIR/_shared" ]; then
    echo "STALE    skills/_shared (layout v1.1.x) — hapus manual: rm -rf \"$SKILLS_DIR/_shared\""
  fi
  if [ -n "$AGENTS_PATH" ] && [ -f "$AGENTS_PATH" ] && grep -qF "BugHunt-skill" "$AGENTS_PATH" 2>/dev/null; then
    if ! grep -qF "<!-- BEGIN BugHunt-skill contract -->" "$AGENTS_PATH"; then
      echo "STALE    instruksi global (blok lama; install ulang tanpa --no-instructions)"; rc=1
    fi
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
  backup_target "$SKILLS_DIR" || exit 1
  if [ -n "$PROMPTS_DIR" ]; then backup_target "$PROMPTS_DIR" || exit 1; fi
  if [ -n "$COMMANDS_DIR" ] && [ "$COMMANDS_DIR" != "$PROMPTS_DIR" ]; then
    backup_target "$COMMANDS_DIR" || exit 1
  fi
  if [ -n "$HOOKS_DIR" ]; then backup_target "$HOOKS_DIR" || exit 1; fi
  if [ -n "$PLUGINS_DIR" ]; then backup_target "$PLUGINS_DIR" || exit 1; fi
  if [ -n "$MCP_DIR" ]; then backup_target "$MCP_DIR" || exit 1; fi
  for d in $PACK_SKILLS; do rm -rf "${SKILLS_DIR:?}/$d"; done
  for f in $PACK_PROMPTS; do rm -f "${PROMPTS_DIR:?}/$f"; done
  if [ -n "$COMMANDS_DIR" ] && [ "$COMMANDS_DIR" != "$PROMPTS_DIR" ]; then
    for f in $PACK_PROMPTS; do rm -f "${COMMANDS_DIR:?}/$f"; done
  fi
  if [ "$HERMES_MODE" -eq 1 ]; then
    for f in $PACK_PROMPTS; do
      n="${f%.md}"
      rm -rf "${SKILLS_DIR:?}/$n"
    done
  fi
  if [ -n "$HOOKS_DIR" ]; then
    for f in "$SRC"/adapters/commandcode/*.mjs; do
      [ -f "$f" ] && rm -f "${HOOKS_DIR:?}/$(basename "$f")"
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
  if [ -n "$COMMANDS_DIR" ] && [ "$COMMANDS_DIR" != "$PROMPTS_DIR" ]; then
    run mkdir -p "$COMMANDS_DIR"
    run cp -R "$SRC/prompts/." "$COMMANDS_DIR/"
  fi
fi

if [ -n "$EXT_DIR" ]; then
  run mkdir -p "$EXT_DIR"
  for f in "$SRC"/adapters/pi/*.ts; do
    [ -f "$f" ] && run cp "$f" "$EXT_DIR/"
  done
fi
if [ -n "$PLUGINS_DIR" ]; then
  run mkdir -p "$PLUGINS_DIR"
  run cp -R "$SRC/adapters/opencode/." "$PLUGINS_DIR/"
fi
if [ -n "$HOOKS_DIR" ]; then
  run mkdir -p "$HOOKS_DIR"
  for f in "$SRC"/adapters/commandcode/*.mjs; do
    [ -f "$f" ] && run cp "$f" "$HOOKS_DIR/"
  done
fi

# ---------------------------------------------------------------- MCP servers
# Path yang dipakai harness: bila target ada di drive Windows (/mnt/c/...) dan
# installer dijalankan dari WSL, harness-nya Windows -> pakai path Windows.
native_path() {
  case "$1" in
    /mnt/[a-z]/*) if command -v wslpath >/dev/null 2>&1; then wslpath -w "$1"; return; fi ;;
  esac
  printf '%s' "$1"
}
json_esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

write_mcp_snippet() {
  local eb bb cb hb out
  eb="$(json_esc "$(native_path "$MCP_DIR/email-bridge/server.mjs")")"
  bb="$(json_esc "$(native_path "$MCP_DIR/burp-bridge/server.mjs")")"
  cb="$(json_esc "$(native_path "$MCP_DIR/captcha-bridge/server.mjs")")"
  hb="$(json_esc "$(native_path "$MCP_DIR/hackerone/server.py")")"
  case "$MCP_FORMAT" in
    opencode)
      out="$MCP_DIR/mcp.generated.json"
      cat > "$out" <<EOF
{
  "\$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "email-bridge": { "type": "local", "command": ["node", "$eb"] },
      "burp": { "type": "local", "command": ["node", "$bb"] },
      "captcha-bridge": { "type": "local", "command": ["node", "$cb"] },
      "hackerone": { "type": "local", "command": ["python3", "$hb"] }
    }
  }
}
EOF
      ;;
    hermes)
      out="$MCP_DIR/mcp.generated.yaml"
      cat > "$out" <<EOF
# Tempel ke ~/.hermes/config.yaml
mcp_servers:
  email-bridge:
    command: "node"
    args: ["$eb"]
    timeout: 300
  burp:
    command: "node"
    args: ["$bb"]
    timeout: 300
  captcha-bridge:
    command: "node"
    args: ["$cb"]
    timeout: 300
  hackerone:
    command: "python3"
    args: ["$hb"]
    timeout: 120
EOF
      ;;
    *)
      out="$MCP_DIR/mcp.generated.json"
      cat > "$out" <<EOF
{
  "mcpServers": {
    "email-bridge": { "command": "node", "args": ["$eb"] },
    "burp": { "command": "node", "args": ["$bb"] },
    "captcha-bridge": { "command": "node", "args": ["$cb"] },
    "hackerone": { "command": "python3", "args": ["$hb"] }
  }
}
EOF
      ;;
  esac
  echo "  config MCP siap-tempel: $out"
  if [ "$MCP_FORMAT" = "claude" ]; then
    echo "  daftar ke Claude Code (scope user):"
    echo "    claude mcp add --scope user email-bridge -- node \"$(native_path "$MCP_DIR/email-bridge/server.mjs")\""
    echo "    claude mcp add --scope user burp -- node \"$(native_path "$MCP_DIR/burp-bridge/server.mjs")\""
    echo "    claude mcp add --scope user captcha-bridge -- node \"$(native_path "$MCP_DIR/captcha-bridge/server.mjs")\""
    echo "    claude mcp add --scope user hackerone -- python3 \"$(native_path "$MCP_DIR/hackerone/server.py")\"   # Windows: path python.exe lengkap"
  fi
}

write_hook_snippet() {
  [ -n "$HOOKS_DIR" ] || return 0
  local hook cmd out
  hook="$(native_path "$HOOKS_DIR/hunt-gate.mjs")"
  cmd="node \"$hook\""
  out="$HOOKS_DIR/hooks.generated.json"
  if [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] tulis snippet Stop hook ke $out"
    return 0
  fi
  cat > "$out" <<EOF
{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          { "type": "command", "command": "$(json_esc "$cmd")", "timeout": 200 }
        ]
      }
    ]
  }
}
EOF
  echo "  snippet Stop hook: $out (gabungkan ke settings.json)"
}

install_mcp() {
  [ "$INSTALL_MCP" -eq 1 ] || return 0
  local m
  for m in $MCP_SERVERS; do
    if [ "$DRY" -eq 1 ]; then
      echo "  [dry-run] salin mcp/$m -> $MCP_DIR/$m (tanpa node_modules)"
      continue
    fi
    mkdir -p "$MCP_DIR/$m"
    if command -v tar >/dev/null 2>&1; then
      (cd "$SRC/mcp/$m" && tar --exclude=node_modules -cf - .) | (cd "$MCP_DIR/$m" && tar -xf -)
    else
      cp -R "$SRC/mcp/$m/." "$MCP_DIR/$m/"
    fi
  done
  if [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] npm ci --omit=dev di $MCP_DIR/email-bridge (burp-bridge tanpa dependency)"
    echo "  [dry-run] tulis snippet config MCP ke $MCP_DIR"
    return 0
  fi
  if command -v npm >/dev/null 2>&1; then
    local npm_cmd="install"
    [ -f "$MCP_DIR/email-bridge/package-lock.json" ] && npm_cmd="ci"
    if (cd "$MCP_DIR/email-bridge" && npm "$npm_cmd" --omit=dev --no-audit --no-fund --silent >/dev/null 2>&1); then
      echo "  email-bridge: dependency terpasang (npm $npm_cmd)"
    else
      echo "  !! npm $npm_cmd gagal di $MCP_DIR/email-bridge — jalankan manual"
    fi
  else
    echo "  !! npm tidak ditemukan: jalankan 'npm ci --omit=dev' di $MCP_DIR/email-bridge (burp-bridge tidak butuh)"
  fi
  write_mcp_snippet
}

install_mcp
write_hook_snippet

# Instruksi global: blok ber-marker, diganti utuh saat reinstall.
BEGIN_MARK="<!-- BEGIN BugHunt-skill contract -->"
END_MARK="<!-- END BugHunt-skill contract -->"
if [ "$WRITE_INSTRUCTIONS" -eq 1 ] && [ -n "$AGENTS_PATH" ]; then
  BLOCK="$(mktemp)"
  {
    echo "$BEGIN_MARK"
    echo "<!-- BugHunt-skill v$VERSION (portable). Skills: $SKILLS_DIR . Kontrak lengkap: $SRC/AGENTS.md -->"
    cat "$SRC/AGENTS.md"
    echo "$END_MARK"
  } > "$BLOCK"

  if [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] tulis/ganti blok kontrak di $AGENTS_PATH"
  elif [ ! -f "$AGENTS_PATH" ]; then
    mkdir -p "$(dirname "$AGENTS_PATH")"
    mv "$BLOCK" "$AGENTS_PATH"
    echo "  instruksi global: blok kontrak ditulis (v$VERSION)"
  elif grep -qF "$BEGIN_MARK" "$AGENTS_PATH"; then
    TMP="$(mktemp)"
    awk -v b="$BEGIN_MARK" -v e="$END_MARK" '$0==b {skip=1; next} $0==e {skip=0; next} !skip {print}' "$AGENTS_PATH" > "$TMP"
    cat "$BLOCK" >> "$TMP"
    mv "$TMP" "$AGENTS_PATH"
    echo "  instruksi global: blok kontrak diperbarui (v$VERSION)"
  elif grep -qF "<!-- BugHunt-skill" "$AGENTS_PATH"; then
    # Format lama tidak punya END marker: jangan pangkas ekor file user.
    TMP="$(mktemp)"
    cat "$AGENTS_PATH" > "$TMP"
    printf '\n\n' >> "$TMP"
    cat "$BLOCK" >> "$TMP"
    mv "$TMP" "$AGENTS_PATH"
    echo "  instruksi global: blok lama dipertahankan + blok baru ditambahkan (v$VERSION)"
  else
    { [ -s "$AGENTS_PATH" ] && { echo; echo "---"; echo; }; cat "$BLOCK"; } >> "$AGENTS_PATH"
    echo "  instruksi global: blok kontrak ditambahkan (v$VERSION)"
  fi
  rm -f "$BLOCK"
fi
echo
echo "Selesai. Langkah berikut:"
if [ "$HERMES_MODE" -eq 1 ]; then
  [ "$INSTALL_MCP" -eq 1 ] && echo "  0) MCP: tempel $MCP_DIR/mcp.generated.yaml ke ~/.hermes/config.yaml"
  echo "  1) Mulai sesi baru di direktori target, lalu jalankan /hunt-init."
  echo "     hunt-init menulis .hermes.md/AGENTS.md di target supaya kontrak ikut terbaca."
  echo "  2) Atau daftarkan repo sebagai external dir:"
  echo "     skills: { external_dirs: [\"$SRC/skills\"] }"
  echo "  3) Cek drift kapan saja: ./install.sh hermes --check"
else
  if [ "$INSTALL_MCP" -eq 1 ]; then
    echo "  1) MCP: daftarkan snippet di $MCP_DIR (lihat di atas). Diagnosa Burp: node \"$MCP_DIR/burp-bridge/server.mjs\" --doctor"
  else
    echo "  1) (opsional) MCP: lihat mcp/README.md dan mcp/examples/."
  fi
  echo "  2) Mulai sesi baru supaya skill terbaca."
  echo "  3) Entry: /hunt-full, /hunt-init, /hunt-gate (pi) atau rujuk skills/<nama>/SKILL.md."
  if [ -n "$COMMANDS_DIR" ] && [ "$COMMANDS_DIR" != "$PROMPTS_DIR" ]; then
    echo "     Slash command juga tersedia di $COMMANDS_DIR (hunt-full.md, hunt-init.md, ...)."
  fi
fi
echo "  Probe audit manual: python3 \"$SKILLS_DIR/bughunt-core/scripts/probe_audit.py\" . --coverage"
