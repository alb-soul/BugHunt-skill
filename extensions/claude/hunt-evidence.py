#!/usr/bin/env python3
"""hunt-evidence.py — perekam evidence untuk Claude Code (hook PostToolUse).

Menulis record yang sama dengan plugin OpenCode ke `<cwd>/evidence.jsonl`:

    {"id":"E-1","ts":"...","session":"...","kind":"Bash","cmd":"...",
     "exit":0,"status":"...","out_sha256":"...","out_bytes":123,"out_head":"..."}

Aktif HANYA bila direktori kerja tool (CWD) berisi `scope.json` (direktori hunt).
Tidak pernah menggagalkan tool call: semua error ditelan, exit selalu 0.

Pasang di `.claude/settings.json`:

    {
      "hooks": {
        "PostToolUse": [
          {"matcher": "Bash|WebFetch",
           "hooks": [{"type": "command",
                      "command": "python3 \\"$CLAUDE_PROJECT_DIR/.claude/hunt-evidence.py\\""}]}
        ]
      }
    }

Salin file ini ke `<project>/.claude/hunt-evidence.py` (atau path absolut repo).
Tidak menyentuh `CLAUDE.md` global.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys

HEAD_BYTES = 1500


def redact(s: str) -> str:
    import re

    s = re.sub(r"((?:authorization|cookie|set-cookie|x-api-key):\s*)([^\r\n]+)", r"\1[REDACTED]", s, flags=re.I)
    s = re.sub(r"((?:token|api[_-]?key|password|passwd|secret)=)[^\s&\"']+", r"\1[REDACTED]", s, flags=re.I)
    return s


def head(s: str) -> str:
    return s[:HEAD_BYTES] + "\n...[truncated]" if len(s) > HEAD_BYTES else s


def next_id(path: str) -> str:
    max_id = 0
    count = 0
    try:
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    count += 1
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    rid = str(rec.get("id") or "")
                    if rid.startswith("E-") and rid[2:].isdigit():
                        max_id = max(max_id, int(rid[2:]))
    except OSError:
        pass
    return f"E-{max(max_id, count) + 1}"


def output_text(resp) -> str:
    if isinstance(resp, str):
        return resp
    if not isinstance(resp, dict):
        return ""
    for key in ("stdout", "output", "content", "text", "result"):
        val = resp.get(key)
        if isinstance(val, str):
            return val
        if isinstance(val, list):
            parts = []
            for item in val:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
            if parts:
                return "\n".join(parts)
    err = resp.get("stderr")
    return err if isinstance(err, str) else ""


def exit_code(resp, status: str):
    if isinstance(resp, dict):
        for key in ("exit_code", "exitCode", "code", "returncode"):
            if isinstance(resp.get(key), int):
                return resp[key]
    return 0 if str(status).lower() in {"completed", "success", "ok", ""} else None


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:  # noqa: BLE001
        return 0
    try:
        cwd = str(payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        if not os.path.isfile(os.path.join(cwd, "scope.json")):
            return 0
        tool = str(payload.get("tool_name") or payload.get("tool") or "")
        if tool not in {"Bash", "WebFetch", "Shell", "Execute"}:
            return 0
        inp = payload.get("tool_input") or {}
        cmd = str(inp.get("command") or inp.get("url") or "") if isinstance(inp, dict) else ""
        if not cmd:
            return 0
        resp = payload.get("tool_response") or payload.get("tool_result") or {}
        out = output_text(resp)
        status = str(payload.get("status") or "")
        path = os.path.join(cwd, "evidence.jsonl")
        rec = {
            "id": next_id(path),
            "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session": payload.get("session_id"),
            "kind": tool,
            "cmd": redact(cmd)[:3000],
            "exit": exit_code(resp, status),
            "status": status or "completed",
            "out_sha256": hashlib.sha256(out.encode()).hexdigest(),
            "out_bytes": len(out.encode()),
            "out_head": redact(head(out)),
        }
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
