#!/usr/bin/env python3
"""hunt-evidence.py — perekam evidence BugHunt untuk Claude Code (hook PostToolUse).

Bisa dipasang global (`~/.claude/hooks/`) atau per project; Linux, macOS, WSL, Windows.

- Tool yang direkam: Bash, PowerShell (shell Claude desktop Windows), WebFetch.
- Direktori hunt dicari dari `cwd` payload lalu naik maks. 6 folder induk sampai
  ketemu `scope.json`; override eksplisit lewat env `BUGHUNT_DIR`.
- Di luar direktori hunt: tidak menulis apa pun ke project (hanya heartbeat).
- Tidak pernah menggagalkan tool call: semua error ditelan, exit selalu 0.
- Heartbeat diagnosis: `~/.claude/hooks/hunt-evidence.last.json` (event terakhir:
  waktu, tool, cwd, hunt_dir, recorded, error) — tanpa isi command/output.

Format record sama dengan plugin OpenCode / adapter repo:
    {"id":"E-1","ts":"...","session":"...","kind":"PowerShell","cmd":"...",
     "exit":0,"status":"...","out_sha256":"...","out_bytes":123,"out_head":"..."}
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys

HEAD_BYTES = 1500
TOOLS = {"Bash", "PowerShell", "WebFetch", "Shell", "Execute"}
MAX_UP = 6
HEARTBEAT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hunt-evidence.last.json")


def redact(s: str) -> str:
    s = re.sub(r"((?:authorization|cookie|set-cookie|x-api-key):\s*)([^\r\n]+)", r"\1[REDACTED]", s, flags=re.I)
    s = re.sub(r"((?:token|api[_-]?key|password|passwd|secret)=)[^\s&\"']+", r"\1[REDACTED]", s, flags=re.I)
    return s


def head(s: str) -> str:
    return s[:HEAD_BYTES] + "\n...[truncated]" if len(s) > HEAD_BYTES else s


def find_hunt_dir(cwd: str) -> str | None:
    override = os.environ.get("BUGHUNT_DIR")
    if override and os.path.isfile(os.path.join(override, "scope.json")):
        return override
    d = os.path.abspath(cwd) if cwd else ""
    for _ in range(MAX_UP + 1):
        if d and os.path.isfile(os.path.join(d, "scope.json")):
            return d
        parent = os.path.dirname(d)
        if not parent or parent == d:
            break
        d = parent
    return None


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
    parts = []
    for key in ("stdout", "output", "content", "text", "result"):
        val = resp.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
            break
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
            if parts:
                break
    err = resp.get("stderr")
    if isinstance(err, str) and err:
        parts.append(err)
    return "\n".join(parts)


def exit_code(resp, status: str):
    if isinstance(resp, dict):
        for key in ("exit_code", "exitCode", "code", "returncode"):
            if isinstance(resp.get(key), int):
                return resp[key]
        if resp.get("interrupted") is True:
            return None
    return 0 if str(status).lower() in {"completed", "success", "ok", ""} else None


def heartbeat(info: dict) -> None:
    try:
        info["ts"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(HEARTBEAT, "w", encoding="utf-8") as fh:
            json.dump(info, fh, ensure_ascii=False)
    except OSError:
        pass


def main() -> int:
    info = {"tool": None, "cwd": None, "hunt_dir": None, "recorded": None, "error": None}
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        payload = json.loads(raw) if raw.strip() else {}
        tool = str(payload.get("tool_name") or payload.get("tool") or "")
        cwd = str(payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        info.update(tool=tool, cwd=cwd)
        if tool not in TOOLS:
            return 0
        hunt = find_hunt_dir(cwd)
        info["hunt_dir"] = hunt
        if not hunt:
            return 0
        inp = payload.get("tool_input") or {}
        cmd = str(inp.get("command") or inp.get("url") or "") if isinstance(inp, dict) else ""
        if not cmd:
            return 0
        resp = payload.get("tool_response") or payload.get("tool_result") or {}
        out = output_text(resp)
        status = str(payload.get("status") or "")
        path = os.path.join(hunt, "evidence.jsonl")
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
        info["recorded"] = rec["id"]
    except Exception as exc:  # noqa: BLE001
        info["error"] = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        heartbeat(info)
    return 0


if __name__ == "__main__":
    sys.exit(main())
