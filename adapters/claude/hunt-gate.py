#!/usr/bin/env python3
"""hunt-gate.py — hook `Stop` Claude Code: mode auto tidak boleh berhenti selama gate belum PASS.

Tanpa hook ini aturan "berhenti hanya saat GATE: PASS" hanya teks, dan agent bisa menutup
sesi di CANDIDATE atau setelah satu host. Hook menjalankan hunt_gate.py saat Claude hendak
mengakhiri giliran; bila belum PASS, giliran dilanjutkan dengan item antrean berikutnya.

Hanya aktif bila SEMUA ini benar (selain itu diam, exit 0, tanpa output):
- cwd (atau ≤6 folder induknya, atau env BUGHUNT_DIR) berisi `scope.json` + `PROBES.md`;
- sesi ini menjalankan command hunt mode auto (/hunt-full, /hunt-all, /hunt-clientside,
  /hunt-serverside, /hunt-resume) atau hunt_runner. /bughunting dan argumen
  `interactive`/`manual` mematikannya lagi. Sesi non-security tidak pernah tersentuh.

Selalu membiarkan berhenti bila:
- pesan terakhir user meminta berhenti/jeda, atau berupa pertanyaan;
- masih ada task latar yang akan membangunkan Claude;
- program melarang automation (`AUTOMATION_ALLOWED: tidak`);
- Claude menulis `BLOCKER: scope|policy|destruktif — …` (keputusan milik user);
- 2 kali ditahan berturut-turut tanpa ada perubahan ledger/evidence → PAUSED, bukan PASS.

Error apa pun ditelan (exit 0): hook tidak boleh mengunci sesi.
Matikan sementara: env `BUGHUNT_STOP_GATE=0`.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

MAX_UP = 6
MAX_STALL = 2
HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, "hunt-gate.state.json")
AUTO_CMD = re.compile(r"/(?:hunt-full|hunt-all|hunt-clientside|hunt-serverside|hunt-resume)\b", re.I)
MANUAL_CMD = re.compile(r"/bughunting\b", re.I)
RUNNER = "Lanjutkan hunt otonom di direktori"
STOP_WORDS = re.compile(
    r"\b(?:stop|berhenti(?:lah)?|hentikan|pause|jeda|tunda|istirahat|cukup (?:dulu|sampai)|sudahi|udahan|"
    r"jangan lanjut(?:kan)?|lanjut (?:nanti|besok))\b", re.I)
QUESTION = re.compile(r"\?\s*$|^\s*(?:apa|apakah|kenapa|mengapa|bagaimana|gimana|berapa|mana|siapa|kapan|jelaskan|status)\b", re.I)
BLOCKER = re.compile(r"^\W*BLOCKER:\W*(?:scope|policy|destruktif)\b", re.I | re.M)
PROGRESS_FILES = ("evidence.jsonl", "PROBES.md", "PRIMITIVES.md", "ROUTES.tsv", "hosts.tsv", "ports.tsv", "origin.tsv",
                  "surface.txt", "RADAR.md", "DEADENDS.md", "FEATURES.md", "FEATURE-CARD.md", "PROGRAM-RULES.md", "scope.json")


def find_hunt_dir(cwd: str) -> str | None:
    override = os.environ.get("BUGHUNT_DIR")
    d = os.path.abspath(override or cwd) if (override or cwd) else ""
    for _ in range(MAX_UP + 1):
        if d and all(os.path.isfile(os.path.join(d, n)) for n in ("scope.json", "PROBES.md")):
            return d
        parent = os.path.dirname(d)
        if not parent or parent == d:
            break
        d = parent
    return None


def user_text(rec: dict) -> str:
    """Teks yang benar-benar diketik user; kosong untuk hasil tool dan pesan sistem."""
    if rec.get("type") != "user" or rec.get("isMeta") or rec.get("isSidechain") or rec.get("isCompactSummary"):
        return ""
    content = (rec.get("message") or {}).get("content")
    if isinstance(content, str):
        return content
    if not isinstance(content, list) or any(isinstance(c, dict) and c.get("type") == "tool_result" for c in content):
        return ""
    return "\n".join(c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text")


def read_session(path: str) -> tuple[bool, str]:
    """(mode auto aktif?, pesan user terakhir)."""
    auto, last = False, ""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"user"' not in line:
                continue
            try:
                text = user_text(json.loads(line))
            except (ValueError, AttributeError):
                continue
            text = re.sub(r"<system-reminder>.*?</system-reminder>", "", text, flags=re.S).strip()
            if not text or text.startswith(("<local-command", "[hunt-gate]", "Stop hook feedback", "<task-notification")):
                continue
            name = re.search(r"<command-name>\s*(\S+)\s*</command-name>", text)
            args = re.search(r"<command-args>(.*?)</command-args>", text, re.S)
            # Tanpa tag: hanya baris yang diawali command, supaya menyebut nama command tidak mengaktifkan hook.
            head = (name.group(1) if name else text.split("\n", 1)[0]).strip()
            head = head if head.startswith("/") or not name else "/" + head
            tail = args.group(1) if args else ("" if name else text)
            if MANUAL_CMD.match(head):
                auto = False
            elif AUTO_CMD.match(head):
                auto = not re.search(r"\b(?:interactive|interaktif|manual)\b", tail, re.I)
            elif text.startswith(RUNNER):
                auto = True
            last = tail if name else text
    return auto, last.strip()


def gate_script(name: str) -> str | None:
    root = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    for base in (os.path.join(root, "skills"), os.path.join(HERE, "..", "skills"), os.path.join(HERE, "..", "..", "skills")):
        p = os.path.join(base, "bughunt-core", "scripts", name)
        if os.path.isfile(p):
            return p
    return None


def last_json(text: str) -> dict:
    for line in reversed((text or "").splitlines()):
        if line.strip().startswith("{"):
            return json.loads(line)
    return {}


def run_both(hunt: str) -> tuple[dict, dict]:
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    jobs = []
    for name, flags in (("hunt_gate.py", ["--json", "--no-write", "--allow-residual"]), ("probe_audit.py", ["--all", "--next", "6", "--json"])):
        script = gate_script(name)
        if not script:
            return {}, {}
        jobs.append(subprocess.Popen([sys.executable, "-B", script, hunt, *flags], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace", env=env))
    try:
        gate, audit = (last_json(j.communicate(timeout=100)[0]) for j in jobs)
        return gate, audit
    finally:
        for j in jobs:
            if j.poll() is None:
                j.kill()


def fingerprint(hunt: str) -> str:
    out = []
    names = list(PROGRESS_FILES)
    folder = os.path.join(hunt, "findings")
    if os.path.isdir(folder):
        names += [os.path.join("findings", n) for n in sorted(os.listdir(folder))]
    for n in names:
        try:
            st = os.stat(os.path.join(hunt, n))
            out.append(f"{n}:{st.st_size}:{int(st.st_mtime)}")
        except OSError:
            continue
    return "|".join(out)


def stalled(session: str, mark: str) -> int:
    """Berapa kali berturut-turut ditahan tanpa perubahan ledger (0 = ada kemajuan)."""
    try:
        with open(STATE, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    old = state.pop(session, None) or {}
    count = old.get("count", 0) + 1 if old.get("mark") == mark else 0
    state[session] = {"mark": mark, "count": count}
    try:
        with open(STATE, "w", encoding="utf-8") as fh:
            json.dump(dict(list(state.items())[-20:]), fh)
    except OSError:
        return MAX_STALL  # tanpa state tidak bisa mendeteksi macet: jangan menahan
    return count


def decide(payload: dict) -> dict | None:
    if os.environ.get("BUGHUNT_STOP_GATE") == "0":
        return None
    hunt = find_hunt_dir(payload.get("cwd") or os.getcwd())
    transcript = payload.get("transcript_path") or ""
    if not hunt or not os.path.isfile(transcript):
        return None
    auto, last = read_session(transcript)
    if not auto or STOP_WORDS.search(last[:400]) or QUESTION.search(last[:400]):
        return None
    if any(str(t.get("status", "running")) in ("running", "pending") for t in payload.get("background_tasks") or [] if isinstance(t, dict)):
        return None
    if BLOCKER.search(payload.get("last_assistant_message") or ""):
        return None
    gate, audit = run_both(hunt)
    if not gate or gate.get("gate") == "PASS":
        return None
    if any("AUTOMATION_ALLOWED bukan" in r for r in gate.get("failures") or []) or automation_forbidden(hunt):
        return None
    if stalled(str(payload.get("session_id") or "-"), fingerprint(hunt)) >= MAX_STALL:
        return {"systemMessage": "[hunt-gate] PAUSED, bukan PASS: tidak ada perubahan ledger setelah ditahan 2 kali. "
                                 "Gate masih terbuka; lanjutkan dengan /hunt-resume."}
    queue = [f"{i}. [{q.get('kind')}] {q.get('text', '')[:220]}" for i, q in enumerate(audit.get("queue") or [], 1)]
    reason = "\n".join([
        "[hunt-gate] GATE: FAIL — hunt mode auto belum selesai, jangan menulis ringkasan penutup.",
        *(f"- {f[:260]}" for f in (gate.get("failures") or [])[:5]),
        "",
        "Kerjakan antrean ini dari atas (sudah digilir antar host):",
        *queue,
        "",
        "Teknik (WAF bypass, origin IP, Host/XFH, encoding) boleh kecuali program melarang eksplisit. "
        "Scope dan batas keras tetap berlaku. Bila mentok pada keputusan milik user, tulis baris "
        "`BLOCKER: scope|policy|destruktif — <kutipan/alasan>` lalu berhenti; item lain tetap dikerjakan dulu.",
    ])
    return {"decision": "block", "reason": reason}


def automation_forbidden(hunt: str) -> bool:
    try:
        with open(os.path.join(hunt, "PROGRAM-RULES.md"), encoding="utf-8", errors="replace") as fh:
            return re.search(r"AUTOMATION_ALLOWED`?\s*:\s*`?tidak\b", fh.read(), re.I) is not None
    except OSError:
        return False


def main() -> int:
    try:
        for stream in (sys.stdin, sys.stdout):
            stream.reconfigure(encoding="utf-8")
        out = decide(json.loads(sys.stdin.read() or "{}"))
        if out:
            sys.stdout.write(json.dumps(out, ensure_ascii=False))
    except Exception:  # noqa: BLE001 — hook tidak boleh mengunci sesi
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
