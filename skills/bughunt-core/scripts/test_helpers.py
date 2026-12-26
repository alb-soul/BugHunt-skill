"""Helper bersama untuk test gate/runner/verifier (bukan test suite)."""

from __future__ import annotations

import json
import os

from hunt_gate import REQUIRED_FILES


POLICY_OK = """# PROGRAM-RULES

- `AUTOMATION_ALLOWED`: `ya`
- `MULTI_ACCOUNT_ALLOWED`: `ya`
- `DOS_ALLOWED`: `tidak`
- `WAF_BYPASS_ALLOWED`: `ya`
- `CREDENTIAL_ATTACK_ALLOWED`: `tidak`
- `MAX_REQ_PER_SEC`: `5`
"""


def make_valid_target(directory: str) -> str:
    """Buat target minimal yang seharusnya lolos gate tanpa HIT."""
    os.makedirs(directory, exist_ok=True)
    for name in REQUIRED_FILES:
        open(os.path.join(directory, name), "a", encoding="utf-8").close()

    scope = {
        "program": "Test Program",
        "platform": "private",
        "policy_url": "https://example.com/policy",
        "authorization_note": "Public bug bounty policy",
        "in_scope": ["example.com", "*.example.com"],
        "out_of_scope": [],
    }
    with open(os.path.join(directory, "scope.json"), "w", encoding="utf-8") as fh:
        json.dump(scope, fh)
    with open(os.path.join(directory, "PROGRAM-RULES.md"), "w", encoding="utf-8") as fh:
        fh.write(POLICY_OK)

    lines = ["# PROBES", ""]
    lines += [
        f"- [NOV-{i:02d}] hipotesis terbuka {i} | DEAD (404 identik baseline) | 2026-12-01"
        for i in range(1, 21)
    ]
    with open(os.path.join(directory, "PROBES.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open(os.path.join(directory, "INJECTION-MAP.md"), "w", encoding="utf-8") as fh:
        fh.write("# INJECTION MAP\n\n| Sink | Source | Status |\n|---|---|---|\n")
    with open(os.path.join(directory, "NEXT.md"), "w", encoding="utf-8") as fh:
        fh.write("# NEXT\n\n## Probe berikutnya\n")
    with open(os.path.join(directory, "surface.txt"), "w", encoding="utf-8") as fh:
        fh.write("host\told.example.com\tbase\t2026-12-01\tnew\n")
    with open(os.path.join(directory, "hosts.tsv"), "w", encoding="utf-8") as fh:
        fh.write("host\tscope\tdisposition\ttier\n")
        fh.write("old.example.com\tin-scope\tNO-DNS\t-\n")
    return directory


def append_probe(directory: str, line: str) -> None:
    with open(os.path.join(directory, "PROBES.md"), "a", encoding="utf-8") as fh:
        fh.write(line.rstrip("\n") + "\n")


def add_poc(directory: str, name: str = "poc-xss.png", content: bytes = b"poc") -> str:
    path = os.path.join(directory, name)
    with open(path, "wb") as fh:
        fh.write(content)
    return path


def add_evidence(directory: str, cmd: str, out_head: str = "", ev_id: str | None = None) -> str:
    path = os.path.join(directory, "evidence.jsonl")
    n = 0
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            n = sum(1 for line in fh if line.strip())
    rid = ev_id or f"E-{n + 1}"
    rec = {
        "id": rid,
        "ts": "2026-12-01T00:00:00Z",
        "cmd": cmd,
        "exit": 0,
        "out_head": out_head,
        "out_sha256": "abc123",
    }
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    return rid


def add_primitive(
    directory: str,
    pid: str = "P-01",
    ev: str = "E-1",
    status: str = "CLOSED",
    host: str = "example.com",
    text: str = "kemampuan terbukti /xss",
) -> None:
    line = f"- [{pid}] {host} {text} | identitas: anon | rung: R2 | ev: {ev} | status: {status}\n"
    with open(os.path.join(directory, "PRIMITIVES.md"), "a", encoding="utf-8") as fh:
        fh.write(line)


def add_escalation(
    directory: str,
    esc: str = "ESC-01-1",
    pid: str = "P-01",
    status: str = "HIT",
    ev: str = "E-2",
) -> None:
    line = f"- [{esc}] {pid} anak tangga uji | status: {status} | ev: {ev}\n"
    with open(os.path.join(directory, "PRIMITIVES.md"), "a", encoding="utf-8") as fh:
        fh.write(line)