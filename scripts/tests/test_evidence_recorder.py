#!/usr/bin/env python3
"""Test perekam evidence Claude Code (extensions/claude/hunt-evidence.py).

Berada di level repo (`scripts/tests/`) karena perekam ada di `extensions/`
root repo, bukan di dalam `skills/` yang terpasang.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
RECORDER = os.path.abspath(
    os.path.join(HERE, "..", "..", "extensions", "claude", "hunt-evidence.py")
)


def run(payload: dict, cwd: str):
    return subprocess.run(
        [sys.executable, RECORDER],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        cwd=cwd,
    )


class EvidenceRecorderTests(unittest.TestCase):
    def test_records_with_id_in_hunt_dir(self):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "scope.json"), "w").write("{}")
        payload = {
            "cwd": d,
            "tool_name": "Bash",
            "tool_input": {"command": "curl -H 'Authorization: Bearer secret' https://api.example.com/x"},
            "tool_response": {"stdout": "HTTP/1.1 200 OK", "exit_code": 0},
            "session_id": "s1",
            "status": "completed",
        }
        r1 = run(payload, d)
        r2 = run(payload, d)
        self.assertEqual(r1.returncode, 0)
        self.assertEqual(r2.returncode, 0)
        lines = [json.loads(x) for x in open(os.path.join(d, "evidence.jsonl"), encoding="utf-8") if x.strip()]
        self.assertEqual([x["id"] for x in lines], ["E-1", "E-2"])
        self.assertIn("[REDACTED]", lines[0]["cmd"])
        self.assertEqual(lines[0]["kind"], "Bash")
        self.assertEqual(lines[0]["exit"], 0)

    def test_no_write_outside_hunt_dir(self):
        d = tempfile.mkdtemp()
        r = run({"cwd": d, "tool_name": "Bash", "tool_input": {"command": "echo hi"}}, d)
        self.assertEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "evidence.jsonl")))

    def test_non_shell_tool_ignored(self):
        d = tempfile.mkdtemp()
        open(os.path.join(d, "scope.json"), "w").write("{}")
        r = run({"cwd": d, "tool_name": "Read", "tool_input": {"file_path": "x"}}, d)
        self.assertEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "evidence.jsonl")))


if __name__ == "__main__":
    unittest.main()
