#!/usr/bin/env python3
"""Regression test untuk hunt_verify.py."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hunt_verify  # noqa: E402
from test_helpers import add_evidence, add_poc  # noqa: E402

VERIFY = os.path.join(HERE, "hunt_verify.py")


def write_probes(directory: str, body: str) -> None:
    with open(os.path.join(directory, "PROBES.md"), "w", encoding="utf-8") as fh:
        fh.write(body)


def run_verify(directory: str):
    return subprocess.run(
        [sys.executable, VERIFY, directory, "--all", "--strict", "--json", "--no-write"],
        capture_output=True,
        text=True,
    )


class HuntVerifyTests(unittest.TestCase):
    def test_fenced_examples_are_not_rows(self):
        d = tempfile.mkdtemp()
        write_probes(
            d,
            "# PROBES\n```text\n- [XSS] example.com /xss | HIT (poc-xss.png) | 2026-12-01\n```\n",
        )
        self.assertEqual(hunt_verify.rows(d), [])

    def test_hit_with_poc_but_no_evidence_is_weak_and_strict_fails(self):
        d = tempfile.mkdtemp()
        add_poc(d)
        write_probes(d, "- [XSS] example.com /xss | HIT (poc-xss.png) | 2026-12-01\n")
        r = run_verify(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["packet"][0]["verdict"], "WEAK")
        self.assertEqual(data["weak"], 1)

    def test_hit_with_poc_and_matching_evidence_is_ok(self):
        d = tempfile.mkdtemp()
        add_poc(d)
        add_evidence(d, "curl https://example.com/xss", "HTTP/1.1 200 OK")
        write_probes(d, "- [XSS] example.com /xss | HIT (poc-xss.png) | 2026-12-01\n")
        r = run_verify(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["packet"][0]["verdict"], "OK")

    def test_hit_with_missing_artifact_fails(self):
        d = tempfile.mkdtemp()
        add_evidence(d, "curl https://example.com/xss")
        write_probes(d, "- [XSS] example.com /xss | HIT (poc-missing.png) | 2026-12-01\n")
        r = run_verify(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["packet"][0]["verdict"], "FAIL")

    def test_dead_without_evidence_is_weak(self):
        d = tempfile.mkdtemp()
        write_probes(d, "- [IDOR] example.com /api/users | DEAD | 2026-12-01\n")
        r = run_verify(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["packet"][0]["verdict"], "WEAK")


if __name__ == "__main__":
    unittest.main()