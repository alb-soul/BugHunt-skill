#!/usr/bin/env python3
"""Regression test untuk hunt_gate.py (fail-closed, fence, evidence)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_helpers import (  # noqa: E402
    add_escalation,
    add_evidence,
    add_poc,
    add_primitive,
    append_probe,
    make_valid_target,
)

GATE = os.path.join(HERE, "hunt_gate.py")


def run_gate(directory: str, *extra: str):
    return subprocess.run(
        [sys.executable, GATE, directory, "--json", "--no-write", *extra],
        capture_output=True,
        text=True,
    )


class HuntGateTests(unittest.TestCase):
    def test_empty_directory_fails_closed(self):
        d = tempfile.mkdtemp()
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["gate"], "FAIL")
        self.assertIsNone(data["token"])
        self.assertEqual(data["audit_verdict"], "no-ledger")
        self.assertTrue(any("INCOMPLETE-LEDGER" in f for f in data["failures"]))

    def test_valid_target_passes(self):
        d = make_valid_target(tempfile.mkdtemp())
        r = run_gate(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["gate"], "PASS")
        self.assertTrue(data["token"])

    def test_fenced_hit_examples_are_ignored(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(
            d,
            "```text\n- [XSS] example.com | HIT (poc-fake.png) | 2026-12-01\n```",
        )
        r = run_gate(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["evidence"]["hit_rows"], 0)

    def test_hit_without_poc_artifact_fails(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(d, "- [XSS] example.com /xss | HIT (poc-missing.png) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertTrue(any("artifact poc-" in f or "bermasalah" in f for f in data["failures"]))

    def test_hit_info_does_not_bypass_artifact(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(d, "- [INFO] example.com | HIT (info) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_hit_with_poc_and_evidence_passes(self):
        d = make_valid_target(tempfile.mkdtemp())
        add_poc(d)
        eid = add_evidence(d, "curl https://example.com/xss")
        add_primitive(d, ev=eid)
        add_escalation(d, ev=eid)
        append_probe(d, f"- [XSS] example.com /xss | HIT (poc-xss.png; {eid}) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["evidence"]["hit_rows"], 1)
        self.assertEqual(data["evidence"]["records"], 1)

    def test_hit_without_evidence_id_fails(self):
        d = make_valid_target(tempfile.mkdtemp())
        add_poc(d)
        add_evidence(d, "curl https://example.com/xss")
        add_primitive(d)
        add_escalation(d)
        append_probe(d, "- [XSS] example.com /xss | HIT (poc-xss.png) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("ID evidence" in f for f in json.loads(r.stdout)["failures"]))

    def test_hit_evidence_host_mismatch_fails(self):
        d = make_valid_target(tempfile.mkdtemp())
        add_poc(d)
        eid = add_evidence(d, "curl https://other.example.net/health", "HTTP/1.1 200 OK")
        add_primitive(d, ev=eid)
        add_escalation(d, ev=eid)
        append_probe(d, f"- [XSS] example.com /xss | HIT (poc-xss.png; {eid}) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("host-path" in f for f in json.loads(r.stdout)["failures"]))

    def test_primitive_missing_blocks_gate(self):
        d = make_valid_target(tempfile.mkdtemp())
        add_poc(d)
        eid = add_evidence(d, "curl https://example.com/xss")
        append_probe(d, f"- [XSS] example.com /xss | HIT (poc-xss.png; {eid}) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("PRIMITIVE=1" in f for f in json.loads(r.stdout)["failures"]))

    def test_escalation_missing_blocks_gate(self):
        d = make_valid_target(tempfile.mkdtemp())
        add_poc(d)
        eid = add_evidence(d, "curl https://example.com/xss")
        add_primitive(d, ev=eid)
        append_probe(d, f"- [XSS] example.com /xss | HIT (poc-xss.png; {eid}) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("ESCALATE=1" in f for f in json.loads(r.stdout)["failures"]))

    def test_severity_word_before_triaged_fails(self):
        d = make_valid_target(tempfile.mkdtemp())
        os.makedirs(os.path.join(d, "findings"))
        with open(os.path.join(d, "findings", "F-01.md"), "w", encoding="utf-8") as fh:
            fh.write("---\nid: F-01\nstatus: CANDIDATE\n---\n\n# F-01\nCritical IDOR di /api/users\n")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("severity" in f for f in json.loads(r.stdout)["failures"]))

    def test_severity_word_after_triaged_allowed(self):
        d = make_valid_target(tempfile.mkdtemp())
        os.makedirs(os.path.join(d, "findings"))
        with open(os.path.join(d, "findings", "F-01.md"), "w", encoding="utf-8") as fh:
            fh.write("---\nid: F-01\nstatus: TRIAGED\n---\n\n# F-01\nCritical IDOR di /api/users\n")
        r = run_gate(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_hit_with_artifact_but_no_evidence_fails(self):
        d = make_valid_target(tempfile.mkdtemp())
        add_poc(d)
        append_probe(d, "- [XSS] example.com /xss | HIT (poc-xss.png) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("EVIDENCE" in f for f in json.loads(r.stdout)["failures"]))

    def test_artifact_traversal_is_rejected(self):
        d = make_valid_target(tempfile.mkdtemp())
        outside = os.path.join(os.path.dirname(d), "poc-outside.png")
        with open(outside, "wb") as fh:
            fh.write(b"poc")
        append_probe(d, "- [XSS] example.com /xss | HIT (poc-foo/../../poc-outside.png) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_non_poc_artifact_is_rejected(self):
        d = make_valid_target(tempfile.mkdtemp())
        with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as fh:
            fh.write("bukan bukti")
        append_probe(d, "- [XSS] example.com /xss | HIT (README.md) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_runnable_next_blocks_gate(self):
        d = make_valid_target(tempfile.mkdtemp())
        with open(os.path.join(d, "NEXT.md"), "a", encoding="utf-8") as fh:
            fh.write("\n## Probe berikutnya\n1. cek IDOR /api/users\n")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["counts"]["next_runnable"], 1)
        self.assertTrue(any("NEXT=1" in f for f in data["failures"]))

    def test_missing_policy_fails(self):
        d = make_valid_target(tempfile.mkdtemp())
        os.unlink(os.path.join(d, "PROGRAM-RULES.md"))
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertTrue(any("PREFLIGHT" in f for f in json.loads(r.stdout)["failures"]))

    def test_wall_row_blocks_gate_with_wall_count(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(d, "- [X] example.com /admin | DEAD (403 konsisten) | 2026-12-01")
        r = run_gate(d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["counts"]["wall"], 1)
        self.assertTrue(any("WALL=1" in f for f in data["failures"]))

    def test_keyword_only_dead_400_does_not_block_gate(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(
            d,
            "- [NOV-01] BFF dashboard gate dipengaruhi Origin lain | "
            "DEAD (400 seragam untuk semua Origin tanpa token) | 2026-12-01",
        )
        r = run_gate(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()