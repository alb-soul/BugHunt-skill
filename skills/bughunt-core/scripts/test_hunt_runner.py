#!/usr/bin/env python3
"""Regression test untuk hunt_runner.py (preflight, PAUSED, lock)."""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_helpers import append_probe, make_valid_target  # noqa: E402

RUNNER = os.path.normpath(os.path.join(HERE, "..", "..", "..", "scripts", "hunt_runner.py"))


def run_runner(directory: str, *args: str):
    return subprocess.run(
        [sys.executable, RUNNER, directory, *args],
        capture_output=True,
        text=True,
    )


class HuntRunnerTests(unittest.TestCase):
    def test_empty_directory_refuses_to_run(self):
        d = tempfile.mkdtemp()
        r = run_runner(d, "--dry-run")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("PREFLIGHT-GAGAL", r.stderr)
        self.assertNotIn("CLEAN", r.stdout)

    def test_valid_target_reports_gate_pass_not_clean(self):
        d = make_valid_target(tempfile.mkdtemp())
        r = run_runner(d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("GATE-PASS", r.stdout)
        self.assertNotIn("CLEAN", r.stdout)

    def test_dry_run_with_open_probe(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(d, "- [IDOR] example.com /api/users | OPEN | 2026-12-01")
        r = run_runner(d, "--dry-run")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("DRY:", r.stdout)

    def test_harness_failures_write_handoff(self):
        d = make_valid_target(tempfile.mkdtemp())
        append_probe(d, "- [IDOR] example.com /api/users | OPEN | 2026-12-01")
        script_dir = tempfile.mkdtemp()
        script = os.path.join(script_dir, "fail_harness.py")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("import sys\nsys.exit(7)\n")
        r = run_runner(d, "--cmd", f"{sys.executable} {script} {{prompt}}")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("PAUSE", r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(d, "RUNNER-STATUS.md")))
        with open(os.path.join(d, "NEXT.md"), encoding="utf-8") as fh:
            self.assertIn("PAUSED", fh.read())

    def test_live_lock_blocks_second_runner(self):
        d = make_valid_target(tempfile.mkdtemp())
        with open(os.path.join(d, ".hunt_runner.lock"), "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))
        r = run_runner(d, "--dry-run")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("LOCK-GAGAL", r.stderr)


if __name__ == "__main__":
    unittest.main()