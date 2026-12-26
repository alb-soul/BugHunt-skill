#!/usr/bin/env python3
"""Unit test preflight scope/policy."""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hunt_policy  # noqa: E402
from test_helpers import POLICY_OK, make_valid_target  # noqa: E402


class HuntPolicyTests(unittest.TestCase):
    def test_valid_target_ready(self):
        d = make_valid_target(tempfile.mkdtemp())
        result = hunt_policy.validate_target(d, require_automation=True)
        self.assertTrue(result["ok"], result["reasons"])

    def test_empty_directory_not_ready(self):
        result = hunt_policy.validate_target(tempfile.mkdtemp(), require_automation=True)
        self.assertFalse(result["ok"])
        self.assertTrue(any("scope.json" in r for r in result["reasons"]))
        self.assertTrue(any("PROGRAM-RULES" in r for r in result["reasons"]))

    def test_scaffold_does_not_authorize_target(self):
        d = tempfile.mkdtemp()
        subprocess.run(
            [sys.executable, os.path.join(HERE, "hunt_init.py"), d, "example.com"],
            capture_output=True,
            text=True,
            check=True,
        )
        scope = hunt_policy.scope_status(d)
        self.assertFalse(scope["ok"])
        self.assertEqual(scope["scope"]["in_scope"], [])
        self.assertTrue(any("policy_url" in r for r in scope["reasons"]))
        policy = hunt_policy.policy_status(d, require_automation=True)
        self.assertFalse(policy["ok"])

    def test_automation_must_be_explicitly_allowed(self):
        d = make_valid_target(tempfile.mkdtemp())
        with open(os.path.join(d, "PROGRAM-RULES.md"), "w", encoding="utf-8") as fh:
            fh.write(POLICY_OK.replace("`AUTOMATION_ALLOWED`: `ya`", "`AUTOMATION_ALLOWED`: `tidak`"))
        result = hunt_policy.validate_target(d, require_automation=True)
        self.assertFalse(result["ok"])
        self.assertTrue(any("AUTOMATION_ALLOWED" in r for r in result["reasons"]))

    def test_technique_ban_needs_policy_quote(self):
        d = make_valid_target(tempfile.mkdtemp())
        path = os.path.join(d, "PROGRAM-RULES.md")

        def status(line):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(POLICY_OK.replace("- `WAF_BYPASS_ALLOWED`: `ya`", line))
            return hunt_policy.validate_target(d)

        for bad in ("- `WAF_BYPASS_ALLOWED`: `tidak`",
                    "- `WAF_BYPASS_ALLOWED`: `tidak` — policy silent, default tidak",
                    "| WAF/CDN bypass / origin IP? | tidak | tidak disebut di policy |\n- `WAF_BYPASS_ALLOWED`: `tidak`"):
            result = status(bad)
            self.assertFalse(result["ok"], bad)
            self.assertTrue(any("WAF_BYPASS_ALLOWED" in r for r in result["reasons"]))
        for good in ('- `WAF_BYPASS_ALLOWED`: `tidak` — POLICY: "Bypassing our WAF is not permitted"',
                     '| WAF/CDN bypass / origin IP? | tidak | "Do not attempt to bypass Cloudflare" |\n- `WAF_BYPASS_ALLOWED`: `tidak`'):
            result = status(good)
            self.assertTrue(result["ok"], result["reasons"])
            self.assertEqual(hunt_policy.read_decisions(d)["WAF_BYPASS_ALLOWED"], "tidak")

    def test_redteam_requires_explicit_opt_in(self):
        d = make_valid_target(tempfile.mkdtemp())
        # tanpa kunci REDTEAM_ALLOWED: hunt biasa tetap lulus, red team ditolak
        self.assertTrue(hunt_policy.validate_target(d)["ok"])
        result = hunt_policy.validate_target(d, require_redteam=True)
        self.assertFalse(result["ok"])
        self.assertTrue(any("REDTEAM_ALLOWED" in r for r in result["reasons"]))
        path = os.path.join(d, "PROGRAM-RULES.md")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n- `REDTEAM_ALLOWED`: `ya`\n")
        self.assertTrue(hunt_policy.validate_target(d, require_redteam=True)["ok"])

    def test_redteam_value_must_be_ya_or_tidak(self):
        d = make_valid_target(tempfile.mkdtemp())
        with open(os.path.join(d, "PROGRAM-RULES.md"), "a", encoding="utf-8") as fh:
            fh.write("\n- `REDTEAM_ALLOWED`: `mungkin`\n")
        result = hunt_policy.validate_target(d)
        self.assertFalse(result["ok"])
        self.assertTrue(any("REDTEAM_ALLOWED" in r for r in result["reasons"]))


if __name__ == "__main__":
    unittest.main()