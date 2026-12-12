#!/usr/bin/env python3
"""Unit test untuk scope_check.py (host + path)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "scope_check.py")
sys.path.insert(0, HERE)
import scope_check  # noqa: E402


class ScopeUnitTests(unittest.TestCase):
    def test_split_value(self):
        self.assertEqual(
            scope_check.split_value("https://api.acme.com/v0/x?a=1"),
            ("api.acme.com", "/v0/x?a=1"),
        )
        self.assertEqual(scope_check.split_value("//api.acme.com/x"), ("api.acme.com", "/x"))
        self.assertEqual(scope_check.split_value("api.acme.com"), ("api.acme.com", "/"))

    def test_path_matches(self):
        self.assertTrue(scope_check.path_matches("/v0/admin", "/v0/*"))
        self.assertFalse(scope_check.path_matches("/v1/admin", "/v0/*"))
        self.assertTrue(scope_check.path_matches("/v1/users", "/v1/users"))
        self.assertTrue(scope_check.path_matches("/v1/users/7", "/v1/users"))
        self.assertFalse(scope_check.path_matches("/v1/usersx", "/v1/users"))
        self.assertTrue(scope_check.path_matches("/", "/"))

    def test_match_host_is_path_aware(self):
        self.assertTrue(scope_check.match_host("https://api.acme.com/v0/admin", "https://api.acme.com/v0/*"))
        self.assertFalse(scope_check.match_host("https://api.acme.com/v0/admin", "https://api.acme.com/v1/*"))
        self.assertTrue(scope_check.match_host("https://api.acme.com/anything", "https://*.acme.com"))

    def test_url_pattern_checks_scheme_and_port(self):
        pattern = "https://api.acme.com/v1/*"
        self.assertTrue(scope_check.match_host("https://api.acme.com/v1/users", pattern))
        self.assertTrue(scope_check.match_host("https://api.acme.com:443/v1/users", pattern))
        self.assertFalse(scope_check.match_host("http://api.acme.com/v1/users", pattern))
        self.assertFalse(scope_check.match_host("https://api.acme.com:8443/v1/users", pattern))
        self.assertFalse(scope_check.match_host("http://api.acme.com:8443/v1/users", pattern))

    def test_allowed_endpoints_respects_path_scope(self):
        data = {
            "in_scope": ["https://api.acme.com/v1/*"],
            "out_of_scope": ["https://api.acme.com/v1/private*"],
        }
        endpoints = scope_check.allowed_endpoints(data, "api.acme.com")
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0]["path"], "/v1/")
        self.assertEqual(endpoints[0]["url"], "https://api.acme.com/v1/")


class ScopeCliTests(unittest.TestCase):
    def _run(self, scope: dict, url: str):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "scope.json"), "w", encoding="utf-8") as fh:
            json.dump(scope, fh)
        return subprocess.run(
            [sys.executable, SCRIPT, d, url, "--json"],
            capture_output=True,
            text=True,
        )

    def test_path_allowlist_blocks_other_version(self):
        r = self._run({"in_scope": ["https://api.acme.com/v1/*"], "out_of_scope": []}, "https://api.acme.com/v0/admin")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_path_allowlist_accepts_match(self):
        r = self._run({"in_scope": ["https://api.acme.com/v1/*"], "out_of_scope": []}, "https://api.acme.com/v1/users")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_deny_wins_over_allow(self):
        r = self._run(
            {"in_scope": ["https://api.acme.com/*"], "out_of_scope": ["https://api.acme.com/v0/*"]},
            "https://api.acme.com/v0/admin",
        )
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_url_pattern_path_case_preserved(self):
        # Regresi: pola ber-path huruf besar dulu di-lowercase -> aset in-scope ditolak.
        scope = {"in_scope": ["https://OpenPay010.opentech.com/SBPSChallengeManager*"], "out_of_scope": []}
        r = self._run(scope, "https://openpay010.opentech.com/SBPSChallengeManager/3ds/SBPS")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self._run(scope, "https://openpay010.opentech.com/sbpschallengemanager/x")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_path_traversal_normalized_before_match(self):
        scope = {"in_scope": ["https://api.acme.com/v1/*"], "out_of_scope": []}
        for url in (
            "https://api.acme.com/v1/../v0/admin",
            "https://api.acme.com/v1/%2e%2e/v0/admin",
            "https://api.acme.com/v1\\..\\v0\\admin",
        ):
            r = self._run(scope, url)
            self.assertEqual(r.returncode, 2, url + " -> " + r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
