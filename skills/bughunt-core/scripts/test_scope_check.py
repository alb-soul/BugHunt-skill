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


class ScopeParserDifferentialTests(unittest.TestCase):
    """Bypass parser-differential (kasus diadaptasi dari Claude-BugHunter engine/scope)."""

    DATA = {
        "in_scope": ["example.com", "*.example.com", "10.0.0.0/8", "2001:db8::/32", "https://api.example.com/v1/*"],
        "out_of_scope": [
            "admin.example.com",
            "10.9.0.0/16",
            "2001:db8::1",
            "xn--bcher-kva.example.com",
            "internal.example.com(corp)",
            "partner.example.com # lab only",
            "https://legacy.example.com",
            "https://api.example.com/v0/*",
            "staging-*.example.com",
        ],
    }

    def verdict(self, value):
        return scope_check.evaluate(self.DATA, value)[0]

    def test_allowed_forms(self):
        for value in (
            "https://www.example.com/",
            "https://example.com/",
            "https://10.1.2.3/",
            "https://[2001:db8::5]/",
            "https://api.example.com/v1/users",
        ):
            self.assertEqual(self.verdict(value), "in-scope", value)

    def test_ambiguous_authority_rejected(self):
        for value in (
            "https://admin.example.com\\@www.example.com/",
            "https://{admin,www}.example.com/",
            "https://evil[example.com].attacker.com/",
            "https://adm%69n.example.com/",
            "ftp://www.example.com/",
            "*.example.com",
        ):
            self.assertNotEqual(self.verdict(value), "in-scope", value)

    def test_userinfo_resolves_to_real_host(self):
        for value in ("user@admin.example.com", "user@admin.example.com/x", "https://www.example.com@evil.com/"):
            self.assertNotEqual(self.verdict(value), "in-scope", value)

    def test_canonical_host_spellings_hit_deny(self):
        for value in (
            "https://ADMIN.EXAMPLE.COM./",
            "https://bücher.example.com/",
            "https://10.9.1.1/",
            "https://[2001:0db8::0001]/",
            "2001:0db8:0:0::1",
        ):
            self.assertEqual(self.verdict(value), "out-of-scope", value)

    def test_annotated_deny_rules_still_deny(self):
        self.assertEqual(self.verdict("https://internal.example.com/"), "out-of-scope")
        self.assertEqual(self.verdict("https://partner.example.com/"), "out-of-scope")
        self.assertEqual(self.verdict("https://staging-2.example.com/"), "out-of-scope")

    def test_url_deny_applies_to_every_scheme_and_port(self):
        self.assertEqual(self.verdict("http://legacy.example.com/"), "out-of-scope")
        self.assertEqual(self.verdict("https://legacy.example.com:8443/"), "out-of-scope")

    def test_path_deny_resists_case_matrix_and_double_encoding(self):
        for value in (
            "https://api.example.com/V0/admin",
            "https://api.example.com/v0;jsessionid=1/admin",
            "https://api.example.com/v1/%252e%252e/v0/admin",
        ):
            self.assertEqual(self.verdict(value), "out-of-scope", value)

    def test_allow_path_requires_every_interpretation(self):
        data = {"in_scope": ["https://api.acme.com/v1/*"], "out_of_scope": []}
        self.assertNotEqual(scope_check.evaluate(data, "https://api.acme.com/v1/%252e%252e/v0/x")[0], "in-scope")

    def test_suffix_confusion(self):
        for value in ("https://evil.com/", "https://example.com.evil.com/", "https://notexample.com/"):
            self.assertNotEqual(self.verdict(value), "in-scope", value)

    def test_malformed_scope_fails_closed(self):
        self.assertEqual(scope_check.evaluate({"in_scope": ["example.com"], "out_of_scope": "admin.example.com"}, "https://example.com")[0], "invalid-scope")
        warnings = scope_check.rule_warnings({"in_scope": [], "out_of_scope": ["re:([bad"]})
        self.assertTrue(warnings)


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
