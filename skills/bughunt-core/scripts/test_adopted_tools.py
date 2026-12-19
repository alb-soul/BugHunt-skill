#!/usr/bin/env python3
"""Unit test alat yang diadopsi dari Claude-BugHunter: surface_map, hunt_diff,
scope_import, corroborate (+ hunt_verify --corroborate), hunt_memory. Semua offline."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import corroborate  # noqa: E402
import hunt_diff  # noqa: E402
import hunt_memory  # noqa: E402
import hunt_verify  # noqa: E402
import scope_import  # noqa: E402
import surface_map  # noqa: E402
from test_helpers import make_valid_target  # noqa: E402

HOSTS_HDR = "host\tscope\tdisposition\tstatus\ttech\tpriority\n"


def _write(d, name, text):
    with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
        fh.write(text)


def _target():
    d = make_valid_target(tempfile.mkdtemp())
    _write(d, "hosts.tsv", HOSTS_HDR
           + "app.example.com\tin\tLIVE\t200\tnextjs\tP1\n"
           + "old.example.com\tin\tLIVE\t403\t\tP2\n"
           + "evil.other.com\tout\tOUT-OF-SCOPE\t\t\t-\n")
    _write(d, "surface.txt",
           "# komentar\n"
           "endpoint\thttps://app.example.com/api/v1/users/1?id=5\tjs\t2026-12-01\tnew\n"
           "param\thttps://app.example.com/search?q=x&utm_source=a\tmanual\t2026-12-01\tnew\n"
           "url\thttps://evil.other.com/redirect?next=x\tjs\t2026-12-01\tnew\n"
           "secret\tAKIAABCDEFGHIJKLMNOP\tjs:app.js\t2026-12-01\tnew\n")
    return d


class SurfaceMapTests(unittest.TestCase):
    def test_classify_param_and_path(self):
        self.assertEqual(surface_map.classify("https://a/x", "redirect"), "open-redirect")
        self.assertEqual(surface_map.classify("https://a/graphql"), "graphql")
        self.assertEqual(surface_map.classify("https://a/airlines"), "info-leak")  # bukan /ai
        self.assertIn("lfi", surface_map.classes_for_param("filePath"))
        self.assertNotIn("lfi", surface_map.classes_for_param("profileId"))

    def test_probe_is_shell_safe(self):
        p = surface_map.probe_for("idor", 'https://a/x?id=1"$(id)`')
        self.assertNotIn("$(", p)
        self.assertNotIn("`", p.split("#")[0])

    def test_manifest_scope_filter_and_secret_never_stored(self):
        d = _target()
        m = surface_map.build_manifest(d, json.load(open(os.path.join(d, "scope.json"))))
        urls = [r["url"] for r in m["ranked_surface"]]
        self.assertTrue(all("evil.other.com" not in u for u in urls))
        self.assertIn("https://app.example.com/search", urls)
        search = next(r for r in m["ranked_surface"] if r["url"].endswith("/search"))
        self.assertEqual(search["params"], ["q"])  # utm_* dibuang
        self.assertEqual(m["secrets"][0]["category"], "aws-access-key")
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", json.dumps(m))
        self.assertEqual(m["tech_skills"]["app.example.com"], ["hunt-nextjs"])
        self.assertTrue(all(a["host"] != "evil.other.com" for a in m["assets"]))

    def test_cli_writes_outputs(self):
        d = _target()
        rc = surface_map.main([d])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(os.path.join(d, "surface_map.json")))
        self.assertIn("SURFACE-MAP", open(os.path.join(d, "SURFACE-MAP.md"), encoding="utf-8").read())

    def test_no_scope_exit_3(self):
        self.assertEqual(surface_map.main([tempfile.mkdtemp()]), 3)


class HuntDiffTests(unittest.TestCase):
    def test_first_run_then_signal(self):
        d = _target()
        with mock.patch("sys.stdout"):
            self.assertEqual(hunt_diff.main([d]), 0)
        self.assertIn("baseline", open(os.path.join(d, "REGRESSION.md"), encoding="utf-8").read())
        with mock.patch("sys.stdout"):
            self.assertEqual(hunt_diff.main([d, "--no-save"]), 1)  # tidak berubah
        _write(d, "hosts.tsv", HOSTS_HDR
               + "app.example.com\tin\tLIVE\t200\tnextjs,graphql\tP1\n"
               + "old.example.com\tin\tLIVE\t200\t\tP2\n"
               + "new.example.com\tin\tLIVE\t200\t\tP2\n")
        with open(os.path.join(d, "surface.txt"), "a", encoding="utf-8") as fh:
            fh.write("secret\tghp_" + "a" * 36 + "\tjs:b.js\t2026-12-02\tnew\n")
        with mock.patch("sys.stdout"):
            self.assertEqual(hunt_diff.main([d]), 0)
        rep = open(os.path.join(d, "REGRESSION.md"), encoding="utf-8").read()
        self.assertIn("new.example.com", rep)
        self.assertIn("TERBUKA", rep)  # 403 -> 200
        self.assertIn("Tech drift", rep)
        self.assertIn("github-token", rep)
        self.assertNotIn("ghp_aaaa", rep)
        self.assertEqual(len(os.listdir(os.path.join(d, ".snapshots"))) >= 1, True)

    def test_rotated_secret_same_source_detected(self):
        old = {"secrets": [{"pattern": "p", "source": "s", "category": "c", "match": "aaa"}]}
        new = {"secrets": [{"pattern": "p", "source": "s", "category": "c", "match": "bbb"}]}
        self.assertEqual(len(hunt_diff.diff_manifests(old, new)["new_secrets"]), 1)

    def test_malformed_manifest_does_not_raise(self):
        diff = hunt_diff.diff_manifests({"assets": "x"}, {"assets": [1, None, {"host": "a"}]})
        self.assertEqual(diff["new_hosts"], ["a"])


class ScopeImportTests(unittest.TestCase):
    H1 = {
        "handle": "acme", "name": "Acme", "url": "https://hackerone.com/acme",
        "targets": {
            "in_scope": [
                {"asset_identifier": "app.acme.com", "asset_type": "URL", "eligible_for_bounty": True},
                {"asset_identifier": "*.api.acme.com", "asset_type": "WILDCARD", "eligible_for_bounty": True},
                {"asset_identifier": "https://acme.com/docs/<your-id>", "asset_type": "URL"},
                {"asset_identifier": "com.acme.android", "asset_type": "GOOGLE_PLAY_APP_ID"},
                {"asset_identifier": "10.1.2.0/24", "asset_type": "CIDR"},
            ],
            "out_of_scope": [
                {"asset_identifier": "status.api.acme.com", "asset_type": "URL"},
            ],
        },
    }

    def test_record_to_scope_json_fail_closed(self):
        p = scope_import.program_from_record("hackerone", self.H1)
        data = scope_import.to_scope_json(p, None, today="2026-12-19")
        self.assertIn("app.acme.com", data["in_scope"])
        self.assertIn("*.api.acme.com", data["in_scope"])
        self.assertIn("10.1.2.0/24", data["in_scope"])
        self.assertIn("status.api.acme.com", data["out_of_scope"])
        self.assertTrue(all("<" not in r for r in data["in_scope"]))
        self.assertTrue(data["import"]["review"])
        self.assertTrue(any("com.acme.android" in x for x in data["import"]["other"]))
        self.assertEqual(data["authorization_note"], "")
        self.assertEqual(data["policy_url"], "https://hackerone.com/acme")

    def test_imported_rules_work_with_scope_check(self):
        import scope_check
        p = scope_import.program_from_record("hackerone", self.H1)
        data = scope_import.to_scope_json(p, None)
        self.assertEqual(scope_check.evaluate(data, "https://app.acme.com/x")[0], "in-scope")
        self.assertEqual(scope_check.evaluate(data, "https://sub.app.acme.com/")[0], "not-listed")
        self.assertEqual(scope_check.evaluate(data, "https://v1.api.acme.com/")[0], "in-scope")
        self.assertEqual(scope_check.evaluate(data, "https://status.api.acme.com/")[0], "out-of-scope")
        self.assertEqual(scope_check.rule_warnings(data), [])

    def test_reimport_keeps_manual_rules(self):
        p = scope_import.program_from_record("hackerone", self.H1)
        first = scope_import.to_scope_json(p, None)
        first["in_scope"].append("manual.acme.com")
        first["authorization_note"] = "Program publik HackerOne"
        second = scope_import.to_scope_json(p, first)
        self.assertIn("manual.acme.com", second["in_scope"])
        self.assertEqual(second["authorization_note"], "Program publik HackerOne")
        self.assertEqual(second["in_scope"].count("app.acme.com"), 1)

    def test_cli_with_local_data(self):
        d = tempfile.mkdtemp()
        data = os.path.join(d, "hackerone_data.json")
        _write(d, "hackerone_data.json", json.dumps([self.H1]))
        out = os.path.join(d, "scope.json")
        proc = subprocess.run([sys.executable, os.path.join(HERE, "scope_import.py"), "h1:acme",
                               "--data", data, "--out", out], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("app.acme.com", json.load(open(out))["in_scope"])
        proc = subprocess.run([sys.executable, os.path.join(HERE, "scope_import.py"), "h1:nope",
                               "--data", data, "--out", out], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 3)

    def test_parse_ref(self):
        self.assertEqual(scope_import.parse_ref("https://hackerone.com/acme?type=team"), ("hackerone", "acme"))
        self.assertEqual(scope_import.parse_ref("bc:acme"), ("bugcrowd", "acme"))
        with self.assertRaises(ValueError):
            scope_import.parse_ref("acme")


class CorroborateTests(unittest.TestCase):
    SCOPE = {"in_scope": ["target.test"], "out_of_scope": []}

    def _run(self, cls, request, body="", location=None, status=200):
        spec = {"class": cls, "request": request}
        corroborate.capture_exchange(spec, lambda u: (status, {"Set-Cookie": "sid=x"}, location, body), self.SCOPE)
        return corroborate.corroborate(spec)

    def test_lfi_confirmed_and_headers_redacted(self):
        s = self._run("lfi", "GET http://target.test/x?f=../../etc/passwd", "root:x:0:0:root:/root:/bin/sh")
        self.assertEqual(s["corroboration"], "confirmed")
        self.assertEqual(s["exchange"]["response_headers"]["Set-Cookie"], "[REDACTED]")

    def test_non_get_never_replayed(self):
        called = []
        spec = {"class": "sqli", "request": "curl -X POST http://target.test/x -d a=1"}
        corroborate.capture_exchange(spec, lambda u: called.append(u), self.SCOPE)
        corroborate.corroborate(spec)
        self.assertEqual(called, [])
        self.assertEqual(spec["corroboration"], "n/a")

    def test_out_of_scope_not_fetched(self):
        called = []
        spec = {"class": "xss", "request": "GET http://evil.test/?q=<x>"}
        corroborate.capture_exchange(spec, lambda u: called.append(u), self.SCOPE)
        self.assertEqual(called, [])
        self.assertEqual(spec["exchange"]["skipped"], "out-of-scope")

    def test_open_redirect_and_xss_and_sqli(self):
        s = self._run("open-redirect", "GET http://target.test/go?next=https://evil.example/", location="https://evil.example/")
        self.assertEqual(s["corroboration"], "confirmed")
        s = self._run("xss", "curl -s 'http://target.test/s?q=<svg/onload=1>'", "<p><svg/onload=1></p>")
        self.assertEqual(s["corroboration"], "confirmed")
        s = self._run("sqli", "GET http://target.test/s?id=1'", "ok")
        self.assertEqual(s["corroboration"], "failed")

    def test_redaction(self):
        red = corroborate.redact('{"access_token":"abcdefgh123","mail":"a@b.co"} AKIAABCDEFGHIJKLMNOP')
        self.assertNotIn("abcdefgh123", red)
        self.assertNotIn("a@b.co", red)
        self.assertNotIn("AKIA", red)

    def test_hunt_verify_corroborate_records_evidence(self):
        d = make_valid_target(tempfile.mkdtemp())
        os.makedirs(os.path.join(d, "findings"))
        _write(os.path.join(d, "findings"), "F-01.md",
               "---\nid: F-01\nstatus: CANDIDATE\ncorroborate_class: lfi\n"
               "corroborate_request: \"GET https://app.example.com/x?f=../../etc/passwd\"\n---\n\n# F-01\n")
        f = hunt_verify.findings(d)[0]
        recs = hunt_verify.evidence(d)
        out = hunt_verify.run_corroborate(d, f, recs, fetch=lambda u: (200, {}, None, "root:x:0:0:r:/:/bin/sh"))
        self.assertEqual(out["result"], "confirmed")
        last = hunt_verify.evidence(d)[-1]
        self.assertEqual(last["kind"], "corroborate")
        self.assertEqual(last["id"], out["evidence"])


class HuntMemoryTests(unittest.TestCase):
    def test_opt_in_roundtrip(self):
        mem = tempfile.mkdtemp()
        d = _target()
        with open(os.path.join(d, "PROBES.md"), "a", encoding="utf-8") as fh:
            fh.write("- [P-1] https://app.example.com/api/v1/users/1 IDOR | HIT | E-1\n")
        with mock.patch.dict(os.environ, {"BUGHUNT_MEMORY": mem}), mock.patch("sys.stdout"):
            self.assertEqual(hunt_memory.show("app.example.com"), 1)  # default: tidak ada apa pun
            self.assertEqual(hunt_memory.remember(d), 0)
            self.assertEqual(hunt_memory.show("app.example.com"), 0)
            self.assertEqual(hunt_memory.show("Test Program"), 0)
            self.assertEqual(hunt_memory.metrics(), 0)
        roll = json.load(open(os.path.join(mem, "targets", "test-program.json"), encoding="utf-8"))
        self.assertIn("https://app.example.com/api/v1/users/1", roll["tested_endpoints"])
        self.assertIn("nextjs", roll["tech"])
        metrics = json.load(open(os.path.join(mem, "metrics.json"), encoding="utf-8"))
        self.assertNotIn("example.com", json.dumps(metrics))  # metrik tanpa host

    def test_gc(self):
        mem = tempfile.mkdtemp()
        os.makedirs(os.path.join(mem, "targets"))
        _write(os.path.join(mem, "targets"), "old.json", json.dumps({"key": "old", "last_seen": "2020-01-01T00:00:00Z"}))
        with mock.patch.dict(os.environ, {"BUGHUNT_MEMORY": mem}), mock.patch("sys.stdout"):
            hunt_memory.gc(30)
        self.assertEqual(os.listdir(os.path.join(mem, "targets")), [])


if __name__ == "__main__":
    unittest.main()
