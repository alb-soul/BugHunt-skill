#!/usr/bin/env python3
"""Unit test untuk host_sweep.py (server lokal, tanpa jaringan luar)."""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import host_sweep  # noqa: E402
import hunt_net  # noqa: E402

SEEN_UA = []


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        SEEN_UA.append(self.headers.get("User-Agent"))
        if self.path == "/":
            body = b"<html><title>Dashboard [Jenkins]</title></html>"
            self.send_response(403)
            self.send_header("X-Jenkins", "2.440")
        else:
            body = b"nf"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HostSweepTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.srv.handle_error = lambda *a: None  # percobaan TLS ke port HTTP = noise yang disengaja
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_extract_hosts_skips_files_keeps_ports(self):
        got = host_sweep.extract_hosts("api.acme.com notes.md dev.acme.com:8443 x.acme.com:443 report.html")
        self.assertEqual(got, ["api.acme.com", "dev.acme.com:8443", "x.acme.com"])

    def test_surface_formats_include_url_hosts(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "surface.txt"), "w", encoding="utf-8") as fh:
            fh.write("# komentar\nhost\tapi.acme.com\tbase\t2026\tnew\n")
            fh.write("old.acme.com | in-scope | base | 403\n")
            fh.write("url\thttps://skip.acme.com/x\tjs\t2026\tnew\n")
        self.assertEqual(
            host_sweep.surface_hosts(d),
            ["api.acme.com", "old.acme.com", "skip.acme.com"],
        )

    def test_sweep_one_live_fingerprint_and_ua(self):
        limiter = hunt_net.RateLimiter(50)
        row = host_sweep.sweep_one(
            f"127.0.0.1:{self.port}",
            "researcher-gbf",
            {},
            3,
            limiter,
            allow_private=True,
        )
        self.assertEqual(row["disposition"], "LIVE")
        self.assertEqual(row["scheme"], "http")
        self.assertEqual(row["status"], "403")
        self.assertIn("jenkins", row["tech"])
        self.assertTrue(row["baseline"].startswith("404/"))
        self.assertIn("researcher-gbf", SEEN_UA)

    def test_no_dns(self):
        row = host_sweep.sweep_one("does-not-exist.invalid", "ua", {}, 2, hunt_net.RateLimiter(50))
        self.assertEqual(row["disposition"], "NO-DNS")

    def test_private_ip_blocked_by_default(self):
        row = host_sweep.sweep_one(
            f"127.0.0.1:{self.port}",
            "ua",
            {},
            2,
            hunt_net.RateLimiter(50),
        )
        self.assertEqual(row["disposition"], "BLOCKED-PRIVATE")

    def test_clusters_keep_one_representative(self):
        rows = [
            {"host": "a.acme.com", "disposition": "LIVE", "priority": "60", "_fp": "same"},
            {"host": "b.acme.com", "disposition": "LIVE", "priority": "20", "_fp": "same"},
            {"host": "c.acme.com", "disposition": "LIVE", "priority": "40", "_fp": "other"},
        ]
        host_sweep.assign_clusters(rows)
        tiers = {r["host"]: r["tier"] for r in rows}
        self.assertEqual(tiers, {"a.acme.com": "P1", "b.acme.com": "C", "c.acme.com": "P2"})

    def test_priority_prefers_juicy_names(self):
        self.assertGreater(host_sweep.priority("admin-v2-api.acme.com", 403, [], []), host_sweep.priority("www.acme.com", 200, [], []))

    def test_merge_respects_scope(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "scope.json"), "w", encoding="utf-8") as fh:
            json.dump({"in_scope": ["*.acme.com"], "out_of_scope": ["status.acme.com"]}, fh)
        open(os.path.join(d, "surface.txt"), "w").close()
        subs = os.path.join(d, "subs.txt")
        with open(subs, "w", encoding="utf-8") as fh:
            fh.write("dev.acme.com\nstatus.acme.com\nevil.com\n")
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "host_sweep.py"), d, "--from", subs, "--merge", "--dry-run"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        surface = host_sweep.read_text(os.path.join(d, "surface.txt"))
        self.assertIn("dev.acme.com", surface)
        self.assertNotIn("status.acme.com", surface)
        self.assertNotIn("evil.com", surface)

    def test_requires_scope(self):
        d = tempfile.mkdtemp()
        r = subprocess.run([sys.executable, os.path.join(HERE, "host_sweep.py"), d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 3)


if __name__ == "__main__":
    unittest.main()
