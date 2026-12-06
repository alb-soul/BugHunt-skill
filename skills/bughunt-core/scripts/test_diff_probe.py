#!/usr/bin/env python3
"""Unit test untuk diff_probe.py (tanpa jaringan luar)."""

import http.server
import json
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import diff_probe  # noqa: E402


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/ws/kunden":
            body = b"no"
            self.send_response(401)
        elif "%61pi" in self.path:
            body = json.dumps({"kunden": [{"email": "a@b.co", "name": "x"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif "/soft/" in self.path:
            body = b"same"
            self.send_response(200)
        else:
            body = b"nf"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class DiffProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.srv.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def _fetch(self, path):
        return diff_probe.fetch(self.base + path, "GET", {}, 5, False)

    def test_auth_bypass_classification(self):
        control = self._fetch("/api/ws/kunden")
        baseline = self._fetch("/__baseline__")
        var = self._fetch("/%61pi/ws/kunden")
        self.assertEqual(control["status"], 401)
        self.assertEqual(var["status"], 200)
        self.assertEqual(diff_probe.classify(control, baseline, var), "AUTH-BYPASS?")

    def test_404_is_map_not_bypass(self):
        control = self._fetch("/api/ws/kunden")
        baseline = self._fetch("/__baseline__")
        var = self._fetch("/api/%77s/kunden")
        self.assertEqual(diff_probe.classify(control, baseline, var), "MAP")

    def test_soft_404_detected(self):
        control = self._fetch("/api/ws/kunden")
        baseline = self._fetch("/soft/__baseline__")
        var = self._fetch("/soft/whatever")
        self.assertEqual(diff_probe.classify(control, baseline, var), "SOFT-404")

    def test_pii_counted(self):
        r = self._fetch("/%61pi/ws/kunden")
        self.assertGreaterEqual(diff_probe.pii_total(r), 2)


if __name__ == "__main__":
    unittest.main()
