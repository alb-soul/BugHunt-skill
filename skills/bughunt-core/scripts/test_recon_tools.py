#!/usr/bin/env python3
"""Tes recon_routes.py, origin_probe.py, port_check.py, dan SPA di host_sweep.py (server lokal saja)."""

import http.server
import io
import os
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import host_sweep  # noqa: E402
import hunt_net  # noqa: E402
import origin_probe  # noqa: E402
import port_check  # noqa: E402
import recon_routes as rr  # noqa: E402
import scope_check  # noqa: E402
from test_helpers import make_valid_target  # noqa: E402

SPA = b"<html><title>Console</title><script src='/static/app.js'></script></html>"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(SPA)))
        self.end_headers()
        self.wfile.write(SPA)

    def log_message(self, *args):
        pass


def quiet(fn, *a, **k):
    with redirect_stdout(io.StringIO()):
        return fn(*a, **k)


def resp(code, body=b"", ctype="text/html", location=""):
    return {"code": code, "body": body, "len": len(body), "hash": str(hash(body)), "ctype": ctype, "location": location}


class ReconRoutesTests(unittest.TestCase):
    def setUp(self):
        self.d = make_valid_target(tempfile.mkdtemp())
        self.scope = scope_check.load_scope(self.d)

    def write(self, name, text):
        os.makedirs(os.path.dirname(os.path.join(self.d, name)) or self.d, exist_ok=True)
        with open(os.path.join(self.d, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_ingest_groups_urls_and_keeps_everything_accounted(self):
        users = "".join(f"https://example.com/api/v1/users/{i}?tab=x\n" for i in range(500))
        news = "".join(f"https://example.com/en/news/item{c}.html\n" for c in "abcdefghij")
        self.write("all-api-endpoints.txt", users + news + "https://evil.test/x\nhttps://example.com/logo.png\n")
        self.write("all-api-post.txt", "https://example.com/api/v1/orders\n")
        self.write("all-secrets.txt", "[HIGH] key | abc | https://example.com/static/app.js\n")
        self.write("app.example.com/js-urls.txt", "https://app.example.com/static/main.js\n")
        self.assertEqual(quiet(rr.cmd_ingest, self.d, self.scope, []), 0)
        rows = {(r["host"], r["pattern"]): r for r in rr.load_routes(self.d).values()}
        self.assertEqual(rows[("example.com", "/api/v1/users/{n}")]["count"], "500")
        self.assertEqual(rows[("example.com", "/api/v1/users/{n}")]["prio"], "high")
        self.assertIn(("example.com", "/en/news/*"), rows)
        self.assertEqual(rows[("example.com", "/api/v1/orders")]["status"], "MANUAL")
        self.assertIn(("app.example.com", "/**/main.js"), rows)
        self.assertFalse(any("evil" in h or p.endswith(".png") for h, p in rows))
        state = rr.load_state(self.d)
        self.assertEqual(rr.stale_base_files(self.d, state), [])
        self.assertEqual(rr.review_files(state), ["all-secrets.txt"])
        self.write("all-api-endpoints.txt", users + "https://example.com/api/baru\n")
        self.assertEqual(rr.stale_base_files(self.d, state), ["all-api-endpoints.txt"])

    def test_scope_with_path_rules_is_respected(self):
        scope = {"in_scope": ["https://example.com/app/*"], "out_of_scope": []}
        self.write("urls.txt", "https://example.com/app/api/x\nhttps://example.com/other/api/x\n")
        quiet(rr.cmd_ingest, self.d, scope, [])
        self.assertEqual([r["pattern"] for r in rr.load_routes(self.d).values()], ["/app/api/x"])

    def test_probe_classifies_and_never_requests_risky_paths(self):
        self.write("urls.txt", "\n".join("https://example.com" + p for p in (
            "/api/open", "/api/a", "/api/b", "/api/gone", "/api/spa", "/account/logout", "/api/user/delete")))
        quiet(rr.cmd_ingest, self.d, self.scope, [])
        asked = []

        def fake(url, *a, **k):
            asked.append(url)
            path = url.split("example.com", 1)[1]
            table = {"/api/open": resp(200, b'{"users":[1,2,3]}' * 9, "application/json"), "/api/gone": resp(404),
                     "/api/a": resp(401, b"no"), "/api/b": resp(401, b"no")}
            return table.get(path, resp(200, SPA))

        with mock.patch.object(rr, "fetch", fake):
            quiet(rr.cmd_probe, self.d, self.scope, 50, 1000, 2)
        got = {r["pattern"]: r["status"] for r in rr.load_routes(self.d).values()}
        self.assertEqual(got["/api/open"], "LEAD")
        self.assertEqual(sorted([got["/api/a"], got["/api/b"]]), ["LEAD", "SAME"])
        self.assertEqual(got["/api/gone"], "DEAD")
        self.assertEqual(got["/api/spa"], "DEAD")  # sama dengan catch-all
        self.assertEqual(got["/account/logout"], "MANUAL")
        self.assertFalse(any("logout" in u or "delete" in u for u in asked))

    def test_js_analysis_flags_and_paths(self):
        a = rr.analyze_js("var q=location.hash;el.innerHTML=q;fetch('/api/v2/hidden');", "app.js")
        self.assertTrue(any("sink" in f for f in a["flags"]))
        self.assertIn("/api/v2/hidden", a["paths"])
        self.assertEqual(rr.analyze_js("el.innerHTML='<b>'", "app.js")["flags"], [])
        self.assertTrue(rr.analyze_js('addEventListener("message",function(e){run(e.data)})', "x.js")["flags"])
        self.assertEqual(rr.analyze_js('addEventListener("message",function(e){if(e.origin!==o)return})', "x.js")["flags"], [])

    def test_js_command_adds_routes_from_bundle(self):
        with open(os.path.join(self.d, "hosts.tsv"), "w", encoding="utf-8") as fh:
            fh.write("host\tdisposition\tscheme\ttitle\ttier\napp.example.com\tLIVE\thttps\tConsole\tP1\n")

        def fake(url, *a, **k):
            if url.endswith("app.js"):
                return resp(200, b"fetch('/api/v9/secret-report')", "text/html")  # label salah, isinya JS
            return resp(200, SPA)

        with mock.patch.object(rr, "fetch", fake):
            quiet(rr.cmd_js, self.d, self.scope, 50, 1000, 2)
        rows = {r["pattern"]: r for r in rr.load_routes(self.d).values()}
        self.assertEqual(rows["/**/app.js"]["status"], "ANALYZED")
        self.assertEqual(rows["/api/v9/secret-report"]["status"], "OPEN")
        self.assertEqual(rr.load_state(self.d)["js_hosts"], ["app.example.com"])


class NetworkToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.srv.handle_error = lambda *a: None
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_spa_catch_all_stays_live(self):
        row = host_sweep.sweep_one(f"127.0.0.1:{self.port}", "ua", {}, 3, hunt_net.RateLimiter(100), allow_private=True)
        self.assertEqual(row["disposition"], "LIVE")
        self.assertIn("spa-catch-all", row["block"])
        self.assertEqual(row["edge"], "-")

    def test_edge_detection(self):
        self.assertEqual(host_sweep.detect_edge("Server: cloudflare\nCF-RAY: x"), "cloudflare")
        self.assertEqual(host_sweep.detect_edge("server: nginx"), "")
        self.assertEqual(host_sweep.edge_of({"server": "AkamaiGHost"}), "akamai")
        self.assertEqual(host_sweep.edge_of({"server": "cloudflare", "edge": "-"}), "")

    def test_port_probe_detects_http_and_banner(self):
        lim = hunt_net.RateLimiter(1000)
        self.assertEqual(port_check.probe_port("127.0.0.1", self.port, "x", lim)["http"], "http")
        srv = socket.create_server(("127.0.0.1", 0))

        def serve():
            c, _ = srv.accept()
            c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            c.close()

        threading.Thread(target=serve, daemon=True).start()
        got = port_check.probe_port("127.0.0.1", srv.getsockname()[1], "x", lim)
        srv.close()
        self.assertEqual((got["http"], got["banner"]), ("", "SSH-2.0-OpenSSH_9.6"))
        self.assertIsNone(port_check.probe_port("127.0.0.1", 1, "x", lim, timeout=0.5))

    def test_edge_ip_and_port_spec(self):
        self.assertTrue(port_check.is_edge_ip("104.16.1.1"))
        self.assertFalse(port_check.is_edge_ip("203.0.113.9"))
        self.assertEqual(port_check.parse_ports("80,8000-8002,x"), [80, 8000, 8001, 8002])

    def test_origin_judge(self):
        edge = {"code": 403, "len": 10, "hash": "e", "title": "Attention"}
        base = {"code": 200, "len": 900, "hash": "h", "title": "Acme Console", "headers": "server: nginx", "location": "", "der": b""}
        self.assertEqual(origin_probe.judge("app.acme.test", edge, base)[0], "NO-MATCH")
        self.assertEqual(origin_probe.judge("app.acme.test", edge, dict(base, der=b"..*.acme.test.."))[0], "MATCH")
        self.assertEqual(origin_probe.judge("app.acme.test", dict(edge, title="Acme Console"), base)[0], "MATCH")
        self.assertEqual(origin_probe.judge("app.acme.test", edge, dict(base, headers="cf-ray: 1", der=b"app.acme.test"))[0], "EDGE")
        self.assertEqual(origin_probe.judge("app.acme.test", edge, dict(base, code=0))[0], "NO-MATCH")

    def test_non_matching_ip_is_not_tested_further(self):
        calls = []

        def direct(ip, port, tls, sni, path, *a, **k):
            calls.append(path)
            return {"code": 200, "len": 500, "hash": "z", "title": "Milik orang lain", "headers": "", "location": "", "der": b""}

        lim = hunt_net.RateLimiter(1000)
        with mock.patch.object(origin_probe, "direct_get", direct), mock.patch.object(rr, "fetch", lambda *a, **k: resp(200, SPA)):
            rows = quiet(origin_probe.check, ".", "app.acme.test", ["203.0.113.7"], ["/admin"], "ua", {}, lim)
        self.assertEqual((rows[0]["verdict"], calls), ("NO-MATCH", ["/"]))


if __name__ == "__main__":
    unittest.main()
