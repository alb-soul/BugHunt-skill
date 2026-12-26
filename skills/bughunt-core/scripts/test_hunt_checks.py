#!/usr/bin/env python3
"""Tes hunt_checks.py: hal yang HILANG harus menahan gate, dan antrean harus bergilir."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hunt_checks  # noqa: E402
import probe_audit  # noqa: E402
import recon_routes  # noqa: E402
from test_helpers import add_evidence, append_probe, make_valid_target  # noqa: E402

GATE = os.path.join(HERE, "hunt_gate.py")
HEAD = "host\tscope\tdisposition\tstatus\ttech\tblock\ttitle\tserver\tcluster\tcluster_size\tpriority\ttier\tedge\n"


def host_row(name, disp="LIVE", title="", server="nginx", tier="P2", prio="40", edge="-"):
    return f"{name}\tin-scope\t{disp}\t200\t\t\t{title}\t{server}\tc{abs(hash(name)) % 9999}*\t1\t{prio}\t{tier}\t{edge}\n"


def write(d, name, text):
    os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
    with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
        fh.write(text)


def kinds(d):
    items = hunt_checks.scan_all(d, probe_audit.strip_fences, probe_audit.classify_line, probe_audit.load_evidence(d))
    return [i["kind"] for i in items]


def gate(d):
    r = subprocess.run([sys.executable, GATE, d, "--json", "--no-write"], capture_output=True, text=True)
    return json.loads(r.stdout)


class ChecksTests(unittest.TestCase):
    def setUp(self):
        self.d = make_valid_target(tempfile.mkdtemp())

    def test_valid_target_has_no_check(self):
        self.assertEqual(kinds(self.d), [])
        self.assertEqual(gate(self.d)["gate"], "PASS")

    def test_empty_surface_blocks(self):
        write(self.d, "surface.txt", "# kosong\n")
        g = gate(self.d)
        self.assertEqual(g["gate"], "FAIL")
        self.assertTrue(any("SURFACE-EMPTY" in f for f in g["failures"]))

    def test_base_recon_not_ingested_blocks(self):
        write(self.d, "all-api-endpoints.txt", "https://example.com/api/v1/users\n")
        write(self.d, "subs.txt", "example.com\n")
        self.assertIn("BASE-UNREAD", kinds(self.d))
        self.assertEqual(gate(self.d)["gate"], "FAIL")

    def test_single_aggregate_file_is_base_recon(self):
        write(self.d, "all-api-endpoints.txt", "https://example.com/api/v1/users\n")
        self.assertEqual(kinds(self.d), ["BASE-UNREAD"])

    def test_single_note_file_is_not_base_recon(self):
        write(self.d, "catatan.txt", "halo\n")
        self.assertEqual(kinds(self.d), [])

    def test_candidate_finding_blocks_until_triaged(self):
        for status in ("LEAD", "CANDIDATE", ""):
            write(self.d, "findings/F-01.md", f"---\nid: F-01\nstatus: {status}\nprimitives: [P-01]\n---\n# x\n")
            self.assertIn("FINDING-OPEN", kinds(self.d), status)
        for status in ("TRIAGED", "VERIFIED", "REPORTED"):
            write(self.d, "findings/F-01.md", f"---\nid: F-01\nstatus: {status}  # catatan\n---\n# x\n")
            self.assertEqual(kinds(self.d), [], status)

    def test_downgraded_finding_needs_reason(self):
        write(self.d, "findings/F-01.md", "---\nid: F-01\nstatus: INGREDIENT\nclosed_reason: null\n---\n")
        self.assertEqual(kinds(self.d), ["FINDING-REASON"])
        write(self.d, "findings/F-01.md", "---\nid: F-01\nstatus: INGREDIENT\nclosed_reason: \"batas tidak dilanggar, E-4\"\n---\n")
        self.assertEqual(kinds(self.d), [])

    def test_user_accepted_candidate_is_residual(self):
        write(self.d, "findings/F-01.md", "---\nid: F-01\nstatus: CANDIDATE\n---\n")
        write(self.d, "RESIDUALS.md", "ACCEPTED-BY-USER: 2026-12-26\n- ACCEPTED: findings/F-01.md — cukup\n")
        self.assertEqual(kinds(self.d), [])

    def test_open_primitive_without_finding_blocks(self):
        write(self.d, "PRIMITIVES.md", "- [P-01] example.com /x | rung: R2 | ev: E-1 | status: OPEN\n")
        self.assertEqual(kinds(self.d), ["PRIMITIVE-OPEN"])
        write(self.d, "findings/F-01.md", "---\nid: F-01\nstatus: TRIAGED\nprimitives: [P-01]\n---\n")
        self.assertEqual(kinds(self.d), [])

    def test_template_primitives_is_clean(self):
        with open(os.path.join(HERE, "..", "templates", "PRIMITIVES.md"), encoding="utf-8") as fh:
            write(self.d, "PRIMITIVES.md", fh.read())
        self.assertNotIn("PRIMITIVE-OPEN", kinds(self.d))

    def test_dead_without_reason_blocks(self):
        append_probe(self.d, "- [IDOR-1] example.com /api/x | N-A | 2026-12-01")
        self.assertEqual(kinds(self.d), ["NO-REASON"])

    def test_live_host_closed_without_proof(self):
        write(self.d, "hosts.tsv", HEAD + host_row("a.example.com"))
        write(self.d, "ports.tsv", "\t".join(("host", "ip", "port", "state", "service", "banner", "checked_at")) + "\na.example.com\t1.1.1.1\t-\tCHECKED\t45 port\t\tx\n")
        append_probe(self.d, "- [XSS] a.example.com halaman utama | DEAD (tidak ada refleksi) | 2026-12-01")
        self.assertIn("HOST-PROOF", kinds(self.d))
        eid = add_evidence(self.d, "curl https://a.example.com/?q=poc")
        append_probe(self.d, f"- [XSS] a.example.com ?q= | DEAD (di-encode) | {eid} | 2026-12-01")
        self.assertEqual(kinds(self.d), [])

    def test_no_http_host_needs_port_check(self):
        write(self.d, "hosts.tsv", HEAD + host_row("db.example.com", disp="NO-HTTP", tier="-"))
        self.assertEqual(kinds(self.d), ["PORT-UNCHECKED"])
        cols = "host\tip\tport\tstate\tservice\tbanner\tchecked_at\n"
        write(self.d, "ports.tsv", cols + "db.example.com\t1.1.1.1\t6379\tOPEN\tredis\t\tx\n")
        self.assertEqual(kinds(self.d), ["PORT-OPEN"])
        append_probe(self.d, "- [NET] db.example.com:6379 redis | DEAD (NOAUTH required) | 2026-12-01")
        self.assertEqual(kinds(self.d), [])

    def test_port_check_skipped_when_program_forbids(self):
        write(self.d, "hosts.tsv", HEAD + host_row("db.example.com", disp="NO-HTTP", tier="-"))
        with open(os.path.join(self.d, "PROGRAM-RULES.md"), "a", encoding="utf-8") as fh:
            fh.write('- `PORT_SCAN_ALLOWED`: `tidak` — POLICY: "Port scanning is prohibited"\n')
        self.assertEqual(kinds(self.d), [])

    def _edge_host(self):
        write(self.d, "hosts.tsv", HEAD + host_row("app.example.com", edge="cloudflare"))
        eid = add_evidence(self.d, "curl https://app.example.com/")
        append_probe(self.d, f"- [XSS] app.example.com / | DEAD (di-encode) | {eid} | 2026-12-01")

    def test_cdn_host_needs_origin_check(self):
        self._edge_host()
        self.assertEqual(kinds(self.d), ["ORIGIN-UNCHECKED"])
        append_probe(self.d, "- [ORIGIN-01] app.example.com | NO-CANDIDATE | 2026-12-01")
        self.assertEqual(kinds(self.d), ["ORIGIN-UNCHECKED"])  # tanpa sumber = belum dicari
        append_probe(self.d, "- [ORIGIN-01] *.example.com | NO-CANDIDATE | sumber: riwayat DNS, crt.sh | 2026-12-01")
        self.assertEqual(kinds(self.d), [])

    def test_origin_match_must_be_followed_up(self):
        self._edge_host()
        write(self.d, "origin.tsv", "host\tip\tverdict\tbasis\tdiff\tchecked_at\napp.example.com\t203.0.113.7\tMATCH\tsertifikat\t\tx\n")
        self.assertEqual(kinds(self.d), ["ORIGIN-MATCH"])
        append_probe(self.d, "- [ORIGIN-01] app.example.com /admin 403→403 lewat origin | FAILED (sama dengan CDN) | 2026-12-01")
        self.assertEqual(kinds(self.d), [])

    def test_origin_skipped_when_program_forbids(self):
        self._edge_host()
        p = os.path.join(self.d, "PROGRAM-RULES.md")
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        write(self.d, "PROGRAM-RULES.md", text.replace("`WAF_BYPASS_ALLOWED`: `ya`", '`WAF_BYPASS_ALLOWED`: `tidak` — POLICY: "Do not bypass our WAF"'))
        self.assertEqual(kinds(self.d), [])

    def test_routes_and_js_leads_need_ledger_row(self):
        base = dict.fromkeys(recon_routes.COLUMNS, "")
        rows = {
            "R-aaaaa1": dict(base, id="R-aaaaa1", kind="route", prio="high", host="example.com", pattern="/api/users", sample="https://example.com/api/users", status="LEAD", code="401"),
            "R-aaaaa2": dict(base, id="R-aaaaa2", kind="route", prio="high", host="example.com", pattern="/api/orders", sample="https://example.com/api/orders", status="SAME", note="R-aaaaa1"),
            "R-aaaaa3": dict(base, id="R-aaaaa3", kind="route", prio="high", host="example.com", pattern="/api/x", sample="https://example.com/api/x", status="OPEN"),
            "R-aaaaa4": dict(base, id="R-aaaaa4", kind="js", prio="high", host="example.com", pattern="/**/a.js", sample="https://example.com/a.js", status="OPEN"),
        }
        recon_routes.save_routes(self.d, rows)
        self.assertEqual(sorted(kinds(self.d)), ["JS-OPEN", "LEAD", "ROUTE-OPEN"])
        rows["R-aaaaa3"]["status"], rows["R-aaaaa4"]["status"] = "DEAD", "ANALYZED"
        recon_routes.save_routes(self.d, rows)
        append_probe(self.d, "- [M12] R-aaaaa1 | DEAD (WALL-01 seragam) | 2026-12-01")
        self.assertNotIn("LEAD", kinds(self.d))

    def test_queue_rotates_between_hosts(self):
        focus = [{"kind": "PROBE-OPEN", "text": f"- [HYP-{i:02d}] a.example.com ide {i} | OPEN"} for i in range(20)]
        wide = [{"kind": "HOST-UNTOUCHED", "priority": 60, "text": f"HOST-UNTOUCHED [P1 60] h{i}.example.com ()"} for i in range(30)]
        q = probe_audit.build_queue(focus, wide, 15)
        self.assertEqual(len(q), 15)
        self.assertEqual(sum("a.example.com" in x["text"] for x in q), 3)
        self.assertEqual(q[2]["kind"], "HOST-UNTOUCHED")

    def test_queue_fills_when_only_one_host_left(self):
        focus = [{"kind": "PROBE-OPEN", "text": f"- [HYP-{i:02d}] a.example.com ide {i} | OPEN"} for i in range(20)]
        self.assertEqual(len(probe_audit.build_queue(focus, [], 15)), 15)

    def test_parked_is_open_but_last(self):
        append_probe(self.d, "- [HYP-01] a.example.com buntu, coba lagi setelah akun B siap | PARKED | 2026-12-01")
        self.assertEqual(len(probe_audit.scan_probes(os.path.join(self.d, "PROBES.md"))), 1)
        focus = [{"kind": "PROBE-OPEN", "text": "x | PARKED"}, {"kind": "PROBE-OPEN", "text": "y | OPEN"}]
        self.assertEqual([q["text"] for q in probe_audit.build_queue(focus, [], 5)], ["y | OPEN", "x | PARKED"])

    def test_old_soft404_host_must_be_reswept(self):
        write(self.d, "surface.txt", "host\tapp.example.com\tbase\t2026\tnew\n")
        write(self.d, "hosts.tsv", HEAD + host_row("app.example.com", disp="SOFT-404", tier="-"))
        self.assertEqual([i["kind"] for i in probe_audit.scan_hosts(self.d)], ["HOST-UNSWEPT"])


if __name__ == "__main__":
    unittest.main()
