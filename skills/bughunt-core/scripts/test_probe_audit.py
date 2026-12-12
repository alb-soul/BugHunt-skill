#!/usr/bin/env python3
"""Unit test untuk probe_audit.py (tanpa dependensi eksternal).

Jalankan:
  python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe_audit  # noqa: E402


PROBES_TEMPLATE = """# PROBES

## unit
ACCESS_MODE: <RICH|PARTIAL|UNAUTH> | baseline: random-path = <kode>

- [IDOR-1] ganti ID | OPEN/HIT/DEAD/N-A | YYYY-MM-DD
- [XSS-2] stored | HIT (PoC: poc-xss.png) | YYYY-MM-DD
- [SSRF-3] param url= | N-A (tidak ada param URL) | YYYY-MM-DD
- [VIEW-4] halaman OpenAPI | OPEN | YYYY-MM-DD

Kode status: **HIT** · **N-A** · **OPEN** (belum dites).
Dilarang: PARTIAL tanpa follow-up.
"""

PROBES_DONE = """# PROBES

## unit
ACCESS_MODE: UNAUTH | baseline: random-path = 404
- [IDOR-1] ganti ID | HIT (bukti: req-1) | 2026-11-28
- [XSS-2] stored | DEAD (2 teknik) | 2026-11-28
- [SSRF-3] param url= | N-A (tidak ada param URL) | 2026-11-28
- [VIEW-4] halaman OpenAPI | DEAD (bukan endpoint) | 2026-11-28

Kode status: HIT · DEAD · N-A · OPEN.
Status hidup: ✅ Fully · 🔄 In progress · ⏳ Pending.
"""


class ProbeAuditTests(unittest.TestCase):
    def _ledger(self, probes: str, next_md: str = ""):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "PROBES.md"), "w", encoding="utf-8") as fh:
            fh.write(probes)
        with open(os.path.join(d, "NEXT.md"), "w", encoding="utf-8") as fh:
            fh.write(next_md)
        return d

    def test_template_has_open_rows(self):
        d = self._ledger(PROBES_TEMPLATE)
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertGreaterEqual(len(items), 2)

    def test_completed_ledger_is_clean(self):
        d = self._ledger(PROBES_DONE)
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertEqual(items, [])

    def test_metadata_and_prose_ignored(self):
        d = self._ledger(PROBES_DONE)
        text = probe_audit.read(os.path.join(d, "PROBES.md"))
        self.assertIn("ACCESS_MODE", text)
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertEqual(items, [])

    def test_openapi_word_not_flagged_as_open(self):
        d = self._ledger("- [X] OpenAPI spec ditemukan | DEAD | 2026-11-28\n")
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertEqual(items, [])

    def test_checkbox_open(self):
        d = self._ledger("- [ ] cek header CORS\n")
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertEqual(len(items), 1)

    def test_auth_blocked_is_residual_not_open(self):
        d = self._ledger("- [IDOR] cross-account | AUTH-BLOCKED | 2026-11-28\n")
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["blocked"])

    def test_depth_flags_dead_401_without_mut(self):
        d = self._ledger("- [M12] /api/ws/kunden | DEAD (403 konsisten) | 2026-12-01\n")
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertTrue(any("MUT" in x["reason"] for x in items))

    def test_depth_accepts_40_mut(self):
        d = self._ledger("- [M12] /api/ws/kunden | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-01\nNOVELTY: 20/20 seed=abcd\n")
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertFalse(any("MUT" in x["reason"] or "sweep" in x["reason"] for x in items))

    def test_depth_rejects_short_mut(self):
        d = self._ledger("- [M12] /api/ws/kunden | DEAD (403; MUT 10/10 seed=abcd) | 2026-12-01\n")
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertTrue(any("minimum" in x["reason"] for x in items))

    def test_novelty_required_after_restricted_dead(self):
        d = self._ledger("- [M12] /api/ws/kunden | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-01\n")
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertEqual(len(items), 1)
        self.assertIn("NOVELTY", items[0]["reason"])

    def test_novelty_line_without_rows_rejected(self):
        d = self._ledger(
            "- [M12] /api/ws/kunden | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-01\n"
            "NOVELTY: 20/20 seed=7f3a\n"
        )
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertTrue(any("NOV-" in x["reason"] for x in items))

    def test_fenced_novelty_not_accepted(self):
        d = self._ledger(
            "- [M12] /api/ws/kunden | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-01\n"
            "```text\n"
            "NOVELTY: 20/20 seed=abcd\n"
            "- [NOV-01] contoh di fence | DEAD | 2026-12-01\n"
            "```\n"
        )
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertTrue(any("NOVELTY" in x["reason"] for x in items))

    def test_novelty_20_20_accepted(self):
        rows = "".join(f"- [NOV-{i:02d}] hipotesis {i} | DEAD | 2026-12-01\n" for i in range(1, 21))
        d = self._ledger(
            "- [M12] /api/ws/kunden | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-01\n"
            "NOVELTY: 20/20 seed=7f3a\n" + rows
        )
        items = probe_audit.scan_depth(d, min_mut=40)
        self.assertEqual(items, [])

    def test_next_only_probe_section(self):
        next_md = "# NEXT\n\n## Status\n- item status bukan probe\n\n## Probe berikutnya\n1. `api.example.com` cek IDOR\n2. cek SSRF\n"
        d = self._ledger(PROBES_DONE, next_md)
        items = probe_audit.scan_next(os.path.join(d, "NEXT.md"))
        self.assertEqual(len(items), 2)

    def _surface(self, probes: str, surface: str, next_md: str = ""):
        d = self._ledger(probes, next_md)
        with open(os.path.join(d, "surface.txt"), "w", encoding="utf-8") as fh:
            fh.write(surface)
        return d

    def test_surface_uses_value_not_type(self):
        surface = "host\tapi.example.com\tbase\t2026-11-29\tnew\nendpoint\t/api/v1/users/{id}\tjs\t2026-11-29\tnew\n"
        d = self._surface("# PROBES\n\n- [X] endpoint check | DEAD | 2026-11-29\n", surface)
        gaps = probe_audit.scan_surface_coverage(d)
        keys = {g["text"] for g in gaps}
        self.assertTrue(any("api.example.com" in k for k in keys))
        self.assertTrue(any("/api/v1/users/{id}" in k for k in keys))

    def test_surface_closed_status_covers(self):
        surface = "host\tapi.example.com\tbase\t2026-11-29\tnew\n"
        probes = "- [IDOR] api.example.com ganti ID | HIT (bukti: req-1) | 2026-11-29\n"
        d = self._surface(probes, surface)
        self.assertEqual(probe_audit.scan_surface_coverage(d), [])

    def test_surface_mention_in_next_is_not_tested(self):
        surface = "host\tapi.example.com\tbase\t2026-11-29\tnew\n"
        d = self._surface("# PROBES\n\nnothing\n", surface, next_md="1. api.example.com cek IDOR\n")
        gaps = probe_audit.scan_surface_coverage(d)
        self.assertEqual(len(gaps), 1)

    def test_surface_mentioned_without_status_is_gap(self):
        surface = "host\tapi.example.com\tbase\t2026\tnew\n"
        d = self._surface("# PROBES\n\nCatatan: api.example.com menarik.\n", surface)
        gaps = probe_audit.scan_surface_coverage(d)
        self.assertEqual(len(gaps), 1)

    def test_surface_url_host_extracted(self):
        d = self._surface(
            "# PROBES\n",
            "url\thttps://baru.example.com/v1/users\tjs\t2026\tnew\n",
        )
        self.assertIn("baru.example.com", probe_audit.surface_host_keys(d))

    def test_fenced_evidence_does_not_close_surface(self):
        surface = "host\tapi.example.com\tbase\t2026\tnew\n"
        probes = (
            "# PROBES\n\n```text\n"
            "- [X] api.example.com | DEAD | 2026-12-01\n"
            "```\n"
        )
        d = self._surface(probes, surface)
        self.assertEqual(len(probe_audit.scan_surface_coverage(d)), 1)

    def test_runnable_next_blocks_verdict(self):
        next_md = "## Probe berikutnya\n1. cek IDOR /api/users\n"
        d = self._surface(PROBES_DONE, "", next_md)
        r = self._cli(d, "--coverage", "--next", "5")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("PROBE-NEXT", r.stdout)

    def test_conditional_next_does_not_block(self):
        next_md = "## Probe berikutnya\n1. butuh akun test untuk IDOR\n"
        d = self._surface(PROBES_DONE, "", next_md)
        r = self._cli(d, "--coverage", "--next", "5")
        self.assertEqual(r.returncode, 0, r.stdout)

    # ---- v1.6: host gate, coverage verdict, queue starvation ----

    HOSTS_TSV = (
        "host\tscope\tdisposition\tstatus\ttech\tblock\ttitle\tcluster\tcluster_size\tpriority\ttier\n"
        "admin.example.com\tin-scope\tLIVE\t403\tjenkins\t\tJenkins\ta1b2c3*\t1\t80\tP1\n"
        "www.example.com\tin-scope\tLIVE\t200\t\t\tHome\td4e5f6*\t2\t30\tP3\n"
        "www2.example.com\tin-scope\tLIVE\t200\t\t\tHome\td4e5f6\t2\t28\tC\n"
        "old.example.com\tin-scope\tNO-DNS\t\t\t\t\t\t\t\t-\n"
    )
    SURFACE = (
        "host\tadmin.example.com\tbase\t2026\tnew\nhost\twww.example.com\tbase\t2026\tnew\n"
        "host\twww2.example.com\tbase\t2026\tnew\nhost\told.example.com\tbase\t2026\tnew\n"
    )

    def _hosts(self, probes: str, tsv: str | None = None, next_md: str = ""):
        d = self._surface(probes, self.SURFACE, next_md)
        if tsv is not None:
            with open(os.path.join(d, "hosts.tsv"), "w", encoding="utf-8") as fh:
                fh.write(tsv)
        return d

    def _cli(self, d: str, *flags: str):
        import subprocess

        return subprocess.run(
            [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe_audit.py"), d, *flags],
            capture_output=True, text=True,
        )

    def test_hosts_without_sweep_demands_sweep(self):
        d = self._hosts(PROBES_DONE)
        items = probe_audit.scan_hosts(d)
        self.assertEqual(items[0]["kind"], "HOST-SWEEP")

    def test_hosts_untouched_listed_by_priority(self):
        d = self._hosts(PROBES_DONE, self.HOSTS_TSV)
        items = probe_audit.scan_hosts(d)
        self.assertEqual([i["kind"] for i in items], ["HOST-UNTOUCHED", "HOST-UNTOUCHED"])
        self.assertIn("admin.example.com", items[0]["text"])

    def test_cluster_member_and_dead_dns_covered(self):
        probes = (
            "- [M12] admin.example.com / | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-10\n"
            "- [RADAR] www.example.com landing | DEAD (statis) | 2026-12-10\n"
        )
        d = self._hosts(probes, self.HOSTS_TSV)
        self.assertEqual(probe_audit.scan_hosts(d), [])
        self.assertEqual(probe_audit.scan_surface_coverage(d), [])

    def test_coverage_gap_now_fails_gate(self):
        d = self._hosts(PROBES_DONE, self.HOSTS_TSV)
        r = self._cli(d, "--coverage")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("COVERAGE-GAP", r.stdout)

    def test_queue_starved_detected(self):
        next_md = "## Probe berikutnya\n1. butuh device untuk F1\n2. butuh akun test\n3. perlu VPN Swiss\n"
        d = self._hosts(PROBES_DONE, self.HOSTS_TSV, next_md)
        r = self._cli(d, "--all", "--next", "5")
        self.assertEqual(r.returncode, 1)
        self.assertIn("QUEUE-STARVED", r.stdout)
        self.assertIn("NEXT-QUEUE", r.stdout)
        self.assertIn("admin.example.com", r.stdout.split("NEXT-QUEUE", 1)[1])

    def test_real_conditional_queue_is_starved(self):
        # Pola nyata dari ledger yang berhenti dengan "BUDGET HABIS".
        items = [
            {"text": "1. **Device/emulator**: jalankan F1 Intent"},
            {"text": "2. **Akun/nomor test**: lanjut app auth: TAN bypass"},
            {"text": "3. **Partner account**: Payload /api/users/*"},
            {"text": "4. **Swiss IP/OTML token**: secure context"},
            {"text": "5. SEPPmail CVE only with test GINA account"},
        ]
        self.assertEqual(len(probe_audit.scan_queue_starved(items, gaps=3)), 1)

    def test_runnable_queue_not_starved(self):
        items = [{"text": "IDOR /api/account/{id}"}, {"text": "MUT sweep /admin"}, {"text": "XSS ?q="}]
        self.assertEqual(probe_audit.scan_queue_starved(items, gaps=5), [])

    # ---- v1.8: explore-first (MODEL + HYP berasal-observasi), HIT-ORIGIN ----

    FLOOR_ONLY = (
        "- [M12] admin.example.com / | DEAD (403; MUT 40/40 seed=abcd) | 2026-12-12\n"
        "- [INJ-CLIENT] admin.example.com XSS | DEAD (2 family) | 2026-12-12\n"
    )
    MODEL_LINE = (
        "MODEL: admin.example.com — Jenkins 2.440 di balik nginx; aktor anonim/user/admin; "
        "data: log build + kredensial job; trust: header X-Forwarded-User dari proxy; asumsi dev: hanya internal\n"
    )
    SOURCED_HYPS = "".join(
        f"- [HYP-0{i}] admin.example.com hipotesis {i} spesifik (dari: /api/json + header X-Jenkins) | DEAD (bukti req-{i}) | 2026-12-12\n"
        for i in range(1, 4)
    )

    def test_floor_only_host_needs_understanding(self):
        d = self._hosts(self.FLOOR_ONLY, self.HOSTS_TSV)
        items = probe_audit.scan_understanding(d)
        self.assertEqual(len(items), 1)
        self.assertIn("admin.example.com", items[0]["text"])
        self.assertIn("MODEL", items[0]["text"])
        self.assertIn("0/3", items[0]["text"])

    def test_model_and_sourced_hyps_satisfy_gate(self):
        d = self._hosts(self.FLOOR_ONLY + self.MODEL_LINE + self.SOURCED_HYPS, self.HOSTS_TSV)
        self.assertEqual(probe_audit.scan_understanding(d), [])

    def test_generic_hyps_without_source_not_counted(self):
        generic = "".join(
            f"- [HYP-0{i}] admin.example.com cek XSS umum | DEAD | 2026-12-12\n" for i in range(1, 4)
        )
        d = self._hosts(self.FLOOR_ONLY + self.MODEL_LINE + generic, self.HOSTS_TSV)
        items = probe_audit.scan_understanding(d)
        self.assertEqual(len(items), 1)
        self.assertIn("generik", items[0]["text"])

    def test_short_model_rejected(self):
        d = self._hosts(self.FLOOR_ONLY + "MODEL: admin.example.com — jenkins\n" + self.SOURCED_HYPS, self.HOSTS_TSV)
        self.assertIn("MODEL", probe_audit.scan_understanding(d)[0]["text"])

    def test_untouched_and_low_tier_hosts_skipped(self):
        # www (P3) tersentuh tanpa MODEL → tidak dituntut; admin belum disentuh → urusan HOST-UNTOUCHED.
        d = self._hosts("- [RADAR] www.example.com landing | DEAD (statis) | 2026-12-12\n", self.HOSTS_TSV)
        self.assertEqual(probe_audit.scan_understanding(d), [])

    def test_open_anom_and_hyp_block_like_open_rows(self):
        d = self._ledger("- [ANOM-01] x.example.com 200 vs 404 | OPEN | 2026-12-12\n- [HYP-01] y (dari: js) | OPEN | 2026-12-12\n")
        self.assertEqual(len(probe_audit.scan_probes(os.path.join(d, "PROBES.md"))), 2)

    def test_understand_in_all_and_queue(self):
        d = self._hosts(self.FLOOR_ONLY, self.HOSTS_TSV)
        r = self._cli(d, "--all", "--next", "10", "--json")
        data = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual(data["understand_count"], 1)
        self.assertIn("UNDERSTAND", [q["kind"] for q in data["queue"]])
        self.assertEqual(r.returncode, 1)

    def test_hit_origin_counts(self):
        probes = (
            "- [HYP-01] a (dari: js) | HIT (poc-a.json) | 2026-12-12\n"
            "- [ANOM-02] b | HIT (poc-b.json) | 2026-12-12\n"
            "- [XSS-2] c | HIT (poc-c.png) | 2026-12-12\n"
            "- [IDOR-1] d | DEAD | 2026-12-12\n"
        )
        d = self._ledger(probes)
        self.assertEqual(probe_audit.hit_origin(d), {"hyp": 1, "anom": 1, "nov": 0, "floor": 1})

    def test_template_examples_not_counted(self):
        tpl = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "templates", "PROBES.md")
        d = self._ledger(probe_audit.read(tpl))
        texts = " ".join(x["text"] for x in probe_audit.scan_probes(os.path.join(d, "PROBES.md")))
        self.assertNotIn("HYP-0", texts)
        self.assertNotIn("ANOM-0", texts)


if __name__ == "__main__":
    unittest.main()
