#!/usr/bin/env python3
"""Unit test untuk probe_audit.py (tanpa dependensi eksternal).

Jalankan:
  python3 -m unittest discover -s skills/bughunt-core/scripts -p "test_*.py"
"""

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

    def test_auth_blocked_is_open(self):
        d = self._ledger("- [IDOR] cross-account | AUTH-BLOCKED | 2026-11-28\n")
        items = probe_audit.scan_probes(os.path.join(d, "PROBES.md"))
        self.assertEqual(len(items), 1)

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
        # TYPE=host/endpoint selalu muncul di template; jangan dianggap coverage.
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
        surface = "host\tapi.example.com\tbase\t2026-11-29\tnew\n"
        d = self._surface("# PROBES\n\nCatatan: api.example.com menarik.\n", surface)
        gaps = probe_audit.scan_surface_coverage(d)
        self.assertEqual(len(gaps), 1)


if __name__ == "__main__":
    unittest.main()
