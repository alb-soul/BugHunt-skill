#!/usr/bin/env python3
"""Unit test untuk mutate_path.py (generator varian path)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutate_path  # noqa: E402


class MutatePathTests(unittest.TestCase):
    URL = "https://api.example.com/api/ws/kunden?x=1"

    def setUp(self):
        self.rows = mutate_path.generate(self.URL, 80)
        self.urls = [r["url"] for r in self.rows]

    def test_control_first(self):
        self.assertEqual(self.rows[0]["label"], "control")
        self.assertEqual(self.rows[0]["url"], self.URL)

    def test_at_least_40_variants(self):
        self.assertGreaterEqual(len(self.rows) - 1, 40)

    def test_segment_encoding_family(self):
        self.assertIn("https://api.example.com/%61pi/ws/kunden?x=1", self.urls)
        self.assertIn("https://api.example.com/api/%77s/kunden?x=1", self.urls)
        self.assertIn("https://api.example.com/%2561pi/ws/kunden?x=1", self.urls)

    def test_no_duplicates(self):
        self.assertEqual(len(self.urls), len(set(self.urls)))

    def test_limit_respected(self):
        self.assertLessEqual(len(mutate_path.generate(self.URL, 5)), 5)

    def test_short_path_still_gets_40_variants(self):
        rows = mutate_path.generate("https://api.example.com/a", 200)
        self.assertGreaterEqual(len(rows) - 1, 40)
        self.assertEqual(len(rows), len({r["url"] for r in rows}))

    def test_query_not_doubled(self):
        self.assertEqual(self.urls[0], self.URL)
        self.assertFalse(any("??" in u for u in self.urls))


if __name__ == "__main__":
    unittest.main()
