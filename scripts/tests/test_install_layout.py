#!/usr/bin/env python3
"""Struktur instalasi universal: adapter terpisah dari core + INSTALL.md ada.

Tes ini menjaga refactor `extensions/` -> `adapters/` dan memastikan installer
skrip tidak menunjuk path adapter yang sudah hilang.
"""

import os
import re
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


class InstallLayoutTests(unittest.TestCase):
    def test_install_md_exists_and_points_to_core_and_adapters(self):
        path = os.path.join(ROOT, "INSTALL.md")
        self.assertTrue(os.path.isfile(path), "INSTALL.md hilang")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for needle in ("skills/", "adapters/", "deteksi", "verifikasi"):
            self.assertIn(needle.lower(), text.lower())

    def test_harness_adapters_live_outside_core(self):
        self.assertFalse(os.path.isdir(os.path.join(ROOT, "extensions")), "extensions/ masih ada")
        expected = {
            "pi": "hunt-gate.ts",
            "opencode": "hunt-gate.ts",
            "commandcode": "hunt-gate.mjs",
            "claude": "hunt-evidence.py",
        }
        for harness, filename in expected.items():
            path = os.path.join(ROOT, "adapters", harness, filename)
            self.assertTrue(os.path.isfile(path), f"adapter hilang: {path}")

    def test_install_sh_points_to_existing_adapter_sources(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as fh:
            script = fh.read()
        self.assertNotIn("$SRC/extensions", script)
        self.assertNotIn('"$SRC"/extensions', script)
        for harness in set(re.findall(r"adapters/([a-z]+)/", script)):
            path = os.path.join(ROOT, "adapters", harness)
            self.assertTrue(os.path.isdir(path), f"install.sh menunjuk adapter hilang: {path}")
            self.assertTrue(os.listdir(path), f"adapter kosong: {path}")


if __name__ == "__main__":
    unittest.main()
