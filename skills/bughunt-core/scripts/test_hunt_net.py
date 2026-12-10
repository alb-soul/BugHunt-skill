#!/usr/bin/env python3
"""Unit test untuk hunt_net.py (identitas traffic dari PROGRAM-RULES.md)."""

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hunt_net  # noqa: E402

RULES = """# PROGRAM-RULES
## Keputusan operasional
- `MAX_REQ_PER_SEC`: `3`
- `USER_AGENT`: `Mozilla/5.0 researcher-gbf`
- `REQUIRED_HEADERS`: `X-Bug-Bounty: alb;; X-Test: 1`
"""

TEMPLATE = """- `MAX_REQ_PER_SEC`: `<n>`
- `USER_AGENT`: `<UA wajib program>`
- `REQUIRED_HEADERS`: `<mis. X-Bug-Bounty: handle>`
"""


def _dir(text: str) -> str:
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "PROGRAM-RULES.md"), "w", encoding="utf-8") as fh:
        fh.write(text)
    return d


class HuntNetTests(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for k in ("BUGHUNT_UA", "BUGHUNT_HEADERS", "BUGHUNT_RPS"):
            os.environ.pop(k, None)

    def tearDown(self):
        self.env.stop()

    def test_rules_file_wins_over_default(self):
        ua, headers = hunt_net.resolve_identity(_dir(RULES))
        self.assertEqual(ua, "Mozilla/5.0 researcher-gbf")
        self.assertEqual(headers, {"X-Bug-Bounty": "alb", "X-Test": "1"})
        self.assertEqual(hunt_net.resolve_rps(_dir(RULES)), 3.0)

    def test_template_placeholders_ignored(self):
        ua, headers = hunt_net.resolve_identity(_dir(TEMPLATE))
        self.assertEqual(ua, hunt_net.DEFAULT_UA)
        self.assertEqual(headers, {})
        self.assertEqual(hunt_net.resolve_rps(_dir(TEMPLATE)), hunt_net.DEFAULT_RPS)

    def test_cli_and_env_precedence(self):
        os.environ["BUGHUNT_UA"] = "env-ua"
        ua, _ = hunt_net.resolve_identity(_dir(RULES))
        self.assertEqual(ua, "env-ua")
        ua, headers = hunt_net.resolve_identity(_dir(RULES), "cli-ua", ["X-Test: 2"])
        self.assertEqual(ua, "cli-ua")
        self.assertEqual(headers["X-Test"], "2")

    def test_no_hardcoded_tool_ua_in_scripts(self):
        here = os.path.dirname(os.path.abspath(__file__))
        for name in os.listdir(here):
            if not name.endswith(".py") or name.startswith("test_") or name == "hunt_net.py":
                continue
            with open(os.path.join(here, name), encoding="utf-8") as fh:
                src = fh.read()
            self.assertNotIn('putheader("User-Agent", "', src, f"{name} meng-hardcode UA")


if __name__ == "__main__":
    unittest.main()
