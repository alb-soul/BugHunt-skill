#!/usr/bin/env python3
"""Tes adapters/claude/hunt-gate.py: menahan hanya sesi hunt auto yang gate-nya belum PASS."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "skills", "bughunt-core", "scripts"))
from test_helpers import append_probe, make_valid_target  # noqa: E402

AUTO = "<command-message>hunt-full</command-message>\n<command-name>/hunt-full</command-name>\n<command-args>example.com</command-args>"


class StopHookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        # Salinan: state hook tidak boleh menulis ke repo.
        self.hook = os.path.join(self.tmp, "hooks", "hunt-gate.py")
        os.makedirs(os.path.dirname(self.hook))
        shutil.copy(os.path.join(ROOT, "adapters", "claude", "hunt-gate.py"), self.hook)
        os.symlink(os.path.join(ROOT, "skills"), os.path.join(self.tmp, "skills"))
        self.d = make_valid_target(os.path.join(self.tmp, "hunt"))

    def run_hook(self, *messages, cwd=None, env=None, **extra):
        path = os.path.join(self.tmp, "t.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            for m in messages:
                rec = m if isinstance(m, dict) else {"type": "user", "message": {"role": "user", "content": m}}
                fh.write(json.dumps(rec) + "\n")
        payload = {"cwd": cwd or self.d, "transcript_path": path, "session_id": "s1", **extra}
        r = subprocess.run([sys.executable, self.hook], input=json.dumps(payload), capture_output=True, text=True,
                           env={**os.environ, "CLAUDE_CONFIG_DIR": self.tmp, **(env or {})})
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout) if r.stdout.strip() else {}

    def open_work(self):
        append_probe(self.d, "- [HYP-01] example.com /api ganti tenant (dari: js) | OPEN | 2026-12-01")

    def test_blocks_auto_hunt_with_open_work(self):
        self.open_work()
        out = self.run_hook(AUTO)
        self.assertEqual(out.get("decision"), "block")
        self.assertIn("HYP-01", out["reason"])
        sub = os.path.join(self.d, "js")
        os.makedirs(sub)
        self.assertEqual(self.run_hook("/hunt-resume .", cwd=sub, session_id="s2").get("decision"), "block")

    def test_allows_when_gate_passes(self):
        self.assertEqual(self.run_hook(AUTO), {})

    def test_silent_outside_hunt_session(self):
        self.open_work()
        self.assertEqual(self.run_hook("tolong rapikan README"), {})
        self.assertEqual(self.run_hook("apa bedanya /hunt-full dan /bughunting"), {})
        self.assertEqual(self.run_hook(AUTO, cwd=tempfile.mkdtemp()), {})
        self.assertEqual(self.run_hook(AUTO, "/bughunting"), {})
        self.assertEqual(self.run_hook("/hunt-full example.com interactive"), {})
        self.assertEqual(self.run_hook(AUTO, env={"BUGHUNT_STOP_GATE": "0"}), {})

    def test_user_stop_question_blocker_background(self):
        self.open_work()
        self.assertEqual(self.run_hook(AUTO, "ok berhenti dulu"), {})
        self.assertEqual(self.run_hook(AUTO, "sudah sampai mana?"), {})
        self.assertEqual(self.run_hook(AUTO, last_assistant_message="BLOCKER: scope — host X ambigu"), {})
        self.assertEqual(self.run_hook(AUTO, background_tasks=[{"id": "b1", "status": "running"}]), {})
        tool = {"type": "user", "message": {"content": [{"type": "tool_result", "content": "stop?"}]}}
        self.assertEqual(self.run_hook(AUTO, "lanjutkan", tool).get("decision"), "block")

    def test_program_that_forbids_automation_is_respected(self):
        self.open_work()
        p = os.path.join(self.d, "PROGRAM-RULES.md")
        with open(p, encoding="utf-8") as fh:
            text = fh.read()
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text.replace("`AUTOMATION_ALLOWED`: `ya`", "`AUTOMATION_ALLOWED`: `tidak`"))
        self.assertEqual(self.run_hook(AUTO), {})

    def test_no_progress_pauses_instead_of_looping(self):
        self.open_work()
        self.assertEqual(self.run_hook(AUTO).get("decision"), "block")
        self.assertEqual(self.run_hook(AUTO).get("decision"), "block")
        self.assertIn("PAUSED", self.run_hook(AUTO).get("systemMessage", ""))
        append_probe(self.d, "- [HYP-02] example.com /b | OPEN | 2026-12-01")
        self.assertEqual(self.run_hook(AUTO).get("decision"), "block")

    def test_garbage_input_is_harmless(self):
        r = subprocess.run([sys.executable, self.hook], input="bukan json", capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, ""))


if __name__ == "__main__":
    unittest.main()
