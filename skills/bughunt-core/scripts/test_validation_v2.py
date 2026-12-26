#!/usr/bin/env python3
"""Test validasi temuan v2: primitif, eskalasi, skema findings, replay, contoh chat."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import probe_audit  # noqa: E402

VERIFY = os.path.join(HERE, "hunt_verify.py")

CHAT_PRIMITIVES = """# PRIMITIVES

- [P-01] api.acme.com anon bisa membuat chat & mendapat UUID | identitas: anon | rung: R2 | ev: E-1 | status: INGREDIENT
- [ESC-01-1] P-01 akses chat user lain via UUID (identitas B) | status: N-A | ev: -
"""

CHAT_PRIMITIVES_CHAINED = CHAT_PRIMITIVES + (
    "- [P-02] api.acme.com POST /chat anon membuat chat & UUID | identitas: anon | rung: R2 | ev: E-1 | status: OPEN\n"
    "- [ESC-02-1] P-02 GET /chat/<uuid> tanpa cek pemilik | status: HIT | ev: E-2\n"
)


def ledger(directory: str, probes: str, primitives: str | None = None) -> str:
    with open(os.path.join(directory, "PROBES.md"), "w", encoding="utf-8") as fh:
        fh.write(probes)
    if primitives is not None:
        with open(os.path.join(directory, "PRIMITIVES.md"), "w", encoding="utf-8") as fh:
            fh.write(primitives)
    return directory


def finding_body(status: str = "TRIAGED", drop: str | None = None) -> str:
    fields = {
        "id": "F-01",
        "status": status,
        "primitives": "[P-01, P-02]",
        "claim": '"anon membaca chat user lain lewat UUID"',
        "boundary": '"anon tidak boleh membaca chat milik user lain"',
        "legit_path": '"tidak — tidak ada share link publik untuk chat"',
        "intent": '{class: SECURITY BUG, sources: ["https://acme.com/security (2026-12-01): chat bersifat privat"]}',
        "victim": '"pemilik chat lain"',
        "controls": '{normal: E-1, test: E-2, negative: E-3}',
        "rungs": '{R1: E-1, R2: E-2, R3: E-3, R4: E-4}',
        "escalation": "[ESC-01-1, ESC-02-1]",
        "replay": "poc-F01-replay.sh",
        "severity": '"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"',
        "verified_by": "null",
    }
    if drop:
        fields.pop(drop, None)
    yaml = "\n".join(f"{k}: {v}" for k, v in fields.items())
    return f"---\n{yaml}\n---\n\n# F-01 — IDOR chat\n"


def add_artifact(directory: str, name: str, first: str = "# READ-ONLY\n") -> None:
    with open(os.path.join(directory, name), "w", encoding="utf-8") as fh:
        fh.write(first + "echo replay-ok\n")


class ChatPrimitiveTests(unittest.TestCase):
    def test_feature_alone_is_ingredient_not_primitive_gap(self):
        d = ledger(tempfile.mkdtemp(), "", CHAT_PRIMITIVES)
        self.assertEqual(probe_audit.scan_primitives(d), [])
        self.assertEqual(probe_audit.scan_escalation(d), [])

    def test_chained_primitives_satisfy_ladder(self):
        d = ledger(tempfile.mkdtemp(), "", CHAT_PRIMITIVES_CHAINED)
        self.assertEqual(probe_audit.scan_primitives(d), [])
        self.assertEqual(probe_audit.scan_escalation(d), [])

    def test_escalation_without_status_flagged(self):
        body = CHAT_PRIMITIVES + "- [ESC-01-2] P-01 akses chat user lain | status: OPEN | ev: -\n"
        d = ledger(tempfile.mkdtemp(), "", body)
        items = probe_audit.scan_escalation(d)
        self.assertTrue(items)
        self.assertIn("belum berstatus", items[0]["text"])

    def test_hit_without_primitive_flagged(self):
        d = ledger(
            tempfile.mkdtemp(),
            "- [HYP-01] api.acme.com /chat/1234 | HIT (poc-chat.png; E-9) | 2026-12-13\n",
            CHAT_PRIMITIVES,
        )
        items = probe_audit.scan_primitives(d)
        self.assertEqual(len(items), 1)
        self.assertIn("PRIMITIVE", items[0]["text"])

    def test_missing_primitives_file_yields_one_upgrade_item(self):
        # Ledger lama: PROBES berisi HIT tetapi PRIMITIVES.md belum ada.
        d = ledger(
            tempfile.mkdtemp(),
            "- [HYP-01] api.acme.com /chat/1234 | HIT (poc-chat.png; E-9) | 2026-12-13\n"
            "- [ANOM-01] api.acme.com /chat/9999 200 | HIT (poc-anom.png; E-10) | 2026-12-13\n",
        )
        items = probe_audit.scan_primitives(d)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["kind"], "PRIMITIVE")
        self.assertEqual(items[0]["priority"], 85)
        self.assertIn("--upgrade", items[0]["text"])
        self.assertIn("2 baris HIT/ANOM", items[0]["text"])

    def test_missing_primitives_without_hit_stays_quiet(self):
        d = ledger(tempfile.mkdtemp(), "- [HYP-01] api.acme.com /chat | DEAD | 2026-12-13\n")
        self.assertEqual(probe_audit.scan_primitives(d), [])


class FindingSchemaTests(unittest.TestCase):
    def _target(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "scope.json"), "w", encoding="utf-8") as fh:
            json.dump({"in_scope": ["api.acme.com"]}, fh)
        with open(os.path.join(d, "PROBES.md"), "w", encoding="utf-8") as fh:
            fh.write("- [HYP-01] api.acme.com /chat/1234 | HIT (poc-chat.png; E-1) | 2026-12-13\n")
        add_artifact(d, "poc-chat.png")
        with open(os.path.join(d, "evidence.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        "id": "E-1",
                        "ts": "2026-12-13T00:00:00Z",
                        "cmd": "curl https://api.acme.com/chat/1234",
                        "exit": 0,
                        "out_head": "HTTP/1.1 200 OK",
                    }
                )
                + "\n"
            )
        os.makedirs(os.path.join(d, "findings"))
        return d

    def test_schema_complete_triaged_passes(self):
        d = self._target()
        with open(os.path.join(d, "findings", "F-01.md"), "w", encoding="utf-8") as fh:
            fh.write(finding_body())
        r = subprocess.run(
            [sys.executable, VERIFY, d, "--strict", "--json", "--no-write"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["findings"], 1)
        self.assertEqual(data["finding_problems"], 0)

    def test_schema_missing_boundary_fails(self):
        d = self._target()
        with open(os.path.join(d, "findings", "F-01.md"), "w", encoding="utf-8") as fh:
            fh.write(finding_body(drop="boundary"))
        r = subprocess.run(
            [sys.executable, VERIFY, d, "--strict", "--json", "--no-write"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertGreaterEqual(data["finding_problems"], 1)

    def test_replay_requires_read_only_then_records_evidence(self):
        d = self._target()
        with open(os.path.join(d, "findings", "F-01.md"), "w", encoding="utf-8") as fh:
            fh.write(finding_body())
        add_artifact(d, "poc-F01-replay.sh")
        r = subprocess.run(
            [sys.executable, VERIFY, d, "--replay", "--json", "--no-write"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["replay"][0]["verdict"], "OK")
        self.assertEqual(data["replay"][0]["evidence"], "E-2")
        self.assertEqual(data["evidence_records"], 2)

    def test_replay_without_marker_fails(self):
        d = self._target()
        with open(os.path.join(d, "findings", "F-01.md"), "w", encoding="utf-8") as fh:
            fh.write(finding_body())
        add_artifact(d, "poc-F01-replay.sh", first="# tidak read-only\n")
        r = subprocess.run(
            [sys.executable, VERIFY, d, "--replay", "--json", "--no-write"],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["replay"][0]["verdict"], "FAIL")


class HuntInitTests(unittest.TestCase):
    def test_scaffolds_primitives_and_findings(self):
        d = tempfile.mkdtemp()
        init = os.path.join(HERE, "hunt_init.py")
        r = subprocess.run(
            [sys.executable, init, d, "example.com"], capture_output=True, text=True
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(d, "PRIMITIVES.md")))
        self.assertTrue(os.path.isdir(os.path.join(d, "findings")))
        self.assertTrue(os.path.isfile(os.path.join(d, "FEATURE-CARD.md")))
        self.assertTrue(os.path.isfile(os.path.join(d, "RESIDUALS.md")))

    def test_upgrade_fixes_only_old_silence_sentence(self):
        d = tempfile.mkdtemp()
        old = ("<!-- BugHunt-skill: hunt context -->\n- **Policy**: `PROGRAM-RULES.md` — isi semua keputusan ya/tidak. "
               "Silence = tidak\n  diizinkan. Full-auto hanya jalan bila `AUTOMATION_ALLOWED: ya`.\ncatatan saya\n")
        with open(os.path.join(d, "AGENTS.md"), "w", encoding="utf-8") as fh:
            fh.write(old)
        subprocess.run([sys.executable, os.path.join(HERE, "hunt_init.py"), d, "--upgrade"], capture_output=True, text=True, check=True)
        with open(os.path.join(d, "AGENTS.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("Silence = tidak", text)
        self.assertIn("BUKAN", text)
        self.assertIn("catatan saya", text)
        self.assertIn("Full-auto hanya jalan bila", text)

    def test_upgrade_creates_missing_files_without_touching_existing(self):
        d = tempfile.mkdtemp()
        probes = "# PROBES\n\n- [X] contoh | HIT (poc-a.png; E-1) | 2026-12-01\n"
        next_md = "# NEXT\n\n## Probe berikutnya\n1. probe manual\n"
        with open(os.path.join(d, "PROBES.md"), "w", encoding="utf-8") as fh:
            fh.write(probes)
        with open(os.path.join(d, "NEXT.md"), "w", encoding="utf-8") as fh:
            fh.write(next_md)
        init = os.path.join(HERE, "hunt_init.py")
        r = subprocess.run(
            [sys.executable, init, d, "--upgrade"], capture_output=True, text=True
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("mode   : upgrade", r.stdout)
        for name in ("PRIMITIVES.md", "FEATURES.md", "FEATURE-CARD.md", "RESIDUALS.md"):
            self.assertTrue(os.path.isfile(os.path.join(d, name)), name)
            self.assertIn(name, r.stdout)
        self.assertTrue(os.path.isdir(os.path.join(d, "findings")))
        with open(os.path.join(d, "PROBES.md"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), probes)
        with open(os.path.join(d, "NEXT.md"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), next_md)


if __name__ == "__main__":
    unittest.main()
