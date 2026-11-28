#!/usr/bin/env python3
"""Sinkronkan AGENTS.md (canonical) -> skills/bughunt-core/contract.md.

Dijalankan manual setelah mengedit AGENTS.md, dan oleh CI untuk memastikan
keduanya tidak drift.

Pemakaian:
  python3 scripts/sync_contract.py [--check]
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "AGENTS.md")
DST = os.path.join(ROOT, "skills", "bughunt-core", "contract.md")

HEADER = (
    "<!-- Salinan canonical dari AGENTS.md di root repo.\n"
    "     Jangan edit file ini langsung: edit AGENTS.md lalu jalankan\n"
    "     `python3 scripts/sync_contract.py`. CI memeriksa keduanya identik. -->\n\n"
)


def main() -> int:
    check = "--check" in sys.argv[1:]
    if not os.path.isfile(SRC):
        print(f"tidak ada {SRC}", file=sys.stderr)
        return 2
    body = open(SRC, encoding="utf-8").read()
    want = HEADER + body
    have = open(DST, encoding="utf-8").read() if os.path.isfile(DST) else ""
    if check:
        if have != want:
            print("DRIFT: AGENTS.md != skills/bughunt-core/contract.md", file=sys.stderr)
            return 1
        print("OK: contract.md sinkron dengan AGENTS.md")
        return 0
    if have != want:
        open(DST, "w", encoding="utf-8").write(want)
        print(f"ditulis: {os.path.relpath(DST, ROOT)}")
    else:
        print("sudah sinkron")
    return 0


if __name__ == "__main__":
    sys.exit(main())
