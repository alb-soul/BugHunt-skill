#!/usr/bin/env python3
"""probe_audit.py — pemeriksa deterministik ledger hunt.

Menjawab satu pertanyaan tanpa LLM: "masih ada probe yang BELUM dijalankan?"

Dipakai oleh:
  - extension `hunt-gate` (hook agent_before_settle) — memblokir klaim selesai
  - manusia / prompt: `/hunt-gate`
  - CI / pre-report check

Pemakaian:
  python probe_audit.py [dir-target] [--json] [--max N]

Exit code:
  0 = bersih (tidak ada baris terbuka)
  1 = masih ada baris OPEN / NOT TESTED / UNTESTED
  3 = tidak ada ledger hunt di direktori itu (bukan sesi hunt; jangan diblokir)
"""

from __future__ import annotations

import json
import os
import re
import sys

OPEN_TOKENS = ("NOT TESTED", "NOT-TESTED", "UNTESTED", "OPEN", "TODO", "PENDING", "PARTIAL")
CLOSED_TOKENS = ("HIT", "DEAD", "N-A", "NA", "BYPASSED", "FAILED")

LEDGER_FILES = ("PROBES.md", "INJECTION-MAP.md", "NEXT.md", "DEADENDS.md", "surface.txt")


def read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def classify(line: str) -> str:
    """open | closed | skip"""
    up = line.upper()
    if not up.strip():
        return "skip"
    # baris checkbox markdown
    m = re.match(r"^\s*[-*]\s*\[( |x|X)\]", line)
    if m:
        return "open" if m.group(1) == " " else "closed"
    has_open = any(t in up for t in OPEN_TOKENS)
    has_closed = any(re.search(r"\b" + re.escape(t) + r"\b", up) for t in CLOSED_TOKENS)
    if has_open and not has_closed:
        return "open"
    if has_closed and not has_open:
        return "closed"
    if has_open and has_closed:
        # "OPEN/HIT/DEAD/N-A" pada baris template = placeholder, bukan status nyata
        return "open"
    return "skip"


def scan_probes(path: str) -> list[dict]:
    out = []
    for i, line in enumerate(read(path).splitlines(), 1):
        if "|" not in line and not line.lstrip().startswith(("-", "*")):
            continue
        if classify(line) != "open":
            continue
        out.append({"file": os.path.basename(path), "line": i, "text": line.strip()[:220]})
    return out


def scan_injection_map(path: str) -> list[dict]:
    out = []
    for i, line in enumerate(read(path).splitlines(), 1):
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or set("".join(cells)) <= set("-: "):
            continue
        row = line.upper()
        if "UNTESTED" not in row and "OPEN" not in row:
            continue
        if any(t in row for t in ("TIDAK", "TAK-YAKIN", "TAK YAKIN")):
            out.append({"file": os.path.basename(path), "line": i,
                        "text": "INJECTION-MAP belum diprobe: " + " | ".join(cells)[:200]})
    return out


def scan_next(path: str) -> list[dict]:
    out = []
    for i, line in enumerate(read(path).splitlines(), 1):
        s = line.strip()
        if not s.startswith(("-", "*")):
            continue
        if re.match(r"^\s*[-*]\s*\[(x|X)\]", line):
            continue
        if len(s) < 6:
            continue
        out.append({"file": os.path.basename(path), "line": i, "text": s[:200]})
    return out


def scan_surface_coverage(target: str) -> list[dict]:
    """M17: setiap entry surface.txt harus punya test event atau exclusion sah."""
    surface = os.path.join(target, "surface.txt")
    if not os.path.isfile(surface):
        return []
    probes_text = read(os.path.join(target, "PROBES.md")).lower()
    next_text = read(os.path.join(target, "NEXT.md")).lower()
    haystack = probes_text + "\n" + next_text
    excluded_markers = ("scope-excluded", "policy-excluded", "excluded:", "out-of-scope")
    out = []
    for i, line in enumerate(read(surface).splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        key = entry.split()[0].lower()
        if key in haystack:
            continue
        if any(m in haystack for m in (key + " " + mk for mk in excluded_markers)):
            continue
        out.append({"file": "surface.txt", "line": i,
                    "text": "belum ada test event / exclusion: " + entry[:160]})
    return out


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    flags = [a for a in sys.argv[1:] if a.startswith("--")]
    target = args[0] if args else os.getcwd()
    as_json = "--json" in flags
    max_items = 15
    for f in flags:
        if f.startswith("--max="):
            try:
                max_items = max(1, int(f.split("=", 1)[1]))
            except ValueError:
                pass

    if not os.path.isdir(target):
        print(f"probe_audit: direktori tidak ditemukan: {target}", file=sys.stderr)
        return 3

    present = [f for f in LEDGER_FILES if os.path.isfile(os.path.join(target, f))]
    if not present:
        result = {"verdict": "no-ledger", "target": target,
                  "note": "tidak ada PROBES.md/INJECTION-MAP.md/NEXT.md — bukan sesi hunt"}
        print(json.dumps(result) if as_json else result["note"])
        return 3

    open_items: list[dict] = []
    probes = os.path.join(target, "PROBES.md")
    injmap = os.path.join(target, "INJECTION-MAP.md")
    nextf = os.path.join(target, "NEXT.md")

    if os.path.isfile(probes):
        open_items += scan_probes(probes)
    if os.path.isfile(injmap):
        open_items += scan_injection_map(injmap)
    next_items = scan_next(nextf) if os.path.isfile(nextf) else []
    coverage_items = scan_surface_coverage(target) if "--coverage" in flags else []
    open_items += coverage_items

    result = {
        "verdict": "blocked" if open_items else "clean",
        "target": target,
        "ledger": present,
        "open_count": len(open_items),
        "coverage_count": len(coverage_items),
        "next_count": len(next_items),
        "open_items": open_items[:max_items],
        "next_items": next_items[:max_items],
    }

    if as_json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"LEDGER: {', '.join(present)}")
        print(f"OPEN: {len(open_items)} | COVERAGE-GAP: {len(coverage_items)} | NEXT: {len(next_items)}")
        for it in open_items[:max_items]:
            print(f"  [{it['file']}:{it['line']}] {it['text']}")
        if len(open_items) > max_items:
            print(f"  ... {len(open_items) - max_items} baris terbuka lainnya")
        for it in next_items[:max_items]:
            print(f"  NEXT [{it['file']}:{it['line']}] {it['text']}")
        print("VERDICT:", result["verdict"])

    return 1 if open_items else 0


if __name__ == "__main__":
    sys.exit(main())
