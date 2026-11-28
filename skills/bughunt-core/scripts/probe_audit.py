#!/usr/bin/env python3
"""probe_audit.py — pemeriksa deterministik ledger hunt.

Menjawab satu pertanyaan tanpa LLM: "masih ada probe yang BELUM dijalankan?"

Dipakai oleh:
  - extension `hunt-gate` (hook agent_before_settle) — memblokir klaim selesai
  - manusia / prompt: `/hunt-gate`
  - runner: `scripts/hunt_runner.py`
  - CI / pre-report check

Pemakaian:
  python3 probe_audit.py [dir-target] [--json] [--max N] [--coverage]

Exit code:
  0 = bersih (tidak ada baris terbuka)
  1 = masih ada baris OPEN / NOT TESTED / UNTESTED / AUTH-BLOCKED
  3 = tidak ada ledger hunt di direktori itu (bukan sesi hunt; jangan diblokir)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

# Status yang berarti "belum selesai / butuh perhatian".
OPEN_TOKENS = (
    "NOT TESTED",
    "NOT-TESTED",
    "UNTESTED",
    "OPEN",
    "TODO",
    "PENDING",
    "PARTIAL",
    "AUTH-BLOCKED",
    "AUTH BLOCKED",
)
# Status yang berarti "sudah ada hasil".
CLOSED_TOKENS = (
    "HIT",
    "DEAD",
    "N-A",
    "N/A",
    "NA",
    "BYPASSED",
    "FAILED",
    "OUT-OF-SCOPE",
    "OUT OF SCOPE",
    "SCOPE-EXCLUDED",
    "SCOPE EXCLUDED",
)

LEDGER_FILES = ("PROBES.md", "INJECTION-MAP.md", "NEXT.md", "DEADENDS.md", "surface.txt")

# Baris probe yang sah: bullet dengan tag [XXX] dan minimal satu kolom status.
TAG_ROW = re.compile(r"^\s*[-*]\s*\[([A-Za-z0-9][A-Za-z0-9 _/.\-]{0,48})\]\s*(.*)$")
# Baris checklist: - [ ] / - [x]
CHECK_ROW = re.compile(r"^\s*[-*]\s*\[( |x|X)\]\s*(.*)$")
# Header tabel yang tidak boleh dianggap sebagai probe.
HEADER_HINTS = (
    "asset/endpoint",
    "status hidup",
    "kelas tuntas",
    "residual risk",
    "alasan + next probe",
    "probe",
    "hasil",
    "result",
    "status",
)


def read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _norm(cell: str) -> str:
    s = cell.strip().strip("`*_ ")
    s = re.sub(r"\s+", " ", s).upper()
    return s


def _status_from_cell(cell: str) -> str | None:
    """Kembalikan 'open' / 'closed' / None untuk satu sel status.

    Sengaja ketat: hanya sel yang *dimulai* dengan token status (atau seluruh
    sel adalah daftar token) yang dianggap status. Ini mencegah prosa seperti
    "Status hidup: 🔄 In progress" atau metadata `ACCESS_MODE: <RICH|PARTIAL>`
    dianggap probe terbuka.
    """
    s = _norm(cell)
    if not s:
        return None

    # Placeholder template: "OPEN/HIT/DEAD/N-A" (hanya token, tanpa prosa).
    if "/" in s and re.fullmatch(r"[A-Z0-9/\-() ]+", s):
        tokens = [t.strip() for t in re.split(r"[/|]", s) if t.strip()]
        if len(tokens) >= 2 and all(
            any(tok == t or tok.startswith(t + " ") for t in OPEN_TOKENS + CLOSED_TOKENS)
            for tok in tokens
        ):
            return "open"

    # Status gabungan "BYPASSED / FAILED / NOT TESTED" → belum diisi.
    if s == "BYPASSED / FAILED / NOT TESTED" or s == "BYPASSED/FAILED/NOT TESTED":
        return "open"

    # Token harus di awal sel, diikuti pemisah yang wajar.
    for t in OPEN_TOKENS:
        if s == t or s.startswith(t + " ") or s.startswith(t + "(") or s.startswith(t + ":") or s.startswith(t + " -"):
            return "open"
    for t in CLOSED_TOKENS:
        if s == t or s.startswith(t + " ") or s.startswith(t + "(") or s.startswith(t + ":") or s.startswith(t + " -"):
            return "closed"
    return None


def _is_header(cells: list[str]) -> bool:
    joined = " | ".join(_norm(c) for c in cells)
    if any(h in joined.lower() for h in HEADER_HINTS):
        return True
    # Baris header tabel markdown: semua sel berisi tanda atau label status.
    if cells and all(set(c.strip()) <= set("-: ") for c in cells):
        return True
    if any("✅" in c or "🔄" in c or "⚠️" in c for c in cells):
        return True
    return False


def classify_line(line: str) -> tuple[str | None, str]:
    """Kembalikan (status, teks-bersih). status = open/closed/None."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", ">")):
        return None, stripped

    # Hanya baris yang memang berbentuk probe/checklist.
    if "|" not in line and not TAG_ROW.match(line) and not CHECK_ROW.match(line):
        return None, stripped

    # Metadata tabel (bukan probe).
    if re.match(r"^\s*(ACCESS_MODE|SCOPE|TARGET|BASELINE|DATE|PROGRAM|HOST)\s*:", stripped, re.I):
        return None, stripped

    # Checklist: - [ ] / - [x]. Hanya dianggap probe bila ada pipe atau tag.
    m = CHECK_ROW.match(line)
    if m:
        return ("closed" if m.group(1).lower() == "x" else "open"), stripped

    # Baris tabel / bullet dengan tag.
    cells = []
    if "|" in line:
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) >= 2 and _is_header(cells):
            return None, stripped

    # Cari status di sel-sel (prioritas sel terakhir yang match).
    found = []
    for c in cells or [stripped]:
        s = _status_from_cell(c)
        if s:
            found.append(s)
    if found:
        # Jika ada konflik open+closed, anggap open (lebih aman).
        return ("open" if "open" in found else "closed"), stripped

    # Bullet dengan tag tapi tanpa status eksplisit = belum diisi.
    m = TAG_ROW.match(line)
    if m:
        return "open", stripped

    # Bullet di PROBES tanpa tag dan tanpa status: abaikan (prosa).
    return None, stripped


def scan_probes(path: str) -> list[dict]:
    out = []
    in_fence = False
    for i, line in enumerate(read(path).splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        status, text = classify_line(line)
        if status != "open":
            continue
        out.append({"file": os.path.basename(path), "line": i, "text": text[:220]})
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
            out.append(
                {
                    "file": os.path.basename(path),
                    "line": i,
                    "text": "INJECTION-MAP belum diprobe: " + " | ".join(cells)[:200],
                }
            )
    return out


def scan_next(path: str) -> list[dict]:
    """Ambil item di bawah heading 'Probe berikutnya' saja (bukan semua bullet)."""
    out = []
    active = False
    for i, line in enumerate(read(path).splitlines(), 1):
        s = line.strip()
        if s.startswith("#"):
            active = "probe berikutnya" in s.lower() or "next probe" in s.lower()
            continue
        if not active:
            continue
        if not s.startswith(("-", "*")) and not re.match(r"^\d+\.", s):
            continue
        if re.match(r"^\s*[-*]\s*\[(x|X)\]", line):
            continue
        if len(s) < 6:
            continue
        out.append({"file": os.path.basename(path), "line": i, "text": s[:200]})
    return out


SURFACE_TYPES = {
    "host",
    "url",
    "endpoint",
    "param",
    "js",
    "secret",
    "cname",
    "port",
}
EXCLUDED_MARKERS = ("scope-excluded", "policy-excluded", "excluded:", "out-of-scope")


def surface_key(entry: str) -> str:
    """Ambil VALUE (kolom 2) dari baris surface.txt, bukan TYPE (host/url/...)."""
    raw = entry.strip()
    if "\t" in raw:
        parts = [p.strip() for p in raw.split("\t") if p.strip()]
    else:
        parts = raw.split()
    if not parts:
        return ""
    if parts[0].lower() in SURFACE_TYPES and len(parts) >= 2:
        value = parts[1]
    else:
        value = parts[0]
    return value.lower().rstrip("/")


def _token_in(text: str, key: str) -> bool:
    return re.search(r"(?<![\w.-])" + re.escape(key) + r"(?![\w.-])", text) is not None


def _line_tested(line: str, key: str) -> bool:
    """True hanya bila key muncul di baris yang juga punya status tertutup."""
    if not _token_in(line, key):
        return False
    upper = line.upper()
    return any(re.search(r"(?<![A-Z0-9-])" + re.escape(tok) + r"(?![A-Z0-9-])", upper) for tok in CLOSED_TOKENS)


def scan_surface_coverage(target: str) -> list[dict]:
    """M17: setiap VALUE di surface.txt harus dites (status tertutup) atau di-exclude.

    NEXT.md tidak dihitung — itu antrean, bukan bukti uji.
    Menyebut host di prosa tanpa status HIT/DEAD/N-A juga belum cukup.
    """
    surface = os.path.join(target, "surface.txt")
    if not os.path.isfile(surface):
        return []
    # Jangan campur NEXT.md: "disebut di antrean" ≠ "sudah diuji".
    evidence = "\n".join(
        [
            read(os.path.join(target, "PROBES.md")),
            read(os.path.join(target, "DEADENDS.md")),
            read(os.path.join(target, "RADAR.md")),
        ]
    )
    evidence_l = evidence.lower()
    out = []
    for i, line in enumerate(read(surface).splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        key = surface_key(entry)
        if len(key) < 3:
            continue
        if any(m in evidence_l for m in (key + " " + mk for mk in EXCLUDED_MARKERS)):
            continue
        tested = any(_line_tested(ln, key) for ln in evidence_l.splitlines())
        if tested:
            continue
        out.append(
            {
                "file": "surface.txt",
                "line": i,
                "text": "belum ada test event / exclusion: " + entry[:160],
            }
        )
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit ledger hunt (PROBES/INJECTION-MAP/NEXT).")
    parser.add_argument("target", nargs="?", default=os.getcwd())
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--coverage", action="store_true")
    parser.add_argument("--max", type=int, default=15, dest="max_items")
    args = parser.parse_args()

    target = args.target
    if not os.path.isdir(target):
        print(f"probe_audit: direktori tidak ditemukan: {target}", file=sys.stderr)
        return 3

    present = [f for f in LEDGER_FILES if os.path.isfile(os.path.join(target, f))]
    if not present:
        result = {
            "verdict": "no-ledger",
            "target": target,
            "note": "tidak ada PROBES.md/INJECTION-MAP.md/NEXT.md — bukan sesi hunt",
        }
        print(json.dumps(result) if args.as_json else result["note"])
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
    coverage_items = scan_surface_coverage(target) if args.coverage else []
    open_items += coverage_items

    result = {
        "verdict": "blocked" if open_items else "clean",
        "target": target,
        "ledger": present,
        "open_count": len(open_items),
        "coverage_count": len(coverage_items),
        "next_count": len(next_items),
        "open_items": open_items[: args.max_items],
        "next_items": next_items[: args.max_items],
    }

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"LEDGER: {', '.join(present)}")
        print(
            f"OPEN: {len(open_items)} | COVERAGE-GAP: {len(coverage_items)} | NEXT: {len(next_items)}"
        )
        for it in open_items[: args.max_items]:
            print(f"  [{it['file']}:{it['line']}] {it['text']}")
        if len(open_items) > args.max_items:
            print(f"  ... {len(open_items) - args.max_items} baris terbuka lainnya")
        for it in next_items[: args.max_items]:
            print(f"  NEXT [{it['file']}:{it['line']}] {it['text']}")
        print("VERDICT:", result["verdict"])

    return 1 if open_items else 0


if __name__ == "__main__":
    sys.exit(main())
