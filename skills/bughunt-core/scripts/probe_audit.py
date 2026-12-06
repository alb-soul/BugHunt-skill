#!/usr/bin/env python3
"""probe_audit.py — pemeriksa deterministik ledger hunt.

Menjawab dua pertanyaan tanpa LLM:
  1. "masih ada probe yang BELUM dijalankan?"  (mode default)
  2. "probe mana yang ditutup DEAD padahal belum disapu?" (--depth)

Dipakai oleh:
  - extension `hunt-gate` (hook agent_before_settle)
  - manusia / prompt: `/hunt-gate`
  - runner: `scripts/hunt_runner.py`
  - CI / pre-report check

Pemakaian:
  python3 probe_audit.py [dir-target] [--json] [--max N] [--coverage]
  python3 probe_audit.py [dir-target] --depth [--min-mut 40]

Semantik status:
  OPEN / NOT TESTED / PARTIAL / TODO  -> pekerjaan yang masih bisa dikerjakan
  AUTH-BLOCKED                       -> residual: butuh akun yang tidak diizinkan
                                        PROGRAM-RULES. Tidak memblokir gate, tetapi
                                        TIDAK dihitung "sudah diuji".
  HIT / DEAD / N-A                   -> tertutup

Exit code:
  0 = bersih/residual (tidak ada baris OPEN/DEPTH yang bisa dikerjakan)
  1 = masih ada baris OPEN / NOT TESTED / PARTIAL / DEPTH (MUT/NOVELTY)
  2 = argumen salah
  3 = tidak ada ledger hunt di direktori itu (bukan sesi hunt; jangan diblokir)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

# Status yang berarti "belum selesai dan masih bisa dikerjakan".
OPEN_TOKENS = (
    "NOT TESTED",
    "NOT-TESTED",
    "UNTESTED",
    "OPEN",
    "TODO",
    "PENDING",
    "PARTIAL",
)
# Residual: butuh kredensial/izin yang tidak tersedia. Bukan "selesai",
# tetapi juga bukan alasan memutar loop tanpa henti.
BLOCKED_TOKENS = (
    "AUTH-BLOCKED",
    "AUTH BLOCKED",
    "BLOCKED-AUTH",
    "AUTH-REQUIRED",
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
# Anotasi sweep mutasi: "MUT 24/40" / "MUT: 24/40" / "MUT 24/40 seed=123".
MUT_RE = re.compile(r"\bMUT\s*[:=]?\s*(\d+)\s*/\s*(\d+)\b", re.I)
# Baris yang menyiratkan route terlarang / uji auth bypass.
RESTRICTED_HINT = re.compile(
    r"\b(401|403|auth|otorisasi|authoriz|bypass|protected|terlarang|restricted|login|token)\b",
    re.I,
)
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


def strip_fences(text: str) -> str:
    """Buang blok kode berpagar: contoh di template tidak boleh memenuhi gate."""
    out = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)

def _norm(cell: str) -> str:
    s = cell.strip().strip("`*_ ")
    s = re.sub(r"\s+", " ", s).upper()
    return s


def _status_from_cell(cell: str) -> str | None:
    """Kembalikan 'open' / 'blocked' / 'closed' / None untuk satu sel status."""
    s = _norm(cell)
    if not s:
        return None

    # Placeholder template: "OPEN/HIT/DEAD/N-A" (hanya token, tanpa prosa).
    if "/" in s and re.fullmatch(r"[A-Z0-9/\-() ]+", s):
        tokens = [t.strip() for t in re.split(r"[/|]", s) if t.strip()]
        if len(tokens) >= 2 and all(
            any(tok == t or tok.startswith(t + " ") for t in OPEN_TOKENS + BLOCKED_TOKENS + CLOSED_TOKENS)
            for tok in tokens
        ):
            return "open"

    # Status gabungan "BYPASSED / FAILED / NOT TESTED" -> belum diisi.
    if s in ("BYPASSED / FAILED / NOT TESTED", "BYPASSED/FAILED/NOT TESTED"):
        return "open"

    # Token harus di awal sel, diikuti pemisah yang wajar.
    for bucket, status in (
        (OPEN_TOKENS, "open"),
        (BLOCKED_TOKENS, "blocked"),
        (CLOSED_TOKENS, "closed"),
    ):
        for t in bucket:
            if (
                s == t
                or s.startswith(t + " ")
                or s.startswith(t + "(")
                or s.startswith(t + ":")
                or s.startswith(t + " -")
                or s.startswith(t + "|")
            ):
                return status
    return None


def _is_header(cells: list[str]) -> bool:
    joined = " | ".join(_norm(c) for c in cells)
    if any(h in joined.lower() for h in HEADER_HINTS):
        return True
    if cells and all(set(c.strip()) <= set("-: ") for c in cells):
        return True
    if any("✅" in c or "🔄" in c or "⚠️" in c for c in cells):
        return True
    return False


def classify_line(line: str) -> tuple[str | None, str]:
    """Kembalikan (status, teks-bersih). status = open/blocked/closed/None."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", ">")):
        return None, stripped

    if "|" not in line and not TAG_ROW.match(line) and not CHECK_ROW.match(line):
        return None, stripped

    if re.match(r"^\s*(ACCESS_MODE|SCOPE|TARGET|BASELINE|DATE|PROGRAM|HOST)\s*:", stripped, re.I):
        return None, stripped

    m = CHECK_ROW.match(line)
    if m:
        return ("closed" if m.group(1).lower() == "x" else "open"), stripped

    cells = []
    if "|" in line:
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) >= 2 and _is_header(cells):
            return None, stripped

    found = []
    for c in cells or [stripped]:
        s = _status_from_cell(c)
        if s:
            found.append(s)
    if found:
        # Konflik open+blocked+closed: yang paling butuh perhatian menang.
        for status in ("open", "blocked", "closed"):
            if status in found:
                return status, stripped

    m = TAG_ROW.match(line)
    if m:
        return "open", stripped

    return None, stripped


def scan_probes(path: str) -> list[dict]:
    """Semua baris belum tertutup (open + blocked), dengan flag `blocked`."""
    out = []
    in_fence = False
    for i, line in enumerate(read(path).splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        status, text = classify_line(line)
        if status not in ("open", "blocked"):
            continue
        out.append(
            {
                "file": os.path.basename(path),
                "line": i,
                "text": text[:260],
                "blocked": status == "blocked",
            }
        )
    return out


def scan_injection_map(path: str) -> list[dict]:
    out = []
    in_fence = False
    for i, line in enumerate(read(path).splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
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
    in_comment = False
    for i, line in enumerate(read(path).splitlines(), 1):
        s = line.strip()
        if in_comment or s.startswith("<!--"):
            if "-->" not in s:
                in_comment = True
                continue
            in_comment = False
            continue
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
                "text": "COVERAGE-GAP: belum ada status tertutup untuk " + key,
            }
        )
    return out


def _mut_annotation(text: str) -> tuple[int, int] | None:
    m = MUT_RE.search(text)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def scan_depth(target: str, min_mut: int = 40) -> list[dict]:
    """Baris DEAD/FAILED pada surface terlarang yang belum punya sweep MUT.

    Aturan kontrak: route 401/403 tidak boleh ditutup DEAD sebelum
    `MUT >= min_mut` varian dengan seed tercatat. Fungsi ini menemukan
    baris yang melanggar — termasuk yang menulis `MUT 5/10` (target < min).
    """
    path = os.path.join(target, "PROBES.md")
    body = strip_fences(read(path))
    out = []
    for i, line in enumerate(body.splitlines(), 1):
        status, text = classify_line(line)
        if status != "closed":
            continue
        upper = text.upper()
        if not any(t in upper for t in ("DEAD", "FAILED")):
            continue
        if not RESTRICTED_HINT.search(text):
            continue
        mut = _mut_annotation(text)
        if mut is None:
            out.append(
                {
                    "file": "PROBES.md",
                    "line": i,
                    "text": text[:240],
                    "reason": f"DEAD pada surface terlarang tanpa anotasi MUT n/{min_mut}",
                }
            )
            continue
        done, planned = mut
        if planned < min_mut:
            out.append(
                {
                    "file": "PROBES.md",
                    "line": i,
                    "text": text[:240],
                    "reason": f"target sweep {planned} < minimum {min_mut}",
                }
            )
        elif done < planned:
            out.append(
                {
                    "file": "PROBES.md",
                    "line": i,
                    "text": text[:240],
                    "reason": f"sweep belum selesai: {done}/{planned}",
                }
            )
    novelty = re.search(r"NOVELTY:\s*(\d+)\s*/\s*(\d+)\s+seed=([0-9a-fA-F]{4,})", body)
    has_restricted = any(
        classify_line(l)[0] == "closed" and RESTRICTED_HINT.search(l)
        for l in body.splitlines()
    )
    if has_restricted:
        ok = bool(novelty) and int(novelty.group(1)) >= 20 and int(novelty.group(2)) >= 20
        nov_rows = len(re.findall(r"^\s*[-*]\s*\[NOV-", body, re.M))
        reason = ""
        if not ok:
            reason = (
                "open-set pass §0D-2 belum ada (tulis NOVELTY: 20/20 seed=<4hex>)"
                if not novelty
                else f"NOVELTY {novelty.group(1)}/{novelty.group(2)} < 20/20"
            )
        elif nov_rows < 20:
            reason = f"baris [NOV-xx] baru {nov_rows}/20"
        if reason:
            out.append(
                {
                    "file": "PROBES.md",
                    "line": 1,
                    "text": "NOVELTY: 20/20 seed=<4hex> + 20 baris [NOV-xx]",
                    "reason": reason,
                }
            )
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="Audit ledger hunt (deterministik).")
    p.add_argument("target", nargs="?", default=".")
    p.add_argument("--json", action="store_true", dest="as_json")
    p.add_argument("--max", type=int, default=20, dest="max_items")
    p.add_argument("--coverage", action="store_true", help="ikut audit surface.txt (M17)")
    p.add_argument("--depth", action="store_true", help="audit kedalaman sweep MUT (401/403)")
    p.add_argument("--min-mut", type=int, default=40, help="minimum varian MUT untuk route terlarang")
    p.add_argument("--strict", action="store_true", help="AUTH-BLOCKED dihitung sebagai blocker (lama)")
    args = p.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"direktori tidak ditemukan: {target}", file=sys.stderr)
        return 2

    present = [f for f in LEDGER_FILES if os.path.isfile(os.path.join(target, f))]
    if not present:
        if args.as_json:
            print(json.dumps({"verdict": "no-ledger", "open_count": 0, "blocked_count": 0}))
        else:
            ledger_list = ", ".join(LEDGER_FILES)
            print(f"NO-LEDGER: tidak ada {ledger_list} di {target}")
        return 3

    probes = scan_probes(os.path.join(target, "PROBES.md"))
    open_items = [x for x in probes if not x.get("blocked")]
    blocked_items = [x for x in probes if x.get("blocked")]
    open_items += scan_injection_map(os.path.join(target, "INJECTION-MAP.md"))
    next_items = scan_next(os.path.join(target, "NEXT.md"))
    depth_items = scan_depth(target, args.min_mut) if args.depth else []

    coverage_items: list[dict] = []
    if args.coverage:
        coverage_items = scan_surface_coverage(target)

    verdict = "blocked" if (open_items or depth_items) else ("residual" if blocked_items else "clean")
    if args.strict and blocked_items:
        verdict = "blocked"

    result = {
        "verdict": verdict,
        "open_count": len(open_items),
        "blocked_count": len(blocked_items),
        "coverage_count": len(coverage_items),
        "depth_count": len(depth_items),
        "next_count": len(next_items),
        "open_items": open_items[: args.max_items],
        "blocked_items": blocked_items[: args.max_items],
        "depth_items": depth_items[: args.max_items],
        "next_items": next_items[: args.max_items],
    }

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"LEDGER: {', '.join(present)}")
        print(
            f"OPEN: {len(open_items)} | BLOCKED-AUTH: {len(blocked_items)} | "
            f"COVERAGE-GAP: {len(coverage_items)} | DEPTH: {len(depth_items)} | NEXT: {len(next_items)}"
        )
        for it in open_items[: args.max_items]:
            print(f"  [{it['file']}:{it['line']}] {it['text']}")
        if len(open_items) > args.max_items:
            print(f"  ... {len(open_items) - args.max_items} baris terbuka lainnya")
        for it in blocked_items[: args.max_items]:
            print(f"  BLOCKED [{it['file']}:{it['line']}] {it['text']}")
        for it in depth_items[: args.max_items]:
            print(f"  DEPTH [{it['file']}:{it['line']}] {it['reason']}: {it['text']}")
        for it in next_items[: args.max_items]:
            print(f"  NEXT [{it['file']}:{it['line']}] {it['text']}")
        print("VERDICT:", result["verdict"])

    if open_items or depth_items:
        return 1
    if args.strict and blocked_items:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
