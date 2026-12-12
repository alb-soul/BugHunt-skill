#!/usr/bin/env python3
"""measure_pack.py — ukur beban boot & duplikasi aturan BugHunt-skill.

Metrik yang diukur (perkiraan token = jumlah karakter / 3.6):

  BOOT     file yang dibaca sebelum probe pertama untuk /hunt-full
  KERNEL   AGENTS.md (kontrak canonical; target <= 5k token)
  METHODS  skills/bughunt-core/methods/*.md (target <= 2.5k token per file)
  SKILLS   ukuran seluruh SKILL.md + 10 terbesar
  PHRASES  jumlah file yang memuat frasa aturan kunci (target: pemilik + 1
           baris rujukan di kernel — angka kecil, bukan nol)
  HISTORY  jumlah kemunculan "Kasus nyata" (target 0 di L0/L1)

Dipakai:
  python3 scripts/measure_pack.py
  python3 scripts/measure_pack.py --json
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHARS_PER_TOKEN = 3.6

# Boot /hunt-full v1.8.0 (semua dimuat sebelum probe pertama).
BOOT_V18 = [
    "AGENTS.md",
    "prompts/hunt-full.md",
    "skills/bughunt-core/resources/hunt-core.md",
    "skills/bughunt-core/resources/principal-engineer.md",
    "skills/bughunt-core/resources/flow-abuse-and-source-first.md",
    "skills/bughunt-core/resources/explore-first.md",
    "skills/hunt-checklist/SKILL.md",
    "skills/bb-methodology/SKILL.md",
]

# Boot /hunt-full v2.0.0 (kernel + prompt + satu file metode awal).
BOOT_V2 = [
    "AGENTS.md",
    "prompts/hunt-full.md",
    "skills/bughunt-core/methods/explore-first.md",
]

# Frasa aturan kunci -> regex. Hitungan = jumlah FILE yang memuat >= 1 match.
PHRASES = [
    ("UNAUTH_EXHAUSTED", r"UNAUTH_EXHAUSTED"),
    ("flaresolverr", r"(?i)(?<![A-Za-z0-9_/-])flaresolverr(?!\.md)"),
    ('"7 kategori bypass"', r"(?i)7 kategori"),
    ("write-guard poc-", r"poc-security"),
    ("anti-berhenti", r"(?i)anti[- ]berhenti|voluntary stop"),
    ("route oracle", r"(?i)route[ -]oracle"),
    ("BTF-6/7/12", r"\bBTF-(?:6|7|12)\b"),
    ("MUT 40", r"MUT n/N|minimal 40 varian|--min-mut"),
    ("NOVELTY", r"NOVELTY"),
    ("baseline", r"(?i)baseline calibration"),
]

EXCLUDE_DIRS = {
    ".git",
    "node_modules",
    "archive",
    "mcp",
    "skills/bughunt-core/templates",
}
EXCLUDE_FILES = {
    "REFACTOR-PLAN.md",
    "REFACTOR-PROMPT.md",
    "RULES-INVENTORY.md",
    "CHANGELOG.md",
    "skills/bughunt-core/contract.md",  # salinan kernel
    "skills/bughunt-core/resources/bughunting-map.md",  # indeks otomatis
}


def tok(path: str) -> tuple[int, int]:
    """(bytes, token perkiraan) sebuah file; file hilang -> (0, 0)."""
    if not os.path.isfile(path):
        return 0, 0
    n = os.path.getsize(path)
    return n, int(round(n / CHARS_PER_TOKEN))


def scan_files() -> list[str]:
    """Prosa paket (.md) — scope sama dengan validate_pack.check_budgets."""
    out = []
    for base, dirs, files in os.walk(ROOT):
        base_rel = os.path.relpath(base, ROOT).replace(os.sep, "/")
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "node_modules"}
            and (d if base_rel == "." else f"{base_rel}/{d}") not in EXCLUDE_DIRS
        ]
        for name in files:
            if not name.endswith(".md"):
                continue
            f = os.path.relpath(os.path.join(base, name), ROOT).replace(os.sep, "/")
            if f in EXCLUDE_FILES or os.path.basename(f).startswith("REVIEW"):
                continue
            out.append(f)
    return sorted(out)


def phrase_counts(files: list[str]) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {name: [] for name, _ in PHRASES}
    for rel in files:
        try:
            t = open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        # baris rujukan standar di skill spesialis bukan salinan aturan
        t = re.sub(r"(?m)^> Kontrak, gate & validasi:.*$", "", t)
        for name, pat in PHRASES:
            if re.search(pat, t):
                hits[name].append(rel)
    return hits


def is_l0_l1(rel: str) -> bool:
    return rel == "AGENTS.md" or rel.startswith("skills/bughunt-core/methods/")


def history_count(files: list[str]) -> tuple[int, list[str]]:
    total = 0
    offenders = []
    for rel in files:
        if not rel.endswith(".md"):
            continue
        t = open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace").read()
        n = t.count("Kasus nyata")
        if n:
            total += n
            if is_l0_l1(rel):
                offenders.append(rel)
    return total, offenders


def measure() -> dict:
    # Layout v2 dianggap aktif hanya bila metode awal sudah berisi (bukan stub F1).
    first = os.path.join(ROOT, "skills", "bughunt-core", "methods", "explore-first.md")
    use_v2 = os.path.isfile(first) and os.path.getsize(first) > 1000
    boot = BOOT_V2 if use_v2 else BOOT_V18
    boot_files = []
    for rel in boot:
        b, t = tok(os.path.join(ROOT, rel))
        boot_files.append({"file": rel, "bytes": b, "tokens": t})
    boot_total = sum(x["tokens"] for x in boot_files)

    kernel = {"file": "AGENTS.md", **dict(zip(("bytes", "tokens"), tok(os.path.join(ROOT, "AGENTS.md"))))}
    methods = []
    for p in sorted(glob.glob(os.path.join(ROOT, "skills", "bughunt-core", "methods", "*.md"))):
        b, t = tok(p)
        methods.append({"file": os.path.relpath(p, ROOT).replace(os.sep, "/"), "bytes": b, "tokens": t})

    skills = []
    for p in sorted(glob.glob(os.path.join(ROOT, "skills", "*", "SKILL.md"))):
        b, t = tok(p)
        skills.append({"file": os.path.relpath(p, ROOT).replace(os.sep, "/"), "bytes": b, "tokens": t})
    top_skills = sorted(skills, key=lambda x: -x["tokens"])[:10]

    files = scan_files()
    hits = phrase_counts(files)
    hist_total, hist_offenders = history_count(files)

    return {
        "layout": "v2" if use_v2 else "v1.8",
        "boot": {"files": boot_files, "tokens": boot_total},
        "kernel": kernel,
        "methods": {"files": methods, "tokens": sum(x["tokens"] for x in methods)},
        "skills": {
            "count": len(skills),
            "tokens": sum(x["tokens"] for x in skills),
            "top10": top_skills,
        },
        "phrases": {k: {"files": len(v), "names": v} for k, v in hits.items()},
        "history": {"kasus_nyata_total": hist_total, "l0_l1_offenders": hist_offenders},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="cetak JSON mentah")
    ap.add_argument("--root", help="ukur tree lain (mis. worktree baseline v1.8)")
    args = ap.parse_args()
    if args.root:
        global ROOT
        ROOT = os.path.abspath(args.root)
    data = measure()
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return 0

    print(f"layout: {data['layout']}")
    print(f"\nBOOT /hunt-full: {data['boot']['tokens']} tok")
    for x in data["boot"]["files"]:
        print(f"  {x['tokens']:>6} tok  {x['file']}")
    k = data["kernel"]
    print(f"\nKERNEL AGENTS.md: {k['tokens']} tok ({k['bytes']} B)  target <= 5000")
    if data["methods"]["files"]:
        print(f"METHODS: {data['methods']['tokens']} tok total")
        for x in data["methods"]["files"]:
            flag = "  >2.5k!" if x["tokens"] > 2500 else ""
            print(f"  {x['tokens']:>6} tok  {x['file']}{flag}")
    s = data["skills"]
    print(f"\nSKILLS: {s['count']} file, {s['tokens']} tok total")
    for x in s["top10"]:
        print(f"  {x['tokens']:>6} tok  {x['file']}")
    print("\nPHRASES (jumlah file):")
    for name, v in data["phrases"].items():
        print(f"  {v['files']:>3}  {name}")
    h = data["history"]
    print(f"\nKasus nyata: {h['kasus_nyata_total']} kemunculan; di L0/L1: {len(h['l0_l1_offenders'])} file"
          + (f" -> {h['l0_l1_offenders']}" if h["l0_l1_offenders"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
