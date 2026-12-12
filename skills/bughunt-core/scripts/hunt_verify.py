#!/usr/bin/env python3
"""hunt_verify.py — paket verifikasi independen untuk klaim hunt.

Tidak menjalankan ulang request (bisa berbahaya); ia mengumpulkan bukti mesin:
  - artifact yang dikutip baris PROBES (harus ada),
  - record `evidence.jsonl` yang cocok dengan host/path baris itu (cmd + hash),
  - status verifikasi: OK / WEAK / FAIL.

Output `VERIFY.md` bisa diberikan ke model verifier lain atau dibaca manusia.
Dengan `--strict`, FAIL (artifact tidak valid) dan WEAK (evidence tidak cocok)
sama-sama menghasilkan exit 1. Fenced template diabaikan.

Pemakaian:
  python3 hunt_verify.py .                    # 5 baris acak
  python3 hunt_verify.py . --sample 10 --seed 7
  python3 hunt_verify.py . --all --json
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from hunt_gate import valid_poc_artifact  # noqa: E402
from probe_audit import strip_fences  # noqa: E402

STATUS_RE = re.compile(r"\b(HIT|DEAD|N-A|CANDIDATE|AUTH-BLOCKED)\b")
ARTIFACT_RE = re.compile(r"(?:poc-[A-Za-z0-9._/-]+|[A-Za-z0-9._/-]+\.(?:txt|json|md|har|log|png|jpe?g|pdf|html))")
HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
PATH_RE = re.compile(r"(/[A-Za-z0-9._~?-]{4,})")


def rows(target: str) -> list[dict]:
    path = os.path.join(target, "PROBES.md")
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        body = strip_fences(fh.read())
    for i, line in enumerate(body.splitlines(), 1):
        s = line.strip()
        if s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            m = None
            for c in cells:
                m = STATUS_RE.search(c)
                if m:
                    break
            if m:
                out.append({"line": i, "text": s, "status": m.group(1)})
        elif re.match(r"^-\s*\[", s):
            m = STATUS_RE.search(s)
            if m:
                out.append({"line": i, "text": s, "status": m.group(1)})
    return out


def evidence(target: str) -> list[dict]:
    path = os.path.join(target, "evidence.jsonl")
    recs = []
    if not os.path.isfile(path):
        return recs
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            recs.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return recs


def tokens(text: str) -> list[str]:
    toks = {h.lower() for h in HOST_RE.findall(text)}
    toks |= {p for p in PATH_RE.findall(text) if not p.startswith("/www.")}
    return sorted(t for t in toks if len(t) >= 4)


def refs(text: str) -> list[str]:
    return [r for r in ARTIFACT_RE.findall(text) if "://" not in r and not r.startswith("http")]


def match(recs: list[dict], toks: list[str]) -> list[dict]:
    scored = []
    for r in recs:
        hay = (r.get("cmd") or "") + "\n" + (r.get("out_head") or "")
        hit = [t for t in toks if t.lower() in hay.lower()]
        if hit:
            scored.append({"score": len(hit), "rec": r, "matched": hit[:4]})
    scored.sort(key=lambda x: (-x["score"], x["rec"].get("ts", "")))
    return scored[:3]


def main() -> int:
    p = argparse.ArgumentParser(description="Paket verifikasi klaim hunt (deterministik).")
    p.add_argument("target", nargs="?", default=".")
    p.add_argument("--sample", type=int, default=5)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--all", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 bila ada FAIL atau WEAK (artifact/evidence tidak lengkap)",
    )
    p.add_argument("--no-write", action="store_true")
    args = p.parse_args()

    target = os.path.abspath(args.target)
    all_rows = rows(target)
    recs = evidence(target)
    if not all_rows:
        print("tidak ada baris PROBES berstatus di", target, file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    picked = all_rows if args.all else rng.sample(all_rows, min(args.sample, len(all_rows)))
    packet = []
    fails = 0
    weaks = 0
    for row in picked:
        toks = tokens(row["text"])
        art = refs(row["text"])
        art_exist = [a for a in art if valid_poc_artifact(target, a)]
        ev = match(recs, toks)
        if row["status"] == "HIT":
            if not art_exist:
                verdict = "FAIL"
            elif not ev:
                verdict = "WEAK"
            else:
                verdict = "OK"
        elif row["status"] in ("DEAD", "N-A", "AUTH-BLOCKED"):
            verdict = "OK" if ev else "WEAK"
        else:
            verdict = "REVIEW"
        if verdict == "FAIL":
            fails += 1
        elif verdict == "WEAK":
            weaks += 1
        packet.append(
            {
                "row": row,
                "tokens": toks[:8],
                "artifacts": art,
                "artifacts_exist": art_exist,
                "evidence": ev,
                "verdict": verdict,
            }
        )

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    summary = {
        "time": ts,
        "target": target,
        "rows_total": len(all_rows),
        "sampled": len(packet),
        "evidence_records": len(recs),
        "verdicts": {
            v: sum(1 for x in packet if x["verdict"] == v)
            for v in ("OK", "WEAK", "FAIL", "REVIEW")
        },
        "fail": fails,
        "weak": weaks,
    }

    if args.json:
        print(json.dumps({**summary, "packet": packet}, ensure_ascii=False, indent=2))
    else:
        print(f"VERIFY: {summary['verdicts']} rows={len(all_rows)} evidence={len(recs)}")
        lines = ["# VERIFY — paket verifikasi independen", "", f"- target: `{target}`", f"- waktu: {ts}", f"- rows: {len(all_rows)}, sampled: {len(packet)}, evidence.jsonl: {len(recs)}", ""]
        for x in packet:
            r = x["row"]
            lines += [
                f"## PROBES.md:{r['line']} — {r['status']} — verdict {x['verdict']}",
                "",
                "```",
                r["text"][:500],
                "```",
                f"- artifact dikutip: {', '.join(x['artifacts']) or '-'} (ada: {', '.join(x['artifacts_exist']) or '-'})",
            ]
            if x["evidence"]:
                for m in x["evidence"]:
                    rec = m["rec"]
                    lines += [
                        f"- evidence: `{rec.get('ts','?')}` exit={rec.get('exit')} sha256={str(rec.get('out_sha256',''))[:12]}",
                        f"  - cmd: `{(rec.get('cmd') or '')[:240]}`",
                    ]
            else:
                lines.append("- evidence: **tidak ada command yang cocok**")
            lines.append("")
        body = "\n".join(lines)
        if not args.no_write:
            out = os.path.join(target, "VERIFY.md")
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(body + "\n")
            print(f"  ditulis: {out}")
        if fails or weaks:
            print(f"  FAIL: {fails} baris tanpa artifact; WEAK: {weaks} baris tanpa evidence yang cocok")
    return 1 if (args.strict and (fails or weaks)) else 0


if __name__ == "__main__":
    sys.exit(main())
