#!/usr/bin/env python3
"""hunt_gate.py — gate berhenti hunt yang tidak bisa di-pipe/di-self-assess.

Masalah nyata di lapangan:
  `probe_audit.py . --all | tail -40; echo EXIT=$?` melaporkan EXIT=0 padahal
  audit menulis `VERDICT: blocked`. Agent lalu menulis ringkasan/berhenti.
  Gate ini menjalankan audit secara langsung, menyimpan hasil mesin, dan hanya
  mengeluarkan token bila benar-benar lolos.

Pemakaian:
  python3 hunt_gate.py .                 # gate ketat (AUTH-BLOCKED = gagal)
  python3 hunt_gate.py . --allow-residual # residual boleh, tapi harus terbukti
  python3 hunt_gate.py . --json          # output JSON (untuk runner/CI)
  python3 hunt_gate.py . --no-write      # jangan tulis AUDIT.json

Aturan residual (AUTH-BLOCKED):
  Setiap baris AUTH-BLOCKED harus punya salah satu:
    - `AUTH-EXHAUSTED:` di baris itu / <=5 baris di atasnya (provider+endpoint
      yang dicoba, hasilnya), atau
    - `POLICY:` kutipan aturan program yang melarang akun/aksi tsb, atau
    - entri `ACCEPTED: <FILE>:<LINE>` di RESIDUALS.md + baris
      `ACCEPTED-BY-USER: <tanggal>`.

Exit: 0 = PASS (+ token), 1 = FAIL, 2 = error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(HERE, "probe_audit.py")
LEDGER_FILES = (
    "scope.json",
    "PROBES.md",
    "NEXT.md",
    "DEADENDS.md",
    "INJECTION-MAP.md",
    "hosts.tsv",
    "surface.txt",
    "RESIDUALS.md",
)


def run_audit(target: str, min_mut: int) -> tuple[int, dict]:
    cmd = [sys.executable, AUDIT, target, "--json", "--all", "--max", "1000", "--min-mut", str(min_mut)]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"probe_audit timeout: {e}") from e
    data = None
    for line in reversed((res.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
    if data is None:
        raise RuntimeError(f"probe_audit tidak mengeluarkan JSON (exit {res.returncode}): {res.stderr[-500:]}")
    return res.returncode, data


def _nearby_has_evidence(target: str, rel: str, line_no: int, markers: tuple[str, ...]) -> bool:
    path = os.path.join(target, rel)
    if not os.path.isfile(path) or not line_no:
        return False
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return False
    lo = max(1, line_no - 5)
    hi = min(len(lines), line_no + 1)
    window = "\n".join(lines[lo - 1 : hi])
    return any(m in window for m in markers)


def _residual_accepted(target: str, rel: str, line_no: int) -> bool:
    path = os.path.join(target, "RESIDUALS.md")
    if not os.path.isfile(path):
        return False
    body = open(path, encoding="utf-8", errors="replace").read()
    if "ACCEPTED-BY-USER:" not in body:
        return False
    return f"{rel}:{line_no}" in body


ARTIFACT_RE = re.compile(
    r"(?:poc-[A-Za-z0-9._/-]+|[A-Za-z0-9._/-]+\.(?:txt|json|md|har|log|png|jpe?g|pdf|html))"
)


def scan_hit_artifacts(target: str) -> tuple[int, list[dict]]:
    """Setiap baris berstatus HIT wajib menyebut artifact yang benar-benar ada."""
    path = os.path.join(target, "PROBES.md")
    if not os.path.isfile(path):
        return 0, []
    hits = 0
    problems: list[dict] = []
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return 0, []
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        is_table = stripped.startswith("|")
        is_probe_bullet = bool(re.match(r"^-\s*\[", stripped))
        if not (is_table or is_probe_bullet):
            continue
        if is_table:
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if not any(re.search(r"\bHIT\b", c) for c in cells):
                continue
            if all(set(c) <= set("-: ") for c in cells):
                continue
            row = " ".join(cells)
        else:
            if not re.search(r"\bHIT\b", stripped):
                continue
            row = stripped
        # HIT (info) tidak wajib PoC; tetap dihitung terpisah.
        if re.search(r"\bHIT\b\s*\(info\)", row, re.I):
            continue
        hits += 1
        refs = [r for r in ARTIFACT_RE.findall(row) if "://" not in r]
        refs = [r for r in refs if not r.startswith("http")]
        if not any(os.path.isfile(os.path.join(target, os.path.expanduser(r))) for r in refs):
            problems.append({"line": i, "text": line[:200], "reason": "HIT tanpa artifact yang ada"})
    return hits, problems


def evidence_stats(target: str) -> dict:
    path = os.path.join(target, "evidence.jsonl")
    if not os.path.isfile(path):
        return {"records": 0, "last_ts": None}
    records = 0
    last_ts = None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                records += 1
                try:
                    last_ts = json.loads(line).get("ts") or last_ts
                except json.JSONDecodeError:
                    pass
    except OSError:
        pass
    return {"records": records, "last_ts": last_ts}


def ledger_digest(target: str, audit: dict, token_time: str) -> str:
    h = hashlib.sha256()
    for name in LEDGER_FILES:
        path = os.path.join(target, name)
        if os.path.isfile(path):
            h.update(name.encode())
            h.update(open(path, "rb").read())
    h.update(json.dumps(audit, sort_keys=True, ensure_ascii=False).encode())
    h.update(token_time.encode())
    return h.hexdigest()[:16]


def main() -> int:
    p = argparse.ArgumentParser(description="Gate berhenti hunt (anti-overclaim).")
    p.add_argument("target", nargs="?", default=".")
    p.add_argument("--min-mut", type=int, default=40)
    p.add_argument("--allow-residual", action="store_true", help="izinkan AUTH-BLOCKED bila buktinya lengkap")
    p.add_argument("--json", action="store_true", help="output JSON saja")
    p.add_argument("--no-write", action="store_true", help="jangan tulis AUDIT.json")
    p.add_argument("--skip-evidence", action="store_true", help="lewati cek artifact HIT (legacy)")
    args = p.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"direktori tidak ditemukan: {target}", file=sys.stderr)
        return 2

    try:
        audit_exit, data = run_audit(target, args.min_mut)
    except Exception as e:  # noqa: BLE001
        print(f"GATE: ERROR {e}", file=sys.stderr)
        return 2

    counts = {
        "open": len(data.get("open_items") or []),
        "depth": len(data.get("depth_items") or []),
        "coverage": len(data.get("coverage_items") or []),
        "host": len(data.get("host_items") or []),
        "next": len(data.get("next_items") or []),
        "starved": bool(data.get("starved")),
        "blocked": len(data.get("blocked_items") or []),
    }
    work = counts["open"] + counts["depth"] + counts["coverage"] + counts["host"] + (1 if counts["starved"] else 0)

    failures: list[str] = []
    if work:
        failures.append(f"work tersisa: OPEN={counts['open']} DEPTH={counts['depth']} COVERAGE={counts['coverage']} HOST={counts['host']} STARVED={counts['starved']}")

    blocked_items = data.get("blocked_items") or []
    if blocked_items:
        if not args.allow_residual:
            failures.append(f"{len(blocked_items)} AUTH-BLOCKED: butuh bukti AUTH-EXHAUSTED/POLICY atau `--allow-residual` + RESIDUALS.md")
        else:
            for it in blocked_items:
                rel = it.get("file", "PROBES.md")
                ln = int(it.get("line") or 0)
                evidence = _nearby_has_evidence(target, rel, ln, ("AUTH-EXHAUSTED:", "POLICY:"))
                accepted = _residual_accepted(target, rel, ln)
                if not (evidence or accepted):
                    failures.append(
                        f"BLOCKED tanpa bukti: {rel}:{ln} — tambahkan `AUTH-EXHAUSTED: <provider/endpoint dicoba> | <hasil>` "
                        f"atau `POLICY: <kutipan>` atau `ACCEPTED: {rel}:{ln}` di RESIDUALS.md"
                    )

    hit_total, hit_problems = (0, []) if args.skip_evidence else scan_hit_artifacts(target)
    ev = evidence_stats(target)
    if hit_problems:
        failures.append(f"{len(hit_problems)} baris HIT tanpa artifact yang ada (contoh: PROBES.md:{hit_problems[0]['line']})")

    gate = "FAIL" if failures else "PASS"
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    token = ledger_digest(target, data, now) if gate == "PASS" else None

    result = {
        "gate": gate,
        "time": now,
        "target": target,
        "audit_exit": audit_exit,
        "audit_verdict": data.get("verdict"),
        "counts": counts,
        "allow_residual": bool(args.allow_residual),
        "failures": failures,
        "residual_items": [f"{i.get('file')}:{i.get('line')}" for i in blocked_items],
        "evidence": {
            "records": ev["records"],
            "last_ts": ev["last_ts"],
            "hit_rows": hit_total,
            "hit_without_artifact": hit_problems[:20],
        },
        "token": token,
        "next_items": [f"{i.get('file')}:{i.get('line')} {i.get('text','')[:160]}" for i in (data.get("next_items") or [])[:20]],
    }

    if not args.no_write:
        out = os.path.join(target, "AUDIT.json")
        tmp = out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, out)

    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"GATE: {gate}" + (f" token={token}" if token else ""))
        print(
            f"OPEN={counts['open']} DEPTH={counts['depth']} COVERAGE={counts['coverage']} "
            f"HOST={counts['host']} STARVED={counts['starved']} RESIDUAL={counts['blocked']} "
            f"EVIDENCE={ev['records']} HIT={hit_total}"
        )
        for f in failures:
            print(f"  FAIL: {f}")
        if not failures:
            print("  Semua gate lolos. Simpan token ini di ringkasan akhir.")
        if not args.no_write:
            print(f"  mesin: {os.path.join(target, 'AUDIT.json')}")

    return 0 if gate == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
