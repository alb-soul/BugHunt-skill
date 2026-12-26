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

Aturan full-auto:
  - ledger wajib lengkap + scope.json/policy valid (fail-closed),
  - NEXT runnable ikut menahan gate,
  - contoh di fenced block diabaikan,
  - HIT wajib artifact `poc-*` non-kosong di dalam target + evidence.jsonl.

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
sys.path.insert(0, HERE)
import hunt_policy  # noqa: E402
from probe_audit import strip_fences  # noqa: E402

AUDIT = os.path.join(HERE, "probe_audit.py")
LEDGER_FILES = (
    "scope.json",
    "PROGRAM-RULES.md",
    "PROBES.md",
    "NEXT.md",
    "DEADENDS.md",
    "INJECTION-MAP.md",
    "hosts.tsv",
    "surface.txt",
    "RESIDUALS.md",
    "PRIMITIVES.md",
    "ROUTES.tsv",
    "ports.tsv",
    "origin.tsv",
)
REQUIRED_FILES = (
    "scope.json",
    "PROGRAM-RULES.md",
    "PROBES.md",
    "PRIMITIVES.md",
    "INJECTION-MAP.md",
    "NEXT.md",
    "DEADENDS.md",
    "HUNT_LOG.md",
    "surface.txt",
    "PHASE0-INVENTORY.md",
    "RADAR.md",
    "RECON-NOTES.md",
)

EV_ID_RE = re.compile(r"\bE-(\d+)\b", re.I)
HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
PATH_RE = re.compile(r"(/[A-Za-z0-9._~?=-]{4,})")
SEVERITY_WORD_RE = re.compile(r"\b(confirmed|critical|high|valid)\b", re.I)
FRONT_STATUS_RE = re.compile(r"^status:\s*([A-Za-z_-]+)", re.M)
TRIAGED_OK = {"TRIAGED", "VERIFIED", "REPORTED"}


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
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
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
    with open(path, encoding="utf-8", errors="replace") as fh:
        body = fh.read()
    accepted_by = re.search(r"ACCEPTED-BY-USER:\s*(\d{4}-\d{2}-\d{2})", body)
    if not accepted_by:
        return False
    try:
        dt.datetime.strptime(accepted_by.group(1), "%Y-%m-%d")
    except ValueError:
        return False
    return re.search(rf"ACCEPTED:\s*{re.escape(rel)}:{line_no}\b", body) is not None


ARTIFACT_RE = re.compile(
    r"(?:poc-[A-Za-z0-9._/-]+|[A-Za-z0-9._/-]+\.(?:txt|json|md|har|log|png|jpe?g|pdf|html))"
)


def safe_artifact_path(target: str, ref: str) -> str | None:
    """Resolve artifact di dalam target; tolak absolute path dan traversal."""
    clean = (ref or "").strip().replace("\\", "/")
    if not clean or clean.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", clean):
        return None
    if ".." in clean.split("/"):
        return None
    base = os.path.realpath(target)
    path = os.path.realpath(os.path.join(base, *clean.split("/")))
    try:
        if os.path.commonpath([base, path]) != base:
            return None
    except ValueError:
        return None
    return path


def valid_poc_artifact(target: str, ref: str) -> bool:
    path = safe_artifact_path(target, ref)
    if not path or not os.path.isfile(path):
        return False
    try:
        if os.path.getsize(path) <= 0:
            return False
    except OSError:
        return False
    return os.path.basename(path).startswith("poc-")


def _iter_probe_rows(target: str):
    path = os.path.join(target, "PROBES.md")
    if not os.path.isfile(path):
        return
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            body = strip_fences(fh.read())
    except OSError:
        return
    for i, line in enumerate(body.splitlines(), 1):
        stripped = line.strip()
        is_table = stripped.startswith("|")
        is_probe_bullet = bool(re.match(r"^-\s*\[", stripped))
        if not (is_table or is_probe_bullet):
            continue
        if is_table:
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            row = " ".join(cells)
        else:
            row = stripped
        yield i, line, row


def find_hit_rows(target: str) -> list[dict]:
    """Baris HIT nyata (fenced examples diabaikan) untuk runner/stop-on-hit."""
    return [
        {"line": i, "text": line[:200]}
        for i, line, row in _iter_probe_rows(target)
        if re.search(r"\bHIT\b", row, re.I)
    ]


def scan_hit_artifacts(target: str, ev_ids: dict | None = None) -> tuple[int, list[dict]]:
    """Setiap HIT wajib artifact `poc-` + ID evidence yang ada dan cocok host/path."""
    hits = 0
    problems: list[dict] = []
    ev_ids = ev_ids or {}
    for i, line, row in _iter_probe_rows(target):
        if not re.search(r"\bHIT\b", row, re.I):
            continue
        hits += 1
        reasons = []
        refs = [r for r in ARTIFACT_RE.findall(row) if "://" not in r and not r.startswith("http")]
        if not any(valid_poc_artifact(target, ref) for ref in refs):
            reasons.append("HIT tanpa artifact poc- non-kosong di dalam direktori hunt")
        ids = [f"E-{n}" for n in EV_ID_RE.findall(row)]
        if not ids:
            reasons.append("HIT tanpa ID evidence (tulis E-<n> dari evidence.jsonl)")
        else:
            matched = False
            for rid in ids:
                rec = ev_ids.get(rid.upper())
                if not rec:
                    continue
                hay = ((rec.get("cmd") or "") + "\n" + (rec.get("out_head") or "")).lower()
                hosts = [h.lower() for h in HOST_RE.findall(row)]
                paths = [p.lower() for p in PATH_RE.findall(row)]
                host_ok = (not hosts) or any(h in hay for h in hosts)
                path_ok = (not paths) or any(p in hay for p in paths)
                if host_ok and path_ok:
                    matched = True
                    break
            if not matched:
                reasons.append("ID evidence tidak ada / host-path record tidak cocok dengan baris")
        if reasons:
            problems.append({"line": i, "text": line[:200], "reason": "; ".join(reasons)})
    return hits, problems


def evidence_ids(target: str) -> dict[str, dict]:
    """Peta E-<n> → record evidence.jsonl (record tanpa id diabaikan)."""
    path = os.path.join(target, "evidence.jsonl")
    out: dict[str, dict] = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                rid = str(rec.get("id") or "").strip().upper()
                if rid:
                    out[rid] = rec
    except OSError:
        pass
    return out


def scan_severity_words(target: str) -> list[dict]:
    """Kata confirmed/critical/high/valid dilarang sebelum status TRIAGED."""
    paths = []
    fd = os.path.join(target, "findings")
    if os.path.isdir(fd):
        for name in sorted(os.listdir(fd)):
            if name.endswith(".md"):
                paths.append(os.path.join(fd, name))
    for name in ("FINDINGS.md", "SUMMARY.md", "LAPORAN.md"):
        p = os.path.join(target, name)
        if os.path.isfile(p):
            paths.append(p)
    problems = []
    for p in paths:
        try:
            text = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        m = FRONT_STATUS_RE.search(text)
        status = m.group(1).upper() if m else ""
        if status in TRIAGED_OK:
            continue
        body = strip_fences(re.sub(r"^---.*?\n---", "", text, flags=re.S))
        for i, line in enumerate(body.splitlines(), 1):
            if SEVERITY_WORD_RE.search(line):
                problems.append(
                    {
                        "file": os.path.relpath(p, target),
                        "line": i,
                        "text": line.strip()[:200],
                        "reason": f"kata severity sebelum TRIAGED (status={status or 'tanpa-status'})",
                    }
                )
    return problems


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
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                records += 1
                last_ts = rec.get("ts") or last_ts
    except OSError:
        pass
    return {"records": records, "last_ts": last_ts}


def ledger_digest(target: str, audit: dict, token_time: str) -> str:
    h = hashlib.sha256()
    for name in LEDGER_FILES:
        path = os.path.join(target, name)
        if os.path.isfile(path):
            h.update(name.encode())
            with open(path, "rb") as fh:
                h.update(fh.read())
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
    p.add_argument(
        "--skip-evidence",
        action="store_true",
        help="legacy: lewati cek artifact HIT dan evidence.jsonl (tidak untuk full-auto)",
    )
    args = p.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"direktori tidak ditemukan: {target}", file=sys.stderr)
        return 2

    missing = [name for name in REQUIRED_FILES if not os.path.isfile(os.path.join(target, name))]
    preflight = hunt_policy.validate_target(target, require_automation=False)

    try:
        audit_exit, data = run_audit(target, args.min_mut)
    except Exception as e:  # noqa: BLE001
        print(f"GATE: ERROR {e}", file=sys.stderr)
        return 2

    counts = {
        "open": len(data.get("open_items") or []),
        "depth": len(data.get("depth_items") or []),
        "wall": len(data.get("wall_items") or []),
        "feature": len(data.get("feature_items") or []),
        "coverage": len(data.get("coverage_items") or []),
        "host": len(data.get("host_items") or []),
        "understand": int(data.get("understand_count") or 0),
        "primitive": int(data.get("primitive_count") or 0),
        "escalate": int(data.get("escalate_count") or 0),
        "check": int(data.get("check_count") or 0),
        "next": len(data.get("next_items") or []),
        "next_runnable": int(data.get("next_runnable") or 0),
        "starved": bool(data.get("starved")),
        "blocked": len(data.get("blocked_items") or []),
    }
    work = (
        counts["open"]
        + counts["depth"]
        + counts["wall"]
        + counts["feature"]
        + counts["coverage"]
        + counts["host"]
        + counts["understand"]
        + counts["primitive"]
        + counts["escalate"]
        + counts["check"]
        + counts["next_runnable"]
        + (1 if counts["starved"] else 0)
    )

    failures: list[str] = []
    if missing:
        failures.append("INCOMPLETE-LEDGER: file wajib tidak ada: " + ", ".join(missing))
    if not preflight["ok"]:
        failures.extend("PREFLIGHT: " + reason for reason in preflight["reasons"])
    if audit_exit == 3 or data.get("verdict") == "no-ledger":
        failures.append("INCOMPLETE-LEDGER: probe_audit tidak menemukan ledger hunt")
    elif audit_exit not in (0, 1):
        failures.append(f"AUDIT-ERROR: probe_audit exit {audit_exit}")
    if work:
        failures.append(
            f"work tersisa: OPEN={counts['open']} DEPTH={counts['depth']} "
            f"WALL={counts['wall']} FEATURE={counts['feature']} "
            f"COVERAGE={counts['coverage']} HOST={counts['host']} UNDERSTAND={counts['understand']} "
            f"PRIMITIVE={counts['primitive']} ESCALATE={counts['escalate']} "
            f"CHECK={counts['check']} NEXT={counts['next_runnable']} STARVED={counts['starved']}"
        )
    if counts["check"]:
        kinds = data.get("check_kinds") or {}
        failures.append("belum dikerjakan: " + ", ".join(f"{k}={v}" for k, v in kinds.items()))
        seen_kinds: set[str] = set()
        for it in data.get("check_items") or []:
            if it["kind"] not in seen_kinds:
                seen_kinds.add(it["kind"])
                failures.append(it["text"][:320])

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

    hit_total, hit_problems = (0, []) if args.skip_evidence else scan_hit_artifacts(target, evidence_ids(target))
    ev = evidence_stats(target)
    if hit_problems:
        failures.append(
            f"{len(hit_problems)} baris HIT bermasalah "
            f"(contoh: PROBES.md:{hit_problems[0]['line']} — {hit_problems[0]['reason']})"
        )
    if not args.skip_evidence and hit_total and ev["records"] < hit_total:
        failures.append(
            f"EVIDENCE: {hit_total} baris HIT tetapi hanya {ev['records']} record "
            "evidence.jsonl valid; full-auto wajib punya bukti mesin"
        )
    sev_problems = scan_severity_words(target)
    if sev_problems:
        first = sev_problems[0]
        failures.append(
            f"{len(sev_problems)} klaim severity sebelum TRIAGED "
            f"(contoh: {first['file']}:{first['line']} — {first['reason']})"
        )

    gate = "FAIL" if failures else "PASS"
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    token = ledger_digest(target, data, now) if gate == "PASS" else None

    result = {
        "gate": gate,
        "time": now,
        "target": target,
        "audit_exit": audit_exit,
        "audit_verdict": data.get("verdict"),
        "missing_files": missing,
        "preflight": {"ok": preflight["ok"], "reasons": preflight["reasons"]},
        "counts": counts,
        "allow_residual": bool(args.allow_residual),
        "failures": failures,
        "residual_items": [f"{i.get('file')}:{i.get('line')}" for i in blocked_items],
        "evidence": {
            "records": ev["records"],
            "last_ts": ev["last_ts"],
            "hit_rows": hit_total,
            "hit_without_artifact": hit_problems[:20],
            "severity_words_before_triaged": sev_problems[:20],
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
            f"HOST={counts['host']} NEXT={counts['next_runnable']} STARVED={counts['starved']} "
            f"PRIMITIVE={counts['primitive']} ESCALATE={counts['escalate']} CHECK={counts['check']} "
            f"RESIDUAL={counts['blocked']} EVIDENCE={ev['records']} HIT={hit_total}"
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
