#!/usr/bin/env python3
"""hunt_memory.py — ingatan lintas engagement (OPT-IN) + metrik generik.

Konsep diadopsi dari Claude-BugHunter `engine/memory.py` + `engine/attack_metrics.py`
(Sachin Sharma / elementalsouls, MIT): default TIDAK ada yang disimpan lintas engagement;
ledger hanya ditulis saat user menjalankan `remember` secara eksplisit.

Ledger: `$BUGHUNT_MEMORY` atau `~/.bughunt/memory/`
  targets/<kunci>.json   rollup per program/target: sesi, tech, endpoint teruji, temuan (id/status/kelas)
  metrics.json           agregat generik per tech & status (tanpa host/URL)

Pemakaian:
  python3 hunt_memory.py remember <dir-hunt>        # simpan ringkasan hunt ini (opt-in)
  python3 hunt_memory.py show <host|program|dir>    # recall (/hunt-pickup)
  python3 hunt_memory.py list
  python3 hunt_memory.py metrics
  python3 hunt_memory.py gc --days 180

Yang TIDAK pernah disimpan: isi respons, token/cookie/secret, PII, isi klaim temuan.
Data lama = petunjuk; verifikasi ulang sebelum dipakai.
Exit: 0 = ok, 1 = tidak ada data, 2 = argumen salah.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys

MAX_ENDPOINTS = 2000
MAX_SESSIONS = 50
STATUS_RE = re.compile(r"\b(HIT|DEAD|N-A|CANDIDATE|AUTH-BLOCKED|OPEN)\b")
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[A-Za-z0-9._~/{}\-]*)?")
FIELD_RE = re.compile(r"^(id|status|class|kelas)\s*:\s*(.+?)\s*(?:#.*)?$", re.I)


def memory_dir() -> str:
    return os.path.expanduser(os.environ.get("BUGHUNT_MEMORY") or os.path.join("~", ".bughunt", "memory"))


def _key(value: str) -> str:
    v = (value or "").strip().lower()
    v = re.sub(r"^https?://", "", v).split("/")[0]
    v = re.sub(r"[^a-z0-9._-]+", "-", v).strip("-.")
    return v[:120] or "target"


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _write_json(path: str, data) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _load_json(path: str):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# ------------------------------------------------------------- baca ledger hunt
def summarize(target: str) -> dict:
    scope = _load_json(os.path.join(target, "scope.json")) or {}
    program = str(scope.get("program") or "").strip()
    if not program or program.startswith("<"):
        program = os.path.basename(os.path.abspath(target))
    in_scope = [r for r in (scope.get("in_scope") or []) if isinstance(r, str)]

    tech: set[str] = set()
    hosts: set[str] = set()
    lines = _read(os.path.join(target, "hosts.tsv")).splitlines()
    if lines:
        header = lines[0].split("\t")
        for line in lines[1:]:
            row = dict(zip(header, line.split("\t")))
            if row.get("disposition") == "OUT-OF-SCOPE":
                continue
            if row.get("host"):
                hosts.add(row["host"].lower())
            tech |= {t for t in re.split(r"[,; ]+", row.get("tech", "")) if t}

    counts: dict[str, int] = {}
    endpoints: set[str] = set()
    for line in _read(os.path.join(target, "PROBES.md")).splitlines():
        m = STATUS_RE.search(line)
        if not m:
            continue
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
        for u in URL_RE.findall(line):
            endpoints.add(u.rstrip(".,)"))

    findings = []
    fdir = os.path.join(target, "findings")
    if os.path.isdir(fdir):
        for name in sorted(os.listdir(fdir)):
            if not name.endswith(".md"):
                continue
            meta = {}
            text = _read(os.path.join(fdir, name))
            if text.startswith("---"):
                for line in text[3:text.find("\n---", 3)].splitlines():
                    fm = FIELD_RE.match(line.strip())
                    if fm:
                        meta[fm.group(1).lower()] = fm.group(2).strip().strip("\"'")
            findings.append({"id": meta.get("id") or name[:-3], "status": (meta.get("status") or "?").upper(),
                             "class": meta.get("class") or meta.get("kelas") or ""})
    return {"program": program, "in_scope": in_scope, "hosts": sorted(hosts), "tech": sorted(tech),
            "probe_counts": counts, "endpoints": sorted(endpoints), "findings": findings,
            "dir": os.path.basename(os.path.abspath(target))}


# ------------------------------------------------------------------- perintah
def remember(target: str) -> int:
    s = summarize(target)
    key = _key(s["program"])
    path = os.path.join(memory_dir(), "targets", f"{key}.json")
    roll = _load_json(path) or {"key": key, "program": s["program"], "first_seen": _now(), "sessions": [],
                                "hosts": [], "tech": [], "tested_endpoints": [], "findings": {}}
    roll["program"] = s["program"]
    roll["last_seen"] = _now()
    roll["in_scope"] = s["in_scope"]
    roll["hosts"] = sorted(set(roll.get("hosts", [])) | set(s["hosts"]))
    roll["tech"] = sorted(set(roll.get("tech", [])) | set(s["tech"]))
    roll["tested_endpoints"] = sorted(set(roll.get("tested_endpoints", [])) | set(s["endpoints"]))[:MAX_ENDPOINTS]
    for f in s["findings"]:
        roll.setdefault("findings", {})[f["id"]] = {"status": f["status"], "class": f["class"], "seen": _now()}
    roll["sessions"] = (roll.get("sessions", []) + [{"at": _now(), "dir": s["dir"], "probes": s["probe_counts"],
                                                     "findings": len(s["findings"])}])[-MAX_SESSIONS:]
    _write_json(path, roll)
    _update_metrics(s)
    print(f"hunt_memory: disimpan {path} ({len(s['endpoints'])} endpoint, {len(s['findings'])} temuan)")
    return 0


def _update_metrics(s: dict) -> None:
    path = os.path.join(memory_dir(), "metrics.json")
    m = _load_json(path) or {"sessions": 0, "by_tech": {}, "by_status": {}, "findings_by_class": {}}
    m["sessions"] = m.get("sessions", 0) + 1
    for t in s["tech"]:
        row = m["by_tech"].setdefault(t, {"sessions": 0, "HIT": 0, "probes": 0})
        row["sessions"] += 1
        row["HIT"] += s["probe_counts"].get("HIT", 0)
        row["probes"] += sum(s["probe_counts"].values())
    for k, v in s["probe_counts"].items():
        m["by_status"][k] = m["by_status"].get(k, 0) + v
    for f in s["findings"]:
        cls = f["class"] or "unclassified"
        m["findings_by_class"].setdefault(cls, {}).setdefault(f["status"], 0)
        m["findings_by_class"][cls][f["status"]] += 1
    m["updated"] = _now()
    _write_json(path, m)


def _all_rollups() -> list[dict]:
    d = os.path.join(memory_dir(), "targets")
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    out = []
    for n in names:
        if n.endswith(".json"):
            data = _load_json(os.path.join(d, n))
            if isinstance(data, dict):
                data["_path"] = os.path.join(d, n)
                out.append(data)
    return out


def show(query: str) -> int:
    if os.path.isdir(query):
        query = summarize(query)["program"]
    q = _key(query)
    hits = [r for r in _all_rollups()
            if r.get("key") == q or q in (r.get("hosts") or []) or q == _key(r.get("program", ""))
            or any(q == _key(x) or q.endswith("." + _key(x).lstrip("*.")) for x in r.get("in_scope") or [])]
    if not hits:
        print(f"Tidak ada data memori untuk {query}. Memori bersifat opt-in: jalankan "
              f"`hunt_memory.py remember <dir-hunt>` di akhir hunt bila ingin recall lintas engagement.")
        return 1
    for r in hits:
        print(f"PROGRAM: {r.get('program')}  (kunci {r.get('key')})")
        print(f"  pertama: {r.get('first_seen')}  terakhir: {r.get('last_seen')}  sesi: {len(r.get('sessions', []))}")
        print(f"  tech: {', '.join(r.get('tech', [])) or '-'}")
        print(f"  host tercatat: {len(r.get('hosts', []))}  endpoint teruji: {len(r.get('tested_endpoints', []))}")
        for fid, f in sorted((r.get("findings") or {}).items()):
            print(f"  temuan {fid}: {f.get('status')} {f.get('class') or ''}".rstrip())
        for sess in r.get("sessions", [])[-5:]:
            print(f"  sesi {sess.get('at')} dir={sess.get('dir')} probes={sess.get('probes')}")
        print("  → data lama = petunjuk; verifikasi ulang sebelum dipakai.")
    return 0


def list_targets() -> int:
    rolls = _all_rollups()
    if not rolls:
        print("memori kosong")
        return 1
    for r in rolls:
        print(f"{r.get('key')}\t{r.get('last_seen')}\tsesi={len(r.get('sessions', []))}")
    return 0


def metrics() -> int:
    m = _load_json(os.path.join(memory_dir(), "metrics.json"))
    if not m:
        print("belum ada metrik")
        return 1
    print(f"sesi: {m.get('sessions')}  status probe: {m.get('by_status')}")
    rows = sorted((m.get("by_tech") or {}).items(), key=lambda kv: -(kv[1]["HIT"] / max(kv[1]["probes"], 1)))
    for tech, row in rows[:25]:
        rate = row["HIT"] / max(row["probes"], 1)
        print(f"  {tech:<18} sesi={row['sessions']:<3} probes={row['probes']:<5} HIT={row['HIT']:<4} rasio={rate:.3f}")
    for cls, st in sorted((m.get("findings_by_class") or {}).items()):
        print(f"  kelas {cls}: {st}")
    return 0


def gc(days: int) -> int:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
    removed = 0
    for r in _all_rollups():
        try:
            last = dt.datetime.strptime(r.get("last_seen", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
        if last < cutoff:
            os.remove(r["_path"])
            removed += 1
    print(f"hunt_memory gc: {removed} target dihapus (lebih tua dari {days} hari)")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ingatan lintas engagement (opt-in)")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("remember").add_argument("target")
    sub.add_parser("show").add_argument("query")
    sub.add_parser("list")
    sub.add_parser("metrics")
    g = sub.add_parser("gc")
    g.add_argument("--days", type=int, default=180)
    args = ap.parse_args(argv)
    if args.cmd == "remember":
        if not os.path.isdir(args.target):
            print("direktori hunt tidak ada", file=sys.stderr)
            return 2
        return remember(os.path.abspath(args.target))
    if args.cmd == "show":
        return show(args.query)
    if args.cmd == "list":
        return list_targets()
    if args.cmd == "metrics":
        return metrics()
    if args.cmd == "gc":
        return gc(args.days)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
