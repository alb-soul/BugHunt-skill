#!/usr/bin/env python3
"""hunt_diff.py — diff regresi deterministik: surface sekarang vs snapshot terakhir.

Diadopsi dari Claude-BugHunter `engine/diff.py` (Sachin Sharma / elementalsouls, MIT),
disesuaikan ke ledger BugHunt-skill. Offline — tidak mengirim request.

Manifest saat ini = `surface_map.json` bila ada (hasil surface_map.py), selain itu dibangun
langsung dari `hosts.tsv` + `surface.txt`. Snapshot disimpan di `<dir>/.snapshots/<UTC>.json`;
laporan ditulis ke `<dir>/REGRESSION.md`.

Pemakaian:
  python3 hunt_diff.py <dir-hunt>            # diff + simpan snapshot baru
  python3 hunt_diff.py <dir-hunt> --no-save  # dry run (baseline tidak maju)
  python3 hunt_diff.py <dir-hunt> --json

Exit: 0 = ada sinyal atau run pertama, 1 = tidak ada perubahan, 3 = scope.json tidak ada.
Nilai secret tidak pernah disimpan — hanya label + hash.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scope_check  # noqa: E402
import surface_map  # noqa: E402

SNAP_DIR = ".snapshots"


def _asset_key(asset: dict) -> str:
    return (asset.get("host") or asset.get("url") or "").lower()


def _surface_key(row: dict) -> str:
    url = row.get("url")
    if not url:
        return (row.get("host") or "").lower()
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.lower()
    if not parts.netloc:
        return url if any(c in url for c in "/?#") else url.lower()
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if hostport.startswith("["):
        hostname, bracket, suffix = hostport.partition("]")
        hostport = hostname.lower() + bracket + suffix
    else:
        hostname, colon, port = hostport.partition(":")
        hostport = hostname.lower() + colon + port
    netloc_start = len(parts.scheme) + 3 if parts.scheme else 2
    prefix = url[:netloc_start]
    if parts.scheme:
        prefix = parts.scheme.lower() + prefix[len(parts.scheme):]
    return prefix + userinfo + at + hostport + url[netloc_start + len(parts.netloc):]


def _secret_key(s: dict) -> str:
    return f"{s.get('pattern', '')}|{s.get('source', '')}|{s.get('category', '')}"


def _secret_match(s: dict) -> str:
    m = s.get("match")
    return m if isinstance(m, str) else ""


def _new_secrets(old: list[dict], new: list[dict]) -> list[dict]:
    """Secret di `new` yang belum ada di baseline. Bila kedua sisi punya `match` (hash),
    hash ikut jadi identitas — key yang dirotasi di bundle yang sama tetap terdeteksi."""
    seen = {(_secret_key(s), _secret_match(s)) for s in old}
    unmatched = {k for k, m in seen if not m}
    known = {k for k, _ in seen}
    out = []
    for s in new:
        key, match = _secret_key(s), _secret_match(s)
        if key in unmatched or ((key, match) in seen if match else key in known):
            continue
        out.append(s)
    return out


def diff_manifests(old: dict | None, new: dict) -> dict:
    """Fungsi murni: tidak pernah raise untuk input rusak; field non-list = kosong."""
    old = old or {}

    def _list(m: dict, key: str) -> list[dict]:
        v = m.get(key, []) if isinstance(m, dict) else []
        return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []

    old_assets = {_asset_key(a): a for a in _list(old, "assets") if _asset_key(a)}
    new_assets = {_asset_key(a): a for a in _list(new, "assets") if _asset_key(a)}
    new_hosts = sorted(set(new_assets) - set(old_assets))
    removed_hosts = sorted(set(old_assets) - set(new_assets))

    tech_changes, status_changes = [], []
    for host in sorted(set(new_assets) & set(old_assets)):
        o, n = old_assets[host], new_assets[host]
        o_tech, n_tech = sorted(set(o.get("tech") or [])), sorted(set(n.get("tech") or []))
        if o_tech != n_tech:
            tech_changes.append({"host": host, "old_tech": o_tech, "new_tech": n_tech})
        if str(o.get("status") or "") != str(n.get("status") or ""):
            status_changes.append({"host": host, "old_status": o.get("status"), "new_status": n.get("status"),
                                   "opened": _opened(o.get("status"), n.get("status"))})

    old_surface = {_surface_key(r): r for r in _list(old, "ranked_surface") if _surface_key(r)}
    new_surface = {_surface_key(r): r for r in _list(new, "ranked_surface") if _surface_key(r)}
    new_ranked = [new_surface[k] for k in sorted(set(new_surface) - set(old_surface))]
    removed_surface = sorted(set(old_surface) - set(new_surface))
    new_secrets = _new_secrets(_list(old, "secrets"), _list(new, "secrets"))

    return {
        "target": new.get("target") or old.get("target"),
        "baseline_generated_at": old.get("generated_at"),
        "current_generated_at": new.get("generated_at"),
        "first_run": not old,
        "new_hosts": new_hosts, "removed_hosts": removed_hosts,
        "tech_changes": tech_changes, "status_changes": status_changes,
        "new_ranked_surface": new_ranked, "removed_surface": removed_surface,
        "new_secrets": new_secrets,
        "counts": {"new_hosts": len(new_hosts), "removed_hosts": len(removed_hosts),
                   "tech_changes": len(tech_changes), "status_changes": len(status_changes),
                   "new_ranked_surface": len(new_ranked), "new_secrets": len(new_secrets)},
    }


def _opened(old, new) -> bool:
    """True untuk flip yang membuka akses (401/403/404/NO-HTTP → 2xx)."""
    try:
        o, n = int(str(old)[:3]), int(str(new)[:3])
    except (TypeError, ValueError):
        return False
    return o in (401, 403, 404, 405) and 200 <= n < 300


def has_signal(diff: dict) -> bool:
    c = diff.get("counts", {})
    return any(c.get(k) for k in ("new_hosts", "tech_changes", "status_changes", "new_ranked_surface", "new_secrets"))


def latest_snapshot(snap_dir: str) -> str | None:
    try:
        files = sorted(f for f in os.listdir(snap_dir) if f.endswith(".json"))
    except OSError:
        return None
    return os.path.join(snap_dir, files[-1]) if files else None


def snapshot_filename(now: dt.datetime | None = None) -> str:
    now = now or dt.datetime.now(dt.timezone.utc)
    return now.strftime("%Y%m%dT%H%M%SZ") + ".json"


def format_report(diff: dict) -> str:
    t = diff.get("target", "?")
    lines = [f"# REGRESSION — {t}", ""]
    if diff.get("first_run"):
        lines += ["_Run pertama — belum ada snapshot pembanding. Snapshot ini menjadi baseline (bukan temuan)._", ""]
        return "\n".join(lines)
    lines += [f"_Baseline: {diff.get('baseline_generated_at')} → sekarang: {diff.get('current_generated_at')}_", ""]
    if not has_signal(diff) and not diff["removed_hosts"] and not diff["removed_surface"]:
        lines.append("Tidak ada perubahan sejak snapshot terakhir — surface identik.")
        return "\n".join(lines) + "\n"
    if diff["new_secrets"]:
        lines.append(f"## Secret baru ({len(diff['new_secrets'])}) — verifikasi sekarang, jangan dipakai")
        lines += [f"- {s.get('category', '?')} · sumber {s.get('source', '?')} · id `{s.get('match', '')}`"
                  for s in diff["new_secrets"]]
        lines.append("")
    if diff["status_changes"]:
        lines.append(f"## Perubahan status ({len(diff['status_changes'])}) — flip 403→200 = fix regresi / gate dicabut")
        for c in diff["status_changes"]:
            mark = " **← TERBUKA**" if c.get("opened") else ""
            lines.append(f"- `{c['host']}`: {c['old_status']} → {c['new_status']}{mark}")
        lines.append("")
    if diff["new_hosts"]:
        lines.append(f"## Aset baru ({len(diff['new_hosts'])}) — belum diuji, scope check lalu hunt")
        lines += [f"- `{h}`" for h in diff["new_hosts"]]
        lines.append("")
    if diff["new_ranked_surface"]:
        lines.append(f"## Endpoint baru ({len(diff['new_ranked_surface'])})")
        for r in diff["new_ranked_surface"]:
            lines.append(f"- `{r.get('url') or r.get('host')}` — {r.get('priority', '?')} — "
                         f"{', '.join(r.get('bug_classes', [])) or 'tanpa kelas'}")
        lines.append("")
    if diff["tech_changes"]:
        lines.append(f"## Tech drift ({len(diff['tech_changes'])}) — cek skill framework yang kini relevan")
        lines += [f"- `{c['host']}`: {c['old_tech']} → {c['new_tech']}" for c in diff["tech_changes"]]
        lines.append("")
    if diff["removed_surface"]:
        lines.append(f"## Endpoint hilang ({len(diff['removed_surface'])})")
        lines += [f"- `{k}`" for k in diff["removed_surface"]]
        lines.append("")
    if diff["removed_hosts"]:
        lines.append(f"## Aset hilang ({len(diff['removed_hosts'])}) — sinyal decommission, bukan lead")
        lines += [f"- `{h}`" for h in diff["removed_hosts"]]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def current_manifest(target: str, scope: dict) -> dict:
    path = os.path.join(target, "surface_map.json")
    hosts_tsv = os.path.join(target, "hosts.tsv")
    surface = os.path.join(target, "surface.txt")
    try:
        newest_input = max(os.path.getmtime(p) for p in (hosts_tsv, surface) if os.path.exists(p))
    except ValueError:
        newest_input = 0
    if os.path.isfile(path) and os.path.getmtime(path) >= newest_input:
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
    return surface_map.build_manifest(target, scope)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="diff regresi surface (offline)")
    ap.add_argument("target")
    ap.add_argument("--no-save", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    target = os.path.abspath(args.target)
    scope = scope_check.load_scope(target)
    if not scope:
        print("scope.json tidak ada/invalid", file=sys.stderr)
        return 3
    new = current_manifest(target, scope)
    snap_dir = os.path.join(target, SNAP_DIR)
    prev_path = latest_snapshot(snap_dir)
    old = None
    if prev_path:
        try:
            with open(prev_path, encoding="utf-8") as fh:
                old = json.load(fh)
        except (OSError, ValueError):
            old = None
    diff = diff_manifests(old, new)
    report = format_report(diff)
    with open(os.path.join(target, "REGRESSION.md"), "w", encoding="utf-8") as fh:
        fh.write(report)
    if not args.no_save:
        os.makedirs(snap_dir, exist_ok=True)
        with open(os.path.join(snap_dir, snapshot_filename()), "w", encoding="utf-8") as fh:
            json.dump(new, fh, indent=2, ensure_ascii=False)
    if args.json:
        print(json.dumps(diff, indent=2, ensure_ascii=False))
    else:
        print(report, end="")
    return 0 if (diff["first_run"] or has_signal(diff)) else 1


if __name__ == "__main__":
    sys.exit(main())
