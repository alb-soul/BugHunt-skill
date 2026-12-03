#!/usr/bin/env python3
"""scope_check.py — gate scope deterministik untuk hunt otonom.

Discovery != authorization. Skrip ini memeriksa host/URL terhadap
`<target-dir>/scope.json` SEBELUM baseline/probe.

Lokasi canonical: skills/bughunt-core/scripts/scope_check.py (ikut terpasang ke
<agent-dir>/skills/bughunt-core/scripts/). scripts/scope_check.py di root repo = shim.

Pemakaian:
  python3 skills/bughunt-core/scripts/scope_check.py <target-dir> <host-atau-URL> [--json]

Exit:
  0 = in scope
  2 = out of scope
  3 = scope.json tidak ada / invalid
  4 = input invalid

Format scope.json:
{
  "program": "Acme BBP",
  "platform": "hackerone",
  "policy_url": "https://hackerone.com/acme",
  "in_scope": ["acme.com", "*.acme.com", "https://api.acme.com/v1/*"],
  "out_of_scope": ["status.acme.com", "*.thirdparty.example"],
  "notes": ["automation allowed", "no DoS"]
}
"""

from __future__ import annotations

import fnmatch
import json
import os
import sys
from urllib.parse import urlparse


def norm_host(value: str) -> str:
    v = value.strip()
    if "://" in v:
        v = urlparse(v).hostname or ""
    else:
        v = v.split("/", 1)[0]
        v = v.split(":", 1)[0]
    return v.strip().lower().rstrip(".")


def norm_pattern(p: str) -> str:
    p = p.strip().lower()
    if "://" in p:
        return p
    return p.rstrip("/")


def path_of(value: str) -> str:
    if "://" in value:
        u = urlparse(value)
        return (u.path or "/") + (("?" + u.query) if u.query else "")
    return "/" + value.split("/", 1)[1] if "/" in value else "/"


def match_host(host: str, pattern: str) -> bool:
    pattern = norm_pattern(pattern)
    if "://" in pattern:
        pu = urlparse(pattern)
        ph = (pu.hostname or "").lower()
        if not host_matches(host, ph):
            return False
        # path prefix (wildcard di ujung)
        pp = pu.path or "/"
        vp = path_of(host if "://" in host else f"http://{host}/")
        if pp.endswith("*"):
            return vp.startswith(pp[:-1])
        return vp == pp or vp.startswith(pp.rstrip("/") + "/")
    return host_matches(host, pattern)


def host_matches(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base) and host != base
    if pattern.startswith("."):
        return host.endswith(pattern) and host != pattern[1:]
    return fnmatch.fnmatch(host, pattern)


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: scope_check.py <target-dir> <host|url> [--json]", file=sys.stderr)
        return 4
    target_dir, value = sys.argv[1], sys.argv[2]
    as_json = "--json" in sys.argv[3:]
    path = os.path.join(target_dir, "scope.json")
    if not os.path.isfile(path):
        result = {"verdict": "no-scope-file", "value": value, "path": path}
        print(json.dumps(result) if as_json else f"NO-SCOPE-FILE: {path}")
        return 3
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        result = {"verdict": "invalid-scope", "error": str(exc), "path": path}
        print(json.dumps(result) if as_json else f"INVALID: {exc}")
        return 3

    host = norm_host(value)
    if not host:
        print("INVALID input", file=sys.stderr)
        return 4

    in_patterns = data.get("in_scope") or []
    out_patterns = data.get("out_of_scope") or []

    for p in out_patterns:
        if match_host(host, p):
            result = {"verdict": "out-of-scope", "value": value, "host": host, "matched": p}
            print(json.dumps(result) if as_json else f"OUT-OF-SCOPE: {host} (deny: {p})")
            return 2
    for p in in_patterns:
        if match_host(host, p):
            result = {"verdict": "in-scope", "value": value, "host": host, "matched": p}
            print(json.dumps(result) if as_json else f"IN-SCOPE: {host} (allow: {p})")
            return 0

    result = {"verdict": "not-listed", "value": value, "host": host}
    print(json.dumps(result) if as_json else f"NOT-LISTED: {host} (anggap out-of-scope)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
