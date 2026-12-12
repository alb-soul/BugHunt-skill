#!/usr/bin/env python3
"""scope_check.py — gate scope deterministik untuk hunt otonom.

Discovery != authorization. Skrip ini memeriksa host/URL DAN path terhadap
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
  "out_of_scope": ["status.acme.com", "https://api.acme.com/v0/*"],
  "notes": ["automation allowed", "no DoS"]
}

Aturan pencocokan:
  - Pola tanpa skema hanya mencocokkan host (perilaku lama).
  - Pola dengan skema mencocokkan host + path; `*` di ujung path = prefix.
  - Deny selalu dievaluasi sebelum allow.
  - Path case-sensitive; host case-insensitive.
"""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import sys
from urllib.parse import unquote, urlparse


DEFAULT_PORTS = {"http": 80, "https": 443}


def split_endpoint(value: str) -> tuple[str, str, int | None, str]:
    """Kembalikan (scheme, host, port, path+query).

    Scheme/port kosong bila input hanya host. Port default hanya diisi untuk
    URL yang punya scheme, supaya pola `https://host/path` tidak lagi cocok
    dengan `http://host:8443/path`.
    """
    v = value.strip()
    scheme = ""
    port: int | None = None
    if "://" in v:
        u = urlparse(v)
        scheme = (u.scheme or "").lower()
        host = (u.hostname or "").lower().rstrip(".")
        try:
            port = u.port or DEFAULT_PORTS.get(scheme)
        except ValueError:
            port = None
        path = normalize_path((u.path or "/") + (("?" + u.query) if u.query else ""))
        return scheme, host, port, path
    if v.startswith("//"):
        u = urlparse("http:" + v)
        host = (u.hostname or "").lower().rstrip(".")
        try:
            port = u.port
        except ValueError:
            port = None
        path = normalize_path((u.path or "/") + (("?" + u.query) if u.query else ""))
        return scheme, host, port, path
    head, sep, tail = v.partition("/")
    host = head.strip().lower().rstrip(".")
    if ":" in head and not head.startswith("["):
        maybe_host, maybe_port = head.rsplit(":", 1)
        if maybe_port.isdigit():
            host = maybe_host.strip().lower().rstrip(".")
            port = int(maybe_port)
    path = normalize_path(("/" + tail) if sep else "/")
    return scheme, host, port, path


def split_value(value: str) -> tuple[str, str]:
    """Kembalikan (host, path+query) dari host, URL, atau URL tanpa skema."""
    _, host, _, path = split_endpoint(value)
    return host, path


def normalize_path(path: str) -> str:
    """Normalisasi path sebelum dicocokkan: decode %2e, backslash, dot-segment.

    Scope gate harus menilai path yang AKAN di-request server, bukan string
    mentah yang bisa lolos prefix check dengan `/v1/../v0`.
    """
    query = ""
    if "?" in path:
        path, query = path.split("?", 1)
        query = "?" + query
    path = unquote(path).replace("\\", "/")
    path = re.sub(r"/{2,}", "/", path)
    trailing = path.endswith("/")
    norm = posixpath.normpath(path)
    if not norm.startswith("/"):
        norm = "/" + norm
    if trailing and not norm.endswith("/"):
        norm += "/"
    return norm + query

def norm_host(value: str) -> str:
    return split_value(value)[0]


def norm_pattern(p: str) -> str:
    """Lowercase hanya skema + host. Path pola tetap apa adanya (case-sensitive).

    Bug lama: seluruh URL pola di-lowercase, jadi pola
    `https://openpay010.opentech.com/SBPSChallengeManager*` tidak pernah cocok
    dengan URL aslinya dan aset in-scope dianggap out-of-scope.
    """
    p = p.strip()
    if "://" in p:
        scheme, rest = p.split("://", 1)
        netloc, sep, tail = rest.partition("/")
        return f"{scheme.lower()}://{netloc.lower()}{sep}{tail}"
    return p.lower().rstrip("/")


def path_of(value: str) -> str:
    return split_value(value)[1]


def path_matches(value_path: str, pattern_path: str) -> bool:
    """Cocokkan path. `*` di ujung = prefix; wildcard lain = fnmatch."""
    pp = pattern_path or "/"
    vp = value_path or "/"
    if pp == "/":
        return True
    if pp.endswith("*"):
        base = pp[:-1]
        return vp.startswith(base) or fnmatch.fnmatchcase(vp, pp)
    if "*" in pp or "?" in pp or "[" in pp:
        return fnmatch.fnmatchcase(vp, pp)
    if vp == pp:
        return True
    return vp.startswith(pp.rstrip("/") + "/")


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


def match_host(value: str, pattern: str) -> bool:
    """value boleh host atau URL; pattern boleh host atau URL ber-path.

    Pola URL kini mencocokkan scheme dan port efektif. Input host tanpa scheme
    tetap bisa dipakai untuk cek host, tetapi port eksplisit yang berbeda akan
    ditolak.
    """
    vscheme, host, vport, vpath = split_endpoint(value)
    p = norm_pattern(pattern)
    if "://" not in p:
        return host_matches(host, p)
    pu = urlparse(p)
    pscheme = (pu.scheme or "").lower()
    phost = (pu.hostname or "").lower().rstrip(".")
    if not host_matches(host, phost):
        return False
    try:
        pport = pu.port or DEFAULT_PORTS.get(pscheme)
    except ValueError:
        return False
    if vscheme:
        if vscheme != pscheme or vport != pport:
            return False
    elif vport is not None and vport != pport:
        return False
    ppath = pu.path or "/"
    if pu.query:
        ppath += "?" + pu.query
    return path_matches(vpath, ppath)


def load_scope(target_dir: str) -> dict | None:
    """Baca `<target-dir>/scope.json`; None bila tidak ada/invalid."""
    path = os.path.join(target_dir, "scope.json")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def evaluate(data: dict, value: str) -> tuple[str, str]:
    """Kembalikan (verdict, pola) — verdict: in-scope / out-of-scope / not-listed."""
    for p in data.get("out_of_scope") or []:
        if match_host(value, p):
            return "out-of-scope", p
    for p in data.get("in_scope") or []:
        if match_host(value, p):
            return "in-scope", p
    return "not-listed", ""


def _probe_path(path_pattern: str) -> str:
    """Ubah pola path menjadi satu path konkret yang masih in-scope."""
    raw = path_pattern or "/"
    if not any(ch in raw for ch in "*?["):
        return raw if raw.startswith("/") else "/" + raw
    path = raw.split("?", 1)[0] or "/"
    prefix = re.split(r"[*?\[]", path, maxsplit=1)[0]
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    return prefix or "/"


def _format_url(scheme: str, host: str, port: int | None, path: str) -> str:
    default = DEFAULT_PORTS.get(scheme)
    netloc = host if port in (None, default) else f"{host}:{port}"
    return f"{scheme}://{netloc}{path}"


def allowed_endpoints(data: dict, host_value: str) -> list[dict]:
    """Endpoint awal yang diizinkan untuk sebuah host.

    Dipakai host_sweep supaya scope berbasis path tidak lagi diperlakukan
    sebagai host-level allow. Setiap kandidat diverifikasi ulang lewat
    `evaluate()` sehingga deny rule tetap menang.
    """
    _, host, host_port, _ = split_endpoint(host_value)
    if not host:
        return []
    out: list[dict] = []
    seen: set[tuple[str, int | None, str]] = set()

    def add(scheme: str, port: int | None, path: str) -> None:
        url = _format_url(scheme, host, port, path)
        if evaluate(data, url)[0] != "in-scope":
            return
        key = (scheme, port, path)
        if key in seen:
            return
        seen.add(key)
        out.append({"scheme": scheme, "host": host, "port": port, "path": path, "url": url})

    for pattern in data.get("in_scope") or []:
        p = norm_pattern(str(pattern))
        if "://" not in p:
            if not host_matches(host, p):
                continue
            if host_port:
                add("https", host_port, "/")
                add("http", host_port, "/")
            else:
                add("https", 443, "/")
                add("http", 80, "/")
            continue
        pu = urlparse(p)
        pscheme = (pu.scheme or "").lower()
        phost = (pu.hostname or "").lower().rstrip(".")
        if not host_matches(host, phost):
            continue
        try:
            pport = pu.port or DEFAULT_PORTS.get(pscheme)
        except ValueError:
            continue
        if host_port is not None and host_port != pport:
            continue
        ppath = pu.path or "/"
        if pu.query:
            ppath += "?" + pu.query
        add(pscheme, pport, _probe_path(ppath))
    return out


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
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        result = {"verdict": "invalid-scope", "error": str(exc), "path": path}
        print(json.dumps(result) if as_json else f"INVALID: {exc}")
        return 3

    host, vpath = split_value(value)
    if not host:
        print("INVALID input", file=sys.stderr)
        return 4

    in_patterns = data.get("in_scope") or []
    out_patterns = data.get("out_of_scope") or []

    for p in out_patterns:
        if match_host(value, p):
            result = {"verdict": "out-of-scope", "value": value, "host": host, "path": vpath, "matched": p}
            print(json.dumps(result) if as_json else f"OUT-OF-SCOPE: {host}{vpath} (deny: {p})")
            return 2
    for p in in_patterns:
        if match_host(value, p):
            result = {"verdict": "in-scope", "value": value, "host": host, "path": vpath, "matched": p}
            print(json.dumps(result) if as_json else f"IN-SCOPE: {host}{vpath} (allow: {p})")
            return 0

    result = {"verdict": "not-listed", "value": value, "host": host, "path": vpath}
    print(json.dumps(result) if as_json else f"NOT-LISTED: {host}{vpath} (anggap out-of-scope)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
