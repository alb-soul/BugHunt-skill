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
  2 = out of scope / tidak tercantum
  3 = scope.json tidak ada / invalid
  4 = input invalid atau ambigu (ditolak, fail-closed)

Format scope.json:
{
  "program": "Acme BBP",
  "platform": "hackerone",
  "policy_url": "https://hackerone.com/acme",
  "in_scope": ["acme.com", "*.acme.com", "https://api.acme.com/v1/*", "10.0.0.0/8"],
  "out_of_scope": ["status.acme.com", "https://api.acme.com/v0/*", "re:^stg[0-9]+\\.acme\\.com$"],
  "notes": ["automation allowed", "no DoS"]
}

Bentuk aturan:
  acme.com            host persis (bukan subdomain)
  *.acme.com          semua subdomain (bukan apex)
  stg-*.acme.com      wildcard tengah label (fnmatch)
  10.0.0.0/8          CIDR IPv4/IPv6
  re:<regex>          regex atas host (case-insensitive)
  https://h/p*        host + skema + port + path (`*` di ujung = prefix)
  h:8443/p            host + port + path, skema bebas

Aturan pencocokan:
  - Deny selalu dievaluasi sebelum allow; yang tidak tercantum = out of scope.
  - Allow: skema/port/path pola URL dicocokkan ketat; path case-sensitive.
  - Deny: pola URL berlaku di SEMUA skema/port, path dicocokkan case-insensitive,
    setelah decode berulang dan membuang parameter matriks (`;jsessionid=`).
  - Host dikanonikkan sebelum dicocokkan: lowercase, titik akhir dibuang, IDN →
    A-label (punycode), IP → bentuk kanonik. Authority ambigu (backslash, spasi,
    karakter kontrol, `{}` curl-glob, bracket non-IPv6, `%` di host) DITOLAK.
  - Catatan yang menempel pada aturan (`host(corp)`, `host # lab`, `10.0.0.0/16,corp`)
    dibuang supaya aturan deny tidak gagal diam-diam.

Hardening parser-differential diadaptasi dari Claude-BugHunter `engine/scope.py`
(MIT, elementalsouls) — lihat THIRD-PARTY-NOTICE.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import posixpath
import re
import sys
import unicodedata
from urllib.parse import unquote, urlparse


DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
ALLOWED_SCHEMES = frozenset(DEFAULT_PORTS)
# Karakter yang dipetakan IDNA 2003 (codec `idna` Python) tetapi dipertahankan
# IDNA 2008 (DNS, curl, requests, browser): sharp-s, final-sigma, ZWNJ, ZWJ.
_IDNA2008_DEVIATION = ("\u00df", "\u03c2", "\u200c", "\u200d")


# ---------------------------------------------------------------- host ----

def _bad_char(c: str) -> bool:
    return c == "\\" or ord(c) <= 0x20 or ord(c) == 0x7F


def _to_alabel(host: str) -> str:
    """IDN → A-label (punycode). ASCII tidak berubah; gagal encode → ''."""
    if not host or host.isascii():
        return host
    try:
        if any(c in host for c in _IDNA2008_DEVIATION):
            out = []
            for label in unicodedata.normalize("NFKC", host).lower().split("."):
                out.append(label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii"))
            return ".".join(out)
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""


def canonical_host(host: str) -> str:
    """Kanonikkan host; '' bila ambigu/tidak valid (dipakai sebagai tolak)."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return ""
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return str(ipaddress.ip_address(h.split("%", 1)[0]))
    except ValueError:
        pass
    if "%" in h or any(_bad_char(c) or c in "{}[]@/?#*" for c in h):
        return ""
    return _to_alabel(h)


# ---------------------------------------------------------------- path ----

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
    norm = posixpath.normpath(path) if path else "/"
    if not norm.startswith("/"):
        norm = "/" + norm
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if trailing and not norm.endswith("/"):
        norm += "/"
    return norm + query


def _path_variants(path: str, lower: bool = False) -> set[str]:
    """Tafsiran path yang mungkin dilihat server lain (decode berulang, `;param`)."""
    raw = path or "/"
    out: set[str] = set()
    cur = raw
    for _ in range(4):  # decode berulang: %252e → %2e → .
        out.add(normalize_path(cur))
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    stripped = set()
    for p in out:
        q = ""
        if "?" in p:
            p, q = p.split("?", 1)
            q = "?" + q
        stripped.add(normalize_path(re.sub(r";[^/]*", "", p)) + q)
    allv = out | stripped
    return {v.lower() for v in allv} if lower else allv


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


# --------------------------------------------------------------- value ----

def split_endpoint(value: str) -> tuple[str, str, int | None, str]:
    """Kembalikan (scheme, host, port, path+query).

    Scheme/port kosong bila input hanya host. Port default hanya diisi untuk
    URL yang punya scheme. Host '' berarti input ditolak (ambigu/invalid).
    """
    v = (value or "").strip()
    if not v:
        return "", "", None, "/"
    scheme = ""
    if "://" in v:
        target = v
        scheme = v.split("://", 1)[0].lower()
        if scheme not in ALLOWED_SCHEMES:
            return scheme, "", None, "/"
    elif v.startswith("//"):
        target = "http:" + v
    else:
        # IPv6 tanpa bracket (`2001:db8::1`) sebelum urlparse memotongnya di ':'.
        if not any(c in "\\/@?#" or _bad_char(c) for c in v):
            try:
                return "", str(ipaddress.ip_address(v.split("%", 1)[0])), None, "/"
            except ValueError:
                pass
        target = "http://" + v
    try:
        u = urlparse(target)
        netloc = u.netloc
        if any(_bad_char(c) for c in netloc):
            return scheme, "", None, "/"
        hostport = netloc.rsplit("@", 1)[-1]
        if "{" in hostport or "}" in hostport:
            return scheme, "", None, "/"
        if "[" in hostport or "]" in hostport:
            if not hostport.startswith("[") or hostport.count("[") != 1 or hostport.count("]") != 1:
                return scheme, "", None, "/"
            v6, _, tail = hostport[1:].partition("]")
            if tail and not (tail.startswith(":") and tail[1:].isdigit()):
                return scheme, "", None, "/"
            ipaddress.IPv6Address(v6.split("%", 1)[0])
        host = canonical_host(u.hostname or "")
        port = u.port
    except ValueError:
        return scheme, "", None, "/"
    if scheme and port is None:
        port = DEFAULT_PORTS.get(scheme)
    path = normalize_path((u.path or "/") + (("?" + u.query) if u.query else ""))
    return scheme, host, port, path


def split_value(value: str) -> tuple[str, str]:
    """Kembalikan (host, path+query) dari host, URL, atau URL tanpa skema."""
    _, host, _, path = split_endpoint(value)
    return host, path


def norm_host(value: str) -> str:
    return split_value(value)[0]


def path_of(value: str) -> str:
    return split_value(value)[1]


# ---------------------------------------------------------------- rules ---

def _strip_note(rule: str) -> str:
    """Buang catatan yang menempel: `host(corp)`, `10.0.0.0/16,corp`, `host;x`."""
    low = rule.strip()
    while low:
        before = low
        low = low.rstrip(".,; ").rstrip()
        pos = low.find("(")
        if pos > 0:
            low = low[:pos].rstrip()
        pos = low.find("[")
        if pos > 0 and "://" not in low:
            low = low[:pos].rstrip()
        low = re.split(r"[,;]", low, maxsplit=1)[0].rstrip()
        if low == before:
            break
    return low


def norm_pattern(p: str) -> str:
    """Lowercase hanya skema + host. Path pola tetap apa adanya (case-sensitive)."""
    p = p.strip()
    if "://" in p:
        scheme, rest = p.split("://", 1)
        netloc, sep, tail = rest.partition("/")
        return f"{scheme.lower()}://{netloc.lower()}{sep}{tail}"
    return p.lower().rstrip("/")


def parse_rule(rule: object) -> dict:
    """Urai satu aturan scope menjadi bentuk terstruktur.

    kind: host | cidr | regex | url | invalid. Aturan invalid tidak pernah cocok
    (sisi allow: fail-closed; sisi deny dilaporkan lewat `rule_warnings`).
    """
    if not isinstance(rule, str):
        return {"kind": "invalid", "raw": rule, "why": "bukan string"}
    raw = rule
    r = rule.strip().strip("`\"'").strip()
    if r[:3].lower() == "re:":
        try:
            return {"kind": "regex", "raw": raw, "re": re.compile(r[3:].strip(), re.I)}
        except re.error as exc:
            return {"kind": "invalid", "raw": raw, "why": f"regex invalid: {exc}"}
    r = (re.split(r"\s#", r, maxsplit=1)[0] if "://" in r else r.split("#", 1)[0]).strip()
    tok = r.split()[0] if r.split() else ""
    if not tok:
        return {"kind": "invalid", "raw": raw, "why": "kosong"}
    tok = tok.rstrip(".,;")
    has_scheme = "://" in tok
    if not has_scheme:
        tok = _strip_note(tok)
    try:
        net = ipaddress.ip_network(tok.strip("[]"), strict=False) if "/" in tok and not has_scheme else None
    except ValueError:
        net = None
    if net is not None:
        return {"kind": "cidr", "raw": raw, "net": net}

    scheme = None
    rest = tok
    if has_scheme:
        scheme, rest = tok.split("://", 1)
        scheme = scheme.lower()
        if scheme not in ALLOWED_SCHEMES and scheme != "*":
            return {"kind": "invalid", "raw": raw, "why": f"skema {scheme} tidak didukung"}
        if scheme == "*":
            scheme = None
    authority, sep, tail = rest.partition("/")
    authority = authority.rsplit("@", 1)[-1]
    port = None
    hostpat = authority
    if authority.startswith("["):
        hostpat, _, after = authority[1:].partition("]")
        if after.startswith(":") and after[1:].isdigit():
            port = int(after[1:])
    elif authority.count(":") == 1:
        h, p = authority.split(":", 1)
        if p.isdigit():
            hostpat, port = h, int(p)
        elif p == "*":
            hostpat = h
    hostpat = hostpat.lower().rstrip(".")
    if not hostpat:
        return {"kind": "invalid", "raw": raw, "why": "host kosong"}
    try:
        hostpat = str(ipaddress.ip_address(hostpat.split("%", 1)[0]))
    except ValueError:
        wild = hostpat.startswith("*.")
        core = hostpat[2:] if wild else hostpat
        enc = _to_alabel(core) if "*" not in core else core
        if not enc:
            return {"kind": "invalid", "raw": raw, "why": "IDN tidak bisa di-encode"}
        hostpat = ("*." + enc) if wild else enc
    path = None
    if sep or has_scheme or port is not None:
        path = "/" + tail if sep else "/"
        if not has_scheme and port is None and path == "/":
            path = None
    if has_scheme or port is not None or path is not None:
        if scheme and port is None:
            port = DEFAULT_PORTS.get(scheme)
        return {"kind": "url", "raw": raw, "scheme": scheme, "host": hostpat, "port": port, "path": path or "/"}
    return {"kind": "host", "raw": raw, "host": hostpat}


def host_matches(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        if "*" in base:
            return fnmatch.fnmatch(host, pattern) and host != base
        return host.endswith("." + base) and host != base
    if pattern.startswith("."):
        return host.endswith(pattern) and host != pattern[1:]
    return fnmatch.fnmatch(host, pattern)


def _rule_host_match(rule: dict, host: str) -> bool:
    kind = rule["kind"]
    if kind == "regex":
        return rule["re"].search(host) is not None
    if kind == "cidr":
        try:
            return ipaddress.ip_address(host) in rule["net"]
        except ValueError:
            return False
    if kind in ("host", "url"):
        return host_matches(host, rule["host"])
    return False


def rule_matches(rule: dict, value: str, side: str = "in") -> bool:
    """side='in' = cocok ketat (allow); side='out' = cocok luas (deny)."""
    vscheme, host, vport, vpath = split_endpoint(value)
    if not host or rule["kind"] == "invalid":
        return False
    if not _rule_host_match(rule, host):
        return False
    if rule["kind"] != "url":
        return True
    if side == "out":
        pp = (rule["path"] or "/").lower()
        return any(path_matches(v, pp) for v in _path_variants(vpath, lower=True))
    pscheme, pport = rule["scheme"], rule["port"]
    if pscheme and vscheme and vscheme != pscheme:
        return False
    if pport is not None and vport is not None and vport != pport:
        return False
    # Allow ketat: SEMUA tafsiran path (decode berulang, tanpa `;param`) harus
    # tetap di dalam pola, supaya `%252e%252e` tidak keluar dari `/v1/*`.
    return all(path_matches(v, rule["path"]) for v in _path_variants(vpath))


def match_host(value: str, pattern: str) -> bool:
    """Kompatibilitas: cocokkan value terhadap satu pola sisi allow."""
    return rule_matches(parse_rule(pattern), value, "in")


def _rules(data: dict, key: str) -> list[dict] | None:
    val = data.get(key)
    if val is None:
        return []
    if isinstance(val, str) or not isinstance(val, (list, tuple)):
        return None  # tipe salah → fail-closed oleh pemanggil
    return [parse_rule(p) for p in val if not (isinstance(p, str) and not p.strip())]


def rule_warnings(data: dict) -> list[str]:
    """Peringatan aturan yang tidak akan pernah cocok (penting untuk sisi deny)."""
    out = []
    for key in ("in_scope", "out_of_scope"):
        rules = _rules(data, key)
        if rules is None:
            out.append(f"{key} harus berupa list string")
            continue
        for r in rules:
            if r["kind"] == "invalid":
                out.append(f"{key}: aturan {r['raw']!r} diabaikan ({r['why']})")
    return out


def load_scope(target_dir: str) -> dict | None:
    """Baca `<target-dir>/scope.json`; None bila tidak ada/invalid."""
    path = os.path.join(target_dir, "scope.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def evaluate(data: dict, value: str) -> tuple[str, str]:
    """Kembalikan (verdict, pola).

    verdict: in-scope / out-of-scope / not-listed / invalid-input / invalid-scope.
    Semua selain `in-scope` berarti JANGAN disentuh.
    """
    if not isinstance(data, dict):
        return "invalid-scope", ""
    deny = _rules(data, "out_of_scope")
    allow = _rules(data, "in_scope")
    if deny is None or allow is None:
        return "invalid-scope", ""
    if not split_endpoint(value)[1]:
        return "invalid-input", ""
    for r in deny:
        if rule_matches(r, value, "out"):
            return "out-of-scope", str(r["raw"])
    for r in allow:
        if rule_matches(r, value, "in"):
            return "in-scope", str(r["raw"])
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
    h = f"[{host}]" if ":" in host else host
    netloc = h if port in (None, default) else f"{h}:{port}"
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

    for rule in _rules(data, "in_scope") or []:
        if not _rule_host_match(rule, host):
            continue
        if rule["kind"] != "url":
            if host_port:
                add("https", host_port, "/")
                add("http", host_port, "/")
            else:
                add("https", 443, "/")
                add("http", 80, "/")
            continue
        schemes = [rule["scheme"]] if rule["scheme"] in ("http", "https") else (["https", "http"] if rule["scheme"] is None else [])
        for scheme in schemes:
            pport = rule["port"] if rule["port"] is not None else DEFAULT_PORTS[scheme]
            if host_port is not None and host_port != pport:
                continue
            add(scheme, pport, _probe_path(rule["path"]))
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

    for w in rule_warnings(data) if isinstance(data, dict) else ["scope.json bukan object"]:
        print(f"scope: peringatan: {w}", file=sys.stderr)

    verdict, matched = evaluate(data, value)
    host, vpath = split_value(value)
    result = {"verdict": verdict, "value": value, "host": host, "path": vpath}
    if matched:
        result["matched"] = matched
    if verdict == "invalid-scope":
        print(json.dumps(result) if as_json else "INVALID-SCOPE: in_scope/out_of_scope harus list string")
        return 3
    if verdict == "invalid-input":
        print(json.dumps(result) if as_json else f"INVALID-INPUT: {value!r} ambigu/tidak valid (ditolak)")
        return 4
    if verdict == "out-of-scope":
        print(json.dumps(result) if as_json else f"OUT-OF-SCOPE: {host}{vpath} (deny: {matched})")
        return 2
    if verdict == "in-scope":
        print(json.dumps(result) if as_json else f"IN-SCOPE: {host}{vpath} (allow: {matched})")
        return 0
    print(json.dumps(result) if as_json else f"NOT-LISTED: {host}{vpath} (anggap out-of-scope)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
