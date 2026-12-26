#!/usr/bin/env python3
"""recon_routes.py — base recon → daftar route/JS yang wajib punya status.

Masalah yang ditutup: base recon berisi ribuan endpoint, tetapi hanya nama host yang
masuk `surface.txt`. Agent lalu bilang "surface habis" padahal sebagian besar endpoint,
parameter, dan file JS tidak pernah dibuka. Skrip ini mendata SEMUA file base recon,
mengelompokkan URL per pola (ribuan URL → puluhan/ratusan kelompok), dan memberi
status mesin sehingga gate bisa memeriksanya.

Pemakaian:
  python3 recon_routes.py ingest . [--from <dir/file base lain>]   # tanpa traffic
  python3 recon_routes.py probe  . [--limit 150]                   # baseline GET anonim
  python3 recon_routes.py js     . [--limit 80]                    # unduh + analisis JS
  python3 recon_routes.py status .

Status di ROUTES.tsv:
  OPEN      belum disentuh                       → jalankan `probe`
  MANUAL    non-GET / path berefek samping       → uji manual sesuai write-guard
  LEAD      respons bernilai (200/401/403/5xx…)  → wajib baris ber-ID di PROBES.md
  JS-LEAD   sink dekat source / secret / listener → wajib baris ber-ID di PROBES.md
  SAME      identik dengan LEAD lain (kolom note) → ikut tertutup bersama wakilnya
  BASELINED prioritas rendah, sudah direquest    → tertutup
  ANALYZED  JS sudah dianalisis tanpa lead       → tertutup
  DEAD      404/410/identik baseline acak        → tertutup

Baseline bukan pengujian kelas bug: LEAD tetap harus dihunt. Etika: GET saja, patuh
scope.json + identitas/rps PROGRAM-RULES.md, tanpa follow redirect, path logout/delete/
reset tidak pernah direquest otomatis.

Exit: 0 = selesai, 2 = argumen salah, 3 = scope.json tidak ada.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import gzip
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import uuid
from urllib.parse import parse_qsl, urljoin, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hunt_net  # noqa: E402
import scope_check  # noqa: E402

ROUTES = "ROUTES.tsv"
STATE = "RECON-STATE.json"
COLUMNS = ("id", "kind", "prio", "host", "pattern", "count", "sample", "params", "source", "status", "code", "length", "note")
CLOSED = {"BASELINED", "ANALYZED", "DEAD"}
MAX_FILE = 60 * 1024 * 1024
MAX_BODY = 4 * 1024 * 1024

# File milik ledger/skrip hunt: bukan base recon.
LEDGER_NAMES = {
    "surface.txt", "hosts.tsv", "ports.tsv", "origin.tsv", "routes.tsv", "recon-state.json", "audit.json",
    "evidence.jsonl", "evidence_index.json", "scope.json", "auth-exhausted.txt", "summary.json",
}
SKIP_FILE = re.compile(r"^(?:poc-|req-|\.)|(?:resolvers|current-host-dirs|scan-targets|tlsx-raw)", re.I)
# Bukan daftar URL biasa: isinya sinyal yang harus ditinjau dan dicatat per file.
REVIEW_FILE = re.compile(r"secret|nuclei|takeover|smuggl|vhost-hits|cspp|dalfox|(?:^|[-_])gf(?:[-_.]|$)|param-mine|4xx|5xx|wildcards", re.I)
URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d{2,5})?(?:/[^\s\"'<>\\|]*)?", re.I)
GOOD_PATH = re.compile(r"^/[A-Za-z0-9._~!$&()*+,;=:@%/{}\[\]-]*$")
STATIC_EXT = re.compile(r"\.(?:css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|docx?|xlsx?|pptx?)$", re.I)
JS_EXT = re.compile(r"\.m?js$", re.I)
TRACKING = re.compile(r"^(?:utm_\w+|gclid|fbclid|elq\w*|_ga|mc_[ce]id|ver|v|t|ts|cb|hash)$", re.I)
HIGH_SEG = re.compile(
    r"^(?:api|apis|graphql|gql|rest|rpc|v\d+(?:\.\d+)?|admin|internal|private|debug|actuator|auth|login|signin|signup|register|"
    r"oauth2?|sso|saml|tokens?|sessions?|uploads?|imports?|exports?|downloads?|webhooks?|callback|users?|accounts?|members?|profile|"
    r"orders?|pay|payments?|invoices?|billing|config|settings|console|dashboard|backup|swagger|openapi|metrics|health|"
    r"search|proxy|redirect|fetch|preview|render|reports?|files?|bin|cgi-bin|servlet|services?|_next|\.well-known|\.git|\.env)$", re.I)
HIGH_WORD = re.compile(r"(?:^|[-_.])(?:api|graphql|admin|internal|debug|auth|oauth|login|token|upload|webhook|swagger|openapi|actuator)(?:[-_.]|$)", re.I)
HIGH_EXT = re.compile(r"\.(?:php|aspx?|ashx|asmx|jspx?|do|action|cgi|json|xml|ya?ml|env|bak|old|sql|zip|tar|gz|log|conf|config|map)$", re.I)
CONTENT = re.compile(r"\.html?$|/\*$|(?:^|/)(?:blog|news|newsroom|press|docs|help|faq|marketplace|api-reference|hubfs)(?:/|$)", re.I)
JUNK_PATH = re.compile(r"%(?:5c|22|27|3c|3e|7b|7d|60)|\{\{|\.\.\.", re.I)
RISKY = re.compile(r"log-?out|sign-?out|delete|remove|destroy|unsubscribe|revoke|cancel|disable|deactivate|purge|shutdown|restart|reset|terminate", re.I)
LOGIN = re.compile(r"login|signin|sign-in|auth|sso|oauth|account", re.I)

SINK = re.compile(r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write(?:ln)?\(|dangerouslySetInnerHTML|\beval\(|new Function\(|\.srcdoc\s*=|location(?:\.href)?\s*=[^=]|location\.(?:assign|replace)\(|window\.open\(|\$\([^)]{1,60}\)\.html\(")
SOURCE = re.compile(r"location\.(?:hash|search|href)|document\.(?:referrer|URL|documentURI)|window\.name|URLSearchParams|(?:event|e|t|n)\.data\b|postMessage|localStorage\.getItem|sessionStorage\.getItem")
LISTENER = re.compile(r"addEventListener\(\s*[\"']message[\"']|\bonmessage\s*=")
ORIGIN_CHECK = re.compile(r"\.origin\b")
SECRET = re.compile(r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{16,}|gh[pousr]_[0-9A-Za-z]{30,}|xox[abprs]-[0-9A-Za-z-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")
VENDOR = re.compile(r"jquery|react(?:-dom)?[.-]|polyfill|framework-|bootstrap|modernizr|gtm|analytics|recaptcha|sentry|lodash|moment|angular(?:\.min)?\.js|vue(?:\.min)?\.js", re.I)
JS_PATH = re.compile(r"[\"'`](/(?!/)[A-Za-z0-9_][A-Za-z0-9_./{}$:?=&-]{2,160})[\"'`]")
JS_MAP = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
SCRIPT_SRC = re.compile(r"<script[^>]+src=[\"']?([^\"'\s>]+)", re.I)


# ---------------------------------------------------------------- berkas & state

def read_any(path: str) -> str:
    try:
        if os.path.getsize(path) > MAX_FILE:
            return ""
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_FILE * 2)
    except (OSError, EOFError, ValueError):
        return ""


def load_state(target: str) -> dict:
    try:
        with open(os.path.join(target, STATE), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_atomic(path: str, text: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.replace(tmp, path)


def save_state(target: str, state: dict) -> None:
    write_atomic(os.path.join(target, STATE), json.dumps(state, ensure_ascii=False, indent=1, sort_keys=True) + "\n")


def load_routes(target: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    try:
        with open(os.path.join(target, ROUTES), encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    if not lines:
        return out
    header = lines[0].split("\t")
    for line in lines[1:]:
        cells = line.split("\t")
        if len(cells) == len(header):
            row = dict(zip(header, cells))
            out[row["id"]] = row
    return out


def save_routes(target: str, rows: dict[str, dict]) -> None:
    order = {"high": 0, "low": 1}
    items = sorted(rows.values(), key=lambda r: (r["status"] in CLOSED, order.get(r["prio"], 2), r["host"], r["pattern"]))
    body = "\t".join(COLUMNS) + "\n"
    for r in items:
        body += "\t".join(re.sub(r"[\t\r\n]", " ", str(r.get(c, ""))) for c in COLUMNS) + "\n"
    write_atomic(os.path.join(target, ROUTES), body)


def load_hosts(target: str) -> dict[str, dict]:
    try:
        with open(os.path.join(target, "hosts.tsv"), encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return {}
    if not lines:
        return {}
    header = lines[0].split("\t")
    return {
        c[0].lower(): dict(zip(header, c))
        for c in (ln.split("\t") for ln in lines[1:]) if len(c) == len(header)
    }


# ---------------------------------------------------------------- base recon

def looks_like_host(name: str) -> bool:
    return bool(re.fullmatch(r"(?:[a-z0-9_-]+\.)+[a-z]{2,24}", name, re.I))


def base_files(target: str) -> list[str]:
    """File base recon di root target (relatif). Murah: hanya listdir root."""
    out = []
    try:
        entries = list(os.scandir(target))
    except OSError:
        return out
    for e in entries:
        low = e.name.lower()
        if not low.endswith((".txt", ".json.gz", ".jsonl", ".txt.gz")) or low in LEDGER_NAMES or SKIP_FILE.search(e.name):
            continue
        try:
            if e.is_file() and e.stat().st_size > 0:
                out.append(e.name)
        except OSError:
            continue
    return sorted(out)


def is_base_recon(names: list[str]) -> bool:
    """≥2 file bernama khas output recon, atau satu agregat `all-*`; satu .txt catatan bukan base recon."""
    sig = re.compile(r"^(?:all-|subs|web-services|urls|[2345]xx|new-endpoints|endpoints|js-urls|httpx|katana|gau|wayback|naabu|nuclei|live|alive|params)", re.I)
    return any(n.lower().startswith("all-") for n in names) or sum(bool(sig.search(n)) for n in names) >= 2


def stale_base_files(target: str, state: dict) -> list[str]:
    """File base di root yang belum didata atau berubah ukuran sejak ingest."""
    names = base_files(target)
    seen = state.get("files") or {}
    if not seen and not is_base_recon(names):
        return []
    out = []
    for n in names:
        try:
            size = os.path.getsize(os.path.join(target, n))
        except OSError:
            continue
        if (seen.get(n) or {}).get("size") != size:
            out.append(n)
    return out


def review_files(state: dict) -> list[str]:
    return sorted(n for n, f in (state.get("files") or {}).items() if f.get("review") and f.get("lines"))


def collect_inputs(target: str, extra: list[str]) -> list[tuple[str, str]]:
    """(label, path) semua file yang dibaca; folder per-host ikut dibaca (dedupe di URL)."""
    out = [(n, os.path.join(target, n)) for n in base_files(target)]
    roots = []
    for e in os.scandir(target):
        if e.is_dir() and looks_like_host(e.name):
            roots.append((e.name, e.path))
    for src in extra:
        if os.path.isfile(src):
            out.append((os.path.basename(src), src))
        elif os.path.isdir(src):
            roots.append((os.path.basename(os.path.normpath(src)), src))
        else:
            print(f"lewati {src}: tidak ada", file=sys.stderr)
    for label, root in roots:
        for cur, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "logs", "nuclei_test")]
            if os.path.relpath(cur, root).count(os.sep) > 2:
                dirs[:] = []
            for f in files:
                if f.lower().endswith((".txt", ".jsonl", ".json.gz")) and not f.startswith(".") and f.lower() not in LEDGER_NAMES:
                    p = os.path.join(cur, f)
                    out.append((f"{label}/{os.path.relpath(p, root)}".replace(os.sep, "/"), p))
    return out


# ---------------------------------------------------------------- pengelompokan

def norm_segment(seg: str) -> str:
    if re.fullmatch(r"\d+", seg):
        return "{n}"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{12,}", seg, re.I):
        return "{id}"
    if re.fullmatch(r"[a-z]{2}[_-][a-z]{2}", seg, re.I):
        return "{loc}"
    if len(seg) >= 20 and re.search(r"\d", seg) and re.fullmatch(r"[A-Za-z0-9_=-]+", seg):
        return "{id}"
    if seg.count("-") >= 4:
        return "{slug}"
    return seg


def norm_path(path: str) -> str:
    segs = [norm_segment(s) for s in path.split("/")]
    return re.sub(r"/{2,}", "/", "/".join(segs)).rstrip("/") or "/"


def route_id(host: str, kind: str, pattern: str) -> str:
    return "R-" + hashlib.sha1(f"{host}|{kind}|{pattern}".encode()).hexdigest()[:6]


def representative(host: str, hosts: dict[str, dict]) -> str:
    """Anggota cluster (tier C) dipetakan ke wakilnya supaya situs kembar tidak berlipat."""
    row = hosts.get(host)
    if not row or row.get("tier") != "C":
        return host
    want = (row.get("cluster") or "") + "*"
    return next((h for h, r in hosts.items() if r.get("cluster") == want), host)


def parse_url(url: str) -> tuple[str, str, list[str], str] | None:
    """(host, path, params, url bersih) atau None bila sampah hasil ekstraksi."""
    url = url.rstrip(".,;)'\"")
    try:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        port = u.port
    except ValueError:
        return None
    path = re.sub(r"(?<=\w)(?::\d+){1,2}$", "", u.path or "/")  # buang :baris:kolom dari stack trace
    if not looks_like_host(host) or not GOOD_PATH.match(path) or "(" in path or JUNK_PATH.search(path) or len(path) > 300:
        return None
    if port and port not in (80, 443):
        host = f"{host}:{port}"
    params = sorted({k for k, _ in parse_qsl(u.query, keep_blank_values=True) if re.fullmatch(r"[\w.\[\]-]{1,40}", k)})
    q = f"?{u.query}" if params else ""
    return host, path, params, f"{u.scheme}://{host}{path}{q}"


def add_url(groups: dict, scope: dict, hosts: dict, url: str, source: str, nonget: bool, stats: dict, cache: dict) -> None:
    parsed = parse_url(url)
    if not parsed:
        stats["noise"] += 1
        return
    host, path, params, clean = parsed
    if (host, path) not in cache:
        # Scope tanpa aturan path: satu verdict per host cukup (puluhan ribu URL tetap cepat).
        whole = (host, None)
        if "bypath" not in cache:
            cache["bypath"] = any("/" in re.sub(r"^\w+://", "", str(r)) for k in ("in_scope", "out_of_scope") for r in scope.get(k) or [])
        if cache["bypath"]:
            cache[(host, path)] = scope_check.evaluate(scope, clean.split("?")[0])[0] == "in-scope"
        else:
            if whole not in cache:
                cache[whole] = scope_check.evaluate(scope, f"https://{host}/")[0] == "in-scope"
            cache[(host, path)] = cache[whole]
    if not cache[(host, path)]:
        stats["oos"] += 1
        return
    row = hosts.get(host)
    if row and row.get("disposition") in ("NO-DNS", "OUT-OF-SCOPE", "BLOCKED-PRIVATE"):
        stats["deadhost"] += 1
        return
    if STATIC_EXT.search(path):
        stats["static"] += 1
        return
    kind = "js" if JS_EXT.search(path) else "route"
    owner = representative(host, hosts)
    # JS: nama file yang sama di banyak path/host = satu berkas; isi berbeda tertangkap dari hash.
    pattern = "/**/" + path.rsplit("/", 1)[-1] if kind == "js" else norm_path(path)
    if kind == "js" and "(" in pattern:
        return
    real = [p for p in params if not TRACKING.match(p)]
    if pattern == "/" and not real:
        return  # root sudah diurus host_sweep
    g = groups.setdefault((owner, kind, pattern), {"count": 0, "sample": clean, "params": set(), "source": set(), "nonget": False, "urls": set()})
    if clean in g["urls"]:
        return
    g["urls"].add(clean)
    g["count"] += 1
    g["params"].update(real)
    g["source"].add(source.split("/")[-1])
    g["nonget"] = g["nonget"] or nonget
    if real and "?" not in g["sample"]:
        g["sample"] = clean


def is_high(pattern: str) -> bool:
    segs = [x for x in pattern.split("/") if x]
    if HIGH_EXT.search(pattern):
        return True
    if CONTENT.search(pattern):
        return False
    return any(HIGH_SEG.match(x) or (len(x) <= 40 and HIGH_WORD.search(x)) for x in segs)


def group_prio(kind: str, pattern: str, g: dict) -> str:
    if kind == "js":
        return "high"
    return "high" if g["params"] or g["nonget"] or is_high(pattern) else "low"


def merge_into(work: dict, keys: list, new_key: tuple) -> None:
    merged = {"count": 0, "sample": work[keys[0]]["sample"], "params": set(), "source": set(), "nonget": False, "urls": set()}
    for k in keys:
        g = work.pop(k)
        merged["count"] += g["count"]
        merged["source"] |= g["source"]
        merged["params"] |= g["params"]
    work[new_key] = merged


def collapse_low(groups: dict, limit: int = 6) -> dict:
    """Ringkas tanpa kehilangan status: situs kembar antar host, lalu halaman konten per prefix.

    - Pola sama di >=3 host satu domain (varian negara/bahasa), prioritas rendah atau JS → satu wakil.
    - >limit saudara konten di satu prefix → satu kelompok `prefix/*`.
    Route prioritas tinggi tidak pernah diringkas lintas host: stage dan prod bisa berbeda.
    """
    work = dict(groups)
    twins: dict[tuple, list] = {}
    for key, g in work.items():
        host, kind, pattern = key
        if kind == "js" or group_prio(kind, pattern, g) == "low":
            twins.setdefault((".".join(host.split(":")[0].split(".")[-2:]), kind, pattern), []).append(key)
    for (_, kind, pattern), keys in twins.items():
        if len(keys) >= 3:
            merge_into(work, sorted(keys), (min(k[0] for k in keys), kind, pattern))
    for depth in range(12, 1, -1):
        buckets: dict[tuple, list] = {}
        for key, g in work.items():
            host, kind, pattern = key
            eff = pattern[:-2] if pattern.endswith("/*") else pattern
            if eff.count("/") == depth and group_prio(kind, pattern, g) == "low":
                buckets.setdefault((host, eff.rsplit("/", 1)[0]), []).append(key)
        for (host, prefix), keys in buckets.items():
            if len(keys) > limit:
                merge_into(work, keys, (host, "route", f"{prefix}/*"))
    return work


def merge_groups(rows: dict[str, dict], groups: dict) -> int:
    new = 0
    for (host, kind, pattern), g in groups.items():
        rid = route_id(host, kind, pattern)
        prio = group_prio(kind, pattern, g)
        old = rows.get(rid)
        if old:
            old["count"] = str(max(int(old.get("count") or 0), g["count"]))
            old["params"] = ",".join(sorted(set(filter(None, old["params"].split(","))) | g["params"])[:25])
            old["source"] = ",".join(sorted(set(filter(None, old["source"].split(","))) | g["source"])[:6])
            old["prio"] = "high" if "high" in (old["prio"], prio) else prio
            continue
        manual = kind == "route" and (g["nonget"] or RISKY.search(urlsplit(g["sample"]).path))
        rows[rid] = {
            "id": rid, "kind": kind, "prio": prio, "host": host, "pattern": pattern, "count": str(g["count"]),
            "sample": g["sample"], "params": ",".join(sorted(g["params"])[:25]), "source": ",".join(sorted(g["source"])[:6]),
            "status": "MANUAL" if manual else "OPEN", "code": "", "length": "",
            "note": ("non-GET" if g["nonget"] else "path berefek samping") if manual else "",
        }
        new += 1
    return new


def cmd_ingest(target: str, scope: dict, extra: list[str]) -> int:
    hosts = load_hosts(target)
    state = load_state(target)
    rows = load_routes(target)
    groups: dict = {}
    cache: dict = {}
    stats = {"noise": 0, "oos": 0, "static": 0, "deadhost": 0, "urls": 0}
    files = state.setdefault("files", {})
    root_names = set(base_files(target))
    inputs = collect_inputs(target, extra)
    seen: set = set()
    for label, path in inputs:
        text = read_any(path)
        urls = set(URL_RE.findall(text))
        nonget = bool(re.search(r"(?:^|[-/])post\.|api-post", label, re.I))
        fresh = {u for u in urls if (u, nonget) not in seen}  # folder per host mengulang file agregat
        seen.update((u, nonget) for u in fresh)
        stats["urls"] += len(fresh)
        for url in fresh:
            add_url(groups, scope, hosts, url, label, nonget, stats, cache)
        if label in root_names or path in extra or "/" not in label:
            files[label] = {
                "size": os.path.getsize(path), "lines": sum(1 for ln in text.splitlines() if ln.strip()),
                "urls": len(urls), "review": bool(REVIEW_FILE.search(label)),
            }
    for name in ("surface.txt",):
        for url in URL_RE.findall(read_any(os.path.join(target, name))):
            add_url(groups, scope, hosts, url, name, False, stats, cache)
    new = merge_groups(rows, collapse_low(groups))
    state["ingested_at"] = now()
    save_routes(target, rows)
    save_state(target, state)
    print(
        f"INGEST: {len(inputs)} file | {stats['urls']} URL → {len(rows)} kelompok (+{new} baru) | "
        f"dilewati: statis {stats['static']}, out-of-scope {stats['oos']}, host mati {stats['deadhost']}, sampah {stats['noise']}"
    )
    rev = review_files(state)
    if rev:
        print("Wajib ditinjau + dicatat per nama file di PROBES.md: " + ", ".join(rev))
    summary(rows)
    return 0


# ---------------------------------------------------------------- jaringan

def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def fetch(url: str, ua: str, headers: dict, limiter, timeout: float = 10.0, limit: int = 262144) -> dict:
    """GET tanpa follow redirect. Return {'code':0} bila gagal jaringan."""
    u = urlsplit(url)
    limiter.wait()
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
        try:
            conn.putrequest("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""), skip_accept_encoding=True)
            conn.putheader("User-Agent", ua)
            conn.putheader("Accept", "*/*")
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            resp = conn.getresponse()
            body = resp.read(limit)
            return {
                "code": resp.status, "body": body, "len": len(body), "hash": hashlib.sha1(body).hexdigest()[:12],
                "ctype": (resp.getheader("Content-Type") or "").lower(), "location": resp.getheader("Location") or "",
            }
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return {"code": 0, "body": b"", "len": 0, "hash": "", "ctype": "", "location": ""}


def same_as(a: dict, b: dict) -> bool:
    """Respons a tidak bisa dibedakan dari baseline b."""
    if not a["code"] or a["code"] != b["code"]:
        return False
    if a["hash"] == b["hash"]:
        return True
    return a["ctype"] == b["ctype"] and abs(a["len"] - b["len"]) <= max(24, b["len"] // 50)


def classify(row: dict, res: dict, base: dict, sibling: dict | None) -> tuple[str, str]:
    code = res["code"]
    if code == 0:
        return ("DEAD", "2x gagal jaringan") if "gagal jaringan" in row.get("note", "") else ("OPEN", "gagal jaringan")
    if code in (404, 410):
        return "DEAD", str(code)
    if code < 400 and same_as(res, base):
        return "DEAD", "identik baseline acak (catch-all)"
    if code in (301, 302, 303, 307, 308):
        return "BASELINED", ("ke login: " if LOGIN.search(res["location"]) else "redirect: ") + res["location"][:80]
    if row["prio"] == "low" and code == 200:
        return "BASELINED", "halaman konten"
    note = "blokir seragam di prefix ini" if sibling and same_as(res, sibling) else ""
    return "LEAD", note or f"{code} {res['ctype'].split(';')[0]}"


def group_same(rows: list[dict], shapes: dict[str, tuple]) -> int:
    """LEAD dengan bentuk respons sama di prefix yang sama → satu wakil."""
    reps: dict[tuple, str] = {}
    n = 0
    for r in rows:
        if r["status"] != "LEAD" or r["id"] not in shapes:
            continue
        code, digest, length = shapes[r["id"]]
        if code == 200:
            key = (r["host"], code, digest)
        else:
            key = (r["host"], code, length // 64, r["pattern"].split("/")[1] if "/" in r["pattern"] else "")
        rep = reps.setdefault(key, r["id"])
        if rep != r["id"]:
            r["status"], r["note"] = "SAME", rep
            n += 1
    return n


def cmd_probe(target: str, scope: dict, limit: int, rps: float | None, workers: int) -> int:
    rows = load_routes(target)
    if not rows:
        print("ROUTES.tsv belum ada — jalankan `recon_routes.py ingest .` dulu", file=sys.stderr)
        return 2
    ua, headers = hunt_net.resolve_identity(target)
    limiter = hunt_net.RateLimiter(hunt_net.resolve_rps(target, rps))
    todo = [r for r in rows.values() if r["kind"] == "route" and r["status"] == "OPEN"]
    # Bergilir antar host supaya satu host besar tidak menghabiskan jatah.
    todo.sort(key=lambda r: (r["prio"] != "high", r["host"]))
    by_host: dict[str, list] = {}
    for r in todo:
        by_host.setdefault(r["host"], []).append(r)
    picked: list[dict] = []
    while by_host and len(picked) < limit:
        for h in list(by_host):
            picked.append(by_host[h].pop(0))
            if not by_host[h]:
                del by_host[h]
            if len(picked) >= limit:
                break
    picked = [r for r in picked if scope_check.evaluate(scope, r["sample"].split("?")[0])[0] == "in-scope"]

    def origin(url: str) -> str:
        u = urlsplit(url)
        return f"{u.scheme}://{u.netloc}"

    with cf.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        roots = sorted({origin(r["sample"]) for r in picked})
        bases = dict(zip(roots, pool.map(lambda o: fetch(f"{o}/poc-calibration-{uuid.uuid4().hex[:8]}", ua, headers, limiter), roots)))
        results = list(pool.map(lambda r: fetch(r["sample"], ua, headers, limiter), picked))
        need = [i for i, res in enumerate(results) if res["code"] in (400, 401, 403, 405, 406, 429) or res["code"] >= 500]
        sib_url = lambda r: origin(r["sample"]) + (urlsplit(r["sample"]).path.rsplit("/", 1)[0]) + f"/poc-{uuid.uuid4().hex[:8]}"  # noqa: E731
        sibs = dict(zip(need, pool.map(lambda i: fetch(sib_url(picked[i]), ua, headers, limiter), need)))
    shapes = {}
    for i, (r, res) in enumerate(zip(picked, results)):
        r["status"], r["note"] = classify(r, res, bases[origin(r["sample"])], sibs.get(i))
        r["code"], r["length"] = str(res["code"]), str(res["len"])
        shapes[r["id"]] = (res["code"], res["hash"], res["len"])
    merged = group_same(picked, shapes)
    save_routes(target, rows)
    print(f"PROBE: {len(picked)} kelompok direquest anonim ({merged} digabung ke wakil identik)")
    for r in [r for r in picked if r["status"] == "LEAD"][:40]:
        print(f"  LEAD {r['id']} {r['code']} {r['length']:>7} {r['sample'][:110]}  {r['note']}")
    summary(rows)
    print("LEAD belum = bug dan belum = selesai: hunt, lalu tulis baris ber-ID itu di PROBES.md.")
    return 0


def analyze_js(text: str, name: str) -> dict:
    flags = []
    if not VENDOR.search(name):
        near = 0
        for m in SINK.finditer(text):
            if SOURCE.search(text[max(0, m.start() - 250): m.end() + 250]):
                near += 1
        if near:
            flags.append(f"sink-dekat-source={near}")
        for m in LISTENER.finditer(text):
            if not ORIGIN_CHECK.search(text[m.start(): m.start() + 600]):
                flags.append("listener message tanpa cek origin terlihat")
                break
    if SECRET.search(text):
        flags.append("pola secret")
    paths = {p for p in JS_PATH.findall(text) if not STATIC_EXT.search(p) and not p.startswith(("/*", "/."))}
    return {"flags": flags, "paths": paths, "urls": set(URL_RE.findall(text)), "map": (JS_MAP.findall(text) or [""])[-1]}


def cmd_js(target: str, scope: dict, limit: int, rps: float | None, workers: int) -> int:
    rows, hosts, state = load_routes(target), load_hosts(target), load_state(target)
    ua, headers = hunt_net.resolve_identity(target)
    limiter = hunt_net.RateLimiter(hunt_net.resolve_rps(target, rps))
    done = set(state.setdefault("js_hosts", []))
    live = [r for h, r in hosts.items() if r.get("disposition") in ("LIVE", "SOFT-404") and r.get("tier") in ("P1", "P2", "P3", "-") and h not in done]
    groups: dict = {}
    cache: dict = {}
    stats = {"noise": 0, "oos": 0, "static": 0, "deadhost": 0}
    in_scope = lambda u: scope_check.evaluate(scope, u.split("?")[0])[0] == "in-scope"  # noqa: E731
    with cf.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        def page(r: dict):
            root = f"{r.get('scheme') or 'https'}://{r['host']}/"
            if not in_scope(root):
                return r["host"], root, None
            res = fetch(root, ua, headers, limiter)
            loc = urljoin(root, res["location"]) if res["location"] else ""
            if loc and urlsplit(loc).hostname == urlsplit(root).hostname and in_scope(loc):
                res, root = fetch(loc, ua, headers, limiter), loc
            return r["host"], root, res
        for host, root, res in pool.map(page, live):
            if res is None or res["code"]:
                done.add(host)
            for src in SCRIPT_SRC.findall(res["body"].decode("utf-8", "replace")) if res else []:
                add_url(groups, scope, hosts, urljoin(root, src), "html:" + host, False, stats, cache)
        merge_groups(rows, groups)
        todo = [r for r in rows.values() if r["kind"] == "js" and r["status"] == "OPEN" and in_scope(r["sample"])][:limit]
        results = list(pool.map(lambda r: fetch(r["sample"], ua, headers, limiter, timeout=20, limit=MAX_BODY), todo))
    outdir = os.path.join(target, "js")
    os.makedirs(outdir, exist_ok=True)
    seen_hash = state.setdefault("js_hash", {})
    found: dict = {}
    for r, res in zip(todo, results):
        r["code"], r["length"] = str(res["code"]), str(res["len"])
        if res["code"] != 200 or res["body"].lstrip()[:1] == b"<":  # isi, bukan Content-Type: banyak server salah label
            r["status"], r["note"] = classify(dict(r, prio="low"), dict(res, code=404) if res["code"] == 200 else res, res, None)
            if r["status"] == "LEAD":
                r["status"], r["note"] = "BASELINED", f"JS {res['code']}"
            continue
        if res["hash"] in seen_hash and seen_hash[res["hash"]] != r["id"]:
            r["status"], r["note"] = "SAME", seen_hash[res["hash"]]
            continue
        seen_hash[res["hash"]] = r["id"]
        text = res["body"].decode("utf-8", "replace")
        with open(os.path.join(outdir, f"{r['id']}.js"), "w", encoding="utf-8") as fh:
            fh.write(text)
        a = analyze_js(text, r["pattern"].rsplit("/", 1)[-1])
        root = "://".join(urlsplit(r["sample"])[:2]) + "/"
        for p in a["paths"]:
            p = re.sub(r"\$\{[^}]*\}|:[A-Za-z]\w*", "1", p)
            add_url(found, scope, hosts, urljoin(root, p), "js:" + r["id"], False, stats, cache)
        for u in a["urls"]:
            add_url(found, scope, hosts, u, "js:" + r["id"], False, stats, cache)
        if a["map"] and not a["map"].startswith("data:"):
            mu = urljoin(r["sample"], a["map"])
            if in_scope(mu):
                m = fetch(mu, ua, headers, limiter, timeout=20, limit=2048)
                if m["code"] == 200 and b'"sources"' in m["body"] or b'"mappings"' in m["body"]:
                    a["flags"].append("source map terbuka: " + mu)
        r["status"] = "JS-LEAD" if a["flags"] else "ANALYZED"
        r["note"] = "; ".join(a["flags"]) or f"{len(a['paths'])} path"
    new = merge_groups(rows, collapse_low(found))
    state["js_hosts"] = sorted(done)
    save_routes(target, rows)
    save_state(target, state)
    print(f"JS: {len(live)} halaman host dibaca, {len(todo)} file diproses, +{new} route baru dari JS (file di js/<ID>.js)")
    for r in [r for r in todo if r["status"] == "JS-LEAD"][:30]:
        print(f"  JS-LEAD {r['id']} {r['sample'][:100]}  {r['note'][:160]}")
    summary(rows)
    if new:
        print("Ada route baru: jalankan `recon_routes.py probe .` lagi.")
    return 0


def summary(rows: dict[str, dict]) -> None:
    count: dict[str, int] = {}
    for r in rows.values():
        k = f"{r['kind']}:{r['status']}"
        count[k] = count.get(k, 0) + 1
    print("ROUTES: " + (" | ".join(f"{k} {v}" for k, v in sorted(count.items())) or "kosong"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Base recon → ROUTES.tsv (ingest, probe, js, status)")
    ap.add_argument("cmd", choices=("ingest", "probe", "js", "status"))
    ap.add_argument("target", nargs="?", default=".")
    ap.add_argument("--from", dest="sources", action="append", default=[], help="dir/file base recon tambahan (boleh berulang)")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--rps", type=float, default=None)
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()
    target = os.path.abspath(args.target)
    scope = scope_check.load_scope(target)
    if scope is None:
        print(f"NO-SCOPE: {target}/scope.json wajib ada (discovery ≠ authorization)", file=sys.stderr)
        return 3
    if args.cmd == "ingest":
        return cmd_ingest(target, scope, args.sources)
    if args.cmd == "probe":
        return cmd_probe(target, scope, args.limit or 150, args.rps, args.workers)
    if args.cmd == "js":
        return cmd_js(target, scope, args.limit or 80, args.rps, args.workers)
    summary(load_routes(target))
    return 0


if __name__ == "__main__":
    sys.exit(main())
