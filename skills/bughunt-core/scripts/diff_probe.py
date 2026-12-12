#!/usr/bin/env python3
"""diff_probe.py — oracle differential untuk sweep path (filter vs router).

Kirim control + varian dari mutate_path.py, lalu bandingkan:
status, Content-Type, panjang, hash body, dan jumlah indikator PII.
Yang dilaporkan adalah DIVERGENCE, bukan "200" saja.

Pemakaian:
  python3 diff_probe.py https://api.example.com/api/ws/kunden --from-mutate
  python3 diff_probe.py https://api.example.com/api/ws/kunden --from-mutate --max 60
  python3 diff_probe.py https://host/path --variants varian.txt

Format varian.txt: satu URL per baris (boleh diawali label<TAB>).

Etika/keamanan:
  - sequential + delay (default 0.3s), GET saja, maksimum 80 request.
  - tidak mencetak body (hanya panjang/hash/hitungan PII) agar data target
    tidak bocor ke log.
  - tidak mengikuti redirect.

Exit: 0 = tidak ada divergence, 1 = divergence, 2 = error.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time
import uuid
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import mutate_path
except Exception:  # noqa: BLE001
    mutate_path = None
import hunt_net  # noqa: E402
import hunt_policy  # noqa: E402
import scope_check  # noqa: E402

# Diisi di main() dari hunt_net.resolve_identity (CLI > env > PROGRAM-RULES.md).
USER_AGENT = hunt_net.DEFAULT_UA

PII_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "phone": re.compile(r"\+?[0-9][0-9 ()-]{7,}[0-9]"),
    "iban": re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b"),
    "pii_key": re.compile(
        r"\"(e?mail|phone|mobile|iban|name|first_?name|last_?name|address|customer|kunde|kunden)\"\s*:",
        re.I,
    ),
}
MAX_BODY = 262144


def fetch(url: str, method: str, headers: dict, timeout: float, insecure: bool, limiter=None) -> dict:
    if limiter is not None:
        limiter.wait()
    u = urlsplit(url)
    if not u.scheme or not u.hostname:
        raise ValueError(f"URL tidak lengkap: {url}")
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    if u.scheme == "https":
        ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)

    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "*/*")
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "status": resp.status,
            "content_type": hdrs.get("content-type", ""),
            "length": len(body),
            "hash": hashlib.sha256(body).hexdigest(),
            "pii": {name: len(rx.findall(body.decode("utf-8", "replace"))) for name, rx in PII_PATTERNS.items()},
        }
    finally:
        conn.close()


def pii_total(r: dict) -> int:
    return sum((r.get("pii") or {}).values())


def classify(control: dict, baseline: dict, var: dict) -> str:
    if var["status"] == 200 and baseline["status"] == 200 and var["hash"] == baseline["hash"]:
        return "SOFT-404"
    if control["status"] in (401, 403):
        if var["status"] == 200:
            return "AUTH-BYPASS?"
        if var["status"] in (404, 405):
            return "MAP"
        if var["status"] in (301, 302, 303, 307, 308):
            return "REDIRECT-DIFF"
        if var["status"] != control["status"]:
            return "STATUS-DIFF"
    if var["content_type"] != control["content_type"]:
        return "CTYPE-DIFF"
    if var["status"] == control["status"] and var["hash"] != control["hash"]:
        if pii_total(var) > pii_total(control):
            return "PII-DIFF"
        return "BODY-DIFF"
    if control["status"] == 200 and var["length"] != control["length"]:
        return "LENGTH-DIFF"
    return "SAME"


def load_variants(path: str) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if "\t" in line:
                label, url = line.split("\t", 1)
            else:
                label, url = "variant", line
            out.append({"label": label, "url": url.strip()})
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="Differential path probe (control vs variants).")
    p.add_argument("control_url")
    p.add_argument("--from-mutate", action="store_true", help="generate varian via mutate_path.py")
    p.add_argument("--variants", help="file varian (label<TAB>url atau url)")
    p.add_argument("--max", type=int, default=80)
    p.add_argument("--delay", type=float, default=0.3)
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--method", default="GET")
    p.add_argument(
        "--allow-write",
        action="store_true",
        help="izinkan method non-GET/HEAD/OPTIONS (butuh --target-dir dengan policy valid)",
    )
    p.add_argument("--header", action="append", default=[], metavar="K: V")
    p.add_argument("--insecure", action="store_true", help="jangan verifikasi TLS (hati-hati)")
    p.add_argument("--include-same", action="store_true")
    p.add_argument("--json", action="store_true", dest="as_json")
    p.add_argument("--ua", help="User-Agent (default: env BUGHUNT_UA / PROGRAM-RULES.md USER_AGENT)")
    p.add_argument("--rps", type=float, default=None, help="default: PROGRAM-RULES MAX_REQ_PER_SEC / 5")
    p.add_argument("--target-dir", default=".", help="direktori hunt berisi scope.json + PROGRAM-RULES.md")
    args = p.parse_args()

    global USER_AGENT
    USER_AGENT, headers = hunt_net.resolve_identity(args.target_dir, args.ua)
    for h in args.header:
        if ":" not in h:
            print(f"header tidak valid: {h}", file=sys.stderr)
            return 2
        k, v = h.split(":", 1)
        headers[k.strip()] = v.strip()

    method = args.method.upper()
    safe_methods = {"GET", "HEAD", "OPTIONS"}
    if method not in safe_methods:
        if not args.allow_write:
            print(
                f"method {method} ditolak: pakai --allow-write hanya bila policy mengizinkan",
                file=sys.stderr,
            )
            return 2
        preflight = hunt_policy.validate_target(args.target_dir, require_automation=True)
        if not preflight["ok"]:
            print("method non-safe butuh preflight policy valid:", file=sys.stderr)
            for reason in preflight["reasons"]:
                print(f"  - {reason}", file=sys.stderr)
            return 2

    scope = scope_check.load_scope(args.target_dir)
    if scope is None:
        print(f"NO-SCOPE: {args.target_dir}/scope.json wajib ada", file=sys.stderr)
        return 2

    def in_scope(url: str) -> bool:
        return scope_check.evaluate(scope, url)[0] == "in-scope"

    if not in_scope(args.control_url):
        print(f"OUT-OF-SCOPE: control URL {args.control_url}", file=sys.stderr)
        return 2

    limiter = hunt_net.RateLimiter(hunt_net.resolve_rps(args.target_dir, args.rps))

    if args.from_mutate:
        if mutate_path is None:
            print("mutate_path.py tidak ditemukan di direktori yang sama", file=sys.stderr)
            return 2
        raw_variants = mutate_path.generate(args.control_url, args.max)
    elif args.variants:
        raw_variants = load_variants(args.variants)[: args.max]
    else:
        print("pakai --from-mutate atau --variants FILE", file=sys.stderr)
        return 2

    variants = []
    skipped_oos = 0
    for variant in raw_variants:
        if variant.get("label") == "control":
            continue
        if in_scope(variant["url"]):
            variants.append(variant)
        else:
            skipped_oos += 1
    if not variants:
        print("tidak ada varian in-scope untuk diuji", file=sys.stderr)
        return 2

    try:
        control = fetch(args.control_url, method, headers, args.timeout, args.insecure, limiter)
    except Exception as exc:  # noqa: BLE001
        print(f"control gagal: {exc}", file=sys.stderr)
        return 2

    u = urlsplit(args.control_url)
    base_path = (u.path or "/").rstrip("/") + f"/__bh_baseline_{uuid.uuid4().hex[:8]}__"
    base_url = f"{u.scheme}://{u.netloc}{base_path}"
    if not in_scope(base_url):
        base_url = f"{u.scheme}://{u.netloc}{u.path or '/'}"
    try:
        baseline = fetch(base_url, method, headers, args.timeout, args.insecure, limiter)
    except Exception:  # noqa: BLE001
        baseline = {"status": 0, "hash": "", "pii": {}}

    results = []
    flagged = 0
    for i, v in enumerate(variants):
        try:
            r = fetch(v["url"], method, headers, args.timeout, args.insecure, limiter)
        except Exception as exc:  # noqa: BLE001
            r = {"status": 0, "content_type": "", "length": 0, "hash": "", "pii": {}, "error": str(exc)}
        cls = classify(control, baseline, r) if r["status"] else "ERROR"
        row = {
            "label": v.get("label", "variant"),
            "url": v["url"],
            "class": cls,
            "status": r["status"],
            "length": r["length"],
            "content_type": r["content_type"],
            "pii": pii_total(r),
        }
        results.append(row)
        if cls in ("AUTH-BYPASS?", "PII-DIFF", "BODY-DIFF", "STATUS-DIFF", "CTYPE-DIFF", "REDIRECT-DIFF", "LENGTH-DIFF"):
            flagged += 1
        if args.delay and i < len(variants) - 1:
            time.sleep(args.delay)

    if args.as_json:
        print(
            json.dumps(
                {
                    "control": control,
                    "baseline": baseline,
                    "skipped_out_of_scope": skipped_oos,
                    "results": results,
                },
                ensure_ascii=False,
            )
        )
    else:
        print(f"CONTROL {control['status']} len={control['length']} ctype={control['content_type'] or '-'}")
        print(f"BASELINE {baseline.get('status')} (soft-404 detector)")
        print(f"VARIAN: {len(results)} | FLAGGED: {flagged} | SKIP-OOS: {skipped_oos}")
        for row in results:
            if row["class"] == "SAME" and not args.include_same:
                continue
            print(f"  {row['class']:<14} {row['status']:>3} len={row['length']:<6} pii={row['pii']} {row['label']}")
            print(f"                 {row['url']}")
        print("VERDICT:", "DIVERGENCE" if flagged else "SAME")

    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
