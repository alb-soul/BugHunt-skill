#!/usr/bin/env python3
"""session_probe.py — bandingkan respons endpoint yang sama antar sesi.

Dipakai untuk bukti IDOR/BAC: satu URL, dua sesi (A=attacker, B=victim),
lalu lihat status/body/manifest identity. Read-only, tanpa redirect otomatis,
tanpa preview body kecuali diminta (--preview).

Usage:
    python3 session_probe.py URL --session A=@.private/A.cookies \
                                 --session B=@.private/B.cookies
    python3 session_probe.py URL --session 'A=cookie=sessionid=abc' \
                                 --session 'B=bearer=eyJ...' --json out.json
    python3 session_probe.py URL --session A=@.private/A.headers -X POST \
                                 -d '{"id":1001}' --preview 160

Format --session:
    NAME=VALUE
      VALUE diawali '@'  -> file: Netscape cookie jar ATAU baris "Header: value"
      VALUE 'cookie=...' -> header Cookie
      VALUE 'bearer=...' -> header Authorization: Bearer ...
      VALUE lainnya      -> dianggap cookie string mentah
"""

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "bughunt-core", "scripts")))
import hunt_net  # noqa: E402
import hunt_policy  # noqa: E402
import scope_check  # noqa: E402

BODY_LIMIT = 500_000


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def parse_cookie_jar(text):
    pairs = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif line.startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 7:
            pairs.append("%s=%s" % (parts[5], parts[6]))
    return "Cookie", "; ".join(pairs)


def parse_session(raw):
    raw = raw.strip()
    if raw.startswith("@"):
        path = raw[1:]
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            sys.exit("gagal baca file sesi %s: %s" % (path, exc))
        if "Netscape HTTP Cookie File" in text[:200] or "\tTRUE\t" in text or "\tFALSE\t" in text:
            k, v = parse_cookie_jar(text)
            return {k: v}
        headers = {}
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip()] = v.strip()
        return headers if headers else {"Cookie": text.strip()}

    low = raw.lower()
    for prefix in ("cookie=", "authorization="):
        if low.startswith(prefix):
            value = raw.split("=", 1)[1]
            if prefix == "cookie=":
                return {"Cookie": value}
            return {"Authorization": value}
    if low.startswith("bearer="):
        return {"Authorization": "Bearer " + raw.split("=", 1)[1]}
    return {"Cookie": raw}


def request(url, headers, method, data, timeout, user_agent, limiter):
    if limiter is not None:
        limiter.wait()
    hdrs = dict(headers)
    hdrs.setdefault("User-Agent", user_agent)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = urllib.request.build_opener(NoRedirect)
    started = time.time()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(BODY_LIMIT)
            return {
                "status": resp.status,
                "headers": dict(resp.headers),
                "body": body,
                "truncated": len(body) >= BODY_LIMIT,
                "ms": int((time.time() - started) * 1000),
            }
    except urllib.error.HTTPError as exc:
        body = exc.read() or b""
        return {
            "status": exc.code,
            "headers": dict(exc.headers or {}),
            "body": body,
            "truncated": len(body) >= BODY_LIMIT,
            "ms": int((time.time() - started) * 1000),
        }
    except Exception as exc:  # noqa: BLE001 - laporkan, jangan crash
        return {"status": None, "headers": {}, "body": b"", "error": str(exc),
                "ms": int((time.time() - started) * 1000)}


def json_keys(body):
    try:
        obj = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return None
    if isinstance(obj, dict):
        return sorted(obj.keys())
    if isinstance(obj, list):
        first = obj[0] if obj else None
        return ["[]len=%d" % len(obj)] + (sorted(first.keys()) if isinstance(first, dict) else [])
    return None


def main():
    ap = argparse.ArgumentParser(description="Diff respons endpoint antar sesi")
    ap.add_argument("url")
    ap.add_argument("--session", action="append", required=True,
                    metavar="NAME=VALUE", help="ulangi untuk tiap sesi (A, B, ...)")
    ap.add_argument("-X", "--method", default="GET")
    ap.add_argument("-d", "--data", default=None, help="body request (string)")
    ap.add_argument("-H", "--header", action="append", default=[], help="header tambahan")
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--preview", type=int, default=0, help="tampilkan N karakter body (default 0)")
    ap.add_argument("--json", metavar="FILE")
    ap.add_argument("--target-dir", default=".", help="direktori hunt berisi scope.json + PROGRAM-RULES.md")
    ap.add_argument("--ua", help="User-Agent (default: env BUGHUNT_UA / PROGRAM-RULES.md)")
    ap.add_argument("--rps", type=float, default=None, help="default: PROGRAM-RULES MAX_REQ_PER_SEC / 5")
    ap.add_argument(
        "--allow-write",
        action="store_true",
        help="izinkan method non-GET/HEAD/OPTIONS bila policy valid",
    )
    args = ap.parse_args()

    method = args.method.upper()
    if method not in {"GET", "HEAD", "OPTIONS"}:
        if not args.allow_write:
            sys.exit("method non-safe ditolak; tambahkan --allow-write hanya bila policy mengizinkan")
        preflight = hunt_policy.validate_target(args.target_dir, require_automation=True)
        if not preflight["ok"]:
            sys.exit("preflight policy gagal: " + "; ".join(preflight["reasons"]))

    scope = scope_check.load_scope(args.target_dir)
    if scope is None:
        sys.exit("NO-SCOPE: %s/scope.json wajib ada" % args.target_dir)
    if scope_check.evaluate(scope, args.url)[0] != "in-scope":
        sys.exit("OUT-OF-SCOPE: %s" % args.url)

    user_agent, identity_headers = hunt_net.resolve_identity(args.target_dir, args.ua)
    limiter = hunt_net.RateLimiter(hunt_net.resolve_rps(args.target_dir, args.rps))

    extra = dict(identity_headers)
    for h in args.header:
        if ":" not in h:
            sys.exit("header tidak valid: %s" % h)
        k, v = h.split(":", 1)
        extra[k.strip()] = v.strip()

    sessions = {}
    for item in args.session:
        if "=" not in item:
            sys.exit("--session harus NAME=VALUE: %s" % item)
        name, raw = item.split("=", 1)
        sessions[name.strip()] = parse_session(raw)

    data = args.data.encode() if args.data else None
    results = {}
    for name, headers in sessions.items():
        # Header wajib program menang atas header sesi; cookie sesi tetap dipakai.
        merged = dict(headers)
        merged.update(extra)
        results[name] = request(args.url, merged, method, data, args.timeout, user_agent, limiter)

    out = {"url": args.url, "method": method, "sessions": {}}
    print("== session_probe ==")
    print("url: %s  [%s]" % (args.url, args.method.upper()))
    for name, res in results.items():
        body = res.get("body", b"")
        digest = hashlib.sha256(body).hexdigest()[:12] if body else "-"
        ctype = res.get("headers", {}).get("Content-Type", "-")
        keys = json_keys(body) if body else None
        rec = {
            "status": res.get("status"),
            "len": len(body),
            "sha256_12": digest,
            "content_type": ctype,
            "ms": res.get("ms"),
            "keys": keys,
            "truncated": res.get("truncated", False),
            "error": res.get("error"),
        }
        out["sessions"][name] = rec
        print("[ %s ] status=%s len=%s sha=%s type=%s %sms%s" % (
            name, rec["status"], rec["len"], digest, ctype, rec["ms"],
            " ERROR=" + rec["error"] if rec["error"] else ""))
        if keys:
            print("      keys: " + ", ".join(keys[:20]))
        if args.preview > 0 and body:
            snippet = body[:args.preview].decode("utf-8", errors="replace").replace("\n", " ")
            print("      preview: " + snippet)
            out["sessions"][name]["preview"] = snippet

    names = list(results.keys())
    print("")
    if len(names) < 2:
        print("verdict: single session (tidak ada diff)")
    else:
        base = names[0]
        for other in names[1:]:
            a, b = results[base], results[other]
            same_status = a.get("status") == b.get("status")
            same_hash = (hashlib.sha256(a.get("body", b"")).hexdigest()
                         == hashlib.sha256(b.get("body", b"")).hexdigest())
            print("verdict %s vs %s: %s" % (base, other, "SAME" if (same_status and same_hash) else "DIFF"))
            if not same_status:
                print("  - status: %s vs %s" % (a.get("status"), b.get("status")))
            if not same_hash:
                print("  - body hash berbeda (len %d vs %d)" % (len(a.get("body", b"")), len(b.get("body", b""))))
                ka, kb = json_keys(a.get("body", b"")), json_keys(b.get("body", b""))
                if ka is not None and kb is not None:
                    only_a = [k for k in ka if k not in kb]
                    only_b = [k for k in kb if k not in ka]
                    if only_a:
                        print("  - keys only in %s: %s" % (base, ", ".join(only_a[:10])))
                    if only_b:
                        print("  - keys only in %s: %s" % (other, ", ".join(only_b[:10])))
    print("")
    print("CATATAN: DIFF bukan otomatis IDOR — cek field identitas (user_id/email/tenant) "
          "dan pastikan data memang milik sesi lain (SKILL.md §6).")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1)
        print("JSON: %s" % args.json)


if __name__ == "__main__":
    main()
