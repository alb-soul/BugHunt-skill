#!/usr/bin/env python3
"""host_sweep.py — triage SEMUA host in-scope: liveness, fingerprint, cluster, prioritas.

Masalah yang ditutup: agent sering menemukan ratusan host lalu hanya menyentuh
~5–10 yang "kelihatan menarik". Sisanya tidak pernah punya status, gate tidak
tahu, dan lead kuat (admin-v2-api, dev-cms, sentry, ADFS, ...) terlewat.

Skrip ini membuat setiap host punya disposisi deterministik di `hosts.tsv`:
  NO-DNS · NO-HTTP · LIVE · OUT-OF-SCOPE
plus fingerprint teknologi (→ playbook di `resources/tech-playbooks.md`),
klasifikasi blokir (WAF vendor / challenge / geo), cluster respons (ratusan host
identik diringkas jadi satu representatif), dan skor prioritas P1/P2/P3.

Pemakaian:
  python3 host_sweep.py <target-dir>                       # host dari surface.txt
  python3 host_sweep.py <target-dir> --from subs.txt --from hosts-all.txt --merge
  python3 host_sweep.py <target-dir> --rescan --workers 8 --rps 5

  --merge   : host in-scope dari --from yang belum ada di surface.txt ditambahkan
              (provenance `sweep:<file>`), supaya gate coverage ikut menghitungnya.

Etika/keamanan: GET saja, 2 request per host (+1 fallback http), tanpa follow
redirect, body tidak disimpan (hanya title/hash/panjang), patuh scope.json,
UA/header/rps dari PROGRAM-RULES.md (hunt_net.py).

Exit: 0 = selesai, 2 = argumen salah, 3 = scope.json tidak ada.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import http.client
import ipaddress
import os
import re
import socket
import ssl
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hunt_net  # noqa: E402
import scope_check  # noqa: E402

HOST_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::(\d{2,5}))?(?![\w-])", re.I)
FILE_EXT = re.compile(r"\.(md|txt|py|js|json|html?|png|jpe?g|gif|svg|css|map|xml|php|aspx?|sh|ya?ml|log|csv|tsv|zip|apk)$", re.I)
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
COLUMNS = (
    "host", "scope", "scope_paths", "disposition", "ip", "scheme", "status", "length", "title", "server",
    "tech", "block", "location", "baseline", "cluster", "cluster_size", "priority", "tier", "swept_at", "edge",
)
MAX_BODY = 65536

# (nama, regex atas header+body lowercase, kunci playbook di tech-playbooks.md)
TECH = [
    ("adfs", r"/adfs/|ms-adfs|adfs/ls|federationmetadata", "adfs"),
    ("citrix-adc", r"citrix|netscaler|/vpn/index\.html|nsc_", "citrix"),
    ("exchange-owa", r"/owa/|outlook web app|x-owa-version|microsoft exchange", "exchange"),
    ("confluence", r"confluence|ajs-version-number", "atlassian"),
    ("jira", r"jira|atlassian-token", "atlassian"),
    ("gitlab", r"gitlab", "gitlab"),
    ("jenkins", r"x-jenkins|jenkins", "jenkins"),
    ("grafana", r"grafana", "grafana"),
    ("kibana", r"kbn-name|kibana", "kibana"),
    ("sentry", r"sentry", "sentry"),
    ("keycloak", r"keycloak|/realms/", "keycloak"),
    ("okta", r"okta", "okta"),
    ("swagger", r"swagger-ui|openapi|redoc", "swagger"),
    ("graphql", r"graphql|graphiql|apollo", "graphql"),
    ("airflow", r"airflow", "airflow"),
    ("teleport", r"teleport", "teleport"),
    ("whmcs", r"whmcs", "whmcs"),
    ("wordpress", r"wp-content|wp-json|wordpress", "wordpress"),
    ("payload-cms", r"payload cms|/admin/login.*payload|payload-", "headless-cms"),
    ("strapi", r"strapi", "headless-cms"),
    ("directus", r"directus", "headless-cms"),
    ("n8n", r"n8n", "n8n"),
    ("sonarqube", r"sonarqube", "devtools"),
    ("harbor", r"harbor", "devtools"),
    ("minio", r"minio", "object-storage"),
    ("s3", r"amazons3|x-amz-bucket-region|<listbucketresult", "object-storage"),
    ("firebase", r"firebaseio|firebaseapp", "firebase"),
    ("nextjs", r"__next|_next/static|x-nextjs", "nextjs"),
    ("laravel", r"laravel_session|x-powered-by: php.*laravel", "laravel"),
    ("spring", r"whitelabel error page|x-application-context", "springboot"),
    ("aspnet", r"x-aspnet-version|__viewstate|asp\.net", "aspnet"),
    ("django", r"csrftoken|django", "python-web"),
    ("flask", r"werkzeug|flask", "python-web"),
    ("express", r"x-powered-by: express", "nodejs"),
    ("php", r"x-powered-by: php|phpsessid", "php"),
    ("iis", r"server: microsoft-iis", "aspnet"),
    ("tomcat", r"apache tomcat|apache-coyote", "java"),
    ("salesforce", r"salesforce|force\.com", "saas"),
    ("seppmail", r"seppmail", "mail-gateway"),
]
BLOCK = [
    ("cloudflare-challenge", r"cf-mitigated|just a moment\.\.\.|challenge-platform"),
    ("aws-waf", r"request blocked\.|x-amzn-waf|awselb.*403"),
    ("cloudfront-geo", r"the amazon cloudfront distribution is configured to block access from your country"),
    ("akamai", r"access denied.*reference #|akamaighost"),
    ("airlock", r"airlock|al_sess|al_lb"),
    ("imperva", r"incapsula|_incap_|imperva"),
    ("f5-asm", r"the requested url was rejected|bigipserver|ts01[0-9a-f]{6}="),
    ("datadome", r"datadome"),
    ("perimeterx", r"perimeterx|_px[0-9]"),
    ("basic-auth", r"www-authenticate: basic"),
    ("ntlm", r"www-authenticate: (ntlm|negotiate)"),
]
# CDN/WAF di depan host → wajib cek IP origin (origin_probe.py). Dibaca dari header saja.
EDGE = [
    ("cloudflare", r"^cf-ray:|^server: cloudflare"),
    ("cloudfront", r"^x-amz-cf-id:|^via:.*cloudfront|^server: cloudfront"),
    ("akamai", r"akamaighost|^x-akamai|^akamai-|akamainetstorage"),
    ("fastly", r"^x-served-by: cache-|^x-fastly"),
    ("imperva", r"^x-iinfo:|incap_ses|visid_incap"),
    ("azure-frontdoor", r"^x-azure-ref:"),
    ("sucuri", r"^x-sucuri|^server: sucuri"),
    ("bunny", r"^server: bunnycdn"),
]
# hosts.tsv lama belum punya kolom `edge`: tebak dari server/block yang tersimpan.
EDGE_LEGACY = [
    ("cloudflare", r"cloudflare"), ("cloudfront", r"cloudfront"), ("akamai", r"akamai"),
    ("imperva", r"imperva"), ("sucuri", r"sucuri"), ("bunny", r"bunnycdn"),
]
# Kata kunci nama host → bobot prioritas (bukan bukti, hanya urutan kerja).
NAME_WEIGHTS = [
    (r"admin|internal|intranet|corp|private|backoffice|staff|ops", 30),
    (r"dev|stag|stage|uat|qa|test|sandbox|preprod|pre-prod|beta|demo|old|legacy|v1|v2", 22),
    (r"api|gateway|graphql|grpc|ws|socket|service|svc|backend", 20),
    (r"auth|sso|login|idp|sts|oauth|identity|account|adfs|okta|keycloak", 22),
    (r"jenkins|gitlab|git|ci|cd|build|deploy|grafana|kibana|sentry|prometheus|metrics|monitor|log|elk|airflow|argo", 25),
    (r"portal|console|dashboard|manage|panel|cms|partner|vendor|merchant|billing|pay|wallet|invoice|finance", 18),
    (r"vpn|remote|citrix|rdp|owa|mail|exchange|autodiscover", 10),
    (r"backup|bak|dump|files|upload|storage|s3|cdn-origin|origin", 15),
]


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def extract_hosts(text: str) -> list[str]:
    out = []
    for m in HOST_RE.finditer(text):
        host = m.group(1).lower().rstrip(".")
        if FILE_EXT.search(host):
            continue
        port = m.group(2)
        out.append(f"{host}:{port}" if port and port not in ("80", "443") else host)
    return out


def read_text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def surface_hosts(target: str) -> list[str]:
    path = os.path.join(target, "surface.txt")
    try:
        lines = read_text(path).splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in re.split(r"\t|\s\|\s|\s+", s) if p.strip()]
        if not parts:
            continue
        kind = parts[0].lower()
        value = parts[1] if kind in ("host", "cname", "port", "url", "endpoint", "js", "param") and len(parts) > 1 else parts[0]
        if kind == "secret":
            continue
        # Host yang hanya muncul di URL/endpoint/param/JS tetap harus disapu.
        out.extend(extract_hosts(value))
    return out


def load_previous(path: str) -> dict:
    rows = {}
    try:
        lines = read_text(path).splitlines()
    except OSError:
        return rows
    if not lines:
        return rows
    header = lines[0].split("\t")
    for line in lines[1:]:
        cells = line.split("\t")
        if len(cells) != len(header):
            continue
        row = dict(zip(header, cells))
        rows[row.get("host", "")] = row
    return rows


def _fetch(scheme: str, host: str, port: int, path: str, ua: str, headers: dict, timeout: float, limiter) -> dict:
    limiter.wait()
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl._create_unverified_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.putrequest("GET", path, skip_accept_encoding=True)
        conn.putheader("User-Agent", ua)
        conn.putheader("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read(MAX_BODY)
        hdrs = "\n".join(f"{k.lower()}: {v}" for k, v in resp.getheaders())
        title = TITLE_RE.search(body)
        return {
            "status": resp.status,
            "length": len(body),
            "hash": hashlib.sha256(body).hexdigest()[:12],
            "headers": hdrs,
            "server": resp.getheader("Server", "") or "",
            "location": resp.getheader("Location", "") or "",
            "title": re.sub(r"\s+", " ", title.group(1).decode("utf-8", "replace")).strip()[:80] if title else "",
            "blob": (hdrs + "\n" + body.decode("utf-8", "replace")).lower(),
        }
    finally:
        conn.close()


def detect(blob: str, table) -> list[str]:
    return [entry[0] for entry in table if re.search(entry[1], blob)]


def detect_edge(headers: str) -> str:
    """Nama CDN/WAF dari header respons mentah (`k: v` per baris); kosong bila tidak terlihat."""
    low = (headers or "").lower()
    return next((name for name, rx in EDGE if re.search(rx, low, re.M)), "")


def edge_of(row: dict) -> str:
    """CDN/WAF sebuah baris hosts.tsv. `-` = sudah dicek dan tidak ada."""
    value = (row.get("edge") or "").strip()
    if value:
        return "" if value == "-" else value
    text = f"{row.get('server', '')} {row.get('block', '')}".lower()
    return next((name for name, rx in EDGE_LEGACY if re.search(rx, text)), "")


def priority(host: str, status: int, tech: list[str], block: list[str]) -> int:
    score = 10
    label = host.split(":")[0]
    for rx, w in NAME_WEIGHTS:
        if re.search(rx, label):
            score += w
    if tech:
        score += 10 + 3 * min(len(tech), 3)
    if status in (401, 403):
        score += 12  # gate bypass 7-kategori + MUT
    elif status == 200:
        score += 8
    elif status in (301, 302, 307, 308):
        score += 4
    elif status >= 500:
        score += 6  # error/stack trace leak
    if any(b in ("basic-auth", "ntlm") for b in block):
        score += 8
    return min(score, 100)


def is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def sweep_one(
    host: str,
    ua: str,
    headers: dict,
    timeout: float,
    limiter,
    endpoints: list[dict] | None = None,
    allow_private: bool = False,
) -> dict:
    name, _, port_s = host.partition(":")
    row = {k: "" for k in COLUMNS}
    row.update(host=host, swept_at=now())
    try:
        infos = socket.getaddrinfo(name, None)
        row["ip"] = infos[0][4][0] if infos else ""
    except (socket.gaierror, UnicodeError, OSError):
        row["disposition"] = "NO-DNS"
        return row
    if row["ip"] and not allow_private and not is_public_ip(row["ip"]):
        row["disposition"] = "BLOCKED-PRIVATE"
        return row

    if endpoints:
        attempts = [
            (e["scheme"], int(e["port"]), e.get("path") or "/")
            for e in endpoints
            if e.get("scheme") and e.get("port")
        ]
    else:
        attempts = [
            ("https", int(port_s) if port_s else 443, "/"),
            ("http", int(port_s) if port_s else 80, "/"),
        ]

    first = None
    used_path = "/"
    used_port = 443
    for scheme, port, path in attempts:
        try:
            first = _fetch(scheme, name, port, path, ua, headers, timeout, limiter)
            row["scheme"] = scheme
            used_path = path
            used_port = port
            break
        except (OSError, http.client.HTTPException, ssl.SSLError):
            continue
    if first is None:
        row["disposition"] = "NO-HTTP"
        return row

    baseline_path = (
        used_path + f"__bh_{uuid.uuid4().hex[:8]}"
        if used_path.endswith("/")
        else used_path
    )
    try:
        base = _fetch(row["scheme"], name, used_port, baseline_path, ua, headers, timeout, limiter)
        row["baseline"] = f"{base['status']}/{base['length']}"
        blob = first["blob"] + "\n" + base["blob"]
    except (OSError, http.client.HTTPException, ssl.SSLError):
        base = None
        row["baseline"] = "ERR"
        blob = first["blob"]

    tech = detect(blob, TECH)
    block = detect(first["blob"], BLOCK)
    disposition = "LIVE"
    if base is not None and first["status"] in (502, 503) and base["status"] == first["status"]:
        disposition = "DEAD-UPSTREAM"
    elif (
        base is not None
        and first["status"] == 200
        and base["status"] == 200
        and baseline_path != used_path
        and first["hash"] == base["hash"]
    ):
        # Catch-all = pola normal SPA (semua path → index.html), bukan host mati.
        # Tetap LIVE: API di baliknya dicari dari JS bundle. Label dipakai sebagai baseline.
        block = block + ["spa-catch-all" if "<script" in first["blob"] else "catch-all"]

    row.update(
        disposition=disposition,
        status=str(first["status"]),
        length=str(first["length"]),
        title=first["title"].replace("\t", " "),
        server=first["server"].replace("\t", " ")[:40],
        tech=",".join(tech),
        block=",".join(block),
        location=first["location"].replace("\t", " ")[:120],
        edge=detect_edge(first["headers"]) or "-",
        priority=str(priority(host, first["status"], tech, block)),
        scope_paths=",".join(sorted({e.get("path") or "/" for e in (endpoints or [])})) or used_path,
    )
    row["_fp"] = "|".join(
        [
            row["status"],
            re.sub(r"\d+", "#", row["title"].lower()),
            row["server"].lower(),
            str(first["length"] // 256),
            row["baseline"].split("/")[0],
            first["hash"] if first["length"] < 4096 else "",
        ]
    )
    return row


def assign_clusters(rows: list[dict]) -> None:
    groups: dict[str, list[dict]] = {}
    for r in rows:
        if r.get("disposition") != "LIVE":
            continue
        fp = r.pop("_fp", None) or "|".join([r.get("status", ""), r.get("title", "").lower(), r.get("server", "").lower()])
        groups.setdefault(hashlib.sha1(fp.encode()).hexdigest()[:6], []).append(r)
    for cid, members in groups.items():
        members.sort(key=lambda r: -int(r.get("priority") or 0))
        for i, r in enumerate(members):
            r["cluster"] = cid if i else cid + "*"  # * = representatif (wajib dihunt)
            r["cluster_size"] = str(len(members))
    for r in rows:
        p = int(r.get("priority") or 0)
        if r.get("disposition") != "LIVE":
            r["tier"] = "-"
        elif r.get("cluster", "").endswith("*") or int(r.get("cluster_size") or 1) == 1:
            r["tier"] = "P1" if p >= 55 else "P2" if p >= 35 else "P3"
        else:
            r["tier"] = "C"  # anggota cluster: tercakup representatif kecuali respons berbeda nanti


def main() -> int:
    ap = argparse.ArgumentParser(description="Triage semua host in-scope → hosts.tsv")
    ap.add_argument("target")
    ap.add_argument("--from", dest="sources", action="append", default=[], help="file teks berisi host (boleh berulang)")
    ap.add_argument("--merge", action="store_true", help="tambahkan host in-scope baru ke surface.txt")
    ap.add_argument("--rescan", action="store_true", help="sapu ulang host yang sudah ada di hosts.tsv")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--rps", type=float, default=None, help="default: PROGRAM-RULES MAX_REQ_PER_SEC / 5")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--ua")
    ap.add_argument(
        "--allow-private",
        action="store_true",
        help="izinkan IP loopback/private/link-local (khusus lab/CTF)",
    )
    ap.add_argument("--dry-run", action="store_true", help="hanya tampilkan host + verdict scope")
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    scope = scope_check.load_scope(target)
    if scope is None:
        print(f"NO-SCOPE: {target}/scope.json wajib ada (discovery ≠ authorization)", file=sys.stderr)
        return 3

    candidates: list[tuple[str, str]] = [(h, "surface") for h in surface_hosts(target)]
    for src in args.sources:
        try:
            text = read_text(src)
        except OSError as exc:
            print(f"lewati {src}: {exc}", file=sys.stderr)
            continue
        candidates += [(h, "sweep:" + os.path.basename(src)) for h in extract_hosts(text)]

    seen, hosts = set(), []
    endpoint_map: dict[str, list[dict]] = {}
    for h, prov in candidates:
        if h in seen:
            continue
        seen.add(h)
        endpoints = scope_check.allowed_endpoints(scope, h)
        if endpoints:
            verdict = "in-scope"
            endpoint_map[h] = endpoints
        else:
            verdict, _ = scope_check.evaluate(scope, h)
            if verdict == "in-scope":
                # Host cocok, tetapi tidak ada path/scheme yang boleh disentuh.
                verdict = "out-of-scope"
        hosts.append((h, prov, verdict))

    in_scope = [(h, p) for h, p, v in hosts if v == "in-scope"]
    out_scope = [h for h, _, v in hosts if v != "in-scope"]

    if args.merge:
        known = set(surface_hosts(target))
        new = [(h, p) for h, p in in_scope if h not in known]
        if new:
            with open(os.path.join(target, "surface.txt"), "a", encoding="utf-8") as fh:
                day = dt.date.today().isoformat()
                for h, p in new:
                    fh.write(f"host\t{h}\t{p}\t{day}\tnew\n")
        print(f"MERGE: +{len(new)} host in-scope ke surface.txt")

    if args.dry_run:
        for h, p, v in hosts:
            print(f"{v:<13} {h}  ({p})")
        print(f"TOTAL {len(hosts)} | in-scope {len(in_scope)} | lainnya {len(out_scope)}")
        return 0

    out_path = os.path.join(target, "hosts.tsv")
    prev = load_previous(out_path)
    # SOFT-404 = klasifikasi versi lama yang membuang SPA; sapu ulang otomatis.
    todo = [h for h, _ in in_scope if args.rescan or h not in prev or prev[h].get("disposition") == "SOFT-404"]
    if args.limit:
        todo = todo[: args.limit]
    ua, headers = hunt_net.resolve_identity(target, args.ua)
    limiter = hunt_net.RateLimiter(hunt_net.resolve_rps(target, args.rps))
    print(f"SWEEP: {len(todo)} host (cache {len(prev)}) | rps {1 / limiter.interval:.1f} | UA {ua[:40]}")

    results = {h: r for h, r in prev.items() if h in {x for x, _ in in_scope}}
    with cf.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {
            pool.submit(
                sweep_one,
                h,
                ua,
                headers,
                args.timeout,
                limiter,
                endpoint_map.get(h),
                args.allow_private,
            ): h
            for h in todo
        }
        for fut in cf.as_completed(futs):
            row = fut.result()
            row["scope"] = "in-scope"
            results[row["host"]] = row
    for h in out_scope:
        results[h] = {**{k: "" for k in COLUMNS}, "host": h, "scope": "out-of-scope", "disposition": "OUT-OF-SCOPE", "tier": "-"}

    rows = list(results.values())
    assign_clusters(rows)
    rows.sort(key=lambda r: (r.get("disposition") != "LIVE", r.get("tier") == "C", -int(r.get("priority") or 0), r["host"]))
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\t".join(COLUMNS) + "\n")
        for r in rows:
            fh.write("\t".join(str(r.get(c, "")).replace("\t", " ") for c in COLUMNS) + "\n")

    count = lambda key, val: sum(1 for r in rows if r.get(key) == val)  # noqa: E731
    reps = [r for r in rows if r.get("tier") in ("P1", "P2", "P3")]
    print(
        f"HOSTS: LIVE {count('disposition', 'LIVE')} | NO-DNS {count('disposition', 'NO-DNS')} | "
        f"NO-HTTP {count('disposition', 'NO-HTTP')} | OOS {count('disposition', 'OUT-OF-SCOPE')} | "
        f"unik (wajib hunt) {len(reps)} | anggota cluster {count('tier', 'C')}"
    )
    print(f"ditulis: {out_path}")
    print("Antrean P1 (masukkan ke NEXT.md, playbook: resources/tech-playbooks.md):")
    for r in [r for r in reps if r["tier"] == "P1"][:25]:
        print(f"  P1 {r['priority']:>3} {r['host']:<45} {r['status']:>3} tech={r['tech'] or '-'} block={r['block'] or '-'} title={r['title'][:40]!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
