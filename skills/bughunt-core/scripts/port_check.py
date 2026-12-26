#!/usr/bin/env python3
"""port_check.py — cek port umum pada IP host in-scope (permukaan network).

Host `NO-HTTP` di 80/443 bukan host mati: bisa saja ada admin panel di 8443, Redis,
atau Jenkins. Skrip ini melakukan TCP connect biasa (tanpa SYN scan, tanpa sudo) ke
±45 port terpilih, laju rendah, lalu mencatat hasilnya di ports.tsv.

  python3 port_check.py .                    # semua host yang belum dicek
  python3 port_check.py . --ports 1-1024     # rentang lebih lebar untuk host bernilai
  python3 port_check.py . --host db.acme.com

- IP milik CDN dilewati (port di sana milik CDN, bukan target) dan dicatat EDGE.
- Port yang menjawab HTTP ditambahkan ke surface.txt sebagai `host:port` → jalankan ulang
  host_sweep.py. Port non-HTTP terbuka wajib punya baris `host:port` di PROBES.md.
- `PORT_SCAN_ALLOWED: tidak` di PROGRAM-RULES.md (larangan eksplisit program) → berhenti.
- Hanya connect + baca banner. Tidak login, tidak mencoba password.

Exit: 0 = selesai, 2 = argumen salah, 3 = scope tidak ada / dilarang program.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import ipaddress
import os
import re
import socket
import ssl
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import host_sweep  # noqa: E402
import hunt_net  # noqa: E402
import hunt_policy  # noqa: E402
import recon_routes  # noqa: E402
import scope_check  # noqa: E402

COLUMNS = ("host", "ip", "port", "state", "service", "banner", "checked_at")
PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 873: "rsync", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 4443: "https-alt", 5000: "http-alt", 5432: "postgres", 5601: "kibana",
    5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "k8s-api", 7001: "weblogic", 8000: "http-alt",
    8008: "http-alt", 8080: "http-alt", 8081: "http-alt", 8088: "http-alt", 8161: "activemq", 8443: "https-alt",
    8888: "http-alt", 9000: "http-alt", 9090: "prometheus", 9092: "kafka", 9200: "elasticsearch", 9443: "https-alt",
    10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-ui", 27017: "mongodb",
}
# Rentang edge yang dipublikasikan vendor; IP di sini bukan server target.
EDGE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2606:4700::/32", "151.101.0.0/16", "199.232.0.0/16", "2a04:4e42::/32",
)]


def is_edge_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in EDGE_NETS)


def parse_ports(spec: str) -> list[int]:
    out: set[int] = set()
    for part in spec.split(","):
        a, _, b = part.strip().partition("-")
        if a.isdigit() and (not b or b.isdigit()):
            out.update(range(int(a), int(b or a) + 1))
    return sorted(p for p in out if 0 < p < 65536)


def load_ports(target: str) -> list[dict]:
    try:
        with open(os.path.join(target, "ports.tsv"), encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    return [dict(zip(COLUMNS, c)) for c in (ln.split("\t") for ln in lines[1:]) if len(c) == len(COLUMNS)]


def save_ports(target: str, rows: list[dict]) -> None:
    keyed = {(r["host"], r["ip"], r["port"]): r for r in rows}
    body = "\t".join(COLUMNS) + "\n" + "".join(
        "\t".join(re.sub(r"[\t\r\n]", " ", str(r.get(c, ""))) for c in COLUMNS) + "\n" for _, r in sorted(keyed.items())
    )
    recon_routes.write_atomic(os.path.join(target, "ports.tsv"), body)


def probe_port(ip: str, port: int, name: str, limiter, timeout: float = 2.5) -> dict | None:
    """None bila tertutup/terfilter; selain itu {'service','banner','http'}."""
    limiter.wait()
    try:
        sock = socket.create_connection((ip, port), timeout)
    except OSError:
        return None
    service, banner, is_http = PORTS.get(port, "?"), b"", ""
    try:
        sock.settimeout(1.5)
        try:
            banner = sock.recv(160)
        except OSError:
            pass
        if not banner:
            req = f"GET / HTTP/1.0\r\nHost: {name}\r\n\r\n".encode()
            try:
                sock.settimeout(timeout)
                sock.sendall(req)
                banner = sock.recv(300)
            except OSError:
                pass
            if banner.startswith(b"HTTP/") and b"HTTPS port" not in banner:
                is_http = "http"
            else:
                try:
                    raw = socket.create_connection((ip, port), timeout)
                    with ssl._create_unverified_context().wrap_socket(raw, server_hostname=name) as tls:
                        tls.settimeout(timeout)
                        tls.sendall(req)
                        got = tls.recv(300)
                    if got.startswith(b"HTTP/"):
                        is_http, banner = "https", got
                except (OSError, ValueError):
                    pass
    finally:
        sock.close()
    text = re.sub(r"[^\x20-\x7e]+", " ", banner.decode("latin-1")).strip()[:120]
    return {"service": is_http or service, "banner": text, "http": is_http}


def main() -> int:
    ap = argparse.ArgumentParser(description="Cek port umum host in-scope → ports.tsv")
    ap.add_argument("target")
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--ports", default="", help="mis. 1-1024,8080 (default: daftar terpilih)")
    ap.add_argument("--rescan", action="store_true")
    ap.add_argument("--workers", type=int, default=30)
    ap.add_argument("--cps", type=float, default=30.0, help="koneksi per detik (total)")
    ap.add_argument("--allow-private", action="store_true", help="izinkan IP private (khusus lab/CTF)")
    args = ap.parse_args()
    target = os.path.abspath(args.target)
    scope = scope_check.load_scope(target)
    if scope is None:
        print("NO-SCOPE: scope.json wajib ada", file=sys.stderr)
        return 3
    if hunt_policy.read_decisions(target).get("PORT_SCAN_ALLOWED") == "tidak":
        print("POLICY: PORT_SCAN_ALLOWED = tidak — catat sebagai batasan program", file=sys.stderr)
        return 3
    ports = parse_ports(args.ports) if args.ports else sorted(PORTS)
    if not ports:
        print("--ports tidak valid", file=sys.stderr)
        return 2
    rows = load_ports(target)
    done = set() if args.rescan or args.ports or args.host else {r["host"] for r in rows}
    hosts = recon_routes.load_hosts(target)
    names = args.host or [h for h, r in hosts.items() if r.get("disposition") in ("LIVE", "SOFT-404", "NO-HTTP", "DEAD-UPSTREAM")]
    by_ip: dict[str, list[str]] = {}
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    edge = 0
    for full in dict.fromkeys(names):
        host = full.split(":")[0]
        if host in done or scope_check.evaluate(scope, host)[0] != "in-scope":
            continue
        try:
            ip = socket.getaddrinfo(host, None)[0][4][0]
        except (OSError, UnicodeError):
            rows.append({"host": host, "ip": "-", "port": "-", "state": "NO-DNS", "checked_at": stamp})
            continue
        if not args.allow_private and not host_sweep.is_public_ip(ip):
            rows.append({"host": host, "ip": ip, "port": "-", "state": "PRIVATE", "checked_at": stamp})
        elif is_edge_ip(ip) or host_sweep.edge_of(hosts.get(full, {})):
            edge += 1
            rows.append({"host": host, "ip": ip, "port": "-", "state": "EDGE", "checked_at": stamp})
        else:
            by_ip.setdefault(ip, []).append(host)
    limiter = hunt_net.RateLimiter(args.cps)
    jobs = [(ip, p) for p in ports for ip in by_ip]  # selang-seling antar IP
    print(f"PORT: {len(by_ip)} IP × {len(ports)} port | {edge} host di balik CDN dilewati | ±{int(len(jobs) / args.cps) + 1} detik")
    with cf.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        results = list(pool.map(lambda j: (j, probe_port(j[0], j[1], by_ip[j[0]][0], limiter)), jobs))
    web, other = [], []
    for (ip, port), res in results:
        if not res:
            continue
        for host in by_ip[ip]:
            rows.append({"host": host, "ip": ip, "port": str(port), "state": "OPEN", "service": res["service"], "banner": res["banner"], "checked_at": stamp})
            if port in (80, 443):
                continue
            (web if res["http"] else other).append((host, ip, port, res))
    for ip, names_ in by_ip.items():
        for host in names_:
            rows.append({"host": host, "ip": ip, "port": "-", "state": "CHECKED", "service": f"{len(ports)} port", "checked_at": stamp})
    save_ports(target, rows)
    known = set(host_sweep.surface_hosts(target))
    new = [f"{h}:{p}" for h, _, p, _ in web if f"{h}:{p}" not in known and scope_check.evaluate(scope, f"{h}:{p}")[0] == "in-scope"]
    if new:
        with open(os.path.join(target, "surface.txt"), "a", encoding="utf-8") as fh:
            for v in dict.fromkeys(new):
                fh.write(f"host\t{v}\tport_check\t{dt.date.today().isoformat()}\tnew\n")
        print(f"+{len(new)} layanan HTTP di port lain → surface.txt; jalankan host_sweep.py lagi")
    for host, ip, port, res in web + other:
        print(f"  OPEN {host}:{port} ({ip}) {res['service']} {res['banner'][:80]}")
    print("Port non-HTTP di atas wajib punya baris `host:port` di PROBES.md (HIT/DEAD + bukti).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
