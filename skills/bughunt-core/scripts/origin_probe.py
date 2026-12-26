#!/usr/bin/env python3
"""origin_probe.py — cek IP origin di balik CDN/WAF (teknik akses, bukan eksploitasi).

IP origin dan WAF bypass adalah TEKNIK mencapai target. Temuannya adalah apa yang
terbuka setelah teknik itu berhasil (mis. dashboard admin internal), bukan IP-nya.

Pemakaian:
  python3 origin_probe.py . --host app.acme.com --ip 203.0.113.7 --ip 203.0.113.9
  python3 origin_probe.py . --host app.acme.com --from kandidat-ip.txt --path /admin
  python3 origin_probe.py . --all              # kandidat = IP host saudara yang tidak lewat CDN

Kandidat IP: riwayat DNS (SecurityTrails, ViewDNS, VirusTotal), sertifikat (crt.sh/Censys),
favicon hash (Shodan), subdomain tanpa CDN, record MX/SPF, header error. Cari dulu, lalu
berikan lewat --ip/--from.

Langkah: (1) buktikan IP melayani host (sertifikat memuat host, atau judul/isi sama);
IP yang tidak cocok TIDAK diuji lebih jauh (sering sudah milik pihak lain); (2) ulangi
path terbatas lewat CDN dan lewat origin dengan dua varian: `Host: <domain>` dan
`Host: <ip>` + `X-Forwarded-Host: <domain>`; (3) cetak perbedaannya.

Hasil di origin.tsv: MATCH (wajib baris [ORIGIN-xx] di PROBES.md), NO-MATCH, EDGE.
Exit: 0 = selesai, 2 = argumen salah, 3 = scope tidak ada / dilarang program.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import os
import re
import socket
import ssl
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import host_sweep  # noqa: E402
import hunt_net  # noqa: E402
import hunt_policy  # noqa: E402
import recon_routes  # noqa: E402
import scope_check  # noqa: E402

COLUMNS = ("host", "ip", "verdict", "basis", "diff", "checked_at")
DEFAULT_PATHS = ("/admin", "/internal", "/actuator", "/server-status", "/api")


class _Direct(http.client.HTTPSConnection):
    """Koneksi TLS ke `ip`, dengan SNI `sni` (setara `curl --resolve`)."""

    def __init__(self, ip: str, port: int, sni: str, timeout: float):
        super().__init__(ip, port, timeout=timeout, context=ssl._create_unverified_context())
        self._sni = sni
        self.der = b""

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)
        self.der = self.sock.getpeercert(binary_form=True) or b""


def direct_get(ip: str, port: int, tls: bool, sni: str, path: str, host_header: str, ua: str, headers: dict, limiter, timeout: float = 8.0) -> dict:
    limiter.wait()
    conn = _Direct(ip, port, sni, timeout) if tls else http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header)
        conn.putheader("User-Agent", ua)
        conn.putheader("Accept", "*/*")
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read(131072)
        title = host_sweep.TITLE_RE.search(body)
        return {
            "code": resp.status, "len": len(body), "hash": hashlib.sha1(body).hexdigest()[:12],
            "title": re.sub(r"\s+", " ", title.group(1).decode("utf-8", "replace")).strip()[:80] if title else "",
            "headers": "\n".join(f"{k.lower()}: {v}" for k, v in resp.getheaders()),
            "location": resp.getheader("Location") or "", "der": getattr(conn, "der", b""),
        }
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
        return {"code": 0, "len": 0, "hash": "", "title": "", "headers": "", "location": "", "der": getattr(conn, "der", b"")}
    finally:
        conn.close()


def cert_covers(der: bytes, host: str) -> bool:
    """SAN tersimpan sebagai ASCII di DER; cukup untuk mencocokkan host/wildcard-nya."""
    if not der:
        return False
    name = host.encode()
    wild = b"*." + host.split(".", 1)[-1].encode()
    return name in der or wild in der


def judge(host: str, edge: dict, origin: dict) -> tuple[str, str]:
    """MATCH / NO-MATCH / EDGE + dasar. `edge` = respons lewat jalur publik."""
    if not origin["code"]:
        return "NO-MATCH", "tidak menjawab HTTP"
    if host_sweep.detect_edge(origin["headers"]):
        return "EDGE", "IP milik CDN: " + host_sweep.detect_edge(origin["headers"])
    basis = []
    if cert_covers(origin["der"], host):
        basis.append("sertifikat")
    if edge["code"]:
        if origin["title"] and origin["title"] == edge["title"]:
            basis.append("judul")
        if origin["len"] > 200 and origin["hash"] == edge["hash"]:
            basis.append("isi")
    if origin["location"] and (urlsplit(origin["location"]).hostname or "") == host:
        basis.append("redirect ke host")
    return ("MATCH", "+".join(basis)) if basis else ("NO-MATCH", "sertifikat/judul/isi tidak cocok")


def differs(a: dict, b: dict) -> bool:
    return bool(b["code"]) and (a["code"] != b["code"] or (a["hash"] != b["hash"] and abs(a["len"] - b["len"]) > max(64, a["len"] // 10)))


def public_ip(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def load_origin(target: str) -> list[dict]:
    try:
        with open(os.path.join(target, "origin.tsv"), encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return []
    return [dict(zip(COLUMNS, c)) for c in (ln.split("\t") for ln in lines[1:]) if len(c) == len(COLUMNS)]


def save_origin(target: str, rows: list[dict]) -> None:
    keyed = {(r["host"], r["ip"]): r for r in rows}
    body = "\t".join(COLUMNS) + "\n" + "".join(
        "\t".join(re.sub(r"[\t\r\n]", " ", str(r.get(c, ""))) for c in COLUMNS) + "\n" for _, r in sorted(keyed.items())
    )
    recon_routes.write_atomic(os.path.join(target, "origin.tsv"), body)


def blocked_paths(target: str, host: str) -> list[str]:
    out = []
    for r in recon_routes.load_routes(target).values():
        if r["host"] == host and r["kind"] == "route" and r["code"] in ("401", "403", "406"):
            out.append(urlsplit(r["sample"]).path)
    return out[:10]


def check(target: str, host: str, ips: list[str], paths: list[str], ua: str, headers: dict, limiter) -> list[dict]:
    name, _, port_s = host.partition(":")
    port = int(port_s or 443)
    edge_ips = set()
    try:
        edge_ips = {i[4][0] for i in socket.getaddrinfo(name, None)}
    except OSError:
        pass
    root = recon_routes.fetch(f"https://{host}/", ua, headers, limiter)
    title = host_sweep.TITLE_RE.search(root["body"])
    edge = {"code": root["code"], "len": root["len"], "hash": root["hash"],
            "title": re.sub(r"\s+", " ", title.group(1).decode("utf-8", "replace")).strip()[:80] if title else ""}
    rows = []
    for ip in ips:
        if ip in edge_ips:
            continue
        tls, dport = True, port
        res = direct_get(ip, port, True, name, "/", name, ua, headers, limiter)
        if not res["code"]:
            plain = direct_get(ip, 80, False, name, "/", name, ua, headers, limiter)
            if plain["code"]:
                res, tls, dport = plain, False, 80
        verdict, basis = judge(name, edge, res)
        row = {"host": host, "ip": ip, "verdict": verdict, "basis": basis, "diff": "", "checked_at": recon_routes.now()}
        rows.append(row)
        print(f"{verdict:<9} {host} @ {ip} ({basis})")
        if verdict != "MATCH":
            continue
        diffs = []
        for path in paths:
            pub = recon_routes.fetch(f"https://{host}{path}", ua, headers, limiter)
            for label, hh, extra in (("Host=domain", name, {}), ("Host=ip+XFH", ip, {"X-Forwarded-Host": name})):
                got = direct_get(ip, dport, tls, name, path, hh, ua, {**headers, **extra}, limiter)
                if differs(pub, got):
                    diffs.append(f"{path} [{label}] {pub['code']}/{pub['len']}→{got['code']}/{got['len']}")
        row["diff"] = "; ".join(diffs[:12])
        for d in diffs:
            print(f"  BEDA {d}")
        print(f"  ulangi manual: curl -sk --resolve {name}:{dport}:{ip} {'https' if tls else 'http'}://{name}{'' if dport in (80, 443) else f':{dport}'}/<path>")
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="Cek IP origin di balik CDN/WAF → origin.tsv")
    ap.add_argument("target")
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--ip", action="append", default=[])
    ap.add_argument("--from", dest="sources", action="append", default=[], help="file berisi kandidat IP")
    ap.add_argument("--path", action="append", default=[], help="path tambahan untuk dibandingkan")
    ap.add_argument("--all", action="store_true", help="semua host ber-CDN; kandidat dari host saudara tanpa CDN")
    ap.add_argument("--max-ips", type=int, default=12, help="batas kandidat per host")
    ap.add_argument("--rps", type=float, default=None)
    ap.add_argument("--allow-private", action="store_true", help="izinkan IP privat/loopback (lab lokal)")
    args = ap.parse_args()
    target = os.path.abspath(args.target)
    scope = scope_check.load_scope(target)
    if scope is None:
        print("NO-SCOPE: scope.json wajib ada", file=sys.stderr)
        return 3
    if hunt_policy.read_decisions(target).get("WAF_BYPASS_ALLOWED") == "tidak":
        print("POLICY: WAF_BYPASS_ALLOWED = tidak — program melarang teknik ini", file=sys.stderr)
        return 3
    hosts = recon_routes.load_hosts(target)
    names = list(args.host)
    if args.all:
        names += [h for h, r in hosts.items() if r.get("disposition") == "LIVE" and r.get("tier") in ("P1", "P2", "P3") and host_sweep.edge_of(r)]
    if not names:
        print("beri --host <host> atau --all", file=sys.stderr)
        return 2
    given = list(args.ip)
    for src in args.sources:
        given += re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", recon_routes.read_any(src))
    if not args.allow_private:
        private = [x for x in given if not public_ip(x)]
        if private:
            print(f"dilewati (IP privat/tidak valid): {', '.join(private[:8])}")
        given = [x for x in given if public_ip(x)]
    ua, headers = hunt_net.resolve_identity(target)
    limiter = hunt_net.RateLimiter(hunt_net.resolve_rps(target, args.rps))
    rows = load_origin(target)
    for host in dict.fromkeys(names):
        if scope_check.evaluate(scope, f"https://{host}/")[0] != "in-scope":
            print(f"lewati {host}: di luar scope")
            continue
        apex = ".".join(host.split(":")[0].split(".")[-2:])
        siblings = [r.get("ip", "") for h, r in hosts.items() if h.split(":")[0].endswith(apex) and not host_sweep.edge_of(r) and r.get("ip")]
        ips = list(dict.fromkeys(given + [ip for ip in map(public_ip, siblings) if ip]))[: args.max_ips]
        if not ips:
            print(f"NO-CANDIDATE {host}: belum ada kandidat IP — cari di riwayat DNS/sertifikat/favicon, "
                  "lalu --ip; bila memang nihil tulis [ORIGIN-xx] … | NO-CANDIDATE | sumber: <≥2 sumber dicek>")
            continue
        paths = list(dict.fromkeys(args.path + blocked_paths(target, host) + list(DEFAULT_PATHS)))
        rows += check(target, host, ips, paths, ua, headers, limiter)
        save_origin(target, rows)
    print("MATCH = jalur akses, belum temuan: buktikan apa yang terbuka di baliknya, lalu tulis baris [ORIGIN-xx].")
    return 0


if __name__ == "__main__":
    sys.exit(main())
