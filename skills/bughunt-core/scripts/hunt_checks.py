#!/usr/bin/env python3
"""hunt_checks.py — pemeriksaan "seharusnya ada" untuk gate (dipakai probe_audit.py).

probe_audit.py memeriksa baris yang DITULIS agent. Modul ini memeriksa apa yang HILANG:
surface kosong, base recon belum didata, route/JS tanpa status, port dan IP origin belum
dicek, host/baris ditutup tanpa bukti, dan temuan yang menggantung di CANDIDATE.

Semua fungsi murni membaca file (tanpa jaringan) dan mengembalikan item
{file, line, kind, priority, text}.
"""

from __future__ import annotations

import os
import re

import host_sweep
import hunt_policy
import recon_routes

EV_RE = re.compile(r"\bE-(\d+)\b")
FILE_REF = re.compile(r"(?<![\w/.-])((?:[\w.-]+/)*[\w.-]+\.(?:txt|json|md|har|log|png|jpe?g|pdf|html|js|sh|tsv))\b")
CLOSED_RE = re.compile(r"\b(HIT|DEAD|N-A|N/A|FAILED|BYPASSED)\b")
OPENISH_RE = re.compile(r"\|\s*(?:OPEN|PARTIAL|TODO|PENDING|PARKED|NOT[ -]TESTED)\b", re.I)
RID_RE = re.compile(r"\bR-[0-9a-f]{6}\b")
FINAL_STATUS = {"TRIAGED", "VERIFIED", "REPORTED", "MERGED"}
DOWN_STATUS = {"NA", "N-A", "INGREDIENT", "STOP-HARD", "WITHDRAWN"}
LOW_SAMPLE = 20  # halaman konten per host yang wajib dibaseline; sisanya sampel
LIVE_TIERS = ("P1", "P2", "P3")


def item(kind: str, prio: int, text: str, file: str = "", line: int = 0) -> dict:
    return {"file": file, "line": line, "kind": kind, "priority": prio, "text": f"{kind}: {text}"}


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _token(text: str, key: str) -> bool:
    return re.search(r"(?<![\w.-])" + re.escape(key) + r"(?![\w.-])", text) is not None


def ledger_lines(target: str, strip) -> list[tuple[str, int, str]]:
    out = []
    for name in ("PROBES.md", "DEADENDS.md", "RADAR.md"):
        for i, line in enumerate(strip(_read(os.path.join(target, name))).splitlines(), 1):
            if line.strip().startswith(("-", "*", "|")):
                out.append((name, i, line.strip()))
    return out


def has_proof(target: str, line: str, evidence: dict, host: str = "") -> bool:
    """Bukti sah: `E-<n>` yang ada (dan memuat host bila diminta) atau file artifact non-kosong."""
    for n in EV_RE.findall(line):
        rec = evidence.get(f"E-{n}")
        if rec and (not host or host in ((rec.get("cmd") or "") + "\n" + (rec.get("out_head") or "")).lower()):
            return True
    base = os.path.realpath(target)
    for ref in FILE_REF.findall(line):
        p = os.path.realpath(os.path.join(base, ref))
        if p.startswith(base + os.sep) and os.path.isfile(p) and os.path.getsize(p) > 0 and os.path.basename(p) not in LEDGER_MD:
            return True
    return False


LEDGER_MD = {
    "PROBES.md", "NEXT.md", "DEADENDS.md", "RADAR.md", "HUNT_LOG.md", "PRIMITIVES.md", "FEATURES.md", "FEATURE-CARD.md",
    "INJECTION-MAP.md", "RESIDUALS.md", "RECON-NOTES.md", "PHASE0-INVENTORY.md", "PROGRAM-RULES.md", "AGENTS.md",
    "surface.txt", "hosts.tsv", "ROUTES.tsv", "ports.tsv", "origin.tsv", "scope.json", "AUDIT.json", "RECON-STATE.json",
}


def close_reason(line: str) -> str:
    """Teks penjelas di luar tag, status, tanggal, dan nama host/path pada baris tertutup."""
    cells = [c.strip() for c in line.strip("|").split("|")]
    keep = []
    for i, c in enumerate(cells):
        m = CLOSED_RE.search(c.upper())
        if m:
            keep.append(c[m.end():])
        elif i > 0:
            keep.append(c)
    text = " ".join(keep)
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}\b|\bYYYY-MM-DD\b", " ", text)
    return re.sub(r"[\s()\[\]:;,.*`_-]+", " ", text).strip()


def scan_close_reason(target: str, strip, classify) -> list[dict]:
    """Baris DEAD/N-A tanpa alasan sama sekali = klaim kosong."""
    out = []
    for i, line in enumerate(strip(_read(os.path.join(target, "PROBES.md"))).splitlines(), 1):
        s = line.strip()
        if not re.match(r"^[-*]\s*\[[A-Za-z]", s) or not re.search(r"\b(DEAD|N-A|N/A)\b", s):
            continue
        if classify(line)[0] != "closed" or EV_RE.search(s):
            continue
        if len(close_reason(s)) < 8:
            out.append(item("NO-REASON", 60, f"PROBES.md:{i} ditutup tanpa alasan/bukti — tulis hasil nyata atau E-<n>: {s[:120]}", "PROBES.md", i))
    return out


def host_touched(target: str, lines: list, host: str, evidence: dict) -> bool:
    """Host terbukti = ada baris tertutup ber-bukti (E-<n> ber-host itu / file) yang menyebutnya."""
    for _, _, line in lines:
        low = line.lower()
        if _token(low, host) and CLOSED_RE.search(line.upper()) and not OPENISH_RE.search(line):
            if has_proof(target, line, evidence, host.split(":")[0]):
                return True
    return False


def scan_host_proof(target: str, hosts: dict, lines: list, evidence: dict) -> list[dict]:
    """Host LIVE yang ditutup hanya dengan kata DEAD/N-A. Host tanpa baris = urusan HOST-UNTOUCHED."""
    out = []
    for host, r in hosts.items():
        if r.get("disposition") != "LIVE" or r.get("tier") not in LIVE_TIERS:
            continue
        named = any(_token(ln.lower(), host) and CLOSED_RE.search(ln.upper()) for _, _, ln in lines)
        if named and not host_touched(target, lines, host, evidence):
            out.append(item("HOST-PROOF", 64, f"{host} ditutup tanpa bukti — sebut E-<n> dari evidence.jsonl yang memuat host itu, atau file artifact", "PROBES.md"))
    return out


def scan_surface(target: str) -> list[dict]:
    rows = [ln for ln in _read(os.path.join(target, "surface.txt")).splitlines() if ln.strip() and not ln.startswith("#")]
    if rows:
        return []
    return [item("SURFACE-EMPTY", 100, "surface.txt kosong — belum ada yang dihunt. Isi host lewat `host_sweep.py . --from <file host> --merge`", "surface.txt")]


def scan_base(target: str, lines: list) -> list[dict]:
    state = recon_routes.load_state(target)
    out = []
    stale = recon_routes.stale_base_files(target, state)
    if stale:
        out.append(item("BASE-UNREAD", 99, f"{len(stale)} file base recon belum didata ({', '.join(stale[:6])}{'…' if len(stale) > 6 else ''}) "
                        "— jalankan `recon_routes.py ingest .`", "RECON-STATE.json"))
    for name in recon_routes.review_files(state):
        if not any(name in ln and CLOSED_RE.search(ln.upper()) and not OPENISH_RE.search(ln) for _, _, ln in lines):
            out.append(item("BASE-REVIEW", 66, f"{name} ({state['files'][name]['lines']} baris) belum ditinjau — baca isinya, uji yang relevan, "
                            f"tulis `- [BASE-xx] {name} | HIT/DEAD (hasil) | E-<n>`", "RECON-STATE.json"))
    return out


def scan_routes(target: str, lines: list, evidence: dict) -> list[dict]:
    rows = recon_routes.load_routes(target)
    if not rows:
        return []
    closed_ids = set()
    for _, _, ln in lines:
        ids = RID_RE.findall(ln)
        if ids and CLOSED_RE.search(ln.upper()) and not OPENISH_RE.search(ln) and (has_proof(target, ln, evidence) or len(close_reason(ln)) >= 8):
            closed_ids.update(ids)
    closed_rows = [ln.lower() for _, _, ln in lines if CLOSED_RE.search(ln.upper()) and not OPENISH_RE.search(ln)]

    def closed(r: dict) -> bool:
        if r["status"] in recon_routes.CLOSED or r["id"] in closed_ids:
            return True
        if r["status"] == "SAME":
            rep = rows.get(r["note"])
            return bool(rep) and rep["status"] != "SAME" and closed(rep)
        path = re.sub(r"\{\w+\}.*$|/\*+.*$", "", r["pattern"]).lower()
        return r["kind"] == "route" and len(path) > 4 and any(r["host"] in ln and path in ln for ln in closed_rows)

    out = []
    pending = [r for r in rows.values() if not closed(r)]
    open_high = [r for r in pending if r["kind"] == "route" and r["status"] == "OPEN" and r["prio"] == "high"]
    low_open: dict[str, int] = {}
    low_done: dict[str, int] = {}
    for r in rows.values():
        if r["kind"] == "route" and r["prio"] == "low":
            bucket = low_open if r in pending and r["status"] == "OPEN" else low_done
            bucket[r["host"]] = bucket.get(r["host"], 0) + 1
    low_need = sum(min(n, max(0, LOW_SAMPLE - low_done.get(h, 0))) for h, n in low_open.items())
    if open_high or low_need:
        out.append(item("ROUTE-OPEN", 88, f"{len(open_high)} kelompok route penting + {low_need} sampel halaman konten belum direquest "
                        "— jalankan `recon_routes.py probe .` (ulangi sampai 0)", "ROUTES.tsv"))
    js_open = sum(r["kind"] == "js" and r["status"] == "OPEN" for r in pending)
    if js_open:
        out.append(item("JS-OPEN", 86, f"{js_open} file JS belum dianalisis — jalankan `recon_routes.py js .` (ulangi sampai 0)", "ROUTES.tsv"))
    for r in pending:
        if r["status"] in ("LEAD", "JS-LEAD", "MANUAL"):
            hint = {"LEAD": "hunt sesuai fungsinya", "MANUAL": "uji manual sesuai write-guard",
                    "JS-LEAD": f"baca js/{r['id']}.js di sekitar flag, lacak source → sink"}[r["status"]]
            out.append(item(r["status"], 73 if r["status"] == "JS-LEAD" else 68,
                            f"{r['id']} {r['code']} {r['sample'][:120]} [{r['note'][:80]}] — {hint}, lalu tulis baris ber-ID ini", "ROUTES.tsv"))
    return out


def scan_js_inventory(target: str, hosts: dict) -> list[dict]:
    done = set(recon_routes.load_state(target).get("js_hosts") or [])
    todo = [h for h, r in hosts.items() if r.get("disposition") in ("LIVE", "SOFT-404") and r.get("tier") in LIVE_TIERS
            and (r.get("title") or "").strip() and h not in done]
    if not todo:
        return []
    return [item("JS-INVENTORY", 84, f"{len(todo)} host berhalaman HTML belum diinventaris JS-nya ({', '.join(todo[:4])}…) — jalankan `recon_routes.py js .`", "RECON-STATE.json")]


def scan_ports(target: str, hosts: dict, lines: list) -> list[dict]:
    if hunt_policy.read_decisions(target).get("PORT_SCAN_ALLOWED") == "tidak":
        return []
    import port_check  # noqa: PLC0415
    rows = port_check.load_ports(target)
    seen = {r["host"] for r in rows}
    todo = [h for h, r in hosts.items() if h.split(":")[0] not in seen and not host_sweep.edge_of(r)
            and (r.get("disposition") in ("NO-HTTP", "DEAD-UPSTREAM") or (r.get("disposition") in ("LIVE", "SOFT-404") and r.get("tier") in LIVE_TIERS))]
    out = []
    if todo:
        out.append(item("PORT-UNCHECKED", 82, f"{len(todo)} host belum dicek port-nya (termasuk NO-HTTP) — jalankan `port_check.py .`", "ports.tsv"))
    by_ip: dict[tuple, list[str]] = {}
    for r in rows:
        if r["state"] == "OPEN" and r["port"] not in ("80", "443") and r["service"] not in ("http", "https"):
            by_ip.setdefault((r["ip"], r["port"], r["service"]), []).append(r["host"])
    for (ip, port, service), names in by_ip.items():
        keys = [f"{n}:{port}" for n in names] + [f"{ip}:{port}"]
        if not any(k in ln.lower() and CLOSED_RE.search(ln.upper()) and not OPENISH_RE.search(ln) for _, _, ln in lines for k in keys):
            out.append(item("PORT-OPEN", 74, f"{keys[0]} ({ip}) {service} terbuka — cek versi/akses anonim/CVE tanpa brute force, tulis baris `{keys[0]}`", "ports.tsv"))
    return out


def scan_origin(target: str, hosts: dict, lines: list) -> list[dict]:
    if hunt_policy.read_decisions(target).get("WAF_BYPASS_ALLOWED") == "tidak":
        return []
    import origin_probe  # noqa: PLC0415
    tried: dict[str, set] = {}
    for r in origin_probe.load_origin(target):
        tried.setdefault(r["host"], set()).add(r["verdict"])
    marks = [ln.lower() for _, _, ln in lines if "[ORIGIN-" in ln.upper()]
    good = [ln for ln in marks if re.search(r"\b(?:bypassed|failed|hit|dead|n-a)\b", ln) and len(close_reason(ln)) >= 8 and not OPENISH_RE.search(ln)]
    good += [ln for ln in marks if "no-candidate" in ln and re.search(r"sumber:\s*[^|,;+]+[,;+/&]\s*\w", ln)]

    def noted(host: str) -> bool:
        parts = host.split(":")[0].split(".")
        keys = [host] + ["*." + ".".join(parts[i:]) for i in range(1, len(parts) - 1)]
        return any(re.search(r"(?<![\w.-])" + re.escape(k) + r"(?![\w.-])", ln) for ln in good for k in keys)

    todo, follow = [], []
    for h, r in hosts.items():
        if r.get("disposition") != "LIVE" or r.get("tier") not in LIVE_TIERS or not host_sweep.edge_of(r) or noted(h):
            continue
        if "MATCH" in tried.get(h, ()):
            follow.append(h)
        elif "NO-MATCH" not in tried.get(h, ()):
            todo.append((h, host_sweep.edge_of(r)))
    out = [item("ORIGIN-MATCH", 87, f"{h}: IP origin terbukti — bandingkan path terbatas lewat origin vs CDN, lalu tulis `[ORIGIN-xx] {h} | BYPASSED/FAILED (hasil) | E-<n>`", "origin.tsv") for h in follow]
    if todo:
        names = ", ".join(f"{h} ({e})" for h, e in todo[:4])
        out.append(item("ORIGIN-UNCHECKED", 80, f"{len(todo)} host di balik CDN/WAF belum dicek IP origin-nya: {names}{'…' if len(todo) > 4 else ''} "
                        "— teknik akses, boleh kecuali dilarang eksplisit: cari kandidat (riwayat DNS/sertifikat/favicon) lalu `origin_probe.py . --all --from <file ip>`", "origin.tsv"))
    return out


def front(text: str) -> dict:
    m = re.match(r"^﻿?---\s*\n(.*?)\n---", text, re.S)
    out = {}
    for line in (m.group(1) if m else "").splitlines():
        k, sep, v = line.partition(":")
        if sep and re.fullmatch(r"\w+", k.strip()):
            out[k.strip().lower()] = re.sub(r"\s+#.*$", "", v).strip()
    return out


def scan_findings(target: str) -> list[dict]:
    """CANDIDATE bukan titik akhir: naik ke TRIAGED atau turun dengan alasan."""
    folder = os.path.join(target, "findings")
    residual = _read(os.path.join(target, "RESIDUALS.md"))
    by_user = re.search(r"ACCEPTED-BY-USER:\s*\d{4}-\d{2}-\d{2}", residual)
    linked: set[str] = set()
    out = []
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if not re.match(r"^F-?\d+.*\.md$", name, re.I):
            continue
        meta = front(_read(os.path.join(folder, name)))
        linked.update(re.findall(r"P-\d+", meta.get("primitives", "")))
        status = meta.get("status", "").upper().split(" ")[0] or "TANPA-STATUS"
        if status in FINAL_STATUS:
            continue
        rel = f"findings/{name}"
        if status in DOWN_STATUS:
            if len(meta.get("closed_reason", "").strip("\"'")) < 10:
                out.append(item("FINDING-REASON", 62, f"{rel} status {status} tanpa `closed_reason:` — tulis kenapa turun (batas tidak dilanggar / chain habis + E-<n>)", rel))
            continue
        if by_user and re.search(rf"ACCEPTED:\s*{re.escape(rel)}", residual):
            continue
        out.append(item("FINDING-OPEN", 92, f"{rel} masih {status} — buktikan rung yang kosong (R4 = penyerang bisa mendapat prasyaratnya), jalankan kontrol negatif + replay, "
                        "lalu TRIAGED; bila gagal, turunkan ke INGREDIENT/NA + `closed_reason:`", rel))
    prim = _read(os.path.join(target, "PRIMITIVES.md"))
    for i, line in enumerate(prim.splitlines(), 1):
        m = re.match(r"^\s*[-*]\s*\[(P-\d+)\](.*)$", line)
        # Teks kedua = contoh bawaan template sebelum v2.5.0 (dulu tidak di-fence).
        if not m or m.group(1) in linked or "api.example.com anon bisa membuat chat" in line:
            continue
        st = re.search(r"status:\s*([A-Za-z-]+)", m.group(2), re.I)
        if not st or st.group(1).upper() not in ("CLOSED", "INGREDIENT", "NA", "N-A", "REPORTED"):
            out.append(item("PRIMITIVE-OPEN", 63, f"{m.group(1)} masih OPEN — tulis `findings/F-xx.md` (primitives: [{m.group(1)}]) atau tutup CLOSED/INGREDIENT setelah eskalasi & chain", "PRIMITIVES.md", i))
    return out


def scan_all(target: str, strip, classify, evidence: dict) -> list[dict]:
    lines = ledger_lines(target, strip)
    hosts = recon_routes.load_hosts(target)
    out = scan_surface(target)
    out += scan_base(target, lines)
    out += scan_findings(target)
    out += scan_routes(target, lines, evidence)
    out += scan_js_inventory(target, hosts)
    out += scan_ports(target, hosts, lines)
    out += scan_origin(target, hosts, lines)
    out += scan_host_proof(target, hosts, lines, evidence)
    out += scan_close_reason(target, strip, classify)
    return sorted(out, key=lambda x: -x["priority"])
