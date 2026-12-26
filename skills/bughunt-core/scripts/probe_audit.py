#!/usr/bin/env python3
"""probe_audit.py — pemeriksa deterministik ledger hunt.

Menjawab dua pertanyaan tanpa LLM:
  1. "masih ada probe yang BELUM dijalankan?"  (mode default)
  2. "probe mana yang ditutup DEAD padahal belum disapu?" (--depth)

Dipakai oleh:
  - extension `hunt-gate` (hook agent_before_settle)
  - manusia / prompt: `/hunt-gate`
  - runner: `scripts/hunt_runner.py`
  - CI / pre-report check

Pemakaian:
  python3 probe_audit.py [dir-target] [--json] [--max N] [--coverage]
  python3 probe_audit.py [dir-target] --depth [--min-mut 40]
  python3 probe_audit.py [dir-target] --hosts            # gate host (hosts.tsv dari host_sweep.py)
  python3 probe_audit.py [dir-target] --all --next 15    # semua gate + antrean kerja berikutnya

Sejak v1.6: COVERAGE-GAP, HOST-UNSWEPT/HOST-UNTOUCHED, dan QUEUE-STARVED ikut
menentukan verdict (dulu COVERAGE-GAP hanya dihitung lalu diabaikan, sehingga
ratusan host tak tersentuh tetap lolos gate).

Semantik status:
  OPEN / NOT TESTED / PARTIAL / TODO  -> pekerjaan yang masih bisa dikerjakan
  AUTH-BLOCKED                       -> residual: butuh akun yang tidak diizinkan
                                        PROGRAM-RULES. Tidak memblokir gate, tetapi
                                        TIDAK dihitung "sudah diuji".
  HIT / DEAD / N-A                   -> tertutup

Exit code:
  0 = bersih/residual (tidak ada baris OPEN/DEPTH/WALL/FEATURE yang bisa dikerjakan)
  1 = masih ada baris OPEN / NOT TESTED / PARTIAL / DEPTH / WALL / FEATURE-GAP
  2 = argumen salah
  3 = tidak ada ledger hunt di direktori itu (bukan sesi hunt; jangan diblokir)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hunt_checks  # noqa: E402

# Status yang berarti "belum selesai dan masih bisa dikerjakan".
OPEN_TOKENS = (
    "NOT TESTED",
    "NOT-TESTED",
    "UNTESTED",
    "OPEN",
    "TODO",
    "PENDING",
    "PARTIAL",
    "PARKED",  # digilir: ditunda + syarat ulang; tetap terbuka, tetapi di ujung antrean
)
# Residual: butuh kredensial/izin yang tidak tersedia. Bukan "selesai",
# tetapi juga bukan alasan memutar loop tanpa henti.
BLOCKED_TOKENS = (
    "AUTH-BLOCKED",
    "AUTH BLOCKED",
    "BLOCKED-AUTH",
    "AUTH-REQUIRED",
)
# Status yang berarti "sudah ada hasil".
CLOSED_TOKENS = (
    "HIT",
    "DEAD",
    "N-A",
    "N/A",
    "NA",
    "BYPASSED",
    "FAILED",
    "OUT-OF-SCOPE",
    "OUT OF SCOPE",
    "SCOPE-EXCLUDED",
    "SCOPE EXCLUDED",
)

LEDGER_FILES = ("PROBES.md", "INJECTION-MAP.md", "NEXT.md", "DEADENDS.md", "surface.txt")

# Baris probe yang sah: bullet dengan tag [XXX] dan minimal satu kolom status.
TAG_ROW = re.compile(r"^\s*[-*]\s*\[([A-Za-z0-9][A-Za-z0-9 _/.\-]{0,48})\]\s*(.*)$")
# Baris checklist: - [ ] / - [x]
CHECK_ROW = re.compile(r"^\s*[-*]\s*\[( |x|X)\]\s*(.*)$")
# Anotasi sweep mutasi: "MUT 24/40" / "MUT: 24/40" / "MUT 24/40 seed=123".
MUT_RE = re.compile(r"\bMUT\s*[:=]?\s*(\d+)\s*/\s*(\d+)\b", re.I)
# Kode status yang menandakan tembok akses. Kata kunci saja (token/login/auth/
# bypass) TIDAK cukup: hipotesis biasa yang DEAD dengan 400/404/500 sering
# menyebut kata itu tanpa pernah menyentuh 401/403.
WALL_STATUS_RE = re.compile(r"(?<![A-Za-z0-9-])(?:401|403|405|406|429)(?![A-Za-z0-9-])")
# Tag eksplisit tembok akses: disposisi WALL (baru) / BATAS (alias 1 versi),
# BYPASS-401/403, M12 (gate bypass 401/403), RESTRICTED-*.
WALL_TAG_RE = re.compile(
    r"\[(?:WALL|BATAS|RESTRICTED)-[A-Za-z0-9]+\]|\[BYPASS-(?:401|403)\]|\[M12\]",
    re.I,
)


def is_access_wall(text: str) -> bool:
    """True hanya bila baris benar-benar tembok akses (status 401/403/… atau tag eksplisit)."""
    return bool(WALL_STATUS_RE.search(text) or WALL_TAG_RE.search(text))


# Header tabel yang tidak boleh dianggap sebagai probe.
HEADER_HINTS = (
    "asset/endpoint",
    "status hidup",
    "kelas tuntas",
    "residual risk",
    "alasan + next probe",
    "probe",
    "hasil",
    "result",
    "status",
)


def read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def strip_fences(text: str) -> str:
    """Buang blok kode berpagar tanpa menggeser nomor baris.

    Contoh di template tidak boleh memenuhi gate, tetapi nomor baris asli harus
    tetap dipakai saat melaporkan temuan.
    """
    out = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append("")
            continue
        out.append("" if in_fence else line)
    return "\n".join(out)

def _norm(cell: str) -> str:
    s = cell.strip().strip("`*_ ")
    s = re.sub(r"\s+", " ", s).upper()
    return s


def _status_from_cell(cell: str) -> str | None:
    """Kembalikan 'open' / 'blocked' / 'closed' / None untuk satu sel status."""
    s = _norm(cell)
    if not s:
        return None

    # Placeholder template: "OPEN/HIT/DEAD/N-A" (hanya token, tanpa prosa).
    if "/" in s and re.fullmatch(r"[A-Z0-9/\-() ]+", s):
        tokens = [t.strip() for t in re.split(r"[/|]", s) if t.strip()]
        if len(tokens) >= 2 and all(
            any(tok == t or tok.startswith(t + " ") for t in OPEN_TOKENS + BLOCKED_TOKENS + CLOSED_TOKENS)
            for tok in tokens
        ):
            return "open"

    # Status gabungan "BYPASSED / FAILED / NOT TESTED" -> belum diisi.
    if s in ("BYPASSED / FAILED / NOT TESTED", "BYPASSED/FAILED/NOT TESTED"):
        return "open"

    # Token harus di awal sel, diikuti pemisah yang wajar.
    for bucket, status in (
        (OPEN_TOKENS, "open"),
        (BLOCKED_TOKENS, "blocked"),
        (CLOSED_TOKENS, "closed"),
    ):
        for t in bucket:
            if (
                s == t
                or s.startswith(t + " ")
                or s.startswith(t + "(")
                or s.startswith(t + ":")
                or s.startswith(t + " -")
                or s.startswith(t + "|")
            ):
                return status
    return None


def _is_header(cells: list[str]) -> bool:
    joined = " | ".join(_norm(c) for c in cells)
    if any(h in joined.lower() for h in HEADER_HINTS):
        return True
    if cells and all(set(c.strip()) <= set("-: ") for c in cells):
        return True
    if any("✅" in c or "🔄" in c or "⚠️" in c for c in cells):
        return True
    return False


def classify_line(line: str) -> tuple[str | None, str]:
    """Kembalikan (status, teks-bersih). status = open/blocked/closed/None."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", ">")):
        return None, stripped

    if "|" not in line and not TAG_ROW.match(line) and not CHECK_ROW.match(line):
        return None, stripped

    if re.match(r"^\s*(ACCESS_MODE|SCOPE|TARGET|BASELINE|DATE|PROGRAM|HOST)\s*:", stripped, re.I):
        return None, stripped

    m = CHECK_ROW.match(line)
    if m:
        return ("closed" if m.group(1).lower() == "x" else "open"), stripped

    cells = []
    if "|" in line:
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) >= 2 and _is_header(cells):
            return None, stripped

    found = []
    for c in cells or [stripped]:
        s = _status_from_cell(c)
        if s:
            found.append(s)
    if found:
        # Konflik open+blocked+closed: yang paling butuh perhatian menang.
        for status in ("open", "blocked", "closed"):
            if status in found:
                return status, stripped

    m = TAG_ROW.match(line)
    if m:
        return "open", stripped

    return None, stripped


def scan_probes(path: str) -> list[dict]:
    """Semua baris belum tertutup (open + blocked), dengan flag `blocked`."""
    out = []
    in_fence = False
    for i, line in enumerate(read(path).splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        status, text = classify_line(line)
        if status not in ("open", "blocked"):
            continue
        out.append(
            {
                "file": os.path.basename(path),
                "line": i,
                "text": text[:260],
                "blocked": status == "blocked",
            }
        )
    return out


def scan_injection_map(path: str) -> list[dict]:
    out = []
    in_fence = False
    for i, line in enumerate(read(path).splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or set("".join(cells)) <= set("-: "):
            continue
        row = line.upper()
        if "UNTESTED" not in row and "OPEN" not in row:
            continue
        if any(t in row for t in ("TIDAK", "TAK-YAKIN", "TAK YAKIN")):
            out.append(
                {
                    "file": os.path.basename(path),
                    "line": i,
                    "text": "INJECTION-MAP belum diprobe: " + " | ".join(cells)[:200],
                }
            )
    return out


def scan_next(path: str) -> list[dict]:
    """Ambil item di bawah heading 'Probe berikutnya' saja (bukan semua bullet)."""
    out = []
    active = False
    in_comment = False
    for i, line in enumerate(read(path).splitlines(), 1):
        s = line.strip()
        if in_comment or s.startswith("<!--"):
            if "-->" not in s:
                in_comment = True
                continue
            in_comment = False
            continue
        if s.startswith("#"):
            active = "probe berikutnya" in s.lower() or "next probe" in s.lower()
            continue
        if not active:
            continue
        if not s.startswith(("-", "*")) and not re.match(r"^\d+\.", s):
            continue
        if re.match(r"^\s*[-*]\s*\[(x|X)\]", line):
            continue
        if len(s) < 6:
            continue
        out.append(
            {
                "file": os.path.basename(path),
                "line": i,
                "text": s[:200],
                "conditional": bool(CONDITIONAL.search(s)),
            }
        )
    return out


SURFACE_TYPES = {
    "host",
    "url",
    "endpoint",
    "param",
    "js",
    "secret",
    "cname",
    "port",
}
EXCLUDED_MARKERS = ("scope-excluded", "policy-excluded", "excluded:", "out-of-scope")


def surface_key(entry: str) -> str:
    """Ambil VALUE (kolom 2) dari baris surface.txt, bukan TYPE (host/url/...)."""
    raw = entry.strip()
    if "\t" in raw:
        parts = [p.strip() for p in raw.split("\t") if p.strip()]
    else:
        parts = raw.split()
    if not parts:
        return ""
    if parts[0].lower() in SURFACE_TYPES and len(parts) >= 2:
        value = parts[1]
    else:
        value = parts[0]
    return value.lower().rstrip("/")


def _token_in(text: str, key: str) -> bool:
    return re.search(r"(?<![\w.-])" + re.escape(key) + r"(?![\w.-])", text) is not None


def _line_tested(line: str, key: str) -> bool:
    """True hanya bila key muncul di baris yang juga punya status tertutup."""
    if not _token_in(line, key):
        return False
    upper = line.upper()
    return any(re.search(r"(?<![A-Z0-9-])" + re.escape(tok) + r"(?![A-Z0-9-])", upper) for tok in CLOSED_TOKENS)


def evidence_lines(target: str) -> list[str]:
    evidence = "\n".join(
        strip_fences(read(os.path.join(target, name)))
        for name in ("PROBES.md", "DEADENDS.md", "RADAR.md")
    )
    return evidence.lower().splitlines()


HOST_KEY = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{2,5})?$")
HOST_SEARCH = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::(\d{2,5}))?(?![\w-])",
    re.I,
)
FILE_EXT = re.compile(
    r"\.(md|txt|py|js|json|html?|png|jpe?g|gif|svg|css|map|xml|php|aspx?|sh|ya?ml|log|csv|tsv|zip|apk)$",
    re.I,
)


def extract_host_key(value: str) -> str:
    """Ambil host dari host/URL/baris surface; kosong bila bukan host."""
    m = HOST_SEARCH.search(value.strip())
    if not m:
        return ""
    host = m.group(1).lower().rstrip(".")
    if FILE_EXT.search(host):
        return ""
    port = m.group(2)
    return f"{host}:{port}" if port and port not in ("80", "443") else host


def load_hosts_tsv(target: str) -> dict[str, dict]:
    """hosts.tsv dari host_sweep.py → {host: row}. Kosong bila belum ada."""
    lines = read(os.path.join(target, "hosts.tsv")).splitlines()
    if not lines:
        return {}
    header = lines[0].split("\t")
    rows = {}
    for line in lines[1:]:
        cells = line.split("\t")
        if len(cells) == len(header):
            row = dict(zip(header, cells))
            rows[row.get("host", "").lower()] = row
    return rows


def _sweep_closed(row: dict | None) -> bool:
    """Host yang ditutup oleh bukti sweep (tidak hidup / di luar scope / diblokir)."""
    return bool(row) and row.get("disposition") in (
        "NO-DNS",
        "NO-HTTP",
        "OUT-OF-SCOPE",
        "DEAD-UPSTREAM",
        "BLOCKED-PRIVATE",
    )


def _cluster_covered(row: dict | None, hosts: dict[str, dict], ev: list[str]) -> bool:
    """Anggota cluster (tier C) tercakup bila representatifnya sudah punya status tertutup."""
    if not row or row.get("tier") != "C":
        return False
    rep = next((h for h, r in hosts.items() if r.get("cluster") == row.get("cluster", "") + "*"), None)
    return bool(rep) and any(_line_tested(ln, rep) for ln in ev)


def scan_surface_coverage(target: str) -> list[dict]:
    """M17: setiap VALUE di surface.txt harus dites (status tertutup) atau di-exclude.

    NEXT.md tidak dihitung — itu antrean, bukan bukti uji.
    Menyebut host di prosa tanpa status HIT/DEAD/N-A juga belum cukup.
    Host yang ditutup sweep (NO-DNS/NO-HTTP/OOS) atau anggota cluster yang
    representatifnya sudah diuji dianggap tercakup (hosts.tsv).
    """
    surface = os.path.join(target, "surface.txt")
    if not os.path.isfile(surface):
        return []
    evidence_l = "\n".join(evidence_lines(target))
    ev = evidence_l.splitlines()
    hosts = load_hosts_tsv(target)
    out = []
    for i, line in enumerate(read(surface).splitlines(), 1):
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        key = surface_key(entry)
        if len(key) < 3:
            continue
        if any(m in evidence_l for m in (key + " " + mk for mk in EXCLUDED_MARKERS)):
            continue
        if _sweep_closed(hosts.get(key)) or _cluster_covered(hosts.get(key), hosts, ev):
            continue
        tested = any(_line_tested(ln, key) for ln in ev)
        if tested:
            continue
        out.append(
            {
                "file": "surface.txt",
                "line": i,
                "text": "COVERAGE-GAP: belum ada status tertutup untuk " + key,
            }
        )
    return out


def surface_host_keys(target: str) -> list[str]:
    """Host dari semua tipe surface, termasuk URL/endpoint/param/JS.

    Dulu baris `url https://host-baru/...` diabaikan, sehingga host yang hanya
    muncul sebagai URL tidak pernah masuk gate host.
    """
    out = []
    for line in read(os.path.join(target, "surface.txt")).splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        parts = [p.strip() for p in re.split(r"\t|\s\|\s|\s+", entry) if p.strip()]
        if not parts:
            continue
        kind = parts[0].lower()
        value = parts[1] if kind in SURFACE_TYPES and len(parts) > 1 else parts[0]
        key = extract_host_key(value)
        if key and key not in out:
            out.append(key)
    return out


def scan_hosts(target: str) -> list[dict]:
    """Gate host (v1.6): setiap host punya disposisi sweep; host LIVE unik wajib disentuh.

    - surface.txt punya host tapi hosts.tsv belum ada → HOST-SWEEP (jalankan host_sweep.py)
    - host di surface.txt tanpa baris hosts.tsv          → HOST-UNSWEPT
    - host LIVE tier P1/P2/P3 tanpa status tertutup      → HOST-UNTOUCHED (urut prioritas)
    """
    keys = surface_host_keys(target)
    if not keys:
        return []
    hosts = load_hosts_tsv(target)
    if not hosts:
        return [
            {
                "file": "hosts.tsv",
                "line": 0,
                "kind": "HOST-SWEEP",
                "priority": 100,
                "text": f"HOST-SWEEP: {len(keys)} host di surface.txt belum punya disposisi — "
                "jalankan `python3 <skills>/bughunt-core/scripts/host_sweep.py . --merge`",
            }
        ]
    ev = evidence_lines(target)
    out = []
    for key in keys:
        if key not in hosts:
            out.append({"file": "hosts.tsv", "line": 0, "kind": "HOST-UNSWEPT", "priority": 90, "text": f"HOST-UNSWEPT: {key}"})
        elif hosts[key].get("disposition") == "SOFT-404":
            out.append({"file": "hosts.tsv", "line": 0, "kind": "HOST-UNSWEPT", "priority": 90,
                        "text": f"HOST-UNSWEPT (label SOFT-404 lama, bisa SPA — jalankan host_sweep.py lagi): {key}"})
    for host, row in hosts.items():
        if row.get("disposition") != "LIVE" or row.get("tier") not in ("P1", "P2", "P3"):
            continue
        if any(_line_tested(ln, host) for ln in ev):
            continue
        prio = int(row.get("priority") or 0)
        detail = ", ".join(
            f"{k}={row[k]}" for k in ("status", "tech", "block", "title") if row.get(k)
        )
        out.append(
            {
                "file": "hosts.tsv",
                "line": 0,
                "kind": "HOST-UNTOUCHED",
                "priority": prio,
                "text": f"HOST-UNTOUCHED [{row.get('tier')} {prio}] {host} ({detail[:120]})",
            }
        )
    out.sort(key=lambda x: -x["priority"])
    return out


# Penanda ketergantungan pada user/kondisi luar (bukan sekadar kata "account" di path).
CONDITIONAL = re.compile(
    r"\b(butuh|perlu (akun|device|vpn|izin|user|kredensial)|needs?|requires?|menunggu|tunggu|nunggu|"
    r"device|emulator|vpn|kredensial|credentials?|approval|izin user|"
    r"akun[ /](test|partner|admin|nomor|baru)|(test|partner|admin|victim) account|nomor test|"
    r"only with|hanya (dengan|bila|jika|kalau)|(swiss|eu|us|ch|local) ip|egress)\b",
    re.I,
)


def scan_queue_starved(next_items: list[dict], gaps: int) -> list[dict]:
    """NEXT.md hanya berisi item bersyarat (butuh akun/device/VPN) padahal gap masih ada.

    Pola nyata: ledger menulis 5 probe 'butuh device/akun/VPN' lalu berhenti,
    sementara ratusan host belum disentuh. Antrean wajib berisi >=3 probe yang
    bisa dijalankan SEKARANG tanpa user.
    """
    if gaps <= 0:
        return []
    runnable = [x for x in next_items if not CONDITIONAL.search(x["text"])]
    if len(runnable) >= 3:
        return []
    return [
        {
            "file": "NEXT.md",
            "line": 0,
            "kind": "QUEUE-STARVED",
            "priority": 95,
            "text": f"QUEUE-STARVED: hanya {len(runnable)} probe di NEXT.md yang bisa jalan tanpa user, "
            f"padahal ada {gaps} gap — isi ulang dari `probe_audit.py . --all --next 15`; "
            "item bersyarat pindah ke 'Butuh user'",
        }
    ]


MODEL_RE = re.compile(r"^\s*MODEL:\s*\S+", re.I)
HYP_RE = re.compile(r"^\s*[-*]\s*\[HYP-[A-Za-z0-9]+\]")
SOURCED_RE = re.compile(r"\(\s*(dari|src|source)\s*:", re.I)
MODEL_MIN_CHARS = 80


def scan_understanding(target: str, min_hyp: int = 3) -> list[dict]:
    """Gate explore-first (v1.8): host P1/P2 yang disentuh wajib MODEL + ≥N HYP berasal-observasi.

    Menutup kegagalan "daftar kelas jadi batas": agent mengisi baris lantai
    (INJ-CLIENT, IV-12, ...) tanpa pernah memodelkan target. HYP tanpa
    `(dari: <observasi>)` dihitung generik dan tidak masuk hitungan.
    """
    hosts = load_hosts_tsv(target)
    if not hosts:
        return []
    lines = strip_fences(read(os.path.join(target, "PROBES.md"))).splitlines()
    lower = [ln.lower() for ln in lines]
    out = []
    for host, row in hosts.items():
        if row.get("disposition") != "LIVE" or row.get("tier") not in ("P1", "P2"):
            continue
        if not any(_token_in(ln, host) for ln in lower):
            continue  # belum disentuh → urusan HOST-UNTOUCHED, bukan UNDERSTAND
        has_model = any(
            MODEL_RE.match(ln) and _token_in(ln.lower(), host) and len(ln.strip()) >= MODEL_MIN_CHARS
            for ln in lines
        )
        hyps = [ln for ln in lines if HYP_RE.match(ln) and _token_in(ln.lower(), host)]
        sourced = [ln for ln in hyps if SOURCED_RE.search(ln)]
        reasons = []
        if not has_model:
            reasons.append(f"belum ada `MODEL: {host} …` (≥{MODEL_MIN_CHARS} karakter)")
        if len(sourced) < min_hyp:
            generic = len(hyps) - len(sourced)
            reasons.append(
                f"HYP berasal-observasi {len(sourced)}/{min_hyp}"
                + (f" ({generic} HYP tanpa `(dari: …)` = generik)" if generic else "")
            )
        if reasons:
            prio = int(row.get("priority") or 0)
            out.append(
                {
                    "file": "PROBES.md",
                    "line": 0,
                    "kind": "UNDERSTAND",
                    "priority": prio,
                    "text": f"UNDERSTAND [{row.get('tier')} {prio}] {host}: " + "; ".join(reasons)
                    + " — OBSERVE (view-source/JS/source map/GTM/flow/spec) → MODEL → HYP (methods/explore-first.md)",
                }
            )
    out.sort(key=lambda x: -x["priority"])
    return out


PRIM_ID_RE = re.compile(r"^\s*[-*]\s*\[(P-\d+)\]")
ESC_ID_RE = re.compile(r"^\s*[-*]\s*\[(ESC-(\d+)-\d+)\]")
EV_ID_RE = re.compile(r"\bE-(\d+)\b")
HOST_TOKEN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
PATH_TOKEN_RE = re.compile(r"(/[A-Za-z0-9._~?=-]{3,})")
ESC_OK = {"HIT", "DEAD", "N-A", "BUTUH-IZIN"}


def _prim_rows(target: str) -> list[dict]:
    """Baca PRIMITIVES.md: satu baris per P-xx (id, ev, status)."""
    path = os.path.join(target, "PRIMITIVES.md")
    if not os.path.isfile(path):
        return []
    rows = []
    for i, line in enumerate(strip_fences(read(path)).splitlines(), 1):
        m = PRIM_ID_RE.match(line)
        if not m:
            continue
        evs = [f"E-{n}" for n in EV_ID_RE.findall(line)]
        sm = re.search(r"\|\s*status:\s*([^|\n]+)", line, re.I)
        rows.append(
            {
                "id": m.group(1),
                "line": i,
                "text": line.strip()[:240],
                "ev": evs,
                "status": sm.group(1).strip().upper() if sm else "",
            }
        )
    return rows


def _esc_rows(target: str) -> list[dict]:
    """Baca baris [ESC-xx-n] beserta status (HIT/DEAD/N-A/BUTUH-IZIN)."""
    path = os.path.join(target, "PRIMITIVES.md")
    if not os.path.isfile(path):
        return []
    rows = []
    for i, line in enumerate(strip_fences(read(path)).splitlines(), 1):
        m = ESC_ID_RE.match(line)
        if not m:
            continue
        sm = re.search(r"\|\s*status:\s*([^|\n]+)", line, re.I)
        rows.append(
            {
                "id": m.group(1),
                "pid": f"P-{int(m.group(2)):02d}" if m.group(2).isdigit() else None,
                "line": i,
                "text": line.strip()[:240],
                "status": sm.group(1).strip().upper() if sm else "",
            }
        )
    return rows


def scan_primitives(target: str) -> list[dict]:
    """HIT/ANOM di PROBES yang belum dirujuk baris P-xx mana pun.

    Ledger lama tanpa `PRIMITIVES.md` dulu langsung `return []` sehingga gate
    hanya bilang INCOMPLETE-LEDGER tanpa antrean. Sekarang satu item PRIMITIVE
    prioritas tinggi menunjuk `hunt_init.py <dir> --upgrade`.
    """
    body = strip_fences(read(os.path.join(target, "PROBES.md")))
    hit_rows: list[tuple[int, str]] = []
    for i, line in enumerate(body.splitlines(), 1):
        s = line.strip()
        if not (s.startswith("|") or re.match(r"^-\s*\[", s)):
            continue
        if re.search(r"\b(HIT|ANOM)\b", s, re.I):
            hit_rows.append((i, s))
    if not os.path.isfile(os.path.join(target, "PRIMITIVES.md")):
        if not hit_rows:
            return []
        return [
            {
                "file": "PRIMITIVES.md",
                "line": 0,
                "kind": "PRIMITIVE",
                "priority": 85,
                "text": "PRIMITIVES.md belum ada — jalankan `hunt_init.py <dir> --upgrade` "
                        f"lalu catat {len(hit_rows)} baris HIT/ANOM sebagai P-xx",
            }
        ]
    prims = _prim_rows(target)
    ev_covered = {e for p in prims for e in p["ev"]}
    prim_text = " \n ".join(p["text"].lower() for p in prims)
    out = []
    for i, row in hit_rows:
        evs = [f"E-{n}" for n in EV_ID_RE.findall(row)]
        if evs and any(e in ev_covered for e in evs):
            continue
        hosts = [h.lower() for h in HOST_TOKEN_RE.findall(row)]
        paths = [p.lower() for p in PATH_TOKEN_RE.findall(row) if not p.startswith("/www.")]
        if hosts and any(h in prim_text for h in hosts):
            if (not paths) or any(p in prim_text for p in paths):
                continue
        out.append(
            {
                "file": "PROBES.md",
                "line": i,
                "kind": "PRIMITIVE",
                "priority": 65,
                "text": f"PRIMITIVE [PROBES.md:{i}] baris HIT/ANOM belum punya P-xx di PRIMITIVES.md: {row[:160]}",
            }
        )
    return out


def scan_escalation(target: str) -> list[dict]:
    """P-xx tanpa anak tangga ESC-xx-n, atau anak tangga yang belum berstatus."""
    prims = _prim_rows(target)
    if not prims:
        return []
    escs = _esc_rows(target)
    out = []
    for p in prims:
        mine = [e for e in escs if e["pid"] == p["id"]]
        if not mine:
            out.append(
                {
                    "file": "PRIMITIVES.md",
                    "line": p["line"],
                    "kind": "ESCALATE",
                    "priority": 64,
                    "text": f"ESCALATE [{p['id']}] belum ada anak tangga ESC-{p['id'].split('-')[1]}-n "
                            f"(wajib eskalasi & chain sebelum triage klaim)",
                }
            )
            continue
        bad = [e for e in mine if e["status"] not in ESC_OK]
        if bad:
            ids = ", ".join(e["id"] for e in bad[:4])
            out.append(
                {
                    "file": "PRIMITIVES.md",
                    "line": p["line"],
                    "kind": "ESCALATE",
                    "priority": 64,
                    "text": f"ESCALATE [{p['id']}] anak tangga belum berstatus: {ids} "
                            f"(HIT/DEAD/N-A/BUTUH-IZIN)",
                }
            )
    return out


def hit_origin(target: str) -> dict:
    """Hitung HIT per asal: HYP/ANOM/NOV (pemahaman) vs lantai kelas. Sinyal kekakuan hunt."""
    counts = {"hyp": 0, "anom": 0, "nov": 0, "floor": 0}
    for line in strip_fences(read(os.path.join(target, "PROBES.md"))).splitlines():
        if not re.search(r"\|\s*HIT\b", line, re.I):
            continue
        m = TAG_ROW.match(line)
        tag = m.group(1).upper() if m else ""
        key = "hyp" if tag.startswith("HYP-") else "anom" if tag.startswith("ANOM-") else "nov" if tag.startswith("NOV-") else "floor"
        counts[key] += 1
    return counts


def _mut_annotation(text: str) -> tuple[int, int] | None:
    m = MUT_RE.search(text)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def load_evidence(target: str) -> dict[str, dict]:
    """Peta E-<n> → record evidence.jsonl (record tanpa id diabaikan)."""
    path = os.path.join(target, "evidence.jsonl")
    out: dict[str, dict] = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                rid = str(rec.get("id") or "").strip().upper()
                if rid:
                    out[rid] = rec
    except OSError:
        pass
    return out


def _record_hay(rec: dict) -> str:
    return ((rec.get("cmd") or "") + "\n" + (rec.get("out_head") or "")).lower()


def _record_matches(rec: dict, host: str, path: str) -> bool:
    hay = _record_hay(rec)
    host_ok = (not host) or host.lower() in hay
    path_ok = (not path) or path.lower() in hay
    return host_ok and path_ok


def _refs_in(text: str) -> list[str]:
    return [f"E-{n}" for n in EV_ID_RE.findall(text)]


def _refs_match(text: str, evidence: dict[str, dict]) -> bool:
    hosts = [h.lower() for h in HOST_TOKEN_RE.findall(text)]
    paths = [p.lower() for p in PATH_TOKEN_RE.findall(text)]
    if not hosts and not paths:
        return any(rid.upper() in evidence for rid in _refs_in(text))
    for rid in _refs_in(text):
        rec = evidence.get(rid.upper())
        if not rec:
            continue
        if any(_record_matches(rec, h, p) for h in hosts for p in (paths or [""])):
            return True
    return False


WALL_ALIAS_RE = re.compile(r"\[BATAS-[A-Za-z0-9]+\]", re.I)
WALL_DISPO_RE = re.compile(r"^\s*[-*]\s*\[(?:WALL|BATAS)-[A-Za-z0-9]+\]", re.I)
WALL_STATUS = ("BYPASSED", "FAILED", "WAF-WALL", "AUTH-BLOCKED")


def deprecated_wall_tags(target: str) -> list[int]:
    """Baris yang masih memakai tag lama `[BATAS-xx]` (alias WALL 1 versi)."""
    body = strip_fences(read(os.path.join(target, "PROBES.md")))
    return [i for i, line in enumerate(body.splitlines(), 1) if WALL_ALIAS_RE.search(line)]


def scan_batas(target: str) -> list[dict]:
    """Setiap tembok akses 401/403/405/406/429 wajib disposisi `[WALL-xx]` ber-evidence.

    Tembok akses dikenali dari (a) kode status 401/403/405/406/429 di teks
    hasil/status, ATAU (b) tag eksplisit: `[WALL-xx]`/`[BATAS-xx]` (alias),
    `[BYPASS-401/403]`, `[M12]`, `[RESTRICTED-xx]`. Kata kunci seperti
    "token"/"login"/"auth" TIDAK cukup.

    - Baris `[WALL-…]` tanpa status jelas / tanpa `E-<n>` / E tidak cocok
      host-path / klaim `MUT n/N` melebihi jumlah record → item.
    - Baris DEAD/FAILED pada tembok akses tanpa rujukan WALL → item.
    """
    path = os.path.join(target, "PROBES.md")
    body = strip_fences(read(path))
    evidence = load_evidence(target)
    out = []
    for i, line in enumerate(body.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        has_batas = bool(WALL_DISPO_RE.search(s))
        if has_batas:
            upper = s.upper()
            if "OPEN" in upper and not any(st in upper for st in WALL_STATUS):
                out.append(
                    {
                        "file": "PROBES.md",
                        "line": i,
                        "kind": "WALL",
                        "priority": 78,
                        "text": s[:240],
                        "reason": "WALL belum berdisposisi (OPEN)",
                    }
                )
                continue
            if not any(st in upper for st in WALL_STATUS):
                out.append(
                    {
                        "file": "PROBES.md",
                        "line": i,
                        "kind": "WALL",
                        "priority": 78,
                        "text": s[:240],
                        "reason": "status WALL tidak dikenal (BYPASSED/FAILED/WAF-WALL/AUTH-BLOCKED)",
                    }
                )
                continue
            refs = _refs_in(s)
            if not refs:
                out.append(
                    {
                        "file": "PROBES.md",
                        "line": i,
                        "kind": "WALL",
                        "priority": 78,
                        "text": s[:240],
                        "reason": "WALL tanpa E-<n> (evidence tidak bisa diaudit)",
                    }
                )
                continue
            if not _refs_match(s, evidence):
                out.append(
                    {
                        "file": "PROBES.md",
                        "line": i,
                        "kind": "WALL",
                        "priority": 78,
                        "text": s[:240],
                        "reason": "E-<n> tidak ada / host-path record tidak cocok dengan baris WALL",
                    }
                )
                continue
            mut = _mut_annotation(s)
            if mut and mut[0] > len(set(refs)):
                out.append(
                    {
                        "file": "PROBES.md",
                        "line": i,
                        "kind": "WALL",
                        "priority": 78,
                        "text": s[:240],
                        "reason": f"klaim MUT {mut[0]}/{mut[1]} tetapi record evidence hanya {len(set(refs))}",
                    }
                )
            continue

        status, text = classify_line(line)
        if status != "closed":
            continue
        if not is_access_wall(text):
            continue
        if not re.search(r"\b(DEAD|FAILED)\b", text, re.I):
            continue
        if _mut_annotation(text):
            continue  # legacy sweep: diperiksa scan_depth
        # baris yang merujuk disposisi WALL (bukan baris disposisi itu sendiri) sah
        if re.search(r"lihat\s+\[?(?:WALL|BATAS)-|→\s*\[?(?:WALL|BATAS)-|(?:WALL|BATAS)-\d+\s*\|", text, re.I):
            continue
        out.append(
            {
                "file": "PROBES.md",
                "line": i,
                "kind": "WALL",
                "priority": 72,
                "text": text[:240],
                "reason": "tembok akses ditutup tanpa disposisi [WALL-xx] ber-E-<n>",
            }
        )
    return out


# Alias 1 versi: pemanggil lama tetap jalan.
scan_walls = scan_batas


def scan_depth(target: str, min_mut: int = 40) -> list[dict]:
    """Validasi klaim sweep MUT pada tembok akses: selesai, target wajar, evidence cukup.

    Hanya baris yang benar-benar tembok akses (401/403/405/406/429 atau tag
    eksplisit) yang diperiksa — sweep MUT tidak berlaku untuk baris 400/404/500.
    `MUT` bukan default; fungsi ini hanya memeriksa klaim yang sudah ditulis.
    `min_mut` dipertahankan untuk kompatibilitas CLI; nilai kecil sah selama
    record evidence mencukupi.
    """
    path = os.path.join(target, "PROBES.md")
    body = strip_fences(read(path))
    evidence = load_evidence(target)
    out = []
    for i, line in enumerate(body.splitlines(), 1):
        status, text = classify_line(line)
        if status != "closed":
            continue
        if not is_access_wall(text):
            continue
        mut = _mut_annotation(text)
        if mut is None:
            continue
        done, planned = mut
        refs = set(_refs_in(text))
        reason = ""
        if planned < 1 or done > planned:
            reason = f"anotasi MUT tidak masuk akal: {done}/{planned}"
        elif done < planned:
            reason = f"sweep belum selesai: {done}/{planned}"
        elif done > len(refs):
            reason = f"klaim MUT {done}/{planned} tetapi record evidence hanya {len(refs)}"
        if reason:
            out.append(
                {
                    "file": "PROBES.md",
                    "line": i,
                    "text": text[:240],
                    "reason": reason,
                }
            )
    return out


NOVELTY_RE = re.compile(r"NOVELTY:\s*(\d+)\s*/\s*(\d+)\s+seed=([0-9a-fA-F]{4,})")
def novelty_signal(target: str) -> dict:
    """Open-set pass = sinyal kekakuan, bukan syarat PASS."""
    body = strip_fences(read(os.path.join(target, "PROBES.md")))
    m = NOVELTY_RE.search(body)
    rows = len(re.findall(r"^\s*[-*]\s*\[NOV-", body, re.M))
    declared = int(m.group(1)) if m else 0
    total = int(m.group(2)) if m else 0
    return {
        "declared": declared,
        "total": total,
        "rows": rows,
        "ok": bool(m) and declared >= 20 and total >= 20 and rows >= 20,
    }


FEAT_ROW = re.compile(r"^\|\s*(FEAT-\d+)\s*\|")
FEAT_EXEMPT = {"AUTH-GATED", "NAV-ONLY", "DEAD"}
FEAT_CARD_REQUIRED = ("HAPPY", "BATAS")
CARD_START = re.compile(r"^#{2,4}\s+(FEAT-\d+)")
CARD_SLOT = re.compile(r"^\s*[-*]\s*(HAPPY|BATAS|OTHER|WEIRD|HIDDEN|AUTH)\s*[:\-|]\s*(.*)$", re.I)


def parse_features(target: str) -> list[dict]:
    """Baca baris `| FEAT-xxx | … |` dari FEATURES.md (abaikan contoh ber-#)."""
    path = os.path.join(target, "FEATURES.md")
    if not os.path.isfile(path):
        return []
    out = []
    for i, line in enumerate(read(path).splitlines(), 1):
        s = line.strip()
        if not FEAT_ROW.match(s):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 10:
            continue
        out.append(
            {
                "id": cells[0],
                "host": cells[1].lower(),
                "page": cells[2],
                "lens": cells[3].lower(),
                "kind": cells[4].lower(),
                "label": cells[5],
                "target": cells[6],
                "interest": cells[7].lower(),
                "status": cells[8].upper(),
                "evidence": cells[9],
                "line": i,
            }
        )
    return out


def _feature_path(feature: dict) -> str:
    tgt = feature.get("target", "")
    m = re.search(r"(/[A-Za-z0-9._~?=&{}%-]{2,})", tgt)
    return m.group(1) if m else ""


def _slot_ok(slot_text: str, feature: dict, evidence: dict[str, dict]) -> bool:
    refs = _refs_in(slot_text)
    if not refs:
        return False
    path = _feature_path(feature)
    host = "" if feature.get("host") in ("-", "") else feature["host"]
    for rid in refs:
        rec = evidence.get(rid.upper())
        if rec and _record_matches(rec, host, path):
            return True
    return False


def scan_feature_gap(target: str) -> list[dict]:
    """App P1/P2 yang disentuh wajib punya minimal satu baris lensa `rendered`."""
    hosts = load_hosts_tsv(target)
    if not hosts:
        return []
    features = parse_features(target)
    rendered = {f["host"] for f in features if f["lens"] == "rendered"}
    probes = strip_fences(read(os.path.join(target, "PROBES.md"))).lower()
    out = []
    for host, row in hosts.items():
        if row.get("disposition") != "LIVE" or row.get("tier") not in ("P1", "P2"):
            continue
        if not _token_in(probes, host):
            continue  # belum disentuh → urusan HOST-UNTOUCHED
        tech = (row.get("tech") or "").lower()
        is_app = bool((row.get("title") or "").strip()) or any(
            t in tech for t in ("react", "next", "vue", "angular", "svelte", "nuxt", "wordpress",
                               "laravel", "django", "flask", "spring", "rails", "shopify")
        )
        if not is_app or host in rendered:
            continue
        out.append(
            {
                "file": "FEATURES.md",
                "line": 0,
                "kind": "FEATURE-GAP",
                "priority": 76,
                "text": f"FEATURE-GAP [{row.get('tier')}] {host}: belum ada baris lensa `rendered`"
                        " — harvest DOM ter-render (feature_harvest.py) sebelum MODEL/lantai kelas",
            }
        )
    out.sort(key=lambda x: -x["priority"])
    return out


def _parse_cards(target: str) -> dict[str, str]:
    """Kembalikan {FEAT-id: blok teks kartu} dari FEATURE-CARD.md."""
    path = os.path.join(target, "FEATURE-CARD.md")
    if not os.path.isfile(path):
        return {}
    cards: dict[str, list[str]] = {}
    cur = ""
    for line in read(path).splitlines():
        m = CARD_START.match(line.strip())
        if m:
            cur = m.group(1).upper()
            cards.setdefault(cur, [])
        if cur:
            cards[cur].append(line)
    return {k: "\n".join(v) for k, v in cards.items()}


def scan_feature_cards(target: str) -> list[dict]:
    """Fitur high-interest yang belum dikartu / slot HAPPY+BATAS belum ber-evidence."""
    features = parse_features(target)
    if not features:
        return []
    cards = _parse_cards(target)
    evidence = load_evidence(target)
    out = []
    for f in features:
        if f["interest"] != "high" or f["kind"] in ("nav", "link"):
            continue
        if f["status"] in FEAT_EXEMPT:
            continue
        card = cards.get(f["id"].upper(), "")
        if not card:
            out.append(
                {
                    "file": "FEATURES.md",
                    "line": f["line"],
                    "kind": "FEATURE-CARD",
                    "priority": 74,
                    "text": f"FEATURE-CARD {f['id']} {f['label']} ({f['host']} {f['target']}): "
                            "belum ada kartu (HAPPY + BATAS) di FEATURE-CARD.md",
                }
            )
            continue
        missing = []
        for slot in FEAT_CARD_REQUIRED:
            slot_text = ""
            for line in card.splitlines():
                sm = CARD_SLOT.match(line)
                if sm and sm.group(1).upper() == slot:
                    slot_text = line
                    break
                if line.strip().startswith("|"):
                    cells = [c.strip() for c in line.strip().strip("|").split("|")]
                    if cells and cells[0].upper() == slot:
                        slot_text = " | ".join(cells)
                        break
            if not slot_text:
                missing.append(f"{slot} tidak ada")
                continue
            upper = slot_text.upper()
            if any(tok in upper for tok in ("OPEN", "PARTIAL", "TODO", "NOT TESTED")):
                missing.append(f"{slot} belum ditutup")
                continue
            if not _slot_ok(slot_text, f, evidence):
                missing.append(f"{slot} tanpa E-<n> yang cocok")
        if missing:
            out.append(
                {
                    "file": "FEATURE-CARD.md",
                    "line": 0,
                    "kind": "FEATURE-CARD",
                    "priority": 74,
                    "text": f"FEATURE-CARD {f['id']} {f['label']}: " + "; ".join(missing),
                }
            )
    return out


def feature_queue(target: str) -> list[dict]:
    """Antrean fitur: high-interest belum dikartu, lalu medium belum diuji."""
    features = parse_features(target)
    cards = _parse_cards(target)
    out = []
    for f in features:
        if f["status"] in FEAT_EXEMPT or f["kind"] in ("nav",):
            continue
        if f["interest"] == "high" and f["id"].upper() not in cards:
            out.append(
                {
                    "file": "FEATURES.md",
                    "line": f["line"],
                    "kind": "FEATURE-QUEUE",
                    "priority": 70,
                    "text": f"KARTU {f['id']} {f['label']} ({f['host']} {f['target']}) — "
                            "HAPPY + BATAS dalam satu batch",
                }
            )
        elif f["interest"] == "medium" and f["status"] == "NEW":
            out.append(
                {
                    "file": "FEATURES.md",
                    "line": f["line"],
                    "kind": "FEATURE-QUEUE",
                    "priority": 50,
                    "text": f"UJI {f['id']} {f['label']} ({f['host']} {f['target']})",
                }
            )
    return out


# Item yang membuka permukaan baru: satu perintah menutup banyak item, jadi didahulukan.
SETUP_KINDS = ("SURFACE-EMPTY", "BASE-UNREAD", "HOST-SWEEP", "HOST-UNSWEPT", "ROUTE-OPEN", "JS-OPEN", "JS-INVENTORY",
               "PORT-UNCHECKED", "ORIGIN-UNCHECKED")
BREADTH_KINDS = ("HOST-UNTOUCHED", "LEAD", "JS-LEAD", "MANUAL", "PORT-OPEN", "ORIGIN-MATCH", "BASE-REVIEW", "HOST-PROOF", "COVERAGE")
SETUP_MAX = 4
PER_HOST = 3


def _item_host(it: dict) -> str:
    m = HOST_SEARCH.search(re.sub(r"[\w.-]+\.(?:md|txt|tsv|json|py|js)\b", " ", it.get("text", "")))
    return m.group(1).lower() if m else ""


def _spread(items: list[dict]) -> list[dict]:
    """Selang-seling antar host, urutan dalam satu host tetap."""
    lanes: dict[str, list[dict]] = {}
    for it in items:
        lanes.setdefault(_item_host(it), []).append(it)
    out: list[dict] = []
    while lanes:
        for h in list(lanes):
            out.append(lanes[h].pop(0))
            if not lanes[h]:
                del lanes[h]
    return out


def build_queue(focus: list[dict], wide: list[dict], n: int) -> list[dict]:
    """Antrean bergilir: 2 item pendalaman lalu 1 item permukaan lain, maks. PER_HOST item per host.

    Tanpa ini satu host dengan 20 hipotesis memenuhi antrean dan 30 host lain tidak pernah muncul.
    """
    setup, breadth = [], []
    for it in wide:
        (setup if it["kind"] in SETUP_KINDS else breadth).append(it)
    setup.sort(key=lambda x: -x.get("priority", 0))
    parked = [it for it in focus if "PARKED" in it.get("text", "")]
    focus = [it for it in focus if "PARKED" not in it.get("text", "")]
    breadth = _spread(sorted(breadth, key=lambda x: -x.get("priority", 0)))
    out, late = setup[:SETUP_MAX], setup[SETUP_MAX:]
    used: dict[str, int] = {}
    fi = bi = slot = 0
    while (fi < len(focus) or bi < len(breadth)) and len(out) < n:
        wide_turn = slot % 3 == 2
        slot += 1
        if (wide_turn and bi < len(breadth)) or fi >= len(focus):
            out.append(breadth[bi])
            bi += 1
            continue
        it = focus[fi]
        fi += 1
        host = _item_host(it)
        if host and used.get(host, 0) >= PER_HOST:
            late.append(it)
            slot -= 1
            continue
        used[host] = used.get(host, 0) + 1
        out.append(it)
    return (out + late + focus[fi:] + parked)[:n]


def main() -> int:
    p = argparse.ArgumentParser(description="Audit ledger hunt (deterministik).")
    p.add_argument("target", nargs="?", default=".")
    p.add_argument("--json", action="store_true", dest="as_json")
    p.add_argument("--max", type=int, default=20, dest="max_items")
    p.add_argument("--coverage", action="store_true", help="ikut audit surface.txt (M17)")
    p.add_argument("--depth", action="store_true", help="audit tembok akses: disposisi [WALL-xx] + klaim MUT")
    p.add_argument("--min-mut", type=int, default=40, help="(kompatibilitas) tidak lagi menjadi minimum wajib")
    p.add_argument("--strict", action="store_true", help="AUTH-BLOCKED dihitung sebagai blocker (lama)")
    p.add_argument("--hosts", action="store_true", help="gate host: hosts.tsv (host_sweep.py) + host LIVE unik disentuh")
    p.add_argument("--understand", action="store_true", help="gate explore-first: host P1/P2 tersentuh wajib MODEL + ≥N HYP")
    p.add_argument("--min-hyp", type=int, default=3, help="minimum HYP berasal-observasi per host P1/P2")
    p.add_argument("--primitives", action="store_true", help="gate PRIMITIVE/ESCALATE: HIT/ANOM → P-xx + tangga eskalasi berstatus")
    p.add_argument("--features", action="store_true", help="gate FEATURE-GAP + kartu HAPPY/BATAS (FEATURES.md)")
    p.add_argument("--checks", action="store_true", help="gate hal yang hilang: base recon, route/JS, port, origin, temuan (hunt_checks.py)")
    p.add_argument("--all", action="store_true", help="= --coverage --depth --hosts --understand --primitives --features --checks")
    p.add_argument("--next", type=int, default=0, metavar="N", help="cetak N item antrean kerja berikutnya (urut prioritas)")
    args = p.parse_args()
    if args.all:
        args.coverage = args.depth = args.hosts = args.understand = args.primitives = args.features = args.checks = True

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"direktori tidak ditemukan: {target}", file=sys.stderr)
        return 2

    present = [f for f in LEDGER_FILES if os.path.isfile(os.path.join(target, f))]
    if not present:
        if args.as_json:
            print(json.dumps({"verdict": "no-ledger", "open_count": 0, "blocked_count": 0}))
        else:
            ledger_list = ", ".join(LEDGER_FILES)
            print(f"NO-LEDGER: tidak ada {ledger_list} di {target}")
        return 3

    probes = scan_probes(os.path.join(target, "PROBES.md"))
    open_items = [x for x in probes if not x.get("blocked")]
    blocked_items = [x for x in probes if x.get("blocked")]
    open_items += scan_injection_map(os.path.join(target, "INJECTION-MAP.md"))
    next_items = scan_next(os.path.join(target, "NEXT.md"))
    runnable_next = [
        x for x in next_items
        if not x.get("conditional") and not CONDITIONAL.search(x.get("text", ""))
    ]
    depth_items = scan_depth(target, args.min_mut) if args.depth else []
    wall_items = scan_batas(target) if args.depth else []
    deprecations = deprecated_wall_tags(target) if args.depth else []

    coverage_items: list[dict] = []
    if args.coverage:
        coverage_items = scan_surface_coverage(target)
    host_items = scan_hosts(target) if args.hosts else []
    # Host yang sudah dilaporkan HOST-* tidak diulang sebagai COVERAGE-GAP.
    host_names = {it["text"].split()[-1] if it["kind"] == "HOST-UNSWEPT" else "" for it in host_items}
    host_names |= {re.sub(r"^HOST-UNTOUCHED \[[^\]]*\] (\S+).*$", r"\1", it["text"]) for it in host_items}
    if host_items and host_items[0]["kind"] == "HOST-SWEEP":
        host_names |= set(surface_host_keys(target))
    coverage_items = [c for c in coverage_items if c["text"].rsplit(" ", 1)[-1] not in host_names]
    understand_items = scan_understanding(target, args.min_hyp) if args.understand else []
    primitive_items = scan_primitives(target) if args.primitives else []
    escalate_items = scan_escalation(target) if args.primitives else []
    feature_items = (scan_feature_gap(target) + scan_feature_cards(target)) if args.features else []
    fqueue = feature_queue(target) if args.features else []
    check_items = hunt_checks.scan_all(target, strip_fences, classify_line, load_evidence(target)) if args.checks else []
    novelty = novelty_signal(target)
    origin = hit_origin(target)
    gaps = (
        len(open_items) + len(depth_items) + len(coverage_items) + len(host_items)
        + len(understand_items) + len(primitive_items) + len(escalate_items)
        + len(wall_items) + len(feature_items) + len(check_items)
    )
    starved = scan_queue_starved(next_items, gaps)

    work = (
        open_items or depth_items or coverage_items or host_items or understand_items
        or primitive_items or escalate_items or wall_items or feature_items or check_items
        or starved or runnable_next
    )
    verdict = "blocked" if work else ("residual" if blocked_items else "clean")
    if args.strict and blocked_items:
        verdict = "blocked"

    queue: list[dict] = []
    if args.next:
        by_kind = lambda *k: [it for it in check_items if it["kind"] in k]  # noqa: E731
        focus = by_kind("FINDING-OPEN") + wall_items + feature_items + fqueue
        focus += [dict(it, kind="QUEUE") for it in starved]
        focus += [dict(it, kind="PROBE-OPEN") for it in open_items]
        focus += [dict(it, kind="PROBE-NEXT") for it in runnable_next]
        focus += understand_items + primitive_items + escalate_items
        focus += by_kind("PRIMITIVE-OPEN", "FINDING-REASON")
        focus += [dict(it, kind="DEPTH", text=f"{it['reason']}: {it['text']}") for it in depth_items]
        focus += by_kind("NO-REASON")
        wide = host_items + by_kind(*SETUP_KINDS, *BREADTH_KINDS)
        wide += [dict(it, kind="COVERAGE", priority=20) for it in coverage_items]
        queue = build_queue(focus, wide, args.next)

    check_kinds: dict[str, int] = {}
    for it in check_items:
        check_kinds[it["kind"]] = check_kinds.get(it["kind"], 0) + 1

    result = {
        "verdict": verdict,
        "open_count": len(open_items),
        "blocked_count": len(blocked_items),
        "coverage_count": len(coverage_items),
        "host_count": len(host_items),
        "understand_count": len(understand_items),
        "primitive_count": len(primitive_items),
        "escalate_count": len(escalate_items),
        "hit_origin": origin,
        "novelty": novelty,
        "starved": bool(starved),
        "depth_count": len(depth_items),
        "wall_count": len(wall_items),
        "deprecations": deprecations,
        "feature_count": len(feature_items),
        "feature_queue_count": len(fqueue),
        "check_count": len(check_items),
        "check_kinds": check_kinds,
        "next_count": len(next_items),
        "next_runnable": len(runnable_next),
        "open_items": open_items[: args.max_items],
        "blocked_items": blocked_items[: args.max_items],
        "coverage_items": coverage_items[: args.max_items],
        "host_items": host_items[: args.max_items],
        "understand_items": understand_items[: args.max_items],
        "primitive_items": primitive_items[: args.max_items],
        "escalate_items": escalate_items[: args.max_items],
        "depth_items": depth_items[: args.max_items],
        "wall_items": wall_items[: args.max_items],
        "feature_items": feature_items[: args.max_items],
        "check_items": check_items[: args.max_items],
        "next_items": next_items[: args.max_items],
        "queue": queue,
    }

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"LEDGER: {', '.join(present)}")
        print(
            f"OPEN: {len(open_items)} | BLOCKED-AUTH: {len(blocked_items)} | "
            f"COVERAGE-GAP: {len(coverage_items)} | HOST: {len(host_items)} | UNDERSTAND: {len(understand_items)} | "
            f"PRIMITIVE: {len(primitive_items)} | ESCALATE: {len(escalate_items)} | "
            f"DEPTH: {len(depth_items)} | WALL: {len(wall_items)} | FEATURE: {len(feature_items)} | "
            f"CHECK: {len(check_items)} | NEXT: {len(next_items)}" + (" | QUEUE-STARVED" if starved else "")
        )
        total_hit = sum(origin.values())
        if total_hit:
            explore = origin["hyp"] + origin["anom"] + origin["nov"]
            print(
                f"HIT-ORIGIN: HYP {origin['hyp']} · ANOM {origin['anom']} · NOV {origin['nov']} · lantai {origin['floor']}"
                + ("  ⚠ semua HIT dari lantai kelas — hunt mungkin terlalu kaku, kembali ke OBSERVE" if not explore else "")
            )
        print(
            f"NOVELTY: {novelty['declared']}/{novelty['total']} baris={novelty['rows']}"
            + ("" if novelty["ok"] else "  (sinyal: open-set pass belum 20/20 — bukan syarat PASS)")
        )
        if check_kinds:
            print("CHECK (yang belum dikerjakan): " + " · ".join(f"{k} {v}" for k, v in check_kinds.items()))
        for it in check_items[: args.max_items]:
            print(f"  {it['text']}")
        if len(check_items) > args.max_items:
            print(f"  ... {len(check_items) - args.max_items} item CHECK lainnya")
        for it in starved:
            print(f"  {it['text']}")
        for it in understand_items[: args.max_items]:
            print(f"  {it['text']}")
        for it in primitive_items[: args.max_items]:
            print(f"  {it['text']}")
        for it in escalate_items[: args.max_items]:
            print(f"  {it['text']}")
        for it in wall_items[: args.max_items]:
            print(f"  WALL [{it['file']}:{it['line']}] {it['reason']}: {it['text']}")
        if deprecations:
            locs = ", ".join(f"PROBES.md:{n}" for n in deprecations[:8])
            more = " …" if len(deprecations) > 8 else ""
            print(
                f"  CATATAN: {locs}{more} memakai tag lama [BATAS-xx] — masih diterima sebagai "
                "alias WALL (deprecated v2.1.1); ganti ke [WALL-xx]"
            )
        for it in feature_items[: args.max_items]:
            print(f"  {it['text']}")
        for it in open_items[: args.max_items]:
            print(f"  [{it['file']}:{it['line']}] {it['text']}")
        if len(open_items) > args.max_items:
            print(f"  ... {len(open_items) - args.max_items} baris terbuka lainnya")
        for it in host_items[: args.max_items]:
            print(f"  {it['text']}")
        if len(host_items) > args.max_items:
            print(f"  ... {len(host_items) - args.max_items} item host lainnya")
        for it in coverage_items[: args.max_items]:
            print(f"  [{it['file']}:{it['line']}] {it['text']}")
        if len(coverage_items) > args.max_items:
            print(f"  ... {len(coverage_items) - args.max_items} coverage-gap lainnya")
        for it in blocked_items[: args.max_items]:
            print(f"  BLOCKED [{it['file']}:{it['line']}] {it['text']}")
        for it in depth_items[: args.max_items]:
            print(f"  DEPTH [{it['file']}:{it['line']}] {it['reason']}: {it['text']}")
        for it in next_items[: args.max_items]:
            print(f"  NEXT [{it['file']}:{it['line']}] {it['text']}")
        if queue:
            print("NEXT-QUEUE (kerjakan atas-ke-bawah, salin ke NEXT.md 'Probe berikutnya'):")
            for n, it in enumerate(queue, 1):
                print(f"  {n:>2}. [{it['kind']}] {it['text'][:200]}")
        print("VERDICT:", result["verdict"])

    if work:
        return 1
    if args.strict and blocked_items:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
