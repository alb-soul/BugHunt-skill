#!/usr/bin/env python3
"""hunt_net.py — identitas traffic & batas laju bersama untuk skrip bughunt-core.

Banyak program mewajibkan User-Agent atau header khusus (mis. UA berakhiran
`gbf`, `X-Bug-Bounty: <handle>`). Skrip yang meng-hardcode UA sendiri
melanggar policy itu. Semua skrip yang mengirim request WAJIB memakai
`resolve_identity()` dari modul ini.

Urutan sumber (yang pertama ditemukan menang):
  1. argumen CLI (`--ua`, `--header`)
  2. env `BUGHUNT_UA` dan `BUGHUNT_HEADERS` ("K: V;;K2: V2")
  3. `PROGRAM-RULES.md` di direktori target, baris:
       - `USER_AGENT`: `Mozilla/5.0 ... gbf`
       - `REQUIRED_HEADERS`: `X-Bug-Bounty: handle;; X-Other: v`
       - `MAX_REQ_PER_SEC`: `5`
  4. default netral (`DEFAULT_UA`), 5 req/detik.
"""

from __future__ import annotations

import os
import re
import threading
import time

DEFAULT_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
DEFAULT_RPS = 5.0

_KV = re.compile(r"^\s*[-*]?\s*`?(USER_AGENT|REQUIRED_HEADERS|MAX_REQ_PER_SEC)`?\s*:\s*(.+?)\s*$", re.I)


def _unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "`'\"":
        v = v[1:-1].strip()
    return v


def _placeholder(value: str) -> bool:
    return not value or (value.startswith("<") and value.endswith(">"))


def read_rules(target_dir: str | None) -> dict:
    """Ambil USER_AGENT / REQUIRED_HEADERS / MAX_REQ_PER_SEC dari PROGRAM-RULES.md."""
    out: dict = {}
    if not target_dir:
        return out
    path = os.path.join(target_dir, "PROGRAM-RULES.md")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = _KV.match(line)
        if not m:
            continue
        key, val = m.group(1).upper(), _unquote(m.group(2))
        if _placeholder(val):
            continue
        out[key] = val
    return out


def parse_headers(spec: str) -> dict:
    headers = {}
    for part in re.split(r";;|\n", spec or ""):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        if k.strip():
            headers[k.strip()] = v.strip()
    return headers


def resolve_identity(target_dir: str | None = None, cli_ua: str | None = None, cli_headers: list[str] | None = None) -> tuple[str, dict]:
    """Kembalikan (user_agent, header_wajib) sesuai urutan sumber di docstring modul."""
    rules = read_rules(target_dir)
    ua = cli_ua or os.environ.get("BUGHUNT_UA") or rules.get("USER_AGENT") or DEFAULT_UA
    headers = parse_headers(rules.get("REQUIRED_HEADERS", ""))
    headers.update(parse_headers(os.environ.get("BUGHUNT_HEADERS", "")))
    for h in cli_headers or []:
        headers.update(parse_headers(h))
    return ua, headers


def resolve_rps(target_dir: str | None = None, cli_rps: float | None = None) -> float:
    if cli_rps:
        return cli_rps
    raw = os.environ.get("BUGHUNT_RPS") or read_rules(target_dir).get("MAX_REQ_PER_SEC")
    try:
        val = float(raw) if raw else DEFAULT_RPS
    except ValueError:
        val = DEFAULT_RPS
    return val if val > 0 else DEFAULT_RPS


class RateLimiter:
    """Token sederhana: paling banyak `rps` request per detik lintas thread."""

    def __init__(self, rps: float):
        self.interval = 1.0 / max(rps, 0.1)
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)
