#!/usr/bin/env python3
"""feature_harvest.py — harvest kontrol ter-render → `FEATURES.md`.

Membaca HTML **setelah JS** (Playwright `page.content()`, dump browser, atau
a11y-tree yang dikonversi) dan/atau daftar endpoint dari JS/spec, lalu menulis
baris fitur ke ledger. Read-only: tidak submit form, tidak klik tombol, tidak
mengikuti redirect. Hanya parser.

Pemakaian:
  python3 feature_harvest.py --target . --html dump.html --base-url https://app.target.com --append
  python3 feature_harvest.py --target . --endpoints js-urls.txt --append
  python3 feature_harvest.py --html dump.html --base-url https://app.target.com --stdout
  cat dump.html | python3 feature_harvest.py --target . --base-url https://app.target.com --append

Lensa:
  --lens rendered   HTML setelah JS (default)
  --lens html-only  fallback HTML tanpa JS; dicatat, tidak dihitung gate
  --endpoints FILE  lensa js: satu URL/path per baris

Status awal: `nav-only` untuk nav/anchor fragmen, `new` untuk sisanya.
`AUTH-GATED` tidak ditebak dari teks; agent menandainya setelah probe.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_ROWS = 500
MAX_LABEL = 80
MAX_TARGET = 120

INTEREST_HIGH = re.compile(
    r"(admin|internal|debug|export|download|upload|file|attach|invoice|payment|pay\b|billing|"
    r"wallet|transfer|refund|coupon|order|checkout|cart|account|profile|avatar|email|phone|"
    r"password|reset|invite|member|role|tenant|api|graphql|webhook|share|message|support|report|"
    r"claim|subscription|delete|remove)",
    re.I,
)
INTEREST_MEDIUM = re.compile(
    r"(save|edit|create|update|send|submit|apply|subscribe|contact|track|search|filter|comment|"
    r"react|vote|book|reserve|verify|confirm|cancel)",
    re.I,
)
SENSITIVE_FIELD = re.compile(
    r"(role|tenant|org|account|user|price|amount|total|admin|debug|redirect|next|url|file|path|"
    r"id|token|key|secret|is_?admin|plan|permission)",
    re.I,
)
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
        "param", "source", "track", "wbr"}
CAPTURE_TAGS = {"a", "button", "textarea"}
FORM_METHODS = {"get", "post", "put", "patch", "delete"}


def clean(text: str, limit: int) -> str:
    s = re.sub(r"\s+", " ", text or "").strip()
    s = s.replace("|", "/").replace("\n", " ")
    if not s:
        return "-"
    return s[:limit]


def attr(attrs: list[tuple[str, str | None]], name: str) -> str:
    for k, v in attrs:
        if k.lower() == name and v is not None:
            return v
    return ""


def interest_of(*parts: str) -> str:
    blob = " ".join(p for p in parts if p)
    if INTEREST_HIGH.search(blob):
        return "high"
    if INTEREST_MEDIUM.search(blob):
        return "medium"
    return "normal"


def host_page(base_url: str, page_override: str = "") -> tuple[str, str]:
    if not base_url:
        return "-", page_override or "/"
    sp = urlsplit(base_url if "://" in base_url else "https://" + base_url)
    return sp.hostname or "-", page_override or (sp.path or "/")


class _Labels(HTMLParser):
    """Pass pertama: <label for=id>teks</label> → peta id → teks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.map: dict[str, str] = {}
        self._stack: list[dict] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "label":
            self._stack.append({"for": attr(attrs, "for"), "parts": []})

    def handle_data(self, data: str) -> None:
        for item in self._stack:
            item["parts"].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "label" and self._stack:
            item = self._stack.pop()
            if item["for"]:
                self.map.setdefault(item["for"], clean(" ".join(item["parts"]), MAX_LABEL))


class _Harvest(HTMLParser):
    def __init__(self, base_url: str, page: str, lens: str, labels: dict[str, str]) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.page = page
        self.lens = lens
        self.labels = labels
        self.host, self.page = host_page(base_url, page)
        self.rows: list[dict] = []
        self._capture: list[dict] = []
        self._forms: list[dict] = []
        self._nav = 0

    # -- helpers ---------------------------------------------------------
    def _emit(self, kind: str, label: str, target: str, interest: str | None = None,
              page: str | None = None, status: str | None = None) -> None:
        if len(self.rows) >= MAX_ROWS:
            return
        lab = clean(label, MAX_LABEL)
        tgt = clean(target, MAX_TARGET)
        if lab == "-" and tgt == "-":
            return
        if interest is None:
            interest = interest_of(lab, tgt)
        if status is None:
            status = "nav-only" if kind == "nav" or tgt.startswith("#") else "new"
        self.rows.append(
            {
                "host": self.host,
                "page": page or self.page,
                "lens": self.lens,
                "kind": kind,
                "label": lab,
                "target": tgt,
                "interest": interest,
                "status": status,
            }
        )

    def _form_target(self) -> str:
        if not self._forms:
            return ""
        f = self._forms[-1]
        method = (f.get("method") or "GET").upper()
        action = f.get("action") or "(self)"
        return f"{method} {action}"

    def _name_for(self, attrs: list[tuple[str, str | None]], text: str = "") -> str:
        for key in ("aria-label",):
            if attr(attrs, key):
                return attr(attrs, key)
        ref = attr(attrs, "aria-labelledby")
        if ref and ref in self.labels:
            return self.labels[ref]
        if attr(attrs, "id") and attr(attrs, "id") in self.labels:
            return self.labels[attr(attrs, "id")]
        if text.strip():
            return text
        for key in ("alt", "title", "placeholder", "value", "name"):
            if attr(attrs, key):
                return attr(attrs, key)
        return "-"

    # -- parser ----------------------------------------------------------
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "nav" or attr(attrs, "role").lower() == "navigation":
            self._nav += 1
        if t == "form":
            self._forms.append(
                {
                    "method": attr(attrs, "method") or "GET",
                    "action": attr(attrs, "action"),
                    "label": self._name_for(attrs, ""),
                }
            )
        if t == "img" and attr(attrs, "alt"):
            for item in self._capture:
                item["parts"].append(" " + attr(attrs, "alt") + " ")

        if t == "input":
            itype = (attr(attrs, "type") or "text").lower()
            name = attr(attrs, "name")
            value = attr(attrs, "value")
            if itype == "hidden":
                self._emit("hidden", name or attr(attrs, "id") or "-",
                           f"{name}={value}" if name else (value or "-"),
                           "high" if SENSITIVE_FIELD.search(name or value) else "medium")
                return
            if itype == "file":
                self._emit("upload", self._name_for(attrs), name or "file", "high")
                return
            if itype in {"submit", "button", "reset", "image"}:
                self._emit("button", self._name_for(attrs), self._form_target() or "js",
                           "medium" if self._forms else "normal")
                return
            self._emit("input", self._name_for(attrs), name or "-",
                       "high" if SENSITIVE_FIELD.search(name) else None)
            return

        if t in {"select", "textarea"}:
            if t == "select":
                self._emit("select", self._name_for(attrs), attr(attrs, "name") or "-",
                           "high" if SENSITIVE_FIELD.search(attr(attrs, "name")) else None)
            else:
                self._capture.append({"tag": t, "attrs": attrs, "parts": [], "emit": t})
            return

        if t in CAPTURE_TAGS or attr(attrs, "role").lower() == "button":
            entry = {"tag": t, "attrs": attrs, "parts": [], "emit": t}
            self._capture.append(entry)
            return

    def handle_data(self, data: str) -> None:
        for item in self._capture:
            item["parts"].append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "nav" and self._nav:
            self._nav -= 1
        if t == "form" and self._forms:
            f = self._forms.pop()
            method = (f.get("method") or "GET").upper()
            action = f.get("action") or "(self)"
            self._emit("form", f.get("label") or "form", f"{method} {action}")
        # tutup capture terdalam yang cocok
        for idx in range(len(self._capture) - 1, -1, -1):
            item = self._capture[idx]
            if item["tag"] != t:
                continue
            self._capture.pop(idx)
            text = " ".join(item["parts"])
            attrs = item["attrs"]
            if t == "label":
                continue
            if t == "a":
                href = attr(attrs, "href")
                label = self._name_for(attrs, text)
                kind = "nav" if self._nav else "link"
                self._emit(kind, label, href or "js", "high" if INTEREST_HIGH.search(href) else None)
            elif t == "button" or attr(attrs, "role").lower() == "button":
                self._emit("button", self._name_for(attrs, text), self._form_target() or "js",
                           "medium" if self._forms else None)
            elif t == "textarea":
                self._emit("textarea", self._name_for(attrs, text), attr(attrs, "name") or "-")
            break


def harvest_html(html: str, base_url: str, page: str, lens: str) -> list[dict]:
    labels_parser = _Labels()
    try:
        labels_parser.feed(html)
    except Exception:  # noqa: BLE001 - HTML rusak tidak boleh menghentikan hunt
        pass
    parser = _Harvest(base_url, page, lens, labels_parser.map)
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001
        pass
    return parser.rows


URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
PATH_RE = re.compile(r"(?<![\w.])/(?:api|v\d|graphql|internal|admin|auth|account|user|order|"
                     r"payment|upload|export|webhook)[A-Za-z0-9_./{}$?=&:-]*")


def harvest_endpoints(path: str) -> list[dict]:
    rows = []
    seen = set()
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError as exc:
        print(f"tidak bisa baca {path}: {exc}", file=sys.stderr)
        return rows
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for m in URL_RE.finditer(line):
            url = m.group(0).rstrip(".,;")
            sp = urlsplit(url)
            target = sp.path + (("?" + sp.query) if sp.query else "")
            key = (sp.hostname or "-", target)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "host": sp.hostname or "-",
                    "page": sp.path or "/",
                    "lens": "js",
                    "kind": "endpoint",
                    "label": sp.path.rsplit("/", 1)[-1] or "-",
                    "target": target,
                    "interest": interest_of(target),
                    "status": "new",
                }
            )
        for m in PATH_RE.finditer(line):
            target = m.group(0).rstrip(".,;")
            key = ("-", target)
            if key in seen or target.count("/") < 2:
                continue
            seen.add(key)
            rows.append(
                {
                    "host": "-",
                    "page": target.split("?")[0] or "/",
                    "lens": "js",
                    "kind": "endpoint",
                    "label": target.rsplit("/", 1)[-1] or "-",
                    "target": target,
                    "interest": interest_of(target),
                    "status": "new",
                }
            )
    return rows[:MAX_ROWS]


DEDUPE_KINDS_PAGE = {"nav", "link"}
HEADER = (
    "| id | host | page | lens | kind | label | target | interest | status | evidence |\n"
    "|---|---|---|---|---|---|---|---|---|---|\n"
)


def existing(target: str) -> tuple[set[tuple], int, bool]:
    path = os.path.join(target, "FEATURES.md")
    if not os.path.isfile(path):
        return set(), 0, False
    seen = set()
    count = 0
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return seen, 0, True
    for line in text.splitlines():
        if not re.match(r"^\|\s*FEAT-\d+", line):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 10:
            continue
        count += 1
        host, page, lens, kind = cells[1], cells[2], cells[3], cells[4]
        label, tgt = cells[5], cells[6]
        key = (host.lower(), "" if kind in DEDUPE_KINDS_PAGE else page.lower(),
               lens.lower(), kind.lower(), label.lower(), tgt.lower())
        seen.add(key)
    return seen, count, True


def main() -> int:
    ap = argparse.ArgumentParser(description="Harvest kontrol ter-render → FEATURES.md (read-only).")
    ap.add_argument("--target", help="direktori hunt (tempat FEATURES.md)")
    ap.add_argument("--html", help="file HTML setelah JS; '-' atau kosong = stdin")
    ap.add_argument("--endpoints", help="file berisi URL/endpoint dari JS/spec")
    ap.add_argument("--base-url", default="", help="URL halaman yang diharvest (wajib untuk --html)")
    ap.add_argument("--page", default="", help="override path halaman di ledger")
    ap.add_argument("--lens", choices=["rendered", "html-only"], default="rendered")
    ap.add_argument("--append", action="store_true", help="tulis/tambah ke FEATURES.md")
    ap.add_argument("--stdout", action="store_true", help="cetak tabel markdown, tidak menulis file")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--max", type=int, default=MAX_ROWS)
    args = ap.parse_args()

    rows: list[dict] = []
    if args.html is not None or (not args.endpoints and not sys.stdin.isatty()):
        if not args.base_url:
            print("--base-url wajib untuk harvest HTML", file=sys.stderr)
            return 2
        if args.html and args.html != "-":
            try:
                html = open(args.html, encoding="utf-8", errors="replace").read()
            except OSError as exc:
                print(f"tidak bisa baca {args.html}: {exc}", file=sys.stderr)
                return 2
        else:
            html = sys.stdin.read()
        rows += harvest_html(html, args.base_url, args.page, args.lens)
    if args.endpoints:
        rows += harvest_endpoints(args.endpoints)
    if not rows:
        print("tidak ada kontrol/endpoint yang bisa diharvest", file=sys.stderr)
        return 1

    seen, count, exists = existing(args.target) if args.target else (set(), 0, False)
    picked = []
    for r in rows:
        key = (r["host"].lower(), "" if r["kind"] in DEDUPE_KINDS_PAGE else r["page"].lower(),
               r["lens"].lower(), r["kind"].lower(), r["label"].lower(), r["target"].lower())
        if key in seen:
            continue
        seen.add(key)
        picked.append(r)
        if len(picked) >= args.max:
            break

    lines = []
    for i, r in enumerate(picked, start=count + 1):
        lines.append(
            f"| FEAT-{i:03d} | {clean(r['host'], 60)} | {clean(r['page'], 80)} | {r['lens']} | "
            f"{r['kind']} | {clean(r['label'], MAX_LABEL)} | {clean(r['target'], MAX_TARGET)} | "
            f"{r['interest']} | {r['status']} | |\n"
        )

    if args.stdout or not args.target:
        sys.stdout.write(HEADER + "".join(lines))
    else:
        path = os.path.join(args.target, "FEATURES.md")
        header = ""
        if not exists:
            header = (
                f"# FEATURES — peta kontrol ter-render & endpoint anonim — "
                f"{os.path.basename(os.path.abspath(args.target))}\n\n"
                "> Pemilik aturan: `methods/feature-map.md`. Satu baris = satu kontrol/endpoint.\n"
                "> `AUTH-GATED` = menabrak login sungguhan; catat, jangan uji, bukan alasan registrasi.\n\n"
            )
        elif not open(path, encoding="utf-8", errors="replace").read().strip().endswith("|"):
            header = "\n" + HEADER
        with open(path, "a", encoding="utf-8") as fh:
            if header:
                fh.write(header + ("" if header.rstrip().endswith("|") else "\n"))
            fh.write("".join(lines))
        print(f"FEATURES: +{len(picked)} baris → {path} (dilewati {len(rows) - len(picked)})")
    if args.as_json:
        print(json.dumps({"appended": len(picked), "skipped": len(rows) - len(picked),
                          "rows": picked}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
