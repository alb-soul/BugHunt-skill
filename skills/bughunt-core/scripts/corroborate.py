#!/usr/bin/env python3
"""corroborate.py — korroborasi deterministik tanpa LLM untuk kelas "fakta = bukti".

Diadopsi dari Claude-BugHunter `engine/verifier.py` (Sachin Sharma / elementalsouls, MIT),
disesuaikan ke `scope_check.py` + `hunt_net.py` BugHunt-skill. Dipakai oleh
`hunt_verify.py --corroborate`.

  capture_exchange(spec, fetch_once, scope, target_dir)
      Replay request temuan SEKALI sebagai GET read-only yang lolos scope check; simpan
      status, header & excerpt body yang sudah diredaksi. Fakta oracle dibaca dari respons
      PENUH sebelum redaksi (boolean, signature DB dari kosakata tetap, host Location).

  corroborate(spec)
      Fungsi murni atas exchange: `confirmed` / `failed` / `n/a` + sinyal singkat.
      TIDAK pernah menaikkan status temuan atau severity — ini EVIDENCE, bukan gate promosi.

Aturan keras:
  - Hanya GET idempoten yang di-replay; request non-GET → n/a.
  - XSS dilaporkan `reflected-unencoded`, bukan "xss confirmed" (refleksi ≠ eksekusi).
  - Kelas tercakup: lfi, sqli, open-redirect, xss. Kelas lain → n/a tanpa demosi.
"""

from __future__ import annotations

import os
import re
import shlex
import sys
from urllib.parse import parse_qs, urljoin, urlparse, urlsplit, urlunsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

MAX_BODY = 1024
COVERED = {"lfi", "sqli", "open-redirect", "xss"}

_LFI_RE = re.compile(r"\broot:[^:]*:0:0:")
_SQL_ERR_RE = re.compile(
    r"SQL syntax|ORA-\d{4,}|SQLSTATE\[|mysql_fetch|unclosed quotation|"
    r"syntax error at or near|SQLite3::|PG::SyntaxError", re.I)
_SECRET_RES = [re.compile(p) for p in (
    r"(?:AKIA|ASIA)[0-9A-Z]{16}",
    r"AIza[0-9A-Za-z_\-]{35}",
    r"gh[pousr]_[A-Za-z0-9]{36,}",
    r"sk-(?:ant-)?[A-Za-z0-9_\-]{20,}",
    r"xox[abpors]-[0-9A-Za-z\-]{10,}",
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
)]
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_SENSITIVE_KV = re.compile(
    r'(?i)("?\b(?:secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|'
    r'session[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|'
    r'client[_-]?secret|api[_-]?secret|private[_-]?key|x[_-]?csrf[_-]?token|'
    r'csrf[_-]?token|password|passwd|token|secret)\b"?\s*[:=]\s*"?)'
    r'([^"\s,&}\]]{3,})')
_AWS_SESSION_TOKEN = re.compile(r"\b(?:FQoG|IQoJ|AQoD)[A-Za-z0-9/+=_\-]{40,}")
_SENSITIVE_HEADERS = {"set-cookie", "cookie", "authorization", "proxy-authorization",
                      "x-auth-token", "x-api-key"}
_REQ_RE = re.compile(r"^\s*(GET)\s+(\S+)", re.I)
_ABSOLUTE_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")
_CURL_NON_GET = {"-d", "--data", "--data-ascii", "--data-binary", "--data-raw", "--data-urlencode",
                 "-F", "--form", "--form-string", "--json", "-T", "--upload-file", "-I", "--head",
                 "-G", "--get"}
_CURL_WITH_VALUE = {"-H", "--header", "-A", "--user-agent", "-b", "--cookie", "-c", "--cookie-jar",
                    "-e", "--referer", "-o", "--output", "-u", "--user", "-x", "--proxy", "-m",
                    "--max-time", "--connect-timeout", "-w", "--write-out", "--resolve", "--connect-to",
                    "--retry", "-r", "--range", "-E", "--cert", "--cacert", "--key", "-U", "--proxy-user",
                    "-K", "--config", "--max-redirs", "--interface", "--limit-rate", "-D",
                    "--dump-header", "-X", "--request", "--url"}
_SHORT_WITH_VALUE = {o[1] for o in _CURL_WITH_VALUE if len(o) == 2}
_SHORT_NON_GET = {o[1] for o in _CURL_NON_GET if len(o) == 2}


def redact(text: str | None) -> str | None:
    if not text:
        return text
    for rx in _SECRET_RES:
        text = rx.sub("[REDACTED-SECRET]", text)
    text = _SENSITIVE_KV.sub(lambda m: m.group(1) + "[REDACTED-SECRET]", text)
    text = _AWS_SESSION_TOKEN.sub("[REDACTED-SECRET]", text)
    return _EMAIL_RE.sub("[REDACTED-EMAIL]", text)


def redact_headers(headers: dict | None) -> dict:
    return {k: "[REDACTED]" if k.lower() in _SENSITIVE_HEADERS else redact(str(v))
            for k, v in (headers or {}).items()}


def _has_dot_segments(path: str) -> bool:
    return any(seg in (".", "..") for seg in path.split("/"))


def _collapse_dots(url: str) -> str:
    u = urlsplit(url)
    if not _has_dot_segments(u.path) or u.path.startswith("//"):
        return url
    return urlunsplit(u._replace(path=urlsplit(urljoin("http://h/", u.path)).path))


def _parse_curl_get(request_str: str) -> str | None:
    """URL dari perintah `curl` yang mengirim satu GET polos, selain itu None."""
    text = request_str.replace("\\\r\n", " ").replace("\\\n", " ")
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return None
    if tokens and tokens[0] == "$":
        tokens = tokens[1:]
    if not tokens or re.split(r"[/\\]", tokens[0])[-1].lower() not in ("curl", "curl.exe"):
        return None
    urls: list[str] = []
    as_is = False
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok and all(c in "();<>|&" for c in tok):
            break
        if tok == "--":
            urls += tokens[i + 1:]
            break
        if tok.startswith("--"):
            name, eq, val = tok.partition("=")
            if name in _CURL_NON_GET:
                return None
            if name == "--path-as-is":
                as_is = True
            if name in _CURL_WITH_VALUE:
                if not eq:
                    i += 1
                    val = tokens[i] if i < len(tokens) else ""
                if name == "--request" and val.upper() != "GET":
                    return None
                if name == "--url":
                    urls.append(val)
        elif tok.startswith("-") and len(tok) > 1:
            for j, c in enumerate(tok[1:], 1):
                if c in _SHORT_NON_GET:
                    return None
                if c in _SHORT_WITH_VALUE:
                    val = tok[j + 1:]
                    if not val:
                        i += 1
                        val = tokens[i] if i < len(tokens) else ""
                    if c == "X" and val.upper() != "GET":
                        return None
                    break
        else:
            urls.append(tok)
        i += 1
    if len(urls) != 1 or not urls[0]:
        return None
    url = urls[0] if _ABSOLUTE_RE.match(urls[0]) else "http://" + urls[0]
    try:
        return url if as_is else _collapse_dots(url)
    except ValueError:
        return url


def parse_get(request_str: str, base_url: str | None = None) -> tuple[str, str] | None:
    """(url_absolut, request_line) untuk GET bersih, selain itu None (non-GET tidak pernah di-replay)."""
    if not request_str:
        return None
    curl_url = _parse_curl_get(request_str)
    if curl_url is not None:
        request_str = f"GET {curl_url}"
    m = _REQ_RE.match(request_str)
    if not m:
        return None
    target = m.group(2)
    line = f"GET {target}"
    if _ABSOLUTE_RE.match(target):
        return target, line
    if base_url:
        if target.startswith("/") and not target.startswith("//"):
            b = urlsplit(base_url)
            if b.scheme and b.netloc:
                return f"{b.scheme}://{b.netloc}{target}", line
        return urljoin(base_url, target), line
    return None


def _host(value: str | None) -> str:
    if not value:
        return ""
    v = value if ("://" in value or value.startswith("//")) else "//" + value
    try:
        return (urlparse(v).hostname or "").lower()
    except ValueError:
        return ""


def _query_values(url: str) -> list[str]:
    try:
        return [v for vals in parse_qs(urlparse(url).query).values() for v in vals]
    except ValueError:
        return []


def oracle(url: str, location: str | None, body: str | None) -> dict:
    body = body or ""
    m = _SQL_ERR_RE.search(body)
    return {
        "lfi": bool(_LFI_RE.search(body)),
        "sqli": m.group(0) if m else "",
        "reflected": any(("<" in v or '"' in v) and v in body for v in _query_values(url)),
        "location_host": _host(location),
    }


def capture_exchange(spec: dict, fetch_once, scope: dict | None, max_body: int = MAX_BODY) -> dict:
    """Replay request spec SEKALI (GET read-only). Mengubah & mengembalikan `spec`."""
    import scope_check  # noqa: PLC0415

    parsed = parse_get(spec.get("request", ""), spec.get("url", ""))
    if parsed is None:
        spec["exchange"] = {"skipped": "non-idempotent-request"}
        return spec
    url, line = parsed
    verdict = scope_check.evaluate(scope, url)[0] if scope else "no-scope"
    if verdict != "in-scope":
        spec["exchange"] = {"skipped": "out-of-scope", "reason": verdict}
        return spec
    status, headers, location, body = fetch_once(url)
    body = body or ""
    spec["exchange"] = {
        "request_line": line, "status": status, "location": redact(location), "final_url": url,
        "response_headers": redact_headers(headers), "body_excerpt": redact(body)[:max_body],
        "truncated": len(body) > max_body, "oracle": oracle(url, location, body), "replayed": True,
    }
    return spec


def corroborate(spec: dict) -> dict:
    vc = str(spec.get("class") or spec.get("vuln_class") or "").lower()
    ex = spec.get("exchange") or {}

    def tag(result, signal):
        spec["corroboration"] = result
        spec["corroboration_signal"] = signal
        return spec

    if vc not in COVERED:
        return tag("n/a", "kelas tidak bisa dicek-fakta")
    if not ex.get("replayed"):
        return tag("n/a", ex.get("skipped", "tidak ada replay GET idempoten"))
    facts = ex.get("oracle")
    if not isinstance(facts, dict):
        facts = oracle(ex.get("final_url", ""), ex.get("location"), ex.get("body_excerpt"))
    if vc == "lfi":
        return tag("confirmed", "signature root:x: ada di body") if facts.get("lfi") \
            else tag("failed", "tidak ada signature /etc/passwd di body")
    if vc == "sqli":
        sig = facts.get("sqli")
        return tag("confirmed", f"signature error DB: {sig!r}") if sig \
            else tag("failed", "tidak ada signature error DB di body")
    if vc == "open-redirect":
        want = next((_host(v) for v in _query_values(ex.get("final_url", ""))
                     if (v.startswith("//") or "://" in v) and _host(v)), "")
        got = facts.get("location_host") or ""
        return tag("confirmed", f"host Location == {got}") if want and got == want \
            else tag("failed", f"host Location {got!r} != host payload {want!r}")
    if vc == "xss":
        return tag("confirmed", "canary terpantul tanpa encoding (refleksi != eksekusi)") \
            if facts.get("reflected") else tag("failed", "nilai injeksi tidak terpantul tanpa encoding")
    return tag("n/a", "kelas tidak bisa dicek-fakta")


def default_fetch(url: str, target_dir: str | None = None, timeout: float = 15):
    """GET tunggal read-only, redirect TIDAK diikuti; UA/header dari PROGRAM-RULES (hunt_net).
    Mengembalikan (status, headers, location, body); tidak pernah raise."""
    import urllib.error
    import urllib.request

    try:
        import hunt_net  # noqa: PLC0415
        ua, extra = hunt_net.resolve_identity(target_dir)
    except Exception:  # noqa: BLE001
        ua, extra = "Mozilla/5.0 (bughunt-corroborate)", {}

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    req = urllib.request.Request(url, headers={"User-Agent": ua, **extra}, method="GET")
    try:
        resp = urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout)
        hdrs = dict(resp.headers.items())
        return resp.status, hdrs, hdrs.get("Location"), resp.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        hdrs = dict((e.headers or {}).items())
        try:
            body = e.read(200000).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            body = ""
        return e.code, hdrs, hdrs.get("Location"), body
    except Exception:  # noqa: BLE001
        return 0, {}, None, ""
