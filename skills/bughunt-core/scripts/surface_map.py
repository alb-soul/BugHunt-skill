#!/usr/bin/env python3
"""surface_map.py — peta surface deterministik: endpoint/param → kelas → skill → probe awal.

Diadopsi dari Claude-BugHunter `engine/recon.py` (classify/classes_for_param) dan
`engine/skill_map.py` (Sachin Sharma / elementalsouls, MIT), disesuaikan ke ledger
BugHunt-skill. **Offline**: tidak mengirim request apa pun — hanya membaca ledger.

Input (direktori hunt):
  hosts.tsv    host + disposisi + tech + prioritas (dari host_sweep.py)
  surface.txt  TYPE<TAB>VALUE<TAB>SUMBER<TAB>TANGGAL<TAB>STATUS
  scope.json   dipakai untuk membuang entri di luar scope

Output:
  surface_map.json  manifest {target, generated_at, assets, ranked_surface, secrets, tech_skills}
                    — dipakai hunt_diff.py sebagai snapshot
  SURFACE-MAP.md    ringkasan: endpoint teratas, kelas, skill, probe awal

Pemakaian:
  python3 surface_map.py <dir-hunt> [--top 40] [--json]

Kelas → skill memakai skill dedicated pack bila ada, selain itu playbook
`web2-vuln-classes:<kelas>`. Hasil = urutan kerja (lead), bukan temuan.
Exit: 0 = selesai, 3 = scope.json tidak ada/invalid.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
from urllib.parse import parse_qsl, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scope_check  # noqa: E402

# kelas → skill pack (dedicated dulu; sisanya playbook per-kelas)
CLASS_SKILL = {
    "idor": ["hunt-idor-bac"], "auth-bypass": ["hunt-idor-bac", "hunt-session"],
    "ssrf": ["hunt-ssrf"], "open-redirect": ["web2-vuln-classes:open-redirect", "hunt-oauth-oidc"],
    "oauth": ["hunt-oauth-oidc"], "saml": ["web2-vuln-classes:saml"], "graphql": ["graphql-audit"],
    "fintech-graphql": ["graphql-audit", "web2-vuln-classes:fintech-graphql"],
    "websocket": ["hunt-websocket"], "ssti": ["hunt-ssti"], "host-header": ["hunt-host-header"],
    "business-logic": ["hunt-business-logic"], "race-condition": ["hunt-business-logic"],
    "shadow-api": ["hunt-shadow-api"], "spa-api": ["hunt-spa-api"], "info-leak": ["hunt-source-leak"],
    "secret": ["hunt-source-leak"], "exceptional-conditions": ["hunt-exceptional-conditions"],
    "cicd": ["cicd-security"], "llm-ai": ["web2-vuln-classes:llm-ai", "argus"],
    "xss": ["web2-vuln-classes:xss", "hunt-dom"],
}
for _c in ("sqli", "nosqli", "lfi", "rce", "xxe", "csrf", "cors", "clickjacking", "deserialization",
           "file-upload", "http-smuggling", "cache-poison", "brute-force", "captcha-bypass",
           "forgot-password", "ato", "jwt-crypto", "html-injection", "k8s", "cloud-misconfig", "ldap",
           "tls-network", "rag-vector", "grpc", "api-misconfig"):
    CLASS_SKILL.setdefault(_c, [f"web2-vuln-classes:{_c}"])
CLASS_SKILL["mfa"] = ["web2-vuln-classes:mfa-bypass"]
CLASS_SKILL["subdomain-takeover"] = ["web2-vuln-classes:subdomain"]

# tech (nama dari host_sweep.py TECH atau fingerprint bebas) → skill
TECH_SKILL = {
    "nextjs": ["hunt-nextjs"], "next.js": ["hunt-nextjs"], "express": ["hunt-nodejs"],
    "node.js": ["hunt-nodejs"], "laravel": ["hunt-laravel"], "spring": ["hunt-springboot"],
    "springboot": ["hunt-springboot"], "aspnet": ["hunt-aspnet"], "asp.net": ["hunt-aspnet"],
    "iis": ["hunt-aspnet"], "django": ["hunt-python-web"], "flask": ["hunt-python-web"],
    "graphql": ["graphql-audit"], "swagger": ["hunt-shadow-api"], "jenkins": ["cicd-security"],
    "gitlab": ["cicd-security"], "keycloak": ["hunt-oauth-oidc"], "okta": ["okta-attack"],
    "adfs": ["m365-entra-attack"], "exchange-owa": ["m365-entra-attack"],
    "sharepoint": ["redteam-enterprise:sharepoint"], "citrix-adc": ["redteam-enterprise:vpn"],
    "s3": ["web2-vuln-classes:cloud-misconfig"], "minio": ["web2-vuln-classes:cloud-misconfig"],
    "firebase": ["web2-vuln-classes:cloud-misconfig"], "wordpress": ["web2-vuln-classes:sqli"],
    "websocket": ["hunt-websocket"], "socket.io": ["hunt-websocket"],
    "kubernetes": ["web2-vuln-classes:k8s"], "grpc": ["web2-vuln-classes:grpc"],
}

# probe awal curl-first. {u}=url (FUZZ→1), {ur}=prefix injeksi. Read-only; ikuti PROGRAM-RULES.
CLASS_PROBE = {
    "sqli": 'curl -s "{u}"   # lalu \' / "  dan time-based terbatas; bandingkan dengan kontrol',
    "nosqli": 'curl -s "{u}"   # lalu [$ne]=1 / {{"$gt":""}} pada param',
    "xss": 'curl -s "{ur}z1z<svg/onload=alert(1)>"   # marker kembali TANPA encoding?',
    "open-redirect": 'curl -sI "{ur}https://evil.example"   # periksa header Location',
    "ssrf": 'curl -s "{ur}http://169.254.169.254/latest/meta-data/"   # blind: OOB (argus)',
    "idor": 'curl -s "{u}"   # tukar/naikkan id antar dua identitas milik sendiri; diff body',
    "lfi": 'curl -s "{ur}../../../../etc/passwd"   # juga php://filter/convert.base64-encode/resource=',
    "ssti": 'curl -s "{ur}{{{{7*7}}}}"   # cari 49; konfirmasi engine sebelum eskalasi',
    "auth-bypass": 'curl -s "{u}"   # tanpa token / token kedaluwarsa / tukar role / forced browse',
    "llm-ai": 'curl -s -X POST "{u}" -H "Content-Type: application/json" -d \'{{"messages":[...]}}\'   # prompt injection',
    "graphql": 'curl -s -X POST "{u}" -H "Content-Type: application/json" -d \'{{"query":"{{__typename}}"}}\'',
    "info-leak": 'curl -s "{u}"   # secret / error verbose / source / stack trace',
    "secret": 'curl -s "{u}"   # konfirmasi keberadaan saja — JANGAN memakai secret',
    "host-header": 'curl -s "{u}" -H "X-Forwarded-Host: evil.example"   # refleksi / cache / reset poisoning',
    "oauth": 'curl -s "{u}"   # redirect_uri, state, PKCE, kebocoran token',
    "forgot-password": 'curl -s "{u}"   # diff email valid vs invalid; token di respons/referer',
    "jwt-crypto": 'curl -s "{u}"   # decode JWT; alg:none / RS256→HS256',
    "websocket": 'curl -s "{u}" -H "Upgrade: websocket" -H "Connection: Upgrade" -H "Origin: https://evil.example"',
    "cors": 'curl -sD - -o /dev/null "{u}" -H "Origin: https://evil.example"   # ACAO memantulkan + credentials?',
    "cicd": 'curl -s "{u}"   # dashboard CI terbuka / permukaan workflow injection',
    "cloud-misconfig": 'curl -s "{u}"   # read anonim bucket; jangan menulis',
    "shadow-api": 'curl -s "{u}"   # enumerasi v1/v2/beta/legacy; diff spec',
    "mfa": 'curl -s "{u}"   # setelah langkah password: akses URL pasca-login langsung / replay OTP',
    "business-logic": 'curl -s "{u}"   # ulangi aksi / lewati langkah / qty 0 atau negatif; diff state',
    "race-condition": 'curl -s -X POST "{u}"   # N salinan paralel terbatas (single-packet); >1 sukses = racy',
    "file-upload": 'curl -s -X POST "{u}" -F "file=@poc.jpg;type=image/jpeg"   # ambil kembali; ekstensi bertahan?',
}

PARAM_NOISE = {"utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term", "gclid",
               "fbclid", "msclkid", "mc_cid", "mc_eid", "trk", "v", "ver", "_", "ts",
               "cache", "cb", "rnd", "version"}
_KEYWORD_END = {"/ai": r"/ai(?![a-z])", "/go": r"/go(?![a-z])", "/auth": r"/auth(?!or(?!iz))"}
_SHORT_PARAM_KEYWORD = 4
API_HINT = re.compile(
    r"/(api|rest|graphql|gql|v\d[\w.]*|internal|webhook|auth|oauth|token|sso|saml|login|signin|"
    r"register|upload|download|admin|proxy|fetch|gateway|service|session|export|import|search|"
    r"query|user|users|account|order|invoice|file|files|report|_next/data)(/|$)", re.I)
PRIO_WEIGHT = {"P1": 30, "P2": 15, "P3": 5}
CLASS_WEIGHT = {"auth-bypass": 12, "idor": 12, "ssrf": 12, "llm-ai": 10, "graphql": 10, "oauth": 10,
                "open-redirect": 6, "lfi": 10, "sqli": 9, "ssti": 9, "secret": 14, "cicd": 10}


def _has(url: str, keys) -> bool:
    return any(re.search(_KEYWORD_END[k], url) if k in _KEYWORD_END else k in url for k in keys)


def classify(url: str, param: str = "") -> str:
    url, p = url.lower(), (param or "").lower()
    by_param = {
        "open-redirect": {"url", "uri", "next", "redirect", "return", "returnurl", "return_url",
                          "callback", "goto", "dest", "destination", "continue", "u", "link", "target"},
        "lfi": {"file", "path", "page", "template", "include", "doc", "document", "filename", "filepath", "load"},
        "ssrf": {"image", "imageurl", "image_url", "fetch", "webhook", "proxy", "feed", "host", "port", "ip", "endpoint"},
        "idor": {"id", "uid", "user", "userid", "user_id", "account", "accountid", "order",
                 "orderid", "invoice", "docid", "pid", "oid", "ref"},
        "sqli": {"q", "query", "search", "keyword", "s", "term", "filter", "sort"},
    }
    for cls, names in by_param.items():
        if p in names:
            return cls
    rules = [
        (("ws://", "wss://", "/socket.io", "websocket"), "websocket"),
        (("/graphql",), "graphql"),
        (("/chat", "/ai", "/llm", "completion", "/assistant", "/agent", "prompt", "/copilot"), "llm-ai"),
        (("redirect", "returnurl", "callback", "goto", "/go"), "open-redirect"),
        (("/upload",), "file-upload"),
        (("filename", "filepath", "/download", "/file"), "lfi"),
        (("/account", "/users", "/user/", "userid", "/profile", "/order", "/invoice", "/report", "/export"), "idor"),
        (("/search", "/query", "keyword"), "sqli"),
        (("/oauth", "/authorize", "openid", "/.well-known/openid"), "oauth"),
        (("/saml", "/sso/"), "saml"),
        (("/login", "/signin", "/register", "/auth", "/token", "/session"), "auth-bypass"),
        (("/proxy", "/fetch", "webhook"), "ssrf"),
        (("/jenkins", "/teamcity", "/drone", "/argo", "/.gitlab-ci", "/.github/workflows"), "cicd"),
        (("kubernetes", "/apis/", "/api/v1/namespaces", "kubelet"), "k8s"),
        (("s3.amazonaws", "storage.googleapis", "blob.core.windows", "cloudfront.net"), "cloud-misconfig"),
        (("/forgot-password", "/forgot", "/reset-password", "/password-reset", "/recover"), "forgot-password"),
        (("captcha", "recaptcha"), "captcha-bypass"),
        (("/checkout", "/cart", "/coupon", "/redeem", "/wallet", "/transfer", "/refund", "/payment"), "business-logic"),
        (("swagger", "openapi", "api-docs"), "shadow-api"),
        (("jwt",), "jwt-crypto"),
    ]
    for keys, cls in rules:
        if _has(url, keys):
            return cls
    return "idor" if p else "info-leak"


def _param_words(name: str) -> list[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [w for w in re.split(r"[^a-z0-9]+", s.lower()) if w]


def classes_for_param(name: str) -> list[str]:
    n = (name or "").lower()
    words = _param_words(name)
    cls: list[str] = []

    def add(*cs):
        for c in cs:
            if c not in cls:
                cls.append(c)

    def has(*keys):
        return any(k in n if len(k) > _SHORT_PARAM_KEYWORD else any(w.startswith(k) for w in words)
                   for k in keys)

    if n in ("url", "uri", "next", "dest", "destination", "u", "link", "target", "return", "continue") \
            or has("redirect", "returnurl", "return_to", "callback", "goto", "forward"):
        add("open-redirect", "ssrf")
    if has("image", "fetch", "webhook", "proxy", "feed", "remote", "load_url"):
        add("ssrf")
    if has("file", "path", "template", "include", "document", "folder", "dir") and not n.endswith("id"):
        add("lfi")
    if n in ("id", "uid", "pid", "oid", "gid") or n.endswith("id") \
            or has("user", "account", "order", "invoice", "node", "post", "item", "doc", "page", "cat", "tag", "profile"):
        add("idor", "sqli")
    if n in ("q", "s", "query", "search", "keyword", "filter", "term", "sort", "name", "email", "cat", "tag", "lang"):
        add("sqli", "xss")
    if has("auth", "token", "session", "login", "sso", "saml", "oauth"):
        add("auth-bypass")
    if has("otp", "mfa", "2fa", "totp", "captcha", "recaptcha"):
        add("mfa", "brute-force", "captcha-bypass")
    if has("reset", "recover", "forgot"):
        add("forgot-password", "ato")
    if has("jwt"):
        add("jwt-crypto", "auth-bypass")
    if has("amount", "price", "qty", "quantity", "coupon", "discount", "credit", "balance"):
        add("business-logic", "race-condition")
    if not cls:
        add("sqli", "xss", "idor")
    return cls[:3]


def classify_all(url: str, params: list[str], max_classes: int = 4) -> list[str]:
    low = url.lower()
    classes = [classify(url, params[0] if params else "")]
    extras: list[str] = []
    for p in params:
        extras += classes_for_param(p)
    if _has(low, ("/chat", "/ai", "/llm", "/assistant", "/agent", "/copilot")):
        extras += ["llm-ai", "ssrf"]
    if any(k in low for k in ("/search", "/query")):
        extras += ["xss", "sqli", "ssti"]
    if "/graphql" in low:
        extras += ["graphql", "info-leak"]
    if any(k in low for k in ("/api", "/rest", "/v1", "/v2")):
        extras += ["idor", "auth-bypass"]
    if re.search(r"/v\d+/", low):
        extras += ["shadow-api"]
    for e in extras:
        if e not in classes:
            classes.append(e)
    return classes[:max_classes]


_SHELL_UNSAFE = {'"': "%22", "$": "%24", "`": "%60", "\\": "%5C"}


def shell_safe_url(u: str) -> str:
    out = []
    for ch in u:
        if ch in _SHELL_UNSAFE:
            out.append(_SHELL_UNSAFE[ch])
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("%%%02X" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def probe_for(vuln_class: str, url: str, param: str = "") -> str:
    tmpl = CLASS_PROBE.get(vuln_class, 'curl -s "{u}"')
    u = url.replace("FUZZ", "1")
    if "FUZZ" in url:
        ur = url.split("FUZZ", 1)[0]
    elif param:
        base = re.sub(r"([?&])" + re.escape(param) + r"=[^&]*", "", url).rstrip("?&")
        ur = base + ("&" if "?" in base else "?") + param + "="
    else:
        ur = url + ("&" if "?" in url else "?") + "x="
    return tmpl.format(u=shell_safe_url(u), ur=shell_safe_url(ur))


def skills_for(classes: list[str]) -> list[str]:
    out: list[str] = []
    for c in classes:
        for s in CLASS_SKILL.get(c, [f"web2-vuln-classes:{c}"]):
            if s not in out:
                out.append(s)
    return out


def tech_name(raw: str) -> str:
    return re.split(r"[/:(]|\s+v?\d", str(raw or ""), maxsplit=1)[0].strip().lower()


def tech_skills(techs) -> list[str]:
    out: list[str] = []
    for t in techs or []:
        for s in TECH_SKILL.get(tech_name(t), []):
            if s not in out:
                out.append(s)
    return out


# ---------------------------------------------------------------- ledger I/O
def _read(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()
    except OSError:
        return []


def load_hosts(target: str) -> list[dict]:
    lines = _read(os.path.join(target, "hosts.tsv"))
    if not lines:
        return []
    header = lines[0].split("\t")
    rows = []
    for line in lines[1:]:
        cells = line.split("\t")
        if len(cells) == len(header):
            rows.append(dict(zip(header, cells)))
    return rows


def load_surface(target: str) -> list[tuple[str, str, str, str]]:
    out = []
    for line in _read(os.path.join(target, "surface.txt")):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [p.strip() for p in s.split("\t")]
        if len(parts) < 2:
            parts = [p.strip() for p in re.split(r"\s+", s, maxsplit=4)]
        if len(parts) < 2:
            continue
        kind = parts[0].lower()
        value = parts[1]
        source = parts[2] if len(parts) > 2 else ""
        status = parts[4].lower() if len(parts) > 4 else ""
        out.append((kind, value, source, status))
    return out


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return ""


def _secret_label(value: str) -> str:
    v = value or ""
    pats = [("aws-access-key", r"AKIA[0-9A-Z]{16}"), ("google-api-key", r"AIza[0-9A-Za-z_\-]{35}"),
            ("github-token", r"gh[pousr]_[0-9A-Za-z]{36,}"), ("slack-token", r"xox[baprs]-"),
            ("stripe-live", r"sk_live_"), ("private-key", r"PRIVATE KEY"), ("jwt", r"eyJ[\w-]{10,}\.eyJ")]
    for label, rx in pats:
        if re.search(rx, v):
            return label
    return "secret"


def build_manifest(target: str, scope: dict) -> dict:
    hosts = load_hosts(target)
    host_prio = {h.get("host", "").lower(): h.get("priority", "") for h in hosts}
    assets = []
    for h in hosts:
        if h.get("disposition") == "OUT-OF-SCOPE":
            continue
        assets.append({
            "host": h.get("host", "").lower(),
            "status": h.get("status", ""),
            "disposition": h.get("disposition", ""),
            "tech": sorted({t for t in re.split(r"[,; ]+", h.get("tech", "")) if t}),
            "priority": h.get("priority", ""),
        })

    endpoints: dict[str, dict] = {}
    secrets = []
    for kind, value, source, status in load_surface(target):
        if kind == "secret":
            # Nilai secret TIDAK pernah ditulis: hanya label + hash + sumber.
            secrets.append({"category": _secret_label(value), "source": source or "?",
                            "pattern": _secret_label(value),
                            "match": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16],
                            "severity": "verify"})
            continue
        if kind not in ("url", "endpoint", "param", "js"):
            continue
        url = value if "://" in value else "https://" + value
        if scope_check.evaluate(scope, url)[0] != "in-scope":
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        params = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True) if k.lower() not in PARAM_NOISE]
        if kind == "js":
            key = url
            entry = endpoints.setdefault(key, {"url": url, "params": [], "sources": set(), "statuses": set(),
                                               "kinds": set()})
        else:
            key = f"{parts.scheme}://{parts.netloc}{parts.path}"
            entry = endpoints.setdefault(key, {"url": key, "params": [], "sources": set(), "statuses": set(),
                                               "kinds": set()})
        for p in params:
            if p not in entry["params"]:
                entry["params"].append(p)
        entry["sources"].add(source or "?")
        entry["statuses"].add(status or "new")
        entry["kinds"].add(kind)

    ranked = []
    for key, e in endpoints.items():
        url, params = e["url"], e["params"]
        if "js" in e["kinds"] and len(e["kinds"]) == 1:
            classes = ["spa-api", "secret"]
        else:
            classes = classify_all(url, params)
        host = _host_of(url)
        testable = bool(API_HINT.search(urlsplit(url).path)) or bool(params)
        score = PRIO_WEIGHT.get(host_prio.get(host, ""), 8) + sum(CLASS_WEIGHT.get(c, 3) for c in classes[:2])
        score += 10 if testable else 0
        score += 8 if e["statuses"] <= {"new"} else 0
        score -= 25 if e["statuses"] & {"dead"} else 0
        prio = "P1" if score >= 55 else "P2" if score >= 35 else "P3"
        first_param = params[0] if params else ""
        ranked.append({
            "url": url, "host": host, "params": params, "bug_classes": classes, "skills": skills_for(classes),
            "priority": prio, "score": score, "status": sorted(e["statuses"]), "sources": sorted(e["sources"]),
            "probe": probe_for(classes[0], url + (("?" + first_param + "=1") if first_param else ""), first_param),
        })
    ranked.sort(key=lambda r: (-r["score"], r["url"]))

    tech_map = {}
    for a in assets:
        sk = tech_skills(a["tech"])
        if sk:
            tech_map[a["host"]] = sk
    return {
        "target": os.path.basename(os.path.abspath(target)),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "assets": assets, "ranked_surface": ranked, "secrets": secrets, "tech_skills": tech_map,
    }


def render_md(m: dict, top: int) -> str:
    lines = [f"# SURFACE-MAP — {m['target']}", "",
             f"_Dibuat {m['generated_at']} oleh surface_map.py (offline, deterministik). Urutan kerja = lead, "
             f"bukan temuan; semua probe tetap patuh PROGRAM-RULES + scope_check._", "",
             f"Aset: {len(m['assets'])} · endpoint: {len(m['ranked_surface'])} · secret tercatat: "
             f"{len(m['secrets'])}", ""]
    if m["tech_skills"]:
        lines += ["## Tech → skill", ""]
        lines += [f"- `{h}` → {', '.join(f'`{s}`' for s in sk)}" for h, sk in sorted(m["tech_skills"].items())]
        lines.append("")
    lines += [f"## Endpoint teratas (maks {top})", "", "| Prio | Endpoint | Param | Kelas | Skill |", "|---|---|---|---|---|"]
    for r in m["ranked_surface"][:top]:
        lines.append(f"| {r['priority']} | `{r['url']}` | {', '.join(r['params']) or '—'} | "
                     f"{', '.join(r['bug_classes'])} | {', '.join(r['skills'][:3])} |")
    lines += ["", "## Probe awal (5 teratas)", ""]
    for r in m["ranked_surface"][:5]:
        lines += [f"- `{r['url']}`", "", "  ```", f"  {r['probe']}", "  ```"]
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="peta surface deterministik (offline)")
    ap.add_argument("target")
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--json", action="store_true", help="cetak manifest ke stdout")
    args = ap.parse_args(argv)
    target = os.path.abspath(args.target)
    scope = scope_check.load_scope(target)
    if not scope:
        print("scope.json tidak ada/invalid", file=sys.stderr)
        return 3
    manifest = build_manifest(target, scope)
    with open(os.path.join(target, "surface_map.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(target, "SURFACE-MAP.md"), "w", encoding="utf-8") as fh:
        fh.write(render_md(manifest, args.top))
    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
    else:
        c = {p: sum(1 for r in manifest["ranked_surface"] if r["priority"] == p) for p in ("P1", "P2", "P3")}
        print(f"surface_map: {len(manifest['assets'])} aset, {len(manifest['ranked_surface'])} endpoint "
              f"(P1={c['P1']} P2={c['P2']} P3={c['P3']}), {len(manifest['secrets'])} secret → SURFACE-MAP.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
