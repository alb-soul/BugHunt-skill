#!/usr/bin/env python3
"""hunt_policy.py — preflight scope & policy untuk hunt otonom.

`scope.json` yang ada belum tentu valid: template bisa saja masih berisi
placeholder atau target yang baru ditebak. Modul ini dipakai gate dan runner
supaya full-auto gagal tertutup (fail-closed) sebelum mengirim traffic.

Exit CLI: 0 = siap, 2 = belum siap.
"""

from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import urlparse

DECISION_KEYS = (
    "AUTOMATION_ALLOWED",
    "MULTI_ACCOUNT_ALLOWED",
    "DOS_ALLOWED",
    "WAF_BYPASS_ALLOWED",
    "CREDENTIAL_ATTACK_ALLOWED",
)
# Opsional: tidak wajib diisi untuk hunt bug bounty biasa, tetapi wajib `ya`
# bila mode red team enterprise dipakai (`--require-redteam`).
OPTIONAL_KEYS = ("REDTEAM_ALLOWED", "PORT_SCAN_ALLOWED")
# Teknik biasa: `tidak` hanya sah bila program benar-benar melarang. Policy yang diam
# bukan larangan, jadi keputusan `tidak` wajib punya kutipan policy.
QUOTE_KEYS = {
    "WAF_BYPASS_ALLOWED": r"waf|origin ip|cdn",
    "MULTI_ACCOUNT_ALLOWED": r"multi-?account|multi-?akun|akun test",
    "PORT_SCAN_ALLOWED": r"port",
}
_SILENT = re.compile(
    r"tidak (?:di)?sebut|tidak ada (?:kutipan|info|aturan|keterangan)|tak disebut|silent|silence|diam|default|"
    r"not (?:mentioned|specified|stated)|konservatif|<kutipan>", re.I)
_DECISION_RE = re.compile(
    r"^\s*[-*]\s*`?(AUTOMATION_ALLOWED|MULTI_ACCOUNT_ALLOWED|DOS_ALLOWED|"
    r"WAF_BYPASS_ALLOWED|CREDENTIAL_ATTACK_ALLOWED|REDTEAM_ALLOWED|PORT_SCAN_ALLOWED)`?\s*:\s*`?([^`\n]+?)`?"
    r"\s*(?:(?:[-—–(|#]|POLICY:).*)?$",
    re.I,
)


def _placeholder(value: object) -> bool:
    text = str(value or "").strip().strip("`'\"").strip()
    if not text:
        return True
    if text.startswith("<") and text.endswith(">"):
        return True
    return text.lower() in {
        "ya / tidak / tidak disebut",
        "ya/tidak/tidak disebut",
        "<ya|tidak>",
        "<n>",
        "<url policy / scope page>",
        "<dasar legal: program publik / surat / kontrak / ctf>",
    }


def read_decisions(target_dir: str) -> dict[str, str]:
    path = os.path.join(target_dir, "PROGRAM-RULES.md")
    out: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    for line in lines:
        match = _DECISION_RE.match(line)
        if not match:
            continue
        key = match.group(1).upper()
        value = match.group(2).strip().strip("`'\"").strip().lower()
        if not _placeholder(value):
            out[key] = value
    return out


def has_policy_quote(target_dir: str, key: str) -> bool:
    """True bila PROGRAM-RULES.md memuat kutipan larangan untuk `key`.

    Sah: `POLICY: "<kutipan>"` di baris keputusan / baris yang menyebut topiknya, atau
    kolom terakhir tabel ringkasan. Alasan "tidak disebut / silent / default" tidak sah.
    """
    topic = re.compile(QUOTE_KEYS[key] + "|" + key, re.I)
    try:
        with open(os.path.join(target_dir, "PROGRAM-RULES.md"), encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return False
    for line in lines:
        if not topic.search(line):
            continue
        marker = re.search(r"POLICY:\s*(.+)$", line)
        if marker:
            quote = marker.group(1)
        elif line.strip().startswith("|"):
            quote = line.strip().strip("|").split("|")[-1]
        else:
            continue
        quote = quote.strip(" `\"'“”*")
        if len(quote) >= 12 and not _SILENT.search(quote):
            return True
    return False


def _valid_http_url(value: object) -> bool:
    if _placeholder(value):
        return False
    try:
        parsed = urlparse(str(value).strip())
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def scope_status(target_dir: str) -> dict:
    path = os.path.join(target_dir, "scope.json")
    reasons: list[str] = []
    if not os.path.isfile(path):
        return {"ok": False, "reasons": ["scope.json belum ada"]}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return {"ok": False, "reasons": [f"scope.json invalid: {exc}"]}

    in_scope = data.get("in_scope")
    if not isinstance(in_scope, list) or not in_scope:
        reasons.append("scope.json in_scope masih kosong")
    elif any(_placeholder(item) for item in in_scope):
        reasons.append("scope.json in_scope masih berisi placeholder")

    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import scope_check  # noqa: PLC0415

        reasons.extend(f"scope.json: {w}" for w in scope_check.rule_warnings(data))
    except ImportError:
        pass

    if not _valid_http_url(data.get("policy_url")):
        reasons.append("scope.json policy_url wajib URL policy http(s) yang valid")
    if _placeholder(data.get("authorization_note")):
        reasons.append("scope.json authorization_note wajib diisi dari policy/kontrak")

    return {"ok": not reasons, "reasons": reasons, "scope": data}


def policy_status(target_dir: str, require_automation: bool = False,
                  require_redteam: bool = False) -> dict:
    path = os.path.join(target_dir, "PROGRAM-RULES.md")
    if not os.path.isfile(path):
        return {"ok": False, "reasons": ["PROGRAM-RULES.md belum ada"], "decisions": {}}
    decisions = read_decisions(target_dir)
    reasons = [
        f"PROGRAM-RULES.md: {key} harus diisi 'ya' atau 'tidak'"
        for key in DECISION_KEYS
        if decisions.get(key) not in ("ya", "tidak")
    ]
    reasons.extend(
        f"PROGRAM-RULES.md: {key} harus 'ya' atau 'tidak' bila diisi"
        for key in OPTIONAL_KEYS
        if key in decisions and decisions[key] not in ("ya", "tidak")
    )
    reasons.extend(
        f"PROGRAM-RULES.md: {key} = tidak tanpa kutipan larangan. Policy yang diam bukan larangan dan ini teknik "
        "biasa: ubah ke 'ya', atau tulis `POLICY: \"<kutipan program>\"` di baris itu"
        for key in QUOTE_KEYS
        if decisions.get(key) == "tidak" and not has_policy_quote(target_dir, key)
    )
    if require_automation and decisions.get("AUTOMATION_ALLOWED") != "ya":
        reasons.append("AUTOMATION_ALLOWED bukan 'ya' — runner full-auto tidak boleh jalan")
    if require_redteam and decisions.get("REDTEAM_ALLOWED") != "ya":
        reasons.append("REDTEAM_ALLOWED bukan 'ya' — redteam-enterprise butuh RoE/otorisasi red team tertulis")
    return {"ok": not reasons, "reasons": reasons, "decisions": decisions}


def validate_target(target_dir: str, require_automation: bool = False,
                    require_redteam: bool = False) -> dict:
    scope = scope_status(target_dir)
    policy = policy_status(target_dir, require_automation=require_automation,
                           require_redteam=require_redteam)
    reasons = list(scope["reasons"]) + list(policy["reasons"])
    return {"ok": not reasons, "reasons": reasons, "scope": scope, "policy": policy}


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        print("usage: hunt_policy.py <target-dir> [--require-automation] [--require-redteam] [--json]",
              file=sys.stderr)
        return 2
    target = os.path.abspath(args[0])
    result = validate_target(target, require_automation="--require-automation" in sys.argv[1:],
                             require_redteam="--require-redteam" in sys.argv[1:])
    if "--json" in sys.argv[1:]:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print("POLICY:", "OK" if result["ok"] else "BELUM SIAP")
        for reason in result["reasons"]:
            print("  -", reason)
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())