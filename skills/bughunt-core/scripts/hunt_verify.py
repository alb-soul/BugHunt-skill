#!/usr/bin/env python3
"""hunt_verify.py — paket verifikasi independen untuk klaim hunt (v2).

Default memeriksa **semua HIT** + **semua `findings/*.md`** + sampel baris DEAD:
  - artifact yang dikutip baris PROBES harus ada,
  - ID evidence `E-<n>` yang dikutip HIT harus ada dan cocok host/path,
  - skema front-matter `findings/F-xx.md` untuk status TRIAGED/VERIFIED,
  - status verifikasi: OK / WEAK / FAIL / REVIEW.

Dengan `--replay`, file `poc-Fxx-replay.*` yang berbaris pertama `# READ-ONLY`
dijalankan dan hasilnya dicatat sebagai record evidence baru (ID baru).

Dengan `--corroborate`, finding yang front-matter-nya punya `corroborate: {class, request}`
(kelas lfi/sqli/open-redirect/xss, request = GET/curl GET) di-replay SEKALI sebagai GET
read-only yang lolos scope check; fakta (signature passwd/DB error, host Location,
refleksi tanpa encoding) dicatat sebagai evidence `kind: corroborate`. Tidak pernah
mengubah status/severity (modul `corroborate.py`, adopsi Claude-BugHunter).

Output `VERIFY.md` bisa diberikan ke model verifier lain atau dibaca manusia.
Dengan `--strict`, FAIL dan WEAK menghasilkan exit 1.

Pemakaian:
  python3 hunt_verify.py .
  python3 hunt_verify.py . --all --strict
  python3 hunt_verify.py . --replay --json
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import random
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from hunt_gate import valid_poc_artifact  # noqa: E402
from probe_audit import strip_fences  # noqa: E402

STATUS_RE = re.compile(r"\b(HIT|DEAD|N-A|CANDIDATE|AUTH-BLOCKED)\b")
ARTIFACT_RE = re.compile(r"(?:poc-[A-Za-z0-9._/-]+|[A-Za-z0-9._/-]+\.(?:txt|json|md|har|log|png|jpe?g|pdf|html))")
HOST_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
PATH_RE = re.compile(r"(/[A-Za-z0-9._~?=-]{4,})")
EV_ID_RE = re.compile(r"\bE-(\d+)\b", re.I)
SCHEMA_REQUIRED = ("boundary", "legit_path", "intent", "victim", "controls", "rungs", "escalation", "replay")


def rows(target: str) -> list[dict]:
    path = os.path.join(target, "PROBES.md")
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        body = strip_fences(fh.read())
    for i, line in enumerate(body.splitlines(), 1):
        s = line.strip()
        if s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            m = None
            for c in cells:
                m = STATUS_RE.search(c)
                if m:
                    break
            if m:
                out.append({"line": i, "text": s, "status": m.group(1)})
        elif re.match(r"^-\s*\[", s):
            m = STATUS_RE.search(s)
            if m:
                out.append({"line": i, "text": s, "status": m.group(1)})
    return out


def evidence(target: str) -> list[dict]:
    path = os.path.join(target, "evidence.jsonl")
    recs = []
    if not os.path.isfile(path):
        return recs
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            recs.append(rec)
    return recs


def tokens(text: str) -> list[str]:
    toks = {h.lower() for h in HOST_RE.findall(text)}
    toks |= {p for p in PATH_RE.findall(text) if not p.startswith("/www.")}
    return sorted(t for t in toks if len(t) >= 4)


def refs(text: str) -> list[str]:
    return [r for r in ARTIFACT_RE.findall(text) if "://" not in r and not r.startswith("http")]


def match(recs: list[dict], toks: list[str]) -> list[dict]:
    scored = []
    for r in recs:
        hay = (r.get("cmd") or "") + "\n" + (r.get("out_head") or "")
        hit = [t for t in toks if t.lower() in hay.lower()]
        if hit:
            scored.append({"score": len(hit), "rec": r, "matched": hit[:4]})
    scored.sort(key=lambda x: (-x["score"], x["rec"].get("ts", "")))
    return scored[:3]


# ---------- findings (catatan temuan terstruktur) ----------

def _front_matter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    raw = text[3:end]
    body = text[end + 4:]
    meta: dict = {}
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(raw)
        if isinstance(loaded, dict):
            meta = loaded
    except Exception:  # noqa: BLE001
        for line in raw.splitlines():
            m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
            if m:
                meta[m.group(1)] = m.group(2).strip()
    return meta, body


def schema_problems(meta: dict) -> list[str]:
    status = str(meta.get("status") or "").upper()
    if status not in {"TRIAGED", "VERIFIED"}:
        return []
    problems = []
    for field in SCHEMA_REQUIRED:
        if meta.get(field) in (None, "", [], {}):
            problems.append(f"field wajib kosong: {field}")
    intent = meta.get("intent") or {}
    if isinstance(intent, dict):
        if not str(intent.get("class") or "").strip():
            problems.append("intent.class kosong")
        sources = intent.get("sources") or []
        if not isinstance(sources, list) or not [s for s in sources if str(s).strip()]:
            problems.append("intent.sources kosong (≥1 sumber resmi: URL + tanggal + kutipan)")
    controls = meta.get("controls") or {}
    if isinstance(controls, dict):
        for key in ("normal", "test", "negative"):
            if controls.get(key) in (None, "", []):
                problems.append(f"controls.{key} kosong")
    rungs = meta.get("rungs") or {}
    if isinstance(rungs, dict):
        for key in ("R1", "R2", "R3", "R4"):
            if key not in rungs:
                problems.append(f"rungs.{key} tidak ada")
    if status == "VERIFIED" and not str(meta.get("verified_by") or "").strip():
        problems.append("verified_by kosong untuk status VERIFIED")
    return problems


def findings(target: str) -> list[dict]:
    out = []
    fdir = os.path.join(target, "findings")
    if not os.path.isdir(fdir):
        return out
    for name in sorted(os.listdir(fdir)):
        if not name.endswith(".md"):
            continue
        path = os.path.join(fdir, name)
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        meta, body = _front_matter(text)
        problems = schema_problems(meta)
        out.append(
            {
                "file": f"findings/{name}",
                "path": path,
                "meta": meta,
                "body": body,
                "problems": problems,
                "status": str(meta.get("status") or "").upper(),
            }
        )
    return out


def next_evidence_id(recs: list[dict]) -> int:
    mx = 0
    for rec in recs:
        m = re.match(r"^E-(\d+)$", str(rec.get("id") or "").strip(), re.I)
        if m:
            mx = max(mx, int(m.group(1)))
    return mx + 1


def run_replay(target: str, finding: dict, recs: list[dict]) -> dict:
    """Jalankan replay read-only dan catat sebagai evidence baru."""
    replay = str(finding["meta"].get("replay") or "").strip()
    if not replay:
        return {"file": finding["file"], "verdict": "REVIEW", "reason": "replay kosong"}
    path = os.path.normpath(os.path.join(target, replay))
    if not path.startswith(os.path.abspath(target) + os.sep) or not os.path.isfile(path):
        return {"file": finding["file"], "verdict": "FAIL", "reason": f"replay tidak ada: {replay}"}
    try:
        first = open(path, encoding="utf-8", errors="replace").readline().strip()
    except OSError:
        first = ""
    if "# READ-ONLY" not in first:
        return {"file": finding["file"], "verdict": "FAIL", "reason": "replay tanpa baris pertama `# READ-ONLY`"}
    ext = os.path.splitext(path)[1].lower()
    cmd = ["bash", path] if ext == ".sh" else ([sys.executable, path] if ext == ".py" else None)
    if not cmd:
        return {"file": finding["file"], "verdict": "FAIL", "reason": f"replay harus .sh/.py: {replay}"}
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=target, timeout=120)
    out = (proc.stdout or "") + (proc.stderr or "")
    rid = f"E-{next_evidence_id(recs)}"
    rec = {
        "id": rid,
        "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kind": "replay",
        "cmd": " ".join(cmd),
        "exit": proc.returncode,
        "out_sha256": hashlib.sha256(out.encode()).hexdigest(),
        "out_bytes": len(out.encode()),
        "out_head": out[:1500],
    }
    with open(os.path.join(target, "evidence.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    recs.append(rec)
    return {
        "file": finding["file"],
        "verdict": "OK" if proc.returncode == 0 else "FAIL",
        "reason": f"replay exit {proc.returncode}",
        "evidence": rid,
    }


def corroboration_spec(meta: dict) -> dict | None:
    """Spec korroborasi dari front-matter: `corroborate: {class, request}` atau kunci datar
    `corroborate_class` + `corroborate_request` (tetap jalan tanpa PyYAML)."""
    raw = meta.get("corroborate")
    if isinstance(raw, dict):
        cls, req = raw.get("class"), raw.get("request")
    else:
        cls, req = meta.get("corroborate_class"), meta.get("corroborate_request")
    cls = str(cls or "").strip().strip("\"'").lower()
    req = str(req or "").strip().strip("\"'")
    if not cls or not req or cls in ("null", "none") or req in ("null", "none"):
        return None
    return {"class": cls, "request": req}


def run_corroborate(target: str, finding: dict, recs: list[dict], fetch=None) -> dict:
    """Replay GET read-only satu kali + cek fakta (lfi/sqli/open-redirect/xss).
    Hasil = evidence (`kind: corroborate`), TIDAK mengubah status temuan."""
    import corroborate  # noqa: PLC0415
    import scope_check  # noqa: PLC0415

    spec = corroboration_spec(finding["meta"])
    if not spec:
        return {"file": finding["file"], "result": "n/a", "signal": "front-matter corroborate kosong"}
    scope = scope_check.load_scope(target)
    fetcher = fetch or (lambda u: corroborate.default_fetch(u, target))
    corroborate.capture_exchange(spec, fetcher, scope)
    corroborate.corroborate(spec)
    ex = spec.get("exchange") or {}
    out = {"file": finding["file"], "result": spec["corroboration"], "signal": spec["corroboration_signal"]}
    if ex.get("replayed"):
        rid = f"E-{next_evidence_id(recs)}"
        head = f"{ex.get('request_line')}\nHTTP {ex.get('status')}\nLocation: {ex.get('location') or ''}\n" \
               f"{ex.get('body_excerpt') or ''}"
        rec = {
            "id": rid,
            "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kind": "corroborate",
            "cmd": f"corroborate {spec['class']} {ex.get('final_url')}",
            "exit": 0 if spec["corroboration"] == "confirmed" else 1,
            "out_sha256": hashlib.sha256(head.encode()).hexdigest(),
            "out_bytes": len(head.encode()),
            "out_head": head[:1500],
            "corroboration": spec["corroboration"],
        }
        with open(os.path.join(target, "evidence.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        recs.append(rec)
        out["evidence"] = rid
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="Paket verifikasi klaim hunt (deterministik).")
    p.add_argument("target", nargs="?", default=".")
    p.add_argument("--sample", type=int, default=5, help="jumlah sampel baris DEAD")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--all", action="store_true", help="semua baris PROBES (bukan hanya HIT + sampel DEAD)")
    p.add_argument("--replay", action="store_true", help="jalankan poc-Fxx-replay.* bertanda `# READ-ONLY`")
    p.add_argument("--corroborate", action="store_true",
                   help="replay GET read-only + cek fakta (lfi/sqli/open-redirect/xss) untuk finding ber-front-matter corroborate")
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true", help="exit 1 bila ada FAIL atau WEAK")
    p.add_argument("--no-write", action="store_true")
    args = p.parse_args()

    target = os.path.abspath(args.target)
    all_rows = rows(target)
    recs = evidence(target)
    all_findings = findings(target)
    if not all_rows and not all_findings:
        print("tidak ada baris PROBES berstatus / findings di", target, file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    hits = [r for r in all_rows if r["status"] == "HIT"]
    rest = [r for r in all_rows if r["status"] != "HIT"]
    if args.all:
        picked = all_rows
    else:
        picked = hits + rng.sample(rest, min(args.sample, len(rest)))

    packet = []
    fails = 0
    weaks = 0
    for row in picked:
        toks = tokens(row["text"])
        art = refs(row["text"])
        art_exist = [a for a in art if valid_poc_artifact(target, a)]
        ids = [f"E-{n}" for n in EV_ID_RE.findall(row["text"])]
        known = {str(r.get("id") or "").strip().upper() for r in recs if r.get("id")}
        ev = match(recs, toks)
        reasons = []
        hard_fail = False
        if row["status"] == "HIT":
            if not art_exist:
                reasons.append("artifact poc- tidak ada")
                hard_fail = True
            if ids:
                missing = [i for i in ids if i.upper() not in known]
                if missing:
                    reasons.append(f"ID evidence tidak ada: {', '.join(missing)}")
                    hard_fail = True
                cited = [r for r in recs if str(r.get("id") or "").strip().upper() in {i.upper() for i in ids}]
                if cited:
                    payload = "\n".join((r.get("cmd") or "") + "\n" + (r.get("out_head") or "") for r in cited)
                    if toks and not any(t.lower() in payload.lower() for t in toks):
                        reasons.append("ID evidence ada tetapi host/path tidak cocok")
                    ev = [{"score": 99, "rec": rec, "matched": ["id"]} for rec in cited[:3]]
            if not ev:
                if "tidak ada evidence yang cocok" not in reasons:
                    reasons.append("tidak ada evidence yang cocok")
            if hard_fail:
                verdict = "FAIL"
            elif not ev or any("tidak cocok" in x for x in reasons):
                verdict = "WEAK"
            else:
                verdict = "OK"
        elif row["status"] in ("DEAD", "N-A", "AUTH-BLOCKED"):
            verdict = "OK" if ev else "WEAK"
        else:
            verdict = "REVIEW"
        if verdict == "FAIL":
            fails += 1
        elif verdict == "WEAK":
            weaks += 1
        packet.append(
            {
                "row": row,
                "tokens": toks[:8],
                "artifacts": art,
                "artifacts_exist": art_exist,
                "evidence": ev,
                "verdict": verdict,
                "reasons": reasons,
            }
        )

    finding_packets = []
    replay_packets = []
    for f in all_findings:
        verdict = "FAIL" if f["problems"] else ("REVIEW" if f["status"] not in {"TRIAGED", "VERIFIED", "REPORTED"} else "OK")
        if verdict == "FAIL":
            fails += 1
        finding_packets.append({"finding": f, "verdict": verdict})
        if args.replay:
            rp = run_replay(target, f, recs)
            replay_packets.append(rp)
            if rp["verdict"] == "FAIL":
                fails += 1
            elif rp["verdict"] == "WEAK":
                weaks += 1
    corroborations = []
    if args.corroborate:
        for f in all_findings:
            if corroboration_spec(f["meta"]):
                cp = run_corroborate(target, f, recs)
                corroborations.append(cp)
                if cp["result"] == "failed":
                    weaks += 1

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    summary = {
        "time": ts,
        "target": target,
        "rows_total": len(all_rows),
        "sampled": len(packet),
        "findings": len(finding_packets),
        "evidence_records": len(recs),
        "verdicts": {
            v: sum(1 for x in packet if x["verdict"] == v)
            for v in ("OK", "WEAK", "FAIL", "REVIEW")
        },
        "finding_problems": sum(len(f["problems"]) for f in all_findings),
        "fail": fails,
        "weak": weaks,
        "replay": replay_packets,
        "corroboration": corroborations,
    }

    if args.json:
        print(json.dumps({**summary, "packet": packet, "findings_packet": finding_packets}, ensure_ascii=False, indent=2))
    else:
        print(f"VERIFY: {summary['verdicts']} rows={len(all_rows)} findings={len(finding_packets)} evidence={len(recs)}")
        lines = [
            "# VERIFY — paket verifikasi independen",
            "",
            f"- target: `{target}`",
            f"- waktu: {ts}",
            f"- rows: {len(all_rows)}, sampled: {len(packet)}, findings: {len(finding_packets)}, evidence.jsonl: {len(recs)}",
            "",
        ]
        for x in packet:
            r = x["row"]
            lines += [
                f"## PROBES.md:{r['line']} — {r['status']} — verdict {x['verdict']}",
                "",
                "```",
                r["text"][:500],
                "```",
                f"- artifact dikutip: {', '.join(x['artifacts']) or '-'} (ada: {', '.join(x['artifacts_exist']) or '-'})",
            ]
            if x["reasons"]:
                lines.append(f"- masalah: {'; '.join(x['reasons'])}")
            if x["evidence"]:
                for m in x["evidence"]:
                    rec = m["rec"]
                    lines += [
                        f"- evidence: `{rec.get('id') or '?'}` `{rec.get('ts','?')}` exit={rec.get('exit')}",
                        f"  - cmd: `{(rec.get('cmd') or '')[:240]}`",
                    ]
            else:
                lines.append("- evidence: **tidak ada command yang cocok**")
            lines.append("")
        if finding_packets:
            lines += ["## Findings", ""]
            for fp in finding_packets:
                f = fp["finding"]
                lines.append(f"- `{f['file']}` status={f['status'] or '?'} verdict={fp['verdict']}")
                for p in f["problems"]:
                    lines.append(f"  - skema: {p}")
            lines.append("")
        if corroborations:
            lines += ["## Korroborasi deterministik (evidence, bukan promosi)", ""]
            for cp in corroborations:
                ev = f" evidence `{cp['evidence']}`" if cp.get("evidence") else ""
                lines.append(f"- `{cp['file']}` → **{cp['result']}** — {cp['signal']}{ev}")
            lines.append("")
        body = "\n".join(lines)
        if not args.no_write:
            out = os.path.join(target, "VERIFY.md")
            with open(out, "w", encoding="utf-8") as fh:
                fh.write(body + "\n")
            print(f"  ditulis: {out}")
        if fails or weaks:
            print(f"  FAIL: {fails}; WEAK: {weaks}")
    replay_fail = any(r.get("verdict") == "FAIL" for r in replay_packets)
    return 1 if (args.strict and (fails or weaks)) or replay_fail else 0


if __name__ == "__main__":
    sys.exit(main())
