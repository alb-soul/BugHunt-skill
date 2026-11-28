#!/usr/bin/env python3
"""hunt_runner.py — loop otonom deterministik lintas harness.

Masalah yang diselesaikan: kontrak "jangan berhenti" hanyalah teks; extension
`hunt-gate` hanya ada di pi. Runner ini membaca ledger, memilih satu probe,
memanggil harness, lalu mengaudit lagi — sampai bersih / blocker / budget.

Pemakaian:
  python3 scripts/hunt_runner.py <target-dir> --harness hermes
  python3 scripts/hunt_runner.py <target-dir> --harness opencode --max-iter 20
  python3 scripts/hunt_runner.py <target-dir> --cmd 'mytool run {prompt}'
  python3 scripts/hunt_runner.py <target-dir> --harness hermes --dry-run

Prasyarat:
  - target-dir sudah di-scaffold (`hunt_init.py`) dan berisi scope.json.
  - CLI harness tersedia di PATH (hermes/opencode/claude) atau --cmd.
  - Budget: default 10 iterasi / 60 menit; runner berhenti sendiri.

Catatan: runner TIDAK menggantikan penilaian manusia. Ia hanya memastikan
ledger tidak ditinggalkan dengan baris OPEN tanpa alasan.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
AUDIT = os.path.join(HERE, "..", "skills", "bughunt-core", "scripts", "probe_audit.py")
AUDIT = os.path.normpath(AUDIT)

HARNESS = {
    "hermes": ["hermes", "chat", "--toolsets", "skills", "-q", "{prompt}"],
    "opencode": ["opencode", "run", "{prompt}"],
    "claude": ["claude", "-p", "{prompt}"],
}


def audit(target: str) -> dict:
    cmd = [sys.executable, AUDIT, target, "--json", "--coverage"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"verdict": "audit-timeout", "open_count": 0}
    raw = (res.stdout or "").strip()
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"verdict": "audit-error", "open_count": 0, "stderr": res.stderr[-500:]}


def first_open(a: dict) -> dict | None:
    items = a.get("open_items") or []
    return items[0] if items else None


def log(target: str, msg: str) -> None:
    path = os.path.join(target, "HUNT_LOG.md")
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"- {ts} | runner | {msg}\n")


def build_prompt(target: str, item: dict) -> str:
    where = f"{item.get('file')}:{item.get('line')}"
    text = item.get("text", "")
    return (
        f"Lanjutkan hunt otonom di direktori `{target}`.\n"
        f"Muat skill `bughunt-core` (kontrak) dan `hunt-checklist` bila belum.\n"
        f"Kerjakan SATU probe berikut, dengan bukti request/response nyata:\n"
        f"- lokasi: {where}\n- probe: {text}\n\n"
        "Aturan: cek scope.json dulu (host baru), patuhi PROGRAM-RULES.md, "
        "write hanya di akun test sendiri + marker poc-, jangan DoS jaringan. "
        "Setelah selesai: update PROBES.md/INJECTION-MAP.md dengan status "
        "HIT/DEAD/N-A/AUTH-BLOCKED + bukti, lalu tulis probe berikutnya ke NEXT.md. "
        "Jangan menutup dengan ringkasan; jalankan probe berikutnya bila masih ada."
    )


def main() -> int:
    p = argparse.ArgumentParser(description="Autonomous hunt runner (ledger-driven).")
    p.add_argument("target")
    p.add_argument("--harness", choices=sorted(HARNESS), default="hermes")
    p.add_argument("--cmd", help="template command; gunakan {prompt}")
    p.add_argument("--max-iter", type=int, default=10)
    p.add_argument("--max-minutes", type=int, default=60)
    p.add_argument("--iter-timeout", type=int, default=1800)
    p.add_argument("--stop-on-hit", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    target = os.path.abspath(args.target)
    if not os.path.isdir(target):
        print(f"target tidak ditemukan: {target}", file=sys.stderr)
        return 2
    if not os.path.isfile(os.path.join(target, "scope.json")):
        print("peringatan: scope.json belum ada; runner tetap jalan tetapi scope gate manual.", file=sys.stderr)

    started = time.monotonic()
    prev_open = None
    stale = 0

    for i in range(1, args.max_iter + 1):
        if (time.monotonic() - started) / 60 > args.max_minutes:
            print(f"STOP: budget waktu {args.max_minutes} menit habis")
            break

        a = audit(target)
        item = first_open(a)
        if not item:
            print(f"CLEAN: tidak ada baris OPEN (verdict={a.get('verdict')})")
            return 0

        open_count = a.get("open_count", 0)
        if prev_open == open_count:
            stale += 1
        else:
            stale = 0
        prev_open = open_count
        if stale >= 2:
            print(f"STOP: tidak ada progres 2 iterasi (OPEN={open_count}); tulis blocker di NEXT.md")
            log(target, f"runner stop: no progress, OPEN={open_count}")
            return 1

        prompt = build_prompt(target, item)
        if args.cmd:
            cmd = shlex.split(args.cmd.replace("{prompt}", prompt))
        else:
            cmd = [part.replace("{prompt}", prompt) for part in HARNESS[args.harness]]

        print(f"[{i}/{args.max_iter}] OPEN={open_count} -> {item.get('file')}:{item.get('line')}")
        log(target, f"iter {i}: {item.get('file')}:{item.get('line')} OPEN={open_count}")
        if args.dry_run:
            print("  DRY:", " ".join(shlex.quote(c) for c in cmd[:6]), "...")
            return 0

        try:
            subprocess.run(cmd, cwd=target, timeout=args.iter_timeout)
        except FileNotFoundError:
            print(f"harness tidak ditemukan: {cmd[0]}; pakai --cmd", file=sys.stderr)
            return 2
        except subprocess.TimeoutExpired:
            log(target, f"iter {i}: timeout")
            continue

        if args.stop_on_hit:
            probes = os.path.join(target, "PROBES.md")
            if os.path.isfile(probes) and "HIT (" in open(probes, encoding="utf-8").read():
                print("STOP: HIT ditemukan (--stop-on-hit)")
                return 0

    print(f"STOP: max iterasi {args.max_iter} tercapai; ledger mungkin masih OPEN")
    return 1


if __name__ == "__main__":
    sys.exit(main())
