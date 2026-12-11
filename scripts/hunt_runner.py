#!/usr/bin/env python3
"""hunt_runner.py — loop otonom deterministik lintas harness.

Masalah yang diselesaikan: kontrak "jangan berhenti" hanyalah teks; extension
`hunt-gate` hanya ada di pi. Runner ini membaca ledger, memilih satu probe
(atau satu sweep depth), memanggil harness, lalu mengaudit lagi — sampai
bersih / blocker / budget.

Pemakaian:
  python3 scripts/hunt_runner.py <target-dir> --harness hermes
  python3 scripts/hunt_runner.py <target-dir> --harness opencode --max-iter 20
  python3 scripts/hunt_runner.py <target-dir> --cmd "mytool run {prompt}"
  python3 scripts/hunt_runner.py <target-dir> --harness hermes --dry-run

Prasyarat:
  - target-dir sudah di-scaffold (`hunt_init.py`) dan berisi scope.json.
  - CLI harness tersedia di PATH (hermes/opencode/claude) atau --cmd.
  - Batas pengaman runner (bukan budget hunt): default 30 iterasi / 360 menit.
    Antrean diambil dari `probe_audit.py --all --next` (OPEN, HOST-SWEEP,
    HOST-UNTOUCHED, DEPTH, COVERAGE, QUEUE-STARVED) — sama dengan agent.

Catatan: runner TIDAK menggantikan penilaian manusia. Ia hanya memastikan
ledger tidak ditinggalkan dengan baris OPEN tanpa alasan, dan bahwa route
401/403 tidak ditutup DEAD sebelum sweep MUT dijalankan.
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
SCRIPTS = os.path.normpath(os.path.join(HERE, "..", "skills", "bughunt-core", "scripts"))
AUDIT = os.path.join(SCRIPTS, "probe_audit.py")
GATE = os.path.join(SCRIPTS, "hunt_gate.py")

HARNESS = {
    "hermes": ["hermes", "chat", "--toolsets", "skills", "-q", "{prompt}"],
    "opencode": ["opencode", "run", "{prompt}"],
    "claude": ["claude", "-p", "{prompt}"],
}


def render_argv(template: str | list[str], prompt: str) -> list[str]:
    """Substitusi {prompt} TANPA memecah prompt menjadi banyak argumen.

    Template di-shlex-split dulu, lalu {prompt} diganti utuh di token yang
    memuatnya. Bug lama: split dilakukan setelah prompt disisipkan, sehingga
    prompt ber-spasi menjadi argv terpisah.
    """
    parts = shlex.split(template) if isinstance(template, str) else list(template)
    return [part.replace("{prompt}", prompt) for part in parts]


def audit(target: str, min_mut: int) -> dict:
    cmd = [sys.executable, AUDIT, target, "--json", "--all", "--next", "10", "--min-mut", str(min_mut)]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"verdict": "audit-timeout", "open_count": 0, "blocked_count": 0, "depth_count": 0}
    raw = (res.stdout or "").strip()
    for line in reversed(raw.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"verdict": "audit-error", "open_count": 0, "blocked_count": 0, "depth_count": 0, "stderr": res.stderr[-500:]}


KIND_MAP = {
    "PROBE-OPEN": "probe",
    "DEPTH": "depth",
    "HOST-SWEEP": "sweep",
    "HOST-UNSWEPT": "sweep",
    "HOST-UNTOUCHED": "host",
    "COVERAGE": "coverage",
    "QUEUE": "queue",
    "GATE": "gate",
}


def next_work(a: dict) -> dict | None:
    """Ambil item teratas dari antrean audit (`--next`); fallback OPEN → depth."""
    queue = a.get("queue") or []
    if queue:
        item = dict(queue[0])
        item["kind"] = KIND_MAP.get(item.get("kind", ""), "probe")
        return item
    items = a.get("open_items") or []
    if items:
        item = dict(items[0])
        item["kind"] = "probe"
        return item
    depth = a.get("depth_items") or []
    if depth:
        item = dict(depth[0])
        item["kind"] = "depth"
        return item
    return None


def gate_check(target: str, min_mut: int, allow_residual: bool) -> dict:
    cmd = [sys.executable, GATE, target, "--json", "--min-mut", str(min_mut)]
    if allow_residual:
        cmd.append("--allow-residual")
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return {"gate": "ERROR", "failures": ["hunt_gate timeout"]}
    for line in reversed((res.stdout or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"gate": "ERROR", "failures": [(res.stderr or res.stdout or "hunt_gate gagal")[-500:]]}


def progress_key(a: dict) -> str:
    """Identitas pekerjaan, bukan sekadar jumlah. OPEN=5 tetap bisa berubah isi."""
    rows = [(x.get("file"), x.get("text")) for x in (a.get("open_items") or [])]
    rows += [(x.get("file"), x.get("reason"), x.get("text")) for x in (a.get("depth_items") or [])]
    rows += [(x.get("kind"), x.get("text")) for x in (a.get("host_items") or [])]
    rows += [("coverage", x.get("text")) for x in (a.get("coverage_items") or [])]
    rows.append(("starved", a.get("starved")))
    return json.dumps(sorted(rows, key=str), ensure_ascii=False)


def log(target: str, msg: str) -> None:
    path = os.path.join(target, "HUNT_LOG.md")
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"- {ts} | runner | {msg}\n")


def build_prompt(target: str, item: dict) -> str:
    where = f"{item.get('file')}:{item.get('line')}"
    text = item.get("text", "")
    common = (
        f"Lanjutkan hunt otonom di direktori `{target}`.\n"
        "Muat skill `bughunt-core` (kontrak) dan `hunt-checklist` bila belum.\n"
        "Aturan: cek scope.json dulu, patuhi PROGRAM-RULES.md, write hanya di "
        "akun test sendiri + marker poc-, jangan DoS jaringan.\n"
        "DILARANG menulis ringkasan/berhenti sebelum `hunt_gate.py .` PASS; "
        "jangan pernah pipe gate (`| tail/head`) karena exit code hilang. "
        "Setiap baris HIT wajib mengutip artifact yang benar-benar ada.\n\n"
    )
    if item.get("kind") == "sweep":
        return common + (
            "KERJAKAN HOST SWEEP:\n"
            f"- {text}\n\n"
            f"Jalankan `python3 {SCRIPTS}/host_sweep.py . --from <setiap file host/subdomain di direktori> --merge`, "
            "lalu `probe_audit.py . --all --next 15` dan salin antrean ke NEXT.md."
        )
    if item.get("kind") == "host":
        return common + (
            "HUNT HOST YANG BELUM DISENTUH (prioritas dari hosts.tsv):\n"
            f"- {text}\n\n"
            "Baca baris host di hosts.tsv. Kolom tech terisi → jalankan set minimal "
            f"`{os.path.join(SCRIPTS, '..', 'resources', 'tech-playbooks.md')}` untuk produk itu dulu; "
            "lalu baseline, JS/endpoint harvest, 401/403 gate (MUT), dan ≥1 vuln class. "
            "Tulis baris PROBES.md yang menyebut host ini dengan status HIT/DEAD/N-A + bukti."
        )
    if item.get("kind") == "queue":
        return common + (
            "ANTREAN LAPAR: NEXT.md hanya berisi item yang butuh user.\n"
            f"- {text}\n\n"
            "Pindahkan item bersyarat ke 'Butuh user', isi 'Probe berikutnya' dari "
            "`probe_audit.py . --all --next 15`, lalu kerjakan item pertama."
        )
    if item.get("kind") == "coverage":
        return common + (
            "COVERAGE-GAP di surface.txt (belum ada status tertutup):\n"
            f"- {text}\n\n"
            "Uji item ini (baseline + kelas yang sesuai tipenya) dan tulis status + bukti di PROBES.md."
        )
    if item.get("kind") == "gate":
        return common + (
            "GATE BERHENTI GAGAL — jangan menulis ringkasan/berhenti. Perbaiki dengan bukti nyata:\n"
            f"- {text}\n\n"
            f"Setelah selesai jalankan `python3 {GATE} .` sampai `GATE: PASS` (jangan pipe output)."
        )
    if item.get("kind") == "depth":
        return common + (
            "KERJAKAN SWEEP KEDALAMAN (bukan probe baru):\n"
            f"- lokasi: {where}\n- alasan: {item.get('reason')}\n- baris: {text}\n\n"
            f"Gunakan `python3 {SCRIPTS}/mutate_path.py <url> --limit 60` + "
            f"`python3 {SCRIPTS}/diff_probe.py <url> --from-mutate --max 60` "
            "dari skill bughunt-core. Minimal 40 varian, simpan seed/daftar "
            "varian, lalu tulis `MUT <n>/<N>` pada baris PROBES.md. "
            "Divergence (bukan hanya 200) wajib direplay dan dinilai dampaknya. "
            "Setelah selesai, lanjut ke baris depth berikutnya bila ada."
        )
    return common + (
        "Kerjakan SATU probe berikut, dengan bukti request/response nyata:\n"
        f"- lokasi: {where}\n- probe: {text}\n\n"
        "Setelah selesai: update PROBES.md/INJECTION-MAP.md dengan status "
        "HIT/DEAD/N-A/AUTH-BLOCKED + bukti, lalu tulis probe berikutnya ke NEXT.md. "
        "Untuk route 401/403, DEAD hanya sah bila ada anotasi MUT n/N."
    )


def main() -> int:
    p = argparse.ArgumentParser(description="Autonomous hunt runner (ledger-driven).")
    p.add_argument("target")
    p.add_argument("--harness", choices=sorted(HARNESS), default="hermes")
    p.add_argument("--cmd", help="template command; gunakan {prompt} sebagai satu argumen")
    p.add_argument("--max-iter", type=int, default=30)
    p.add_argument("--max-minutes", type=int, default=360)
    p.add_argument("--iter-timeout", type=int, default=1800)
    p.add_argument("--min-mut", type=int, default=40)
    p.add_argument("--allow-residual", action="store_true", help="izinkan AUTH-BLOCKED yang buktinya lengkap")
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
    prev = None
    stale = 0

    for i in range(1, args.max_iter + 1):
        if (time.monotonic() - started) / 60 > args.max_minutes:
            print(f"STOP: budget waktu {args.max_minutes} menit habis")
            log(target, f"runner stop: budget {args.max_minutes}m")
            return 1

        a = audit(target, args.min_mut)
        item = next_work(a)
        if not item:
            g = gate_check(target, args.min_mut, args.allow_residual)
            if g.get("gate") == "PASS":
                print(f"CLEAN: gate PASS token={g.get('token')} (AUTH-BLOCKED={a.get('blocked_count', 0)})")
                log(target, f"runner gate PASS token={g.get('token')}")
                return 0
            item = {
                "kind": "gate",
                "file": "AUDIT.json",
                "line": 0,
                "text": "; ".join(g.get("failures") or ["gate gagal"]),
            }

        key = progress_key(a)
        if prev == key:
            stale += 1
        else:
            stale = 0
        prev = key
        if stale >= 2:
            print("STOP: tidak ada progres 2 iterasi; tulis blocker di NEXT.md")
            log(target, "runner stop: no progress")
            return 1

        prompt = build_prompt(target, item)
        if args.cmd:
            cmd = render_argv(args.cmd, prompt)
        else:
            cmd = render_argv(HARNESS[args.harness], prompt)

        print(f"[{i}/{args.max_iter}] {item.get('kind').upper()} -> {item.get('file')}:{item.get('line')}")
        log(target, f"iter {i}: {item.get('file')}:{item.get('line')} kind={item.get('kind')}")
        if args.dry_run:
            print("  DRY:", " ".join(shlex.quote(c) for c in cmd))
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
            if os.path.isfile(probes):
                with open(probes, encoding="utf-8") as fh:
                    if "HIT (" in fh.read():
                        print("STOP: HIT ditemukan (--stop-on-hit)")
                        return 0

    print(f"STOP: max iterasi {args.max_iter} tercapai; ledger mungkin masih OPEN")
    return 1


if __name__ == "__main__":
    sys.exit(main())
