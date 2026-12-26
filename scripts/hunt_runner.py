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
  - target-dir sudah di-scaffold (`hunt_init.py`) dan berisi ledger lengkap.
  - `scope.json` + `PROGRAM-RULES.md` valid; `AUTOMATION_ALLOWED: ya`.
  - CLI harness tersedia di PATH (hermes/opencode/claude) atau --cmd.
  - Batas pengaman runner (bukan budget hunt): default 30 iterasi / 360 menit.
    Mencapai batas = PAUSED + handoff, BUKAN selesai.
    Antrean diambil dari `probe_audit.py --all --next` (OPEN, NEXT, HOST-SWEEP,
    HOST-UNTOUCHED, DEPTH, COVERAGE, QUEUE-STARVED) — sama dengan agent.

Catatan: runner TIDAK menggantikan penilaian manusia. `GATE-PASS` berarti
ledger/coverage bersih; temuan tetap wajib triage dan verifikasi independen.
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
sys.path.insert(0, SCRIPTS)
import hunt_policy  # noqa: E402
from hunt_gate import REQUIRED_FILES, find_hit_rows  # noqa: E402

AUDIT = os.path.join(SCRIPTS, "probe_audit.py")
GATE = os.path.join(SCRIPTS, "hunt_gate.py")
LOCK_NAME = ".hunt_runner.lock"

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


def preflight(target: str) -> list[str]:
    """Syarat minimum sebelum runner boleh mengirim satu probe pun."""
    reasons = [
        f"file wajib tidak ada: {name}"
        for name in REQUIRED_FILES
        if not os.path.isfile(os.path.join(target, name))
    ]
    policy = hunt_policy.validate_target(target, require_automation=True)
    reasons.extend(policy["reasons"])
    return reasons


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    return True


def acquire_lock(target: str) -> tuple[str | None, str]:
    """Cegah dua runner menulis ledger yang sama; lock basi dibersihkan."""
    path = os.path.join(target, LOCK_NAME)
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                pid = int(fh.read().strip() or "0")
        except (OSError, ValueError):
            pid = 0
        if pid and _pid_alive(pid):
            return None, f"runner lain masih aktif (pid {pid}, lock {path})"
        try:
            os.unlink(path)
        except OSError as exc:
            return None, f"lock basi tidak bisa dihapus: {exc}"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        return None, f"lock sudah ada: {path}"
    try:
        os.write(fd, str(os.getpid()).encode("ascii"))
    finally:
        os.close(fd)
    return path, ""


def release_lock(path: str | None) -> None:
    if not path:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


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
    "PROBE-NEXT": "next",
    "DEPTH": "depth",
    "WALL": "wall",
    "HOST-SWEEP": "sweep",
    "HOST-UNSWEPT": "sweep",
    "HOST-UNTOUCHED": "host",
    "UNDERSTAND": "understand",
    "PRIMITIVE": "primitive",
    "ESCALATE": "escalate",
    "COVERAGE": "coverage",
    "QUEUE": "queue",
    "GATE": "gate",
    "FINDING-OPEN": "finding",
    "FINDING-REASON": "finding",
    "PRIMITIVE-OPEN": "finding",
    **{k: "check" for k in (
        "SURFACE-EMPTY", "BASE-UNREAD", "BASE-REVIEW", "ROUTE-OPEN", "JS-OPEN", "JS-INVENTORY", "LEAD", "JS-LEAD",
        "MANUAL", "PORT-UNCHECKED", "PORT-OPEN", "ORIGIN-UNCHECKED", "ORIGIN-MATCH", "HOST-PROOF", "NO-REASON",
    )},
}


def next_work(a: dict, skip: int = 0) -> dict | None:
    """Ambil item antrean audit (`--next`); fallback OPEN → depth.

    `skip` = jumlah iterasi tanpa progres: item yang mandek dilewati dan giliran pindah
    ke item berikutnya, bukan mengulang item yang sama.
    """
    queue = a.get("queue") or []
    if queue:
        item = dict(queue[min(skip, len(queue) - 1)])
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
    next_items = [
        x for x in (a.get("next_items") or [])
        if not x.get("conditional")
    ]
    if next_items:
        item = dict(next_items[0])
        item["kind"] = "next"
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
    rows += [("understand", x.get("text")) for x in (a.get("understand_items") or [])]
    rows += [("coverage", x.get("text")) for x in (a.get("coverage_items") or [])]
    rows += [("next", x.get("text")) for x in (a.get("next_items") or [])]
    rows += [("check", x.get("text")) for x in (a.get("check_items") or [])]
    rows.append(("starved", a.get("starved")))
    return json.dumps(sorted(rows, key=str), ensure_ascii=False)


def log(target: str, msg: str) -> None:
    path = os.path.join(target, "HUNT_LOG.md")
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"- {ts} | runner | {msg}\n")


def handoff(target: str, reason: str, item: dict | None = None) -> None:
    """Tulis status PAUSED yang bisa dibaca sesi/runner berikutnya."""
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    detail = ""
    if item:
        detail = f"{item.get('file')}:{item.get('line')} {item.get('text', '')}"
        detail = detail.replace("\n", " ")[:500]
    log(target, f"PAUSED: {reason}" + (f" | last={detail}" if detail else ""))
    try:
        with open(os.path.join(target, "NEXT.md"), "a", encoding="utf-8") as fh:
            fh.write(f"\n\n## Runner handoff — {ts}\n")
            fh.write(f"- PAUSED: {reason}\n")
            if detail:
                fh.write(f"- Terakhir: {detail}\n")
            fh.write("- Lanjutkan: jalankan `hunt_runner.py` lagi setelah blocker ditangani.\n")
    except OSError:
        pass
    status = {
        "status": "PAUSED",
        "time": ts,
        "reason": reason,
        "last_item": detail or None,
    }
    out = os.path.join(target, "RUNNER-STATUS.md")
    tmp = out + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(status, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, out)
    except OSError:
        pass


def build_prompt(target: str, item: dict) -> str:
    where = f"{item.get('file')}:{item.get('line')}"
    text = item.get("text", "")
    common = (
        f"Lanjutkan hunt otonom di direktori `{target}`.\n"
        "Muat kernel `bughunt-core` (contract.md + methods/) dan `explore-first` bila belum.\n"
        "Aturan: cek scope.json dulu, patuhi PROGRAM-RULES.md (yang tidak dilarang = boleh), "
        "write sesuai write-guard kernel + penanda poc-, jangan DoS jaringan.\n"
        "DILARANG menulis ringkasan/berhenti sebelum `hunt_gate.py .` PASS; "
        "jangan pernah pipe gate (`| tail/head`) karena exit code hilang. "
        "Setiap baris HIT wajib mengutip artifact `poc-` non-kosong di dalam "
        "direktori hunt dan ID evidence `E-<n>` dari record evidence.jsonl.\n\n"
    )
    if item.get("kind") == "sweep":
        return common + (
            "KERJAKAN HOST SWEEP:\n"
            f"- {text}\n\n"
            f"Jalankan `python3 {SCRIPTS}/host_sweep.py . --from <setiap file host/subdomain di direktori> --merge`, "
            "lalu `probe_audit.py . --all --next 15` dan salin antrean ke NEXT.md."
        )
    if item.get("kind") == "understand":
        return common + (
            "PAHAMI HOST INI DULU (explore-first, bukan isi daftar kelas):\n"
            f"- {text}\n\n"
            f"Ikuti `{os.path.join(SCRIPTS, '..', 'methods', 'explore-first.md')}`: OBSERVE (view-source, "
            "JS bundle + source map, endpoint/spec, sink → INJECTION-MAP, GTM/dataLayer, flow & state, "
            "integrasi, error/header) → tulis `MODEL: <host> …` (≥80 karakter, tanpa `|`) → ≥3 baris "
            "`[HYP-xx] <hipotesis spesifik target> (dari: <observasi>) | OPEN | tanggal` → uji tiap HYP "
            "dengan request nyata + kontrol negatif. Respons menyimpang → `[ANOM-xx]`."
        )
    if item.get("kind") == "primitive":
        return common + (
            "DAFTARKAN PRIMITIF (HIT/ANOM belum punya P-xx):\n"
            f"- {text}\n\n"
            f"Baca `{os.path.join(SCRIPTS, '..', 'methods', 'validation.md')}` §1. Tambahkan satu baris "
            "`- [P-xx] <host> <kemampuan yang terbukti> | identitas: anon/A/B/stale | rung: R1–R4 | "
            "ev: E-<n> | status: OPEN` di PRIMITIVES.md untuk baris HIT/ANOM itu. Primitif tidak boleh "
            "dihapus; yang by-design tetap disimpan sebagai bahan chain."
        )
    if item.get("kind") == "escalate":
        return common + (
            "ESKALASI & CHAIN (wajib sebelum triage klaim):\n"
            f"- {text}\n\n"
            f"Ikuti `{os.path.join(SCRIPTS, '..', 'methods', 'validation.md')}` §2. Untuk tiap P-xx tulis "
            "anak tangga `- [ESC-xx-n] P-xx <siapa/apa/berapa/bertahan/efek samping> | status: "
            "HIT/DEAD/N-A/BUTUH-IZIN | ev: E-<n>` dan uji non-destruktif (objek sendiri `poc-`, data "
            "pihak lain minimal 1 record diredaksi, berhenti di bukti)."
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
    if item.get("kind") == "check":
        return common + (
            "BAGIAN YANG BELUM DIKERJAKAN (dihitung mesin, bukan perkiraan):\n"
            f"- {text}\n\n"
            f"Skrip ada di `{SCRIPTS}/`. Bila teksnya memuat perintah, jalankan sampai hitungannya 0; "
            "bila memuat ID (R-…, host:port, nama file, [ORIGIN-xx]), hunt item itu lalu tulis baris "
            "PROBES.md yang menyebut ID tersebut + status + E-<n>. IP origin dan WAF bypass = teknik "
            "akses: boleh kecuali program melarang eksplisit."
        )
    if item.get("kind") == "finding":
        return common + (
            "SELESAIKAN TEMUAN YANG MENGGANTUNG (CANDIDATE bukan titik akhir):\n"
            f"- {text}\n\n"
            f"Ikuti `{os.path.join(SCRIPTS, '..', 'methods', 'validation.md')}`: buktikan rung yang kosong "
            "(R3 dampak, R4 cara penyerang mendapat prasyaratnya) dengan akun/objek sendiri, kontrol negatif, "
            "dan `poc-F<nn>-replay.sh` (`# READ-ONLY`), lalu status TRIAGED. Gagal setelah eskalasi + chain "
            "→ INGREDIENT/NA + `closed_reason:` dengan E-<n>."
        )
    if item.get("kind") == "queue":
        return common + (
            "ANTREAN LAPAR: NEXT.md hanya berisi item yang butuh user.\n"
            f"- {text}\n\n"
            "Pindahkan item bersyarat ke 'Butuh user', isi 'Probe berikutnya' dari "
            "`probe_audit.py . --all --next 15`, lalu kerjakan item pertama."
        )
    if item.get("kind") == "next":
        return common + (
            "KERJAKAN ITEM DARI NEXT.md:\n"
            f"- lokasi: {where}\n- probe: {text}\n\n"
            "Setelah selesai: update PROBES.md/INJECTION-MAP.md dengan status "
            "HIT/DEAD/N-A/AUTH-BLOCKED + bukti, lalu hapus/tandai item NEXT.md."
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
    if item.get("kind") == "wall":
        return common + (
            "DISPOSISI TEMBOK AKSES (401/403/405/406/429):\n"
            f"- lokasi: {where}\n- alasan: {item.get('reason')}\n- baris: {text}\n\n"
            "Uji ≥2 keluarga relevan bounded + kontrol negatif (methods/restricted-bypass.md), "
            "lalu tulis satu baris disposisi di PROBES.md: "
            "`- [WALL-xx] <host><path> | BYPASSED|FAILED|WAF-WALL|AUTH-BLOCKED | families: <...> | E-<n> | <tanggal>`. "
            "Tag lama `[BATAS-xx]` masih diterima sebagai alias, tetapi tulis `[WALL-xx]`."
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
    p.add_argument("--max-iter", type=int, default=30, help="batas safety; tercapai = PAUSED, bukan selesai")
    p.add_argument("--max-minutes", type=int, default=360, help="batas safety; tercapai = PAUSED, bukan selesai")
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

    reasons = preflight(target)
    if reasons:
        print("PREFLIGHT-GAGAL: runner tidak mengirim probe.", file=sys.stderr)
        for reason in reasons:
            print(f"  - {reason}", file=sys.stderr)
        return 2

    lock_path, lock_error = acquire_lock(target)
    if not lock_path:
        print(f"LOCK-GAGAL: {lock_error}", file=sys.stderr)
        return 2

    started = time.monotonic()
    prev = None
    stale = 0
    harness_failures = 0

    try:
        for i in range(1, args.max_iter + 1):
            if (time.monotonic() - started) / 60 > args.max_minutes:
                reason = f"batas waktu safety {args.max_minutes} menit tercapai"
                print(f"PAUSE: {reason}")
                handoff(target, reason)
                return 1

            a = audit(target, args.min_mut)
            if a.get("verdict") in ("audit-timeout", "audit-error", "no-ledger"):
                reason = f"audit tidak valid: {a.get('verdict')}"
                print(f"PAUSE: {reason}")
                handoff(target, reason)
                return 2

            key = progress_key(a)
            stale = stale + 1 if prev == key else 0
            prev = key
            item = next_work(a, stale)
            if not item:
                g = gate_check(target, args.min_mut, args.allow_residual)
                if g.get("gate") == "PASS":
                    print(
                        f"GATE-PASS: token={g.get('token')} "
                        f"(AUTH-BLOCKED={a.get('blocked_count', 0)}; temuan tetap perlu triage/verify)"
                    )
                    log(target, f"runner gate PASS token={g.get('token')}")
                    return 0
                item = {
                    "kind": "gate",
                    "file": "AUDIT.json",
                    "line": 0,
                    "text": "; ".join(g.get("failures") or ["gate gagal"]),
                }

            if stale >= 2:
                reason = "tidak ada progres ledger 2 iterasi"
                print(f"PAUSE: {reason}")
                handoff(target, reason, item)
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
                res = subprocess.run(cmd, cwd=target, timeout=args.iter_timeout)
            except FileNotFoundError:
                reason = f"harness tidak ditemukan: {cmd[0]}"
                print(reason, file=sys.stderr)
                handoff(target, reason, item)
                return 2
            except subprocess.TimeoutExpired:
                harness_failures += 1
                log(target, f"iter {i}: timeout ({harness_failures})")
                if harness_failures >= 2:
                    reason = "harness timeout dua kali"
                    print(f"PAUSE: {reason}")
                    handoff(target, reason, item)
                    return 1
                continue

            if res.returncode != 0:
                harness_failures += 1
                log(target, f"iter {i}: harness exit {res.returncode} ({harness_failures})")
                if harness_failures >= 2:
                    reason = f"harness gagal dua kali (exit terakhir {res.returncode})"
                    print(f"PAUSE: {reason}")
                    handoff(target, reason, item)
                    return 1
                continue
            harness_failures = 0

            if args.stop_on_hit:
                hits = find_hit_rows(target)
                if hits:
                    print(f"STOP: {len(hits)} HIT ditemukan (--stop-on-hit); perlu triage/verify")
                    log(target, f"runner stop-on-hit: {len(hits)} baris")
                    return 0

        reason = f"batas iterasi safety {args.max_iter} tercapai"
        print(f"PAUSE: {reason}")
        handoff(target, reason)
        return 1
    finally:
        release_lock(lock_path)


if __name__ == "__main__":
    sys.exit(main())
