#!/usr/bin/env python3
"""hunt_init.py — scaffold state hunt di direktori target.

Dipakai oleh `/hunt-init` dan installer Hermes. Tidak menimpa file yang sudah
ada (kecuali `--force` untuk file template kosong).

Pemakaian:
  python3 skills/bughunt-core/scripts/hunt_init.py <target-dir> [target.com]
  python3 skills/bughunt-core/scripts/hunt_init.py <target-dir> --force
  python3 skills/bughunt-core/scripts/hunt_init.py <target-dir> --upgrade

`--upgrade` untuk ledger lama: hanya membuat file/folder v2 yang BELUM ada
(PRIMITIVES.md, FEATURES.md, FEATURE-CARD.md, RESIDUALS.md, findings/, file wajib
gate lain) dari template; ledger yang sudah ada tidak disentuh. Satu-satunya yang diganti:
kalimat "Silence = tidak diizinkan" buatan skrip versi lama di pointer AGENTS.md/.hermes.md.
"""

from __future__ import annotations

import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES = os.path.normpath(os.path.join(HERE, "..", "templates"))
FILES = [
    "PROBES.md",
    "PRIMITIVES.md",
    "INJECTION-MAP.md",
    "FEATURES.md",
    "FEATURE-CARD.md",
    "NEXT.md",
    "DEADENDS.md",
    "HUNT_LOG.md",
    "surface.txt",
    "PHASE0-INVENTORY.md",
    "RADAR.md",
    "RECON-NOTES.md",
    "RESIDUALS.md",
]

POINTER = """<!-- BugHunt-skill: hunt context -->
# Hunt context — {target}

Kontrak hunt ada di kernel `skills/bughunt-core/contract.md` + metode
`skills/bughunt-core/methods/` (tabel routing ada di kernel). Muat `bughunt-core`
sebelum probe pertama.

- **Mode**: AUTO — Operating Loop di `contract.md`. Berhenti hanya bila
  `hunt_gate.py .` mengeluarkan `GATE: PASS`, blocker keras, user meminta, atau
  konteks hampir penuh (tulis handoff). `probe_audit.py` saja BUKAN gate selesai.
- **Bahasa**: Indonesia.
- **Scope**: `scope.json` di direktori ini — wajib diisi dari halaman policy; target
  pada scaffold TIDAK otomatis menjadi in-scope. Cek sebelum host/endpoint baru.
- **Policy**: `PROGRAM-RULES.md` — isi semua keputusan ya/tidak. Policy yang diam BUKAN
  larangan: teknik (WAF bypass, origin IP, manipulasi Host/XFH, encoding) dan pengujian kelas bug
  boleh. Hanya aksi berisiko (DoS, credential attack, social engineering, red team) butuh izin
  eksplisit. Full-auto hanya jalan bila `AUTOMATION_ALLOWED: ya`.
- **Host**: `python3 <skills>/bughunt-core/scripts/host_sweep.py . --from <file host> --merge` → `hosts.tsv`;
  host ber-`tech` → `resources/tech-playbooks.md` dulu.
- **Base recon**: `recon_routes.py ingest .` → `probe .` → `js .` (semua file base + route + JS punya status),
  `port_check.py .` (port), `origin_probe.py . --all --from <file ip>` (IP origin di balik CDN/WAF).
- **Temuan**: CANDIDATE bukan titik akhir — buktikan sampai TRIAGED, atau turunkan + `closed_reason:`.
- **Rotasi**: ikuti antrean `--next`; surface yang mandek → `PARKED` + syarat ulang, lanjut surface lain.
- **State**: `NEXT.md` (antrean probe), `PROBES.md` (ledger), `FEATURES.md` (kontrol ter-render),
  `RADAR.md`, `DEADENDS.md`, `hosts.tsv`.
- **Preflight**: `python3 <skills>/bughunt-core/scripts/hunt_policy.py . --require-automation`.
- **Gate + antrean**: `python3 <skills>/bughunt-core/scripts/hunt_gate.py .` dan
  `probe_audit.py . --all --next 15`.
- **Tembok akses**: tiap 401/403/405/406/429 punya `[WALL-xx]` ber-`E-<n>`; uji bounded dulu,
  `MUT 40` hanya untuk sweep dalam (route bernilai tinggi/diferensial), bukan default.
- **Fitur**: harvest DOM ter-render → `FEATURES.md`; `AUTH-GATED` dicatat, bukan alasan registrasi.
- **Open-set**: `NOVELTY: 20/20 seed=<hex>` adalah sinyal kekakuan, bukan syarat PASS.

Jangan menutup sesi dengan ringkasan selama masih ada baris `OPEN`, item `DEPTH`
(MUT/NOVELTY), atau probe feasible di `NEXT.md`. `AUTH-BLOCKED` adalah residual —
laporkan, bukan klaim closed. Setiap respons berakhir dengan probe yang sudah
dijalankan + hasil.
"""


OLD_POLICY = """isi semua keputusan ya/tidak. Silence = tidak
  diizinkan. Full-auto"""
NEW_POLICY = """isi semua keputusan ya/tidak. Policy yang diam BUKAN
  larangan: teknik (WAF bypass, origin IP, Host/XFH, encoding) dan pengujian kelas bug boleh; hanya
  aksi berisiko (DoS, credential attack, social engineering, red team) butuh izin eksplisit. Full-auto"""


def fix_old_pointer(path: str) -> bool:
    """Ganti hanya kalimat lama buatan skrip ini yang keliru ("Silence = tidak diizinkan")."""
    with open(path, encoding="utf-8", newline="") as fh:
        text = fh.read()
    if "BugHunt-skill" not in text or OLD_POLICY not in text:
        return False
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text.replace(OLD_POLICY, NEW_POLICY))
    return True


def write_if_absent(path: str, content: str, force: bool = False) -> bool:
    if os.path.exists(path) and not force:
        return False
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return True


def is_pristine(path: str, template: str) -> bool:
    """True bila file target masih kosong atau identik dengan template."""
    try:
        if os.path.getsize(path) == 0:
            return True
        with open(path, "rb") as a, open(template, "rb") as b:
            return a.read() == b.read()
    except OSError:
        return False


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    force = "--force" in sys.argv[1:]
    upgrade = "--upgrade" in sys.argv[1:]
    if not args:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    target_dir = os.path.abspath(args[0])
    target = args[1] if len(args) > 1 else os.path.basename(target_dir.rstrip("/\\")) or "<target>"
    os.makedirs(target_dir, exist_ok=True)

    created, skipped = [], []
    for name in FILES:
        src = os.path.join(TEMPLATES, name)
        dst = os.path.join(target_dir, name)
        if not os.path.isfile(src):
            skipped.append(f"{name} (template hilang)")
            continue
        if os.path.exists(dst):
            if upgrade:
                skipped.append(name)  # upgrade tidak pernah menimpa file yang ada
                continue
            if not force:
                skipped.append(name)
                continue
            # --force hanya memulihkan file yang belum diedit; state user aman.
            if not is_pristine(dst, src):
                skipped.append(f"{name} (diedit, tidak ditimpa)")
                continue
        shutil.copyfile(src, dst)
        created.append(name)

    findings_dir = os.path.join(target_dir, "findings")
    if not os.path.isdir(findings_dir):
        os.makedirs(findings_dir, exist_ok=True)
        created.append("findings/")

    scope_path = os.path.join(target_dir, "scope.json")
    if not os.path.exists(scope_path):
        with open(os.path.join(TEMPLATES, "scope.json"), encoding="utf-8") as fh:
            scope = json.load(fh)
        scope["program"] = target
        # Discovery != authorization: target CLI hanya nama program, bukan izin.
        scope["policy_url"] = ""
        scope["authorization_note"] = ""
        scope["in_scope"] = []
        scope["out_of_scope"] = []
        scope["notes"] = [
            "Isi in_scope/out_of_scope dari halaman policy resmi.",
            "Target pada hunt_init tidak otomatis menjadi in-scope.",
            "Discovery != authorization: host baru wajib dicek ulang.",
        ]
        write_if_absent(scope_path, json.dumps(scope, indent=2, ensure_ascii=False) + "\n")
        created.append("scope.json")

    rules_path = os.path.join(target_dir, "PROGRAM-RULES.md")
    if not os.path.exists(rules_path):
        shutil.copyfile(os.path.join(TEMPLATES, "PROGRAM-RULES.md"), rules_path)
        created.append("PROGRAM-RULES.md")

    pointer = POINTER.format(target=target)
    for name in (".hermes.md", "AGENTS.md"):
        path = os.path.join(target_dir, name)
        if os.path.exists(path):
            if upgrade:
                if fix_old_pointer(path):
                    created.append(f"{name} (kalimat policy lama diperbaiki)")
                else:
                    skipped.append(name)  # jangan sentuh instruksi lain yang sudah ada
                continue
            text = open(path, encoding="utf-8").read()
            if "BugHunt-skill" not in text:
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write("\n\n" + pointer)
                created.append(f"{name} (append pointer)")
            else:
                skipped.append(name)
        else:
            write_if_absent(path, pointer)
            created.append(name)

    print(f"target : {target_dir}")
    print(f"mode   : {'upgrade' if upgrade else 'scaffold'}")
    print(f"created: {', '.join(created) if created else '-'}")
    print(f"skipped: {', '.join(skipped) if skipped else '-'}")
    print("\nLangkah berikut:")
    print("  1. Isi scope.json + PROGRAM-RULES.md dari halaman policy (jangan menebak policy).")
    print(f"  2. Preflight: python3 {os.path.join(HERE, 'hunt_policy.py')} {target_dir} --require-automation")
    print(f"  3. Sweep host: python3 {os.path.join(HERE, 'host_sweep.py')} {target_dir} --from <file-host> --merge")
    print(f"  4. Base recon: python3 {os.path.join(HERE, 'recon_routes.py')} ingest {target_dir} (lalu probe, js) + port_check.py")
    print(f"  5. Antrean: python3 {os.path.join(HERE, 'probe_audit.py')} {target_dir} --all --next 15")
    print(f"  6. Gate selesai: python3 {os.path.join(HERE, 'hunt_gate.py')} {target_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
