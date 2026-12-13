#!/usr/bin/env python3
"""validate_pack.py — CI statis untuk BugHunt-skill.

Memeriksa:
  - frontmatter YAML, name == direktori, description <= 1024
  - link/file reference relatif ada
  - tidak ada referensi `_shared` lama atau prompt `${1:-...}`
  - kontrak AGENTS.md == skills/bughunt-core/contract.md
  - path absolut pengguna (bukan placeholder)
  - referensi skill `hunt-*` yang tidak ada
  - jumlah skill di README/AGENTS konsisten

Pemakaian: python3 scripts/validate_pack.py
Exit 0 = bersih; 1 = ada masalah.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
problems: list[str] = []

# F0: mode laporan (belum menggagalkan). F4: mode gagal.
BUDGET_MODE = "fail"
CHARS_PER_TOKEN = 3.6
KERNEL_MAX_TOKENS = 5000
METHOD_MAX_TOKENS = 2500

# Frasa aturan kunci -> pemilik tunggal di v2 (kernel boleh merujuk 1 baris).
PHRASE_OWNERS = {
    "UNAUTH_EXHAUSTED": "skills/bughunt-core/methods/access.md",
    "flaresolverr": "skills/bughunt-core/resources/flaresolverr.md",
    "7 kategori bypass": "skills/bughunt-core/methods/restricted-bypass.md",
    "poc-security": "skills/bughunt-core/methods/validation.md",
    "anti-berhenti": "skills/bughunt-core/methods/closeout.md",
    "route oracle": "skills/bughunt-core/methods/surface.md",
    "BTF-6/7/12": "skills/bughunt-core/methods/flow-abuse.md",
    "MUT 40": "skills/bughunt-core/methods/restricted-bypass.md",
    "NOVELTY": "skills/bughunt-core/methods/closeout.md",
    "baseline calibration": "skills/bughunt-core/methods/surface.md",
}
PHRASE_RE = {
    "UNAUTH_EXHAUSTED": r"UNAUTH_EXHAUSTED",
    "flaresolverr": r"(?i)(?<![A-Za-z0-9_/-])flaresolverr(?!\.md)",
    "7 kategori bypass": r"(?i)7 kategori",
    "poc-security": r"poc-security",
    "anti-berhenti": r"(?i)anti[- ]berhenti|voluntary stop",
    "route oracle": r"(?i)route[ -]oracle",
    "BTF-6/7/12": r"\bBTF-(?:6|7|12)\b",
    "MUT 40": r"MUT n/N|minimal 40 varian|--min-mut",
    "NOVELTY": r"NOVELTY",
    "baseline calibration": r"(?i)baseline calibration",
}

# File yang tidak dihitung sebagai "prosa paket" untuk uji duplikasi.
BUDGET_EXCLUDE_DIRS = {
    ".git",
    "node_modules",
    "archive",
    "mcp",
    "skills/bughunt-core/templates",
}
BUDGET_EXCLUDE_FILES = {
    "REFACTOR-PLAN.md",
    "REFACTOR-PROMPT.md",
    "RULES-INVENTORY.md",
    "CHANGELOG.md",
    "skills/bughunt-core/resources/bughunting-map.md",
}


def pack_markdown() -> list[str]:
    """Daftar .md prosa paket (prune direktori besar sebelum turun)."""
    out = []
    for base, dirs, files in os.walk("."):
        base_rel = os.path.relpath(base, ".").replace(os.sep, "/")
        dirs[:] = [
            d for d in dirs
            if d not in {".git", "node_modules"}
            and (d if base_rel == "." else f"{base_rel}/{d}") not in BUDGET_EXCLUDE_DIRS
        ]
        for name in files:
            if not name.endswith(".md"):
                continue
            f = os.path.join(base, name)
            rel_f = os.path.relpath(f, ".").replace(os.sep, "/")
            if rel_f in BUDGET_EXCLUDE_FILES or os.path.basename(rel_f).startswith("REVIEW"):
                continue
            out.append(rel_f)
    return sorted(out)


def tokens(path: str) -> int:
    if not os.path.isfile(path):
        return 0
    return int(round(os.path.getsize(path) / CHARS_PER_TOKEN))


def budget_warn(msg: str) -> None:
    if BUDGET_MODE == "fail":
        problems.append(msg)
    else:
        print(f"[laporan] {msg}")


def check_budgets() -> None:
    """Anggaran token kernel/metode + duplikasi frasa + 'Kasus nyata' di L0/L1."""
    k = tokens("AGENTS.md")
    if k > KERNEL_MAX_TOKENS:
        budget_warn(f"budget: kernel AGENTS.md {k} tok > {KERNEL_MAX_TOKENS}")

    mdir = "skills/bughunt-core/methods"
    methods = sorted(glob.glob(os.path.join(mdir, "*.md")))
    for m in methods:
        t = tokens(m)
        if t > METHOD_MAX_TOKENS:
            budget_warn(f"budget: {rel(m)} {t} tok > {METHOD_MAX_TOKENS}")

    # Duplikasi: hanya pemilik + kernel (AGENTS.md) yang boleh memuat frasa.
    files = pack_markdown()
    texts = {}
    for f in files:
        t = open(f, encoding="utf-8", errors="replace").read()
        # baris rujukan standar di skill spesialis bukan salinan aturan
        texts[f] = re.sub(r"(?m)^> Kontrak, gate & validasi:.*$", "", t)
    for name, owner in PHRASE_OWNERS.items():
        offenders = [
            f for f, t in texts.items()
            if f not in {owner, "AGENTS.md", "skills/bughunt-core/contract.md"}
            and re.search(PHRASE_RE[name], t)
        ]
        if offenders:
            budget_warn(
                f"duplikasi '{name}': {len(offenders)} file di luar pemilik "
                f"({owner}) + kernel: {', '.join(sorted(offenders)[:6])}"
            )

    # Sejarah/kasus nyata tidak boleh di kernel/metode.
    for f in files:
        if not (f == "AGENTS.md" or f.startswith(mdir + "/")):
            continue
        if "Kasus nyata" in texts[f]:
            budget_warn(f"sejarah: 'Kasus nyata' di L0/L1: {f}")
    print(f"budget: kernel {k} tok, {len(methods)} file metode")


def rel(p: str) -> str:
    return os.path.relpath(p, ROOT)


def check_frontmatter() -> None:
    names: dict[str, str] = {}
    for f in sorted(glob.glob("skills/*/SKILL.md")):
        d = os.path.basename(os.path.dirname(f))
        t = open(f, encoding="utf-8").read()
        if not t.startswith("---"):
            problems.append(f"no frontmatter: {f}")
            continue
        end = t.find("\n---", 3)
        if end == -1:
            problems.append(f"unclosed frontmatter: {f}")
            continue
        try:
            meta = yaml.safe_load(t[3:end])
        except Exception as exc:  # noqa: BLE001
            problems.append(f"yaml error {f}: {exc}")
            continue
        if not isinstance(meta, dict):
            problems.append(f"frontmatter not mapping: {f}")
            continue
        name = meta.get("name")
        desc = meta.get("description")
        if name != d:
            problems.append(f"name mismatch {f}: {name!r} != {d!r}")
        if not desc:
            problems.append(f"missing description: {f}")
        elif len(str(desc)) > 1024:
            problems.append(f"description too long ({len(str(desc))}): {f}")
        if name in names:
            problems.append(f"duplicate name {name}: {names[name]} & {f}")
        names[str(name)] = f
    print(f"frontmatter: {len(names)} skills")


SKIP_FILES = {"REVIEW-2026-11-28.md", "scripts/validate_pack.py"}


def vendored(path: str) -> bool:
    """Dependency pihak ketiga / arsip legacy bukan bagian paket yang divalidasi."""
    p = path.replace("\\", "/")
    return p.startswith(".git/") or p.startswith("archive/") or "node_modules" in p.split("/")


def strip_fences(text: str) -> str:
    """Buang blok kode berpagar; isi kode bukan markdown/klaim kontrak."""
    return re.sub(r"```.*?```", "", text, flags=re.S)


def strip_inline_code(text: str) -> str:
    return re.sub(r"`[^`\n]*`", "", text)


def iter_files(exts: set[str]):
    """Walk repo tanpa node_modules/.git (mempercepat validate di /mnt/c)."""
    for base, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
        for name in files:
            if os.path.splitext(name)[1] not in exts:
                continue
            yield os.path.relpath(os.path.join(base, name), ".").replace(os.sep, "/")


def check_links() -> None:
    link_re = re.compile(r"\]\(([^)]+)\)")
    # Path bundle di dalam inline code, termasuk yang berada di tengah perintah
    # (mis. `python3 skills/bughunt-core/scripts/x.py <dir>`). Path absolut/placeholder
    # (`~/.claude/skills/bughunt-core/...`, `<skills-dir>/bughunt-core/...`) dilewati.
    code_re = re.compile(r"`([^`\n]+)`")
    ref_re = re.compile(r"(?<![\w<>/.~-])((?:\.\./|\./)?(?:skills/)?bughunt-core/[A-Za-z0-9_./-]*[A-Za-z0-9_-]\.(?:md|py|json|sh|txt))")
    missing = set()
    for f in iter_files({".md"}):
        if vendored(f) or f in SKIP_FILES:
            continue
        t = open(f, encoding="utf-8", errors="replace").read()
        prose = strip_inline_code(strip_fences(t))
        base = os.path.dirname(f)
        targets = []
        for m in link_re.finditer(prose):
            x = m.group(1).split("#")[0].strip()
            if not x or x.startswith(("mailto:", "#")):
                continue
            if re.fullmatch(r"https?://github\.com/?", x):
                problems.append(f"stub github URL: {f} -> {x}")
                continue
            if x.startswith(("http://", "https://")):
                continue
            if any(c in x for c in "{}$<>*"):
                continue
            targets.append(x)
        # referensi backtick ke bundle tetap diperiksa (di luar blok kode)
        for span in code_re.finditer(strip_fences(t)):
            for m in ref_re.finditer(span.group(1)):
                targets.append(m.group(1))
        for x in targets:
            cands = [
                os.path.normpath(os.path.join(base, x)),
                os.path.normpath(x),
                os.path.normpath(os.path.join("skills", x)),
            ]
            if not any(os.path.exists(c) for c in cands):
                missing.add(f"{f} -> {x}")
    for x in sorted(missing):
        problems.append(f"broken ref: {x}")
    print(f"links: {len(missing)} broken")


def check_patterns() -> None:
    for f in iter_files({".md", ".py", ".ts", ".sh", ".json", ".yaml", ".yml"}):
        if not os.path.isfile(f) or vendored(f) or f in SKIP_FILES:
            continue
        ext = os.path.splitext(f)[1]
        if ext not in {".md", ".py", ".ts", ".sh", ".json", ".yaml", ".yml"}:
            continue
        t = open(f, encoding="utf-8", errors="replace").read()
        prose = strip_fences(t)
        if "_shared" in t and f != "install.sh":  # installer sengaja mendeteksi layout lama
            problems.append(f"legacy _shared reference: {f}")
        # hanya prompt (bukan shell/script) yang dilarang memakai default arg
        if f.startswith("prompts/") and ext == ".md" and ("${1:-" in prose or "${2:-" in prose):
            problems.append(f"unsupported prompt default syntax: {f}")
        for m in re.finditer(r"/mnt/c/Users/([A-Za-z0-9_.-]+)/|/home/([A-Za-z0-9_.-]+)/|C:\\\\Users\\\\([A-Za-z0-9_.-]+)", t):
            user = next(g for g in m.groups() if g)
            if user in {"...", "<user>"} or user.startswith("<"):
                continue
            if user.lower() not in {"user", "you", "example"}:
                problems.append(f"machine path ({user}): {f}")
    print("patterns: checked")


def check_contract() -> None:
    src = open("AGENTS.md", encoding="utf-8").read()
    dst = open("skills/bughunt-core/contract.md", encoding="utf-8").read()
    if not dst.endswith(src):
        problems.append("contract drift: AGENTS.md != skills/bughunt-core/contract.md")
    print("contract: checked")



EXTENSION_COMMANDS = {"hunt-gate"}


def check_skill_refs() -> None:
    """Setiap `references/<file>.md` yang dikutip skill harus ada. CI lama melewatkan ini."""
    cite = re.compile(r"`(references/[A-Za-z0-9_./-]+\.md)`")
    missing = []
    for skill in sorted(os.listdir("skills")):
        root = os.path.join("skills", skill)
        skill_md = os.path.join(root, "SKILL.md")
        if not os.path.isfile(skill_md):
            continue
        files = [skill_md]
        ref_dir = os.path.join(root, "references")
        if os.path.isdir(ref_dir):
            for base, dirs, names in os.walk(ref_dir):
                dirs[:] = [d for d in dirs if d != "node_modules"]
                for name in names:
                    if name.endswith(".md"):
                        files.append(os.path.join(base, name))
        for f in files:
            text = open(f, encoding="utf-8", errors="replace").read()
            base = os.path.dirname(f)
            for rel in cite.findall(text):
                if not os.path.isfile(os.path.normpath(os.path.join(base, rel))):
                    missing.append(f"{f} -> {rel}")
    for item in missing:
        problems.append(f"missing skill ref: {item}")
    print(f"skill-refs: {len(missing)} missing")


def check_commands() -> None:
    """Setiap `/hunt-x` di dokumentasi harus punya prompts/hunt-x.md (atau command extension)."""
    prompts = {os.path.splitext(x)[0] for x in os.listdir("prompts") if x.endswith(".md")}
    refs: dict[str, set[str]] = {}
    for f in iter_files({".md"}):
        if vendored(f) or f.startswith("REVIEW") or "THIRD-PARTY" in f:
            continue
        t = strip_fences(open(f, encoding="utf-8", errors="replace").read())
        for m in re.finditer(r"(?<![\w/.-])/(hunt-[a-z0-9][a-z0-9-]*)(?![A-Za-z0-9._/-])", t):
            refs.setdefault(m.group(1), set()).add(f)
    for name, files in sorted(refs.items()):
        if name in prompts or name in EXTENSION_COMMANDS:
            continue
        problems.append(f"dead command /{name}: {", ".join(sorted(files))}")
    print(f"commands: {len(refs)} refs, {len(prompts)} prompts")


def check_counts() -> None:
    n = len([d for d in os.listdir("skills") if os.path.isdir(os.path.join("skills", d))])
    # Kernel v2 tidak lagi memuat daftar stack; hitungan cukup di README + peta.
    for f in ("README.md", "skills/bughunt-core/resources/bughunting-map.md"):
        t = open(f, encoding="utf-8").read()
        if f"{n} skill" not in t and f"{n} skills" not in t and f"skills/ ({n})" not in t and f"Skills ({n})" not in t:
            problems.append(f"count mismatch ({n} skills) in {f}")
    print(f"counts: {n} skills")


def check_dangling() -> None:
    skills = {d for d in os.listdir("skills") if os.path.isdir(os.path.join("skills", d))}
    prompts = {os.path.splitext(x)[0] for x in os.listdir("prompts")}
    allowed = skills | prompts | {"hunt-core", "hunt-gate", "hunt-full", "hunt-init", "hunt-resume", "hunt-verify", "hunt-all", "hunt-clientside", "hunt-serverside", "hunt-news", "hunt-memory", "hunt-loop", "hunt-antibot", "hunt-evidence", "hunt-update"}
    for f in iter_files({".md"}):
        if vendored(f) or "THIRD-PARTY-NOTICE" in f or "bughunting-map" in f or f.startswith("REVIEW"):
            continue
        t = open(f, encoding="utf-8", errors="replace").read()
        # anchor URL (](#...) bukan nama skill
        t = re.sub(r"\]\(#[^)]+\)", "]", t)
        for name in set(re.findall(r"hunt-[a-z0-9][a-z0-9-]+", t)):
            if name not in allowed:
                problems.append(f"dangling skill ref {name}: {f}")
    print("dangling: checked")


def check_agent_dangling() -> None:
    """Agent harness tidak di-bundle; referensi `agent `x`` adalah rute mati."""
    # Termasuk newline: "Route agent\\n`chain-builder`"
    agent_re = re.compile(r"agent\s+`([a-z0-9][a-z0-9-]+)`", re.S)
    for f in iter_files({".md"}):
        if (
            vendored(f)
            or f.startswith("REVIEW")
            or "THIRD-PARTY" in f
            or f.startswith("archive/")
            or f.startswith("skills/bughunt-core/commands/")
        ):
            continue
        t = strip_fences(open(f, encoding="utf-8", errors="replace").read())
        for m in agent_re.finditer(t):
            problems.append(f"agent ref not bundled ({m.group(1)}): {f}")
    print("agents: checked")


def main() -> int:
    check_frontmatter()
    check_links()
    check_skill_refs()
    check_patterns()
    check_contract()
    check_budgets()
    check_commands()
    check_counts()
    check_dangling()
    check_agent_dangling()
    if problems:
        print("\nPROBLEMS:")
        for p in sorted(set(problems)):
            print(" -", p)
        return 1
    print("\nOK: pack valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
