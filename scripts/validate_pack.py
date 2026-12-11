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
    """Dependency pihak ketiga (npm) bukan bagian paket yang divalidasi."""
    return path.startswith(".git/") or "node_modules" in path.replace("\\", "/").split("/")


def strip_fences(text: str) -> str:
    """Buang blok kode berpagar; isi kode bukan markdown/klaim kontrak."""
    return re.sub(r"```.*?```", "", text, flags=re.S)


def strip_inline_code(text: str) -> str:
    return re.sub(r"`[^`\n]*`", "", text)


def check_links() -> None:
    link_re = re.compile(r"\]\(([^)]+)\)")
    # Path bundle di dalam inline code, termasuk yang berada di tengah perintah
    # (mis. `python3 skills/bughunt-core/scripts/x.py <dir>`). Path absolut/placeholder
    # (`~/.claude/skills/bughunt-core/...`, `<skills-dir>/bughunt-core/...`) dilewati.
    code_re = re.compile(r"`([^`\n]+)`")
    ref_re = re.compile(r"(?<![\w<>/.~-])((?:\.\./|\./)?(?:skills/)?bughunt-core/[A-Za-z0-9_./-]*[A-Za-z0-9_-]\.(?:md|py|json|sh|txt))")
    missing = set()
    for f in glob.glob("**/*.md", recursive=True):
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
    for f in glob.glob("**/*", recursive=True):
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


def check_commands() -> None:
    """Setiap `/hunt-x` di dokumentasi harus punya prompts/hunt-x.md (atau command extension)."""
    prompts = {os.path.splitext(x)[0] for x in os.listdir("prompts") if x.endswith(".md")}
    refs: dict[str, set[str]] = {}
    for f in glob.glob("**/*.md", recursive=True):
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
    for f in ("README.md", "AGENTS.md", "skills/bughunt-core/resources/bughunting-map.md"):
        t = open(f, encoding="utf-8").read()
        if f"{n} skill" not in t and f"{n} skills" not in t and f"skills/ ({n})" not in t and f"Skills ({n})" not in t:
            problems.append(f"count mismatch ({n} skills) in {f}")
    print(f"counts: {n} skills")


def check_dangling() -> None:
    skills = {d for d in os.listdir("skills") if os.path.isdir(os.path.join("skills", d))}
    prompts = {os.path.splitext(x)[0] for x in os.listdir("prompts")}
    allowed = skills | prompts | {"hunt-core", "hunt-gate", "hunt-full", "hunt-init", "hunt-resume", "hunt-verify", "hunt-all", "hunt-clientside", "hunt-serverside", "hunt-news", "hunt-memory", "hunt-loop", "hunt-antibot", "hunt-evidence", "hunt-update"}
    for f in glob.glob("**/*.md", recursive=True):
        if vendored(f) or "THIRD-PARTY-NOTICE" in f or "bughunting-map" in f or f.startswith("REVIEW"):
            continue
        t = open(f, encoding="utf-8", errors="replace").read()
        for name in set(re.findall(r"hunt-[a-z0-9][a-z0-9-]+", t)):
            if name not in allowed:
                problems.append(f"dangling skill ref {name}: {f}")
    print("dangling: checked")


def check_agent_dangling() -> None:
    """Agent harness tidak di-bundle; referensi `agent `x`` adalah rute mati."""
    # Termasuk newline: "Route agent\\n`chain-builder`"
    agent_re = re.compile(r"agent\s+`([a-z0-9][a-z0-9-]+)`", re.S)
    for f in glob.glob("**/*.md", recursive=True):
        if (
            vendored(f)
            or f.startswith("REVIEW")
            or "THIRD-PARTY" in f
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
    check_patterns()
    check_contract()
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
