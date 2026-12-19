#!/usr/bin/env python3
"""gen_map.py — generate skills/bughunt-core/resources/bughunting-map.md dari frontmatter.

Peta ini **non-normatif**: routing resmi ada di `methods/routing.md`, kernel di
`AGENTS.md`. Jalankan setelah menambah/mengubah skill/metode/resource:

    python3 scripts/gen_map.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "skills", "bughunt-core", "resources", "bughunting-map.md")


def frontmatter(path: str) -> dict:
    text = open(path, encoding="utf-8", errors="replace").read()
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    meta = {}
    for line in text[3:end].splitlines():
        m = re.match(r"^([A-Za-z_-]+):\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if val.startswith('"') and val.endswith('"'):
            val = val[1:-1]
        meta[key] = val
    return meta


def brief(desc: str, limit: int = 120) -> str:
    desc = re.sub(r"\s+", " ", desc or "").strip()
    cut = desc.split(". ")[0]
    if len(cut) > limit:
        cut = cut[: limit - 1].rstrip() + "…"
    return cut.replace("|", "/")


def h1(path: str, fallback: str) -> str:
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"^#\s+(.+)$", line)
        if m:
            return m.group(1).strip().replace("|", "/")
    return fallback


def table(rows: list[tuple[str, str, str]], head: tuple[str, str, str]) -> str:
    out = [f"| {head[0]} | {head[1]} | {head[2]} |", "|---|---|---|"]
    out += [f"| `{a}` | {b} | {c} |" for a, b, c in rows]
    return "\n".join(out)


def main() -> int:
    skills = []
    for p in sorted(glob.glob(os.path.join(ROOT, "skills", "*", "SKILL.md"))):
        d = os.path.basename(os.path.dirname(p))
        meta = frontmatter(p)
        skills.append((d, brief(meta.get("description", "")), h1(p, d)))

    methods = []
    for p in sorted(glob.glob(os.path.join(ROOT, "skills", "bughunt-core", "methods", "*.md"))):
        name = os.path.splitext(os.path.basename(p))[0]
        methods.append((f"methods/{name}.md", brief(h1(p, name), 90), "L1"))

    resources = []
    for p in sorted(glob.glob(os.path.join(ROOT, "skills", "bughunt-core", "resources", "*.md"))):
        name = os.path.basename(p)
        if name == "bughunting-map.md":
            continue
        resources.append((f"resources/{name}", brief(h1(p, name), 90), "L3"))

    templates = []
    for p in sorted(glob.glob(os.path.join(ROOT, "skills", "bughunt-core", "templates", "*"))):
        name = os.path.basename(p)
        templates.append(f"`{name}`")

    prompts = []
    for p in sorted(glob.glob(os.path.join(ROOT, "prompts", "*.md"))):
        name = os.path.splitext(os.path.basename(p))[0]
        prompts.append(f"`/{name}`")

    legacy = len(glob.glob(os.path.join(ROOT, "archive", "legacy-commands", "*.md")))

    body = f"""# Peta Stack Bug Hunting — otomatis dari frontmatter

> **Non-normatif.** Dihasilkan oleh `python3 scripts/gen_map.py`; jangan edit manual.
> Routing resmi: `methods/routing.md`. Kernel: `AGENTS.md` (`contract.md`).
> **Anti-drift:** ubah routing di `methods/routing.md` dulu, lalu jalankan generator.

## Layer

```
AGENTS.md        L0 kernel — aktivasi/mode, Operating Loop, batas keras, gate mesin
methods/ ({len(methods)})    L1 metode — satu pemilik per topik (dibaca saat dipicu)
skills/ ({len(skills)})     L2 pengetahuan spesialis — dimuat on-demand per kelas/framework
resources/       L3 referensi (environment, playbook, field-tips, news, indeks)
templates/       state hunt (PROBES, NEXT, RADAR, PRIMITIVES, finding, ...)
archive/         legacy {legacy} command — tidak terpasang
```

## Metode (L1)

{table(methods, ("File", "Isi", "Layer"))}

## Skill ({len(skills)} skill)

{table(skills, ("Skill", "Ringkasan", "Judul"))}

## Referensi (L3)

{table(resources, ("File", "Isi", "Layer"))}

## Template state

{", ".join(templates)}

## Prompt

{", ".join(prompts)}

## Atribusi

`skills/bughunt-core/THIRD-PARTY-NOTICE.md` (HowToHunt, mdp_sec, ARTEX, dan
upstream lain). Peta ini hanya indeks, bukan sumber aturan.
"""
    if os.path.isfile(OUT):
        old = open(OUT, encoding="utf-8").read()
        if old == body:
            print("sudah sinkron")
            return 0
    open(OUT, "w", encoding="utf-8", newline="\n").write(body)
    print(f"ditulis: {os.path.relpath(OUT, ROOT)} ({len(body)} bytes, {len(skills)} skill, {len(methods)} metode)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
