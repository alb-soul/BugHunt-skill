#!/usr/bin/env python3
"""Generate Hermes skill wrappers from prompts/*.md.

Hermes hanya mengenal slash command dari skill (`~/.hermes/skills/<name>/SKILL.md`),
bukan dari direktori `prompts/`. Skrip ini membuat satu skill tipis per prompt
supaya `/hunt-full`, `/hunt-init`, `/hunt-verify`, dst. tetap tersedia.

Pemakaian (dipanggil install.sh):
  python3 scripts/make_hermes_skills.py <prompts-dir> <hermes-skills-dir>
"""

from __future__ import annotations

import json
import os
import re
import sys

ARG_PATTERNS = [
    (re.compile(r"\$\{(\d+):-([^}]*)\}"), r"〈arg\1 | default: \2〉"),
    (re.compile(r"\$\{(\d+)\}"), r"〈arg\1〉"),
    (re.compile(r"\$(\d+)"), r"〈arg\1〉"),
    (re.compile(r"\$ARGUMENTS"), "〈argumen pengguna〉"),
]


def parse_frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    raw = text[3:end]
    body = text[end + 4 :]
    meta: dict[str, str] = {}
    for line in raw.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, body.lstrip("\n")


def sanitize_body(body: str) -> str:
    for pat, repl in ARG_PATTERNS:
        body = pat.sub(repl, body)
    return body


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: make_hermes_skills.py <prompts-dir> <hermes-skills-dir>", file=sys.stderr)
        return 2
    prompts_dir, skills_dir = sys.argv[1], sys.argv[2]
    if not os.path.isdir(prompts_dir):
        print(f"prompts dir tidak ditemukan: {prompts_dir}", file=sys.stderr)
        return 2
    os.makedirs(skills_dir, exist_ok=True)

    made = 0
    for name in sorted(os.listdir(prompts_dir)):
        if not name.endswith(".md"):
            continue
        src = os.path.join(prompts_dir, name)
        slug = name[:-3]
        meta, body = parse_frontmatter(open(src, encoding="utf-8").read())
        desc = meta.get("description") or f"Bug hunting shortcut: {slug}"
        # Deskripsi Hermes sebaiknya pendek; potong aman.
        desc = " ".join(desc.split())
        if len(desc) > 500:
            desc = desc[:497].rstrip() + "..."
        body = sanitize_body(body)
        out_dir = os.path.join(skills_dir, slug)
        os.makedirs(out_dir, exist_ok=True)
        out = os.path.join(out_dir, "SKILL.md")
        content = (
            "---\n"
            f"name: {slug}\n"
            f"description: {json.dumps(desc, ensure_ascii=False)}\n"
            "---\n\n"
            f"# /{slug}\n\n"
            "> Wrapper Hermes yang di-generate dari `prompts/"
            f"{name}`. Jangan edit file ini; edit prompt-nya di repo lalu install ulang.\n"
            "> Sebelum eksekusi, muat skill `bughunt-core` (kontrak + resource) dan "
            "`hunt-checklist` bila belum.\n\n"
            f"{body}\n"
        )
        open(out, "w", encoding="utf-8").write(content)
        made += 1

    print(f"  {made} Hermes skill wrapper ditulis ke {skills_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
