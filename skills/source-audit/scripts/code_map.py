#!/usr/bin/env python3
"""code_map.py — inventory entrypoint / sink / sanitizer untuk source audit.

Read-only. Tanpa network. Tidak mengubah file target.

Usage:
    python3 code_map.py <path> [--json out.json] [--top 25]
                        [--max-files 20000] [--max-bytes 2000000]
                        [--include-tests]

Output: ringkasan teks (default) atau JSON (--json). Semua kandidat adalah
LEAD, bukan finding — verifikasi manual sebelum klaim (lihat SKILL.md §6).
"""

import argparse
import json
import os
import re
import sys

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build",
    "target", "out", ".venv", "venv", "env", "__pycache__", ".next",
    ".nuxt", ".cache", "coverage", ".idea", ".gradle", ".mvn",
    ".terraform", "Pods", "DerivedData", "bin", "obj",
}

LANG_BY_EXT = {
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".py": "py", ".pyw": "py",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".php": "php", ".phtml": "php",
    ".go": "go",
    ".rb": "rb",
    ".cs": "cs",
    ".rs": "rs",
    ".sol": "sol",
}

# (regex, label)
ENTRY = {
    "js": [
        (r"\b(?:app|router|server|fastify|api)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*\(", "http-route"),
        (r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", "next-route-handler"),
        (r"['\"]use server['\"]", "next-server-action"),
        (r"@(?:Get|Post|Put|Patch|Delete|All)\s*\(", "nestjs-route"),
        (r"\baddEventListener\s*\(\s*['\"]message['\"]", "postmessage-listener"),
    ],
    "py": [
        (r"@\w+\s*\.\s*(?:route|get|post|put|patch|delete)\s*\(", "http-route"),
        (r"\bpath\s*\(\s*['\"]", "django-url"),
        (r"@api_view\b", "drf-view"),
        (r"^\s*def\s+(?:get|post|put|patch|delete|list|create|update|destroy)\s*\(", "view-method"),
        (r"@(?:app|router)\.(?:websocket|on_event)\b", "ws-or-event"),
    ],
    "java": [
        (r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|Path)\b", "http-route"),
        (r"@(?:RestController|Controller)\b", "controller"),
        (r"@(?:Query|Mutation|Subscription)\b", "graphql-resolver"),
        (r"\bdoGet\s*\(|\bdoPost\s*\(", "servlet"),
    ],
    "php": [
        (r"\bRoute\s*::\s*(?:get|post|put|patch|delete|any|match|resource)\s*\(", "laravel-route"),
        (r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b", "superglobal-source"),
        (r"\b__invoke\s*\(|\bpublic\s+function\s+(?:index|store|update|destroy|show)\s*\(", "controller-action"),
    ],
    "go": [
        (r"\.\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|HandleFunc|Handle)\s*\(", "http-route"),
        (r"\bhttp\.(?:HandleFunc|Handle)\s*\(", "http-route"),
    ],
    "rb": [
        (r"^\s*(?:get|post|put|patch|delete)\s+['\"]", "rails-route"),
        (r"^\s*resources\s+:", "rails-resource"),
        (r"\bbefore_action\b|\bskip_before_action\b", "auth-hook"),
    ],
    "cs": [
        (r"\[(?:HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|Route)\b", "http-route"),
        (r"\[ApiController\]", "controller"),
        (r"\[AllowAnonymous\]", "auth-anon"),
    ],
    "rs": [
        (r"\.\s*(?:route|at)\s*\(\s*['\"]", "http-route"),
        (r"#\[\s*(?:get|post|put|patch|delete)\s*\(", "http-route"),
    ],
    "sol": [
        (r"\bfunction\s+\w+\s*\(", "contract-function"),
        (r"\b(?:receive|fallback)\s*\(", "contract-entry"),
    ],
}

# (regex, class, severity)
SINKS = {
    "js": [
        (r"\.(?:query|raw|execute)\s*\(", "SQL", "high"),
        (r"\bchild_process\.\w+\s*\(|\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(", "CMD", "high"),
        (r"\beval\s*\(|new\s+Function\s*\(|vm\.runIn\w*\s*\(", "RCE", "high"),
        (r"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML", "XSS", "high"),
        (r"\b(?:axios|fetch|got|superagent|request)\s*\(|https?\.(?:get|request)\s*\(", "SSRF", "medium"),
        (r"\b(?:readFile|writeFile|createReadStream|sendFile)\s*\(|path\.join\s*\(", "PATH", "medium"),
        (r"\bjwt\.(?:verify|decode)\s*\(", "JWT", "medium"),
        (r"\b(?:deserialize|unserialize)\s*\(|node-serialize", "DESER", "high"),
        (r"\b(?:merge|assign|set)\s*\([^)]*\b(?:req|body|query|params)\b", "PROTO", "medium"),
    ],
    "py": [
        (r"\.(?:raw|extra)\s*\(|cursor\.execute\s*\(|\.execute\s*\(.*(?:%|\.format|f['\"])", "SQL", "high"),
        (r"\b(?:os\.system|os\.popen|subprocess\.\w+)\s*\(", "CMD", "high"),
        (r"\b(?:eval|exec|compile)\s*\(", "RCE", "high"),
        (r"\b(?:pickle\.loads|marshal\.loads|yaml\.load)\s*\(", "DESER", "high"),
        (r"\b(?:render_template_string|Template)\s*\(", "SSTI", "high"),
        (r"\b(?:mark_safe|Markup)\b|\|\s*safe\b|autoescape\s+off", "XSS", "high"),
        (r"\b(?:requests|httpx)\.\w+\s*\(|\burlopen\s*\(", "SSRF", "medium"),
        (r"\b(?:open|send_file|send_from_directory)\s*\(", "PATH", "medium"),
        (r"\bredirect\s*\(", "REDIR", "low"),
        (r"\b(?:getattr|import_module|__import__)\s*\(", "OBJ", "medium"),
    ],
    "java": [
        (r"\b(?:createQuery|createNativeQuery|executeQuery|executeUpdate|prepareStatement|createStatement)\s*\(", "SQL", "high"),
        (r"Runtime\.getRuntime|ProcessBuilder|\.exec\s*\(", "CMD", "high"),
        (r"SpelExpressionParser|ScriptEngine|\.eval\s*\(", "RCE", "high"),
        (r"\b(?:readObject|XMLDecoder|ObjectInputStream)\b", "DESER", "high"),
        (r"\b(?:openConnection|HttpClient|RestTemplate|WebClient)\b", "SSRF", "medium"),
        (r"\bnew\s+File\s*\(|Paths\.get\s*\(|FileInputStream\s*\(", "PATH", "medium"),
        (r"getWriter\s*\(\s*\)\s*\.write|response\.getWriter", "XSS", "medium"),
        (r"\bClass\.forName\s*\(|\.invoke\s*\(", "REFLECT", "medium"),
    ],
    "php": [
        (r"\b(?:mysqli_query|mysql_query)\s*\(|->(?:query|exec|prepare)\s*\(|\bPDO\s*::\s*query\b", "SQL", "high"),
        (r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(", "CMD", "high"),
        (r"\b(?:eval|assert|create_function)\s*\(", "RCE", "high"),
        (r"\bunserialize\s*\(", "DESER", "high"),
        (r"\b(?:include|include_once|require|require_once)\b", "LFI", "high"),
        (r"\b(?:file_get_contents|readfile|fopen|copy)\s*\(", "PATH", "medium"),
        (r"header\s*\(\s*['\"]Location", "REDIR", "low"),
        (r"\bextract\s*\(|\$\$", "VAR-OVERWRITE", "medium"),
    ],
    "go": [
        (r"\.(?:Query|QueryRow|Exec)\s*\(", "SQL", "high"),
        (r"exec\.Command\s*\(", "CMD", "high"),
        (r"\b(?:os\.Open|ioutil\.ReadFile|os\.ReadFile)\s*\(", "PATH", "medium"),
        (r"\b(?:http\.Get|client\.Do)\s*\(", "SSRF", "medium"),
        (r"text/template", "XSS", "medium"),
        (r"gob\.NewDecoder|\.Decode\s*\(", "DESER", "low"),
    ],
    "rb": [
        (r"\.(?:where|find_by_sql|execute)\s*\(", "SQL", "high"),
        (r"\b(?:system|exec|spawn|Open3|%x)\b|`", "CMD", "high"),
        (r"\b(?:eval|instance_eval|send)\s*\(", "RCE", "high"),
        (r"\b(?:Marshal\.load|YAML\.load)\s*\(", "DESER", "high"),
        (r"\brender\s+inline|ERB\.new\s*\(", "SSTI", "high"),
        (r"\b(?:raw|html_safe)\b", "XSS", "high"),
        (r"\bredirect_to\b", "REDIR", "low"),
        (r"\b(?:constantize|classify)\b", "OBJ", "medium"),
    ],
    "cs": [
        (r"\b(?:SqlCommand|FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand)\b", "SQL", "high"),
        (r"\bProcess\.Start\s*\(", "CMD", "high"),
        (r"\b(?:BinaryFormatter|LosFormatter|ObjectStateFormatter)\b", "DESER", "high"),
        (r"\b(?:Html\.Raw|Response\.Write)\s*\(", "XSS", "high"),
        (r"\b(?:File\.ReadAllText|Path\.Combine|File\.Open)\s*\(", "PATH", "medium"),
        (r"\bHttpClient\b", "SSRF", "low"),
        (r"\bType\.GetType\s*\(|Activator\.CreateInstance\s*\(", "REFLECT", "medium"),
    ],
    "rs": [
        (r"\bsqlx::query\b|\bdiesel::sql_query\b|format!\s*\(.*(?:SELECT|INSERT|UPDATE|DELETE)", "SQL", "high"),
        (r"Command::new\s*\(", "CMD", "high"),
        (r"\b(?:std::fs::read|File::open|fs::read_to_string)\s*\(", "PATH", "medium"),
        (r"\breqwest::(?:get|post)\s*\(", "SSRF", "medium"),
        (r"\bunsafe\b", "MEMORY", "low"),
    ],
    "sol": [
        (r"\bdelegatecall\s*\(", "PROXY", "high"),
        (r"\btx\.origin\b", "AUTH", "high"),
        (r"\bselfdestruct\s*\(", "RUG", "high"),
        (r"\.call\s*\{\s*value", "REENTRANCY", "high"),
        (r"\bblock\.(?:timestamp|number)\b", "RANDOM", "low"),
        (r"\.transfer\s*\(|\.send\s*\(", "SEND", "medium"),
    ],
}

SANITIZER = re.compile(
    r"escapeHtml|escape_html|htmlspecialchars|html\.escape|markupsafe|"
    r"encodeURIComponent|encodeURI|DOMPurify|sanitize|"
    r"PreparedStatement|prepareStatement|bindParam|bindValue|setString|setInt|"
    r"real_escape_string|mysqli_stmt|"
    r"shlex\.quote|safe_load|defusedxml|yaml\.safe_load|"
    r"filepath\.Clean|path\.resolve|realpath|GetFullPath|canonicalize|"
    r"HtmlEncode|HtmlEncoder|JavaScriptEncoder|"
    r"allowlist|whitelist|isValid|validate|"
    r"typeof\s+\w+\s*===|instanceof|"
    r"parseInt|Number\(|int\(|float\(|strconv\.Atoi|"
    r"algorithms\s*:|verify\s*\(.*algorithms",
    re.IGNORECASE,
)

# heuristic: parameterized query on the same line
PARAM_QUERY = re.compile(r"(?:\?\s*['\"]?\s*,|\$\d|:\w+\s*,|%s\s*,|@\w+\s*,)")


def lang_of(path):
    return LANG_BY_EXT.get(os.path.splitext(path)[1].lower())


def looks_binary(sample):
    return b"\x00" in sample


def scan(root, max_files, max_bytes, include_tests):
    entries, sinks, candidates = [], [], []
    langs = {}
    files_scanned = 0
    files_skipped = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        if not include_tests:
            dirnames[:] = [d for d in dirnames if d.lower() not in ("test", "tests", "spec", "__tests__")]

        for name in filenames:
            lang = lang_of(name)
            if not lang:
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if any(p.lower() in ("test", "tests", "spec", "__tests__") for p in rel.split(os.sep)[:-1]) and not include_tests:
                continue
            try:
                if os.path.getsize(full) > max_bytes:
                    files_skipped += 1
                    continue
                if os.path.islink(full):
                    files_skipped += 1
                    continue
                with open(full, "rb") as fh:
                    raw = fh.read(max_bytes + 1)
            except OSError:
                files_skipped += 1
                continue

            if looks_binary(raw[:2048]):
                files_skipped += 1
                continue

            if files_scanned >= max_files:
                truncated = True
                break

            files_scanned += 1
            langs[lang] = langs.get(lang, 0) + 1
            text = raw.decode("utf-8", errors="replace")
            lines = text.splitlines()

            for idx, line in enumerate(lines, 1):
                s = line.strip()
                if not s or len(s) > 4000:
                    continue
                for rx, label in ENTRY.get(lang, ()):
                    if re.search(rx, s):
                        entries.append({"file": rel, "line": idx, "lang": lang,
                                        "kind": label, "code": s[:180]})
                        break

                for rx, cls, sev in SINKS.get(lang, ()):
                    if not re.search(rx, s):
                        continue
                    window = "\n".join(lines[max(0, idx - 9):idx + 2])
                    sanitized = bool(SANITIZER.search(window))
                    if cls == "SQL" and PARAM_QUERY.search(s):
                        sanitized = True
                    item = {"file": rel, "line": idx, "lang": lang, "cls": cls,
                            "sev": sev, "code": s[:180], "sanitizer_nearby": sanitized}
                    sinks.append(item)
                    if not sanitized:
                        candidates.append(item)
        if truncated:
            break

    return {
        "root": os.path.abspath(root),
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "truncated": truncated,
        "languages": langs,
        "entrypoints": entries,
        "sinks": sinks,
        "candidates": candidates,
    }


def summarize(res, top):
    out = []
    out.append("== code_map ==")
    out.append("root: %s" % res["root"])
    out.append("files scanned: %d (skipped: %d)%s" % (
        res["files_scanned"], res["files_skipped"],
        " [TRUNCATED: naikkan --max-files]" if res["truncated"] else ""))
    if res["languages"]:
        out.append("languages: " + ", ".join(
            "%s=%d" % (k, v) for k, v in sorted(res["languages"].items(), key=lambda x: -x[1])))
    out.append("entrypoints: %d | sinks: %d | candidates (no sanitizer nearby): %d" % (
        len(res["entrypoints"]), len(res["sinks"]), len(res["candidates"])))
    out.append("")

    if res["entrypoints"]:
        out.append("-- entrypoints (max %d) --" % top)
        for e in res["entrypoints"][:top]:
            out.append("  %s:%d  [%s] %s" % (e["file"], e["line"], e["kind"], e["code"][:110]))
        out.append("")

    if res["sinks"]:
        by_cls = {}
        for s in res["sinks"]:
            by_cls[s["cls"]] = by_cls.get(s["cls"], 0) + 1
        out.append("-- sinks by class --")
        out.append("  " + " | ".join("%s %d" % (k, v) for k, v in sorted(by_cls.items(), key=lambda x: -x[1])))
        out.append("")

    if res["candidates"]:
        out.append("-- candidates: sink tanpa sanitizer di sekitar (max %d) --" % top)
        for c in res["candidates"][:top]:
            out.append("  %s:%d  [%s/%s] %s" % (
                c["file"], c["line"], c["cls"], c["sev"], c["code"][:110]))
        out.append("")
    else:
        out.append("candidates: 0 (semua sink punya sanitizer/parameterized di sekitar, atau tidak ada sink)")
        out.append("")

    out.append("CATATAN: kandidat = LEAD. Verifikasi source->sink->route->PoC (SKILL.md §6-§8).")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Inventory entrypoint/sink/sanitizer (read-only)")
    ap.add_argument("path")
    ap.add_argument("--json", metavar="FILE", help="tulis hasil JSON ke file")
    ap.add_argument("--top", type=int, default=25, help="jumlah baris yang ditampilkan (default 25)")
    ap.add_argument("--max-files", type=int, default=20000)
    ap.add_argument("--max-bytes", type=int, default=2000000)
    ap.add_argument("--include-tests", action="store_true")
    args = ap.parse_args()

    if not os.path.isdir(args.path):
        sys.exit("path bukan direktori: %s" % args.path)

    res = scan(args.path, args.max_files, args.max_bytes, args.include_tests)
    print(summarize(res, args.top))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=1)
        print("\nJSON: %s" % args.json)


if __name__ == "__main__":
    main()
