// hunt-evidence — OpenCode plugin: rekam otomatis setiap command shell/webfetch
// ke `<hunt-dir>/evidence.jsonl` (hash + exit + output head), supaya klaim di
// PROBES.md bisa diverifikasi mesin, bukan sekadar tulisan.
//
// Aktif hanya bila direktori sesi (atau `cd`/path di command) berisi
// `PROBES.md`/`scope.json`. Tidak pernah mengubah hasil tool.
import { Plugin } from "@opencode/plugin"
import { createHash } from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

const HEAD_BYTES = 1500

function expand(p: string): string {
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2))
  return p
}

function isHuntDir(d: string): boolean {
  try {
    return fs.existsSync(path.join(d, "PROBES.md")) || fs.existsSync(path.join(d, "scope.json"))
  } catch {
    return false
  }
}

function huntDirFromCommand(cmd: string, sessionDir: string | null): string | null {
  if (sessionDir && isHuntDir(sessionDir)) return sessionDir
  const cd = cmd.match(/(?:^|[;&|]\s*|\s)(?:cd|pushd)\s+(?:'([^']+)'|"([^"]+)"|([^\s;&|]+))/)
  if (cd) {
    const dir = expand(cd[1] || cd[2] || cd[3] || "")
    if (isHuntDir(dir)) return dir
  }
  const tokens = cmd.match(/(?:~\/|\/)[^\s'";|&)]+/g) || []
  for (const raw of tokens) {
    const p = expand(raw.replace(/[,:]+$/, ""))
    for (const cand of [p, path.dirname(p)]) {
      if (isHuntDir(cand)) return cand
    }
  }
  return null
}

function redact(s: string): string {
  return s
    .replace(/((?:authorization|cookie|set-cookie|x-api-key):\s*)([^\r\n]+)/gi, "$1[REDACTED]")
    .replace(/((?:token|api[_-]?key|password|passwd|secret)=)[^\s&"']+/gi, "$1[REDACTED]")
}

function head(s: string): string {
  return s.length > HEAD_BYTES ? s.slice(0, HEAD_BYTES) + "\n...[truncated]" : s
}

function nextId(dir: string): string {
  const p = path.join(dir, "evidence.jsonl")
  try {
    if (!fs.existsSync(p)) return "E-1"
    let max = 0
    let count = 0
    for (const line of fs.readFileSync(p, "utf8").split("\n")) {
      if (!line.trim()) continue
      count += 1
      const m = line.match(/"id"\s*:\s*"E-(\d+)"/)
      if (m) max = Math.max(max, parseInt(m[1], 10))
    }
    return `E-${Math.max(max, count) + 1}`
  } catch {
    return "E-?"
  }
}

function append(dir: string, rec: Record<string, unknown>): void {
  try {
    fs.appendFileSync(path.join(dir, "evidence.jsonl"), JSON.stringify(rec) + "\n")
  } catch {
    // jangan pernah menggagalkan tool call karena logging
  }
}

export default Plugin.define({
  id: "hunt-evidence",
  async setup(ctx) {
    const dirCache = new Map<string, string | null>()

    async function sessionDir(sessionID: string): Promise<string | null> {
      if (dirCache.has(sessionID)) return dirCache.get(sessionID) ?? null
      let dir: string | null = null
      try {
        const s = (await ctx.session.get({ sessionID })) as any
        dir = s?.location?.directory || s?.directory || null
      } catch {
        dir = null
      }
      dirCache.set(sessionID, dir)
      return dir
    }

    await ctx.tool.hook("execute.after", async (event) => {
      try {
        const e = event as any
        if (e.tool !== "shell" && e.tool !== "webfetch" && e.tool !== "execute") return
        const input = e.input || {}
        const cmd = String(input.command ?? input.url ?? input.code ?? "")
        if (!cmd) return
        const sdir = await sessionDir(e.sessionID)
        const hunt = huntDirFromCommand(cmd, sdir)
        if (!hunt) return

        const result = e.result || {}
        const out = String(
          Array.isArray(result.content)
            ? result.content.map((c: any) => c.text || "").join("\n")
            : result.output || "",
        )
        const meta = result.metadata || {}
        const rec = {
          id: nextId(hunt),
          ts: new Date().toISOString(),
          session: e.sessionID,
          kind: e.tool,
          cmd: redact(cmd).slice(0, 3000),
          exit: meta.exit ?? (e.status === "completed" ? 0 : null),
          status: e.status,
          out_sha256: createHash("sha256").update(out).digest("hex"),
          out_bytes: Buffer.byteLength(out),
          out_head: redact(head(out)),
        }
        append(hunt, rec)
      } catch {
        // diam; evidence tidak boleh mengganggu hunt
      }
    })
  },
})
