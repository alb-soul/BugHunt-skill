// hunt-gate — adaptor OpenCode ke gate resmi `hunt_gate.py`.
//
// Aturan gate hidup di Python (`skills/bughunt-core/scripts/hunt_gate.py`),
// bukan di plugin ini. File ini hanya memanggil gate yang sama dengan
// `extensions/commandcode/hunt-gate.mjs` dan `extensions/hunt-gate.ts`.
//
// OpenCode tidak punya event settle. Adaptor memakai hook resmi
// `"tool.execute.after"`: setelah tool non-probe selesai di direktori hunt,
// jalankan gate. Bila belum PASS, tulis GATE-HOLD.md dan sisipkan ringkasannya
// ke output tool supaya turn berikutnya melihatnya. AUTH-BLOCKED adalah residual.
// Tidak ada batas continuation. Aktif hanya bila ada PROBES.md / scope.json.
import type { Plugin } from "@opencode-ai/plugin"
import { spawn } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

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
  return null
}

function resolveGate(): string {
  const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))
  const candidates = [
    path.join(here, "..", "..", "skills", "bughunt-core", "scripts", "hunt_gate.py"),
    path.join(os.homedir(), ".config", "opencode", "skills", "bughunt-core", "scripts", "hunt_gate.py"),
    path.join(process.cwd(), "skills", "bughunt-core", "scripts", "hunt_gate.py"),
  ]
  for (const c of candidates) if (fs.existsSync(c)) return c
  return candidates[1]
}

function runGate(dir: string): Promise<{ gate?: string; counts?: Record<string, number>; failures?: string[] } | null> {
  return new Promise((resolve) => {
    const script = resolveGate()
    if (!fs.existsSync(script)) return resolve(null)
    const bins = process.platform === "win32" ? ["python", "py", "python3"] : ["python3", "python"]
    const tryBin = (i: number) => {
      if (i >= bins.length) return resolve(null)
      const child = spawn(bins[i], [script, dir, "--json", "--no-write", "--allow-residual"], { timeout: 180000 })
      let out = ""
      child.stdout?.on("data", (b) => (out += b.toString()))
      child.on("error", () => tryBin(i + 1))
      child.on("close", () => {
        const line = out.split("\n").filter((l) => l.trim().startsWith("{")).pop()
        if (!line) return tryBin(i + 1)
        try {
          resolve(JSON.parse(line))
        } catch {
          tryBin(i + 1)
        }
      })
    }
    tryBin(0)
  })
}

function render(report: { counts?: Record<string, number>; failures?: string[] }): string {
  const c = report.counts || {}
  const lines = [
    `hunt-gate: OPEN=${c.open ?? 0} BATAS=${c.batas ?? 0} FEATURE=${c.feature ?? 0} ` +
      `DEPTH=${c.depth ?? 0} COVERAGE=${c.coverage ?? 0} HOST=${c.host ?? 0} ` +
      `AUTH-BLOCKED=${c.blocked ?? 0} (residual).`,
  ]
  for (const f of (report.failures || []).slice(0, 8)) lines.push(`- ${f}`)
  lines.push("")
  lines.push("Lanjutkan: satu kartu fitur (HAPPY + BATAS) atau satu [BATAS-xx] ber-E-<n>. Jangan tutup 401/403 dengan 'catat dan lanjut'.")
  return lines.join("\n")
}

const PROBE_HINT = /probe_audit|hunt_gate|feature_harvest|curl |httpx |ffuf |nuclei |katana /

const plugin: Plugin = async () => {
  const dirCache = new Map<string, string | null>()

  async function sessionDir(sessionID: string): Promise<string | null> {
    if (dirCache.has(sessionID)) return dirCache.get(sessionID) ?? null
    // Direktori sesi tidak selalu tersedia di hook ini; fallback ke `cd` di command.
    dirCache.set(sessionID, null)
    return null
  }

  return {
    "tool.execute.after": async (input, output) => {
      try {
        if (input.tool !== "shell" && input.tool !== "execute") return
        const args = (input.args || {}) as { command?: string; code?: string }
        const cmd = String(args.command ?? args.code ?? "")
        if (!cmd || PROBE_HINT.test(cmd)) return
        const sdir = await sessionDir(input.sessionID)
        const hunt = huntDirFromCommand(cmd, sdir)
        if (!hunt) return
        const report = await runGate(hunt)
        const hold = path.join(hunt, "GATE-HOLD.md")
        if (!report || report.gate === "PASS") {
          try {
            fs.unlinkSync(hold)
          } catch {
            /* belum ada */
          }
          return
        }
        const body = "\n[hunt-gate] BELUM SELESAI.\n" + render(report) + "\n"
        fs.writeFileSync(hold, body)
        if (typeof output.output === "string") output.output += body
      } catch {
        // gate gagal tidak boleh menggagalkan tool; jangan diam-diam klaim PASS
      }
    },
  }
}

export default plugin
