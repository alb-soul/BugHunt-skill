// hunt-gate — adaptor OpenCode ke gate resmi `hunt_gate.py`.
//
// Aturan gate hidup di Python, bukan di plugin ini. OpenCode V2 tidak punya
// event settle. Penegak berhenti adalah event `session.idle`: sesi hunt yang
// menganggur sementara gate belum PASS menerima prompt lanjutan. Itu setara
// dengan hook pi `agent_before_settle`, memakai API yang memang ada.
//
// Pengaman loop: digest kegagalan yang sama 6 kali tanpa evidence baru tidak
// di-prompt lagi. GATE-HOLD.md tetap, supaya sesi tidak membakar token saat
// gate tidak bisa maju. AUTH-BLOCKED adalah residual (`--allow-residual`).
import { Plugin } from "@opencode/plugin"
import { spawn } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

const STALL_LIMIT = 6
const HOLD_KEY = "hunt-gate"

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

type GateReport = { gate?: string; counts?: Record<string, number>; failures?: string[] }

function runGate(dir: string): Promise<GateReport | null> {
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

function render(report: GateReport): string {
  const c = report.counts || {}
  const lines = [
    `hunt-gate: OPEN=${c.open ?? 0} WALL=${c.wall ?? c.batas ?? 0} FEATURE=${c.feature ?? 0} ` +
      `DEPTH=${c.depth ?? 0} COVERAGE=${c.coverage ?? 0} HOST=${c.host ?? 0} CHECK=${c.check ?? 0} ` +
      `AUTH-BLOCKED=${c.blocked ?? 0} (residual).`,
  ]
  for (const f of (report.failures || []).slice(0, 8)) lines.push(`- ${f}`)
  lines.push("")
  lines.push("Lanjutkan: satu kartu fitur (HAPPY + BATAS) atau satu [WALL-xx] ber-E-<n>. Jangan tutup 401/403 dengan 'catat dan lanjut'. Jangan akhiri turn dengan ringkasan.")
  return lines.join("\n")
}

function evidenceStamp(dir: string): number {
  try {
    return fs.statSync(path.join(dir, "evidence.jsonl")).mtimeMs
  } catch {
    return 0
  }
}

type Stall = { digest: string; n: number; evidence: number }

export default Plugin.define({
  id: "hunt-gate",
  async setup(ctx) {
    const sessionHunt = new Map<string, string>()
    const stalls = new Map<string, Stall>()
    const prompting = new Set<string>()

    async function huntDir(sessionID: string, hinted?: string): Promise<string | null> {
      if (hinted && isHuntDir(hinted)) return hinted
      const cached = sessionHunt.get(sessionID)
      if (cached && isHuntDir(cached)) return cached
      try {
        const s = (await ctx.session.get({ sessionID })) as { location?: { directory?: string }; directory?: string }
        const dir = s?.location?.directory || s?.directory || ""
        if (dir && isHuntDir(dir)) return dir
      } catch {
        /* sesi tanpa direktori */
      }
      return null
    }

    async function clearHold(sessionID: string, dir: string): Promise<void> {
      stalls.delete(sessionID)
      try {
        fs.unlinkSync(path.join(dir, "GATE-HOLD.md"))
      } catch {
        /* belum ada */
      }
      try {
        await ctx.session.instructions.entry.remove({ sessionID, key: HOLD_KEY })
      } catch {
        /* runtime tanpa instruction entry */
      }
    }

    async function enforce(sessionID: string, dir: string): Promise<void> {
      if (prompting.has(sessionID)) return
      const report = await runGate(dir)
      if (!report) return
      if (report.gate === "PASS") {
        await clearHold(sessionID, dir)
        return
      }
      const body = "[hunt-gate] BELUM SELESAI.\n" + render(report)
      fs.writeFileSync(path.join(dir, "GATE-HOLD.md"), body + "\n")
      try {
        await ctx.session.instructions.entry.put({ sessionID, key: HOLD_KEY, value: body })
      } catch {
        /* standing instruction opsional */
      }
      const digest = body
      const evidence = evidenceStamp(dir)
      const prev = stalls.get(sessionID)
      const n = prev && prev.digest === digest && prev.evidence === evidence ? prev.n + 1 : 1
      stalls.set(sessionID, { digest, n, evidence })
      if (n > STALL_LIMIT) return
      prompting.add(sessionID)
      try {
        await ctx.session.prompt({ sessionID, text: body })
      } catch {
        /* prompt gagal: GATE-HOLD.md tetap ada */
      } finally {
        prompting.delete(sessionID)
      }
    }

    await ctx.tool.hook("execute.after", async (event) => {
      try {
        if (event.status !== "completed") return
        if (event.tool !== "shell" && event.tool !== "execute") return
        const input = (event.input || {}) as { command?: string; code?: string }
        const cmd = String(input.command ?? input.code ?? "")
        if (!cmd) return
        const hunt = huntDirFromCommand(cmd, null)
        if (hunt) sessionHunt.set(event.sessionID, hunt)
      } catch {
        /* jejak direktori tidak boleh menggagalkan tool */
      }
    })

    const controller = new AbortController()
    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({
          types: ["session.idle"],
          signal: controller.signal,
        })) {
          const idle = event as { location?: { directory?: string }; data?: { sessionID?: string } }
          const sessionID = idle.data?.sessionID
          if (!sessionID) continue
          const dir = await huntDir(sessionID, idle.location?.directory)
          if (!dir) continue
          sessionHunt.set(sessionID, dir)
          await enforce(sessionID, dir)
        }
      } catch {
        /* subscribe tidak ada di runtime lama; tool hook tetap mencatat direktori */
      }
    })()

    return () => controller.abort()
  },
})
