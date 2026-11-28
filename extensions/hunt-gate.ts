/**
 * hunt-gate — penegak "jangan berhenti sebelum semua probe dijalankan"
 *
 * Kenapa ada: kontrak hunt (hunt-core §0D) mewajibkan ledger probe, tapi aturan
 * teks tidak bisa menahan agent yang berhenti lebih awal. Extension ini bekerja
 * di `agent_before_settle` — batas terakhir yang bisa meminta satu continuation —
 * dan memeriksa ledger secara deterministik lewat `probe_audit.py`.
 *
 * Perilaku:
 *  - hanya aktif bila direktori kerja punya PROBES.md / INJECTION-MAP.md / NEXT.md
 *  - bila ada baris OPEN / NOT TESTED / UNTESTED → sisipkan ringkasan + minta lanjut
 *  - maksimum 3 continuation per run (anti-loop)
 *  - `/hunt-gate` untuk audit on-demand
 */

import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync } from "node:fs";

function moduleDir(): string {
  try {
    return dirname(fileURLToPath(import.meta.url));
  } catch {
    return process.cwd();
  }
}

const HERE = moduleDir();
const AGENT_DIR = process.env.PI_CODING_AGENT_DIR || resolve(HERE, "..");

function resolveScript(): string {
  const candidates = [
    join(AGENT_DIR, "skills", "bughunt-core", "scripts", "probe_audit.py"),
    join(HERE, "..", "skills", "bughunt-core", "scripts", "probe_audit.py"),
    join(process.cwd(), "skills", "bughunt-core", "scripts", "probe_audit.py"),
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return candidates[0];
}

const SCRIPT = resolveScript();

const MAX_CONTINUATIONS = 3;

type AuditResult = {
  verdict: "blocked" | "clean" | "no-ledger";
  open_count?: number;
  coverage_count?: number;
  next_count?: number;
  open_items?: { file: string; line: number; text: string }[];
  next_items?: { file: string; line: number; text: string }[];
  note?: string;
};

export default function huntGate(pi: any) {
  let continuations = 0;

  pi.on("agent_start", () => {
    continuations = 0;
  });

  async function audit(cwd: string): Promise<AuditResult | null> {
    for (const bin of ["python", "py", "python3"]) {
      let stdout = "";
      try {
        const res = await pi.exec(bin, [SCRIPT, cwd, "--json", "--coverage"], { cwd, timeout: 25000 });
        stdout = res?.stdout ?? "";
      } catch (err: any) {
        // sebagian runtime melempar untuk exit code != 0 — stdout tetap bisa dipakai
        stdout = err?.stdout ?? err?.result?.stdout ?? "";
        if (!stdout) continue;
      }
      const raw = String(stdout).trim();
      if (!raw) continue;
      const line = raw.split("\n").filter((l: string) => l.trim().startsWith("{")).pop();
      if (!line) continue;
      try {
        return JSON.parse(line) as AuditResult;
      } catch {
        continue;
      }
    }
    return null;
  }

  function render(r: AuditResult, max = 10): string {
    const open = r.open_items || [];
    const next = r.next_items || [];
    const lines: string[] = [];
    lines.push(`hunt-gate: ${r.open_count ?? 0} baris ledger masih terbuka (${r.coverage_count ?? 0} coverage-gap), ${r.next_count ?? 0} item di NEXT.md.`);
    for (const it of open.slice(0, max)) lines.push(`- ${it.file}:${it.line} ${it.text}`);
    if (open.length > max) lines.push(`- ... ${open.length - max} baris lain (jalankan /hunt-gate)`);
    for (const it of next.slice(0, 5)) lines.push(`- NEXT ${it.text}`);
    return lines.join("\n");
  }

  pi.on("agent_before_settle", async (event: any, ctx: any) => {
    if (event.outcome !== "completed") return;
    if (!event.canContinue) return;
    if (continuations >= MAX_CONTINUATIONS) return;

    const r = await audit(ctx.cwd);
    if (!r || r.verdict !== "blocked" || !r.open_count) return;

    continuations += 1;
    const content = [
      "[hunt-gate] BELUM SELESAI. Ledger menunjukkan probe yang belum dijalankan:",
      render(r),
      "",
      "Lanjutkan sekarang: jalankan probe yang terbuka, catat hasilnya di PROBES.md / INJECTION-MAP.md (HIT/DEAD/N-A + bukti), lalu lanjut ke baris berikutnya.",
      "Jangan menutup sesi dengan ringkasan selama masih ada baris OPEN/NOT TESTED yang feasible.",
      `(gate ${continuations}/${MAX_CONTINUATIONS})`,
    ].join("\n");

    return {
      entries: [{ type: "custom_message", customType: "hunt-gate", content, display: true }],
      continue: true,
    };
  });

  pi.registerCommand("hunt-gate", {
    description: "Audit ledger hunt: tampilkan probe yang belum dijalankan (PROBES.md / INJECTION-MAP.md / NEXT.md)",
    handler: async (_args: string, ctx: any) => {
      const r = await audit(ctx.cwd);
      if (!r) {
        ctx.ui.notify("hunt-gate: tidak bisa menjalankan probe_audit.py (python tidak ditemukan?)", "error");
        return;
      }
      if (r.verdict === "no-ledger") {
        ctx.ui.notify("hunt-gate: tidak ada PROBES.md / INJECTION-MAP.md / NEXT.md di direktori ini", "info");
        return;
      }
      if (r.verdict === "clean") {
        ctx.ui.notify("hunt-gate: bersih — 0 baris terbuka", "info");
        pi.sendMessage({
          customType: "hunt-gate",
          content: "hunt-gate: ledger bersih (0 baris OPEN/UNTESTED). Gate §0D tetap perlu dicek manual sebelum klaim selesai.",
          display: true,
        });
        return;
      }
      const content = render(r, 20);
      ctx.ui.notify(`hunt-gate: ${r.open_count} baris terbuka`, "warning");
      pi.sendMessage({ customType: "hunt-gate", content, display: true });
    },
  });
}
