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
 *  - baris OPEN / WALL / FEATURE-GAP / sweep depth → sisipkan ringkasan + minta lanjut
 *  - AUTH-BLOCKED adalah residual (butuh akun yang tidak diizinkan) → TIDAK memaksa loop
 *  - tidak ada batas continuation: selama ada gap, loop berlanjut (anti-berhenti)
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
// Tidak ada batas continuation: aturan anti-berhenti tidak boleh dibatasi angka.
// AUTH-BLOCKED tetap residual dan tidak masuk `actionable`.

type Item = { file: string; line: number; text: string };
type DepthItem = Item & { reason: string };
type AuditResult = {
  verdict: "blocked" | "clean" | "residual" | "no-ledger";
  open_count?: number;
  blocked_count?: number;
  coverage_count?: number;
  depth_count?: number;
  wall_count?: number;
  batas_count?: number;
  feature_count?: number;
  next_count?: number;
  open_items?: Item[];
  blocked_items?: Item[];
  depth_items?: DepthItem[];
  wall_items?: DepthItem[];
  batas_items?: DepthItem[];
  feature_items?: Item[];
  next_items?: Item[];
  note?: string;
};

export default function huntGate(pi: any) {
  async function audit(cwd: string): Promise<AuditResult | null> {
    for (const bin of ["python", "py", "python3"]) {
      let stdout = "";
      try {
        const res = await pi.exec(bin, [SCRIPT, cwd, "--json", "--all"], { cwd, timeout: 25000 });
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
    const depth = r.depth_items || [];
    const wall = r.wall_items || r.batas_items || [];
    const feature = r.feature_items || [];
    const blocked = r.blocked_items || [];
    const next = r.next_items || [];
    const lines: string[] = [];
    lines.push(
      `hunt-gate: ${r.open_count ?? 0} OPEN, ${wall.length} WALL, ${feature.length} FEATURE, ` +
        `${depth.length} sweep depth, ${blocked.length} AUTH-BLOCKED (residual), ` +
        `${r.coverage_count ?? 0} coverage-gap, ${r.next_count ?? 0} NEXT.`,
    );
    for (const it of open.slice(0, max)) lines.push(`- OPEN ${it.file}:${it.line} ${it.text}`);
    for (const it of wall.slice(0, max)) lines.push(`- WALL ${it.file}:${it.line} ${it.reason}`);
    for (const it of feature.slice(0, max)) lines.push(`- FEATURE ${it.text}`);
    for (const it of depth.slice(0, max)) lines.push(`- DEPTH ${it.file}:${it.line} ${it.reason}`);
    for (const it of blocked.slice(0, 3)) lines.push(`- BLOCKED ${it.file}:${it.line} ${it.text}`);
    if (open.length + wall.length + feature.length > max) {
      lines.push(`- ... item lain (jalankan /hunt-gate)`);
    }
    for (const it of next.slice(0, 5)) lines.push(`- NEXT ${it.text}`);
    return lines.join("\n");
  }

  pi.on("agent_before_settle", async (event: any, ctx: any) => {
    if (event.outcome !== "completed") return;
    if (!event.canContinue) return;

    const r = await audit(ctx.cwd);
    if (!r || r.verdict === "no-ledger") return;
    const actionable =
      (r.open_count ?? 0) > 0 ||
      (r.depth_items?.length ?? 0) > 0 ||
      (r.wall_items?.length ?? r.batas_items?.length ?? 0) > 0 ||
      (r.feature_items?.length ?? 0) > 0 ||
      (r.coverage_count ?? 0) > 0;
    if (!actionable) return;

    const content = [
      "[hunt-gate] BELUM SELESAI. Ledger menunjukkan pekerjaan yang masih bisa dikerjakan:",
      render(r),
      "",
      "Lanjutkan sekarang: satu kartu fitur (HAPPY + BATAS) atau satu disposisi [WALL-xx] ber-E-<n>.",
      "Jangan tutup 401/403 dengan 'catat dan lanjut'. MUT 40 bukan default.",
      "AUTH-BLOCKED bukan alasan memutar loop; catat sebagai residual bila akun tidak diizinkan.",
    ].join("\n");

    return {
      entries: [{ type: "custom_message", customType: "hunt-gate", content, display: true }],
      continue: true,
    };
  });

  pi.registerCommand("hunt-gate", {
    description: "Audit ledger hunt: probe OPEN, tembok akses (WALL), fitur, dan residual AUTH-BLOCKED",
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
      const actionable =
        (r.open_count ?? 0) > 0 ||
        (r.depth_items?.length ?? 0) > 0 ||
        (r.wall_items?.length ?? r.batas_items?.length ?? 0) > 0 ||
        (r.feature_items?.length ?? 0) > 0;
      if (!actionable) {
        const residual = r.blocked_count ?? 0;
        ctx.ui.notify(`hunt-gate: bersih — 0 OPEN, ${residual} AUTH-BLOCKED (residual)`, "info");
        pi.sendMessage({
          customType: "hunt-gate",
          content: `hunt-gate: ledger bersih. AUTH-BLOCKED=${residual} dicatat sebagai residual, bukan "sudah diuji". NOVELTY adalah sinyal, bukan syarat PASS.`,
          display: true,
        });
        return;
      }
      const content = render(r, 20);
      ctx.ui.notify(
        `hunt-gate: ${r.open_count ?? 0} OPEN, ${r.wall_items?.length ?? r.batas_items?.length ?? 0} WALL, ${r.feature_items?.length ?? 0} fitur`,
        "warning",
      );
      pi.sendMessage({ customType: "hunt-gate", content, display: true });
    },
  });
}
