// Command Code Stop hook: pakai hunt_gate.py penuh, bukan hanya hitungan OPEN.
// Aktif hanya bila CWD berisi ledger hunt. Fail-closed: gate yang tidak bisa
// dijalankan tidak dianggap bersih.
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

let input = "";
for await (const chunk of process.stdin) input += chunk;

let payload = {};
try {
  payload = JSON.parse(input);
} catch {
  process.exit(0);
}

if (payload.stop_hook_active) process.exit(0);

const cwd = payload.cwd || process.env.COMMANDCODE_PROJECT_DIR || process.cwd();
const hasLedger = ["PROBES.md", "INJECTION-MAP.md", "NEXT.md", "surface.txt"].some((name) =>
  existsSync(join(cwd, name)),
);
if (!hasLedger) process.exit(0);

const here = dirname(fileURLToPath(import.meta.url));
const candidates = [
  process.env.COMMANDCODE_SKILLS_DIR
    ? join(process.env.COMMANDCODE_SKILLS_DIR, "bughunt-core", "scripts", "hunt_gate.py")
    : "",
  join(homedir(), ".commandcode", "skills", "bughunt-core", "scripts", "hunt_gate.py"),
  join(here, "..", "skills", "bughunt-core", "scripts", "hunt_gate.py"),
  join(here, "..", "..", "skills", "bughunt-core", "scripts", "hunt_gate.py"),
].filter(Boolean);

const script = candidates.find((candidate) => existsSync(candidate));
if (!script) {
  process.stdout.write(
    JSON.stringify({
      decision: "block",
      reason:
        "[hunt-gate] hunt_gate.py tidak ditemukan. Install BugHunt-skill atau set COMMANDCODE_SKILLS_DIR; gate tidak dianggap PASS.",
    }),
  );
  process.exit(0);
}

function runGate(bin) {
  return spawnSync(bin, [script, cwd, "--json", "--no-write"], {
    encoding: "utf8",
    timeout: 180000,
    windowsHide: true,
  });
}

let res = null;
for (const bin of ["python", "py", "python3"]) {
  const attempt = runGate(bin);
  if (!attempt.error && (attempt.stdout || attempt.stderr)) {
    res = attempt;
    break;
  }
  if (attempt.error?.code !== "ENOENT") {
    res = attempt;
    break;
  }
}

if (!res) {
  process.stdout.write(
    JSON.stringify({
      decision: "block",
      reason: "[hunt-gate] Python tidak ditemukan; gate tidak bisa dijalankan dan tidak dianggap PASS.",
    }),
  );
  process.exit(0);
}

const line = String(res.stdout || "")
  .split(/\r?\n/)
  .filter((entry) => entry.trim().startsWith("{"))
  .pop();

let report = null;
try {
  report = line ? JSON.parse(line) : null;
} catch {
  report = null;
}

if (!report) {
  process.stdout.write(
    JSON.stringify({
      decision: "block",
      reason: `[hunt-gate] output gate tidak valid (exit ${res.status ?? "?"}): ${String(res.stderr || res.stdout || "").slice(-500)}`,
    }),
  );
  process.exit(0);
}

if (report.gate === "PASS") process.exit(0);

const counts = report.counts || {};
const failures = (report.failures || []).slice(0, 8);
const reason = [
  `[hunt-gate] BELUM SELESAI: OPEN=${counts.open ?? 0} DEPTH=${counts.depth ?? 0} WALL=${counts.wall ?? counts.batas ?? 0} FEATURE=${counts.feature ?? 0} COVERAGE=${counts.coverage ?? 0} HOST=${counts.host ?? 0} CHECK=${counts.check ?? 0} NEXT=${counts.next_runnable ?? 0} STARVED=${counts.starved ? 1 : 0}`,
  ...failures.map((failure) => `- ${failure}`),
  "",
  "Jalankan probe yang tersisa dan penuhi gate. Jangan menutup sesi dengan ringkasan selama gate belum PASS.",
].join("\n");

process.stdout.write(JSON.stringify({ decision: "block", reason }));