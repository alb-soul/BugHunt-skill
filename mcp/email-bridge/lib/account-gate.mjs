// Gate akun test: scope + policy + bukti UNAUTH_EXHAUSTED sebelum membuat akun.
import fs from "node:fs";
import path from "node:path";

const DECISIONS = [
  "AUTOMATION_ALLOWED",
  "MULTI_ACCOUNT_ALLOWED",
  "DOS_ALLOWED",
  "WAF_BYPASS_ALLOWED",
  "CREDENTIAL_ATTACK_ALLOWED",
];

function readText(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

function readJson(file) {
  try {
    return JSON.parse(readText(file));
  } catch {
    return null;
  }
}

function hostOfPattern(pattern) {
  const raw = String(pattern || "").trim().toLowerCase();
  if (!raw) return "";
  if (raw.includes("://")) {
    try {
      return new URL(raw).hostname.toLowerCase();
    } catch {
      return "";
    }
  }
  return raw.split("/")[0].split(":")[0];
}

function hostMatches(host, pattern) {
  const p = String(pattern || "").trim().toLowerCase();
  if (!p) return false;
  if (p.startsWith("*.")) {
    const base = p.slice(2);
    return host.endsWith("." + base) && host !== base;
  }
  return host === p;
}

function decisions(text) {
  const out = {};
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = line.match(/^\s*[-*]\s*`?(AUTOMATION_ALLOWED|MULTI_ACCOUNT_ALLOWED|DOS_ALLOWED|WAF_BYPASS_ALLOWED|CREDENTIAL_ATTACK_ALLOWED)`?\s*:\s*`?([^`\n]+?)`?\s*$/i);
    if (!m) continue;
    const value = m[2].trim().replace(/^['"]|['"]$/g, "").toLowerCase();
    if (value === "ya" || value === "tidak") out[m[1].toUpperCase()] = value;
  }
  return out;
}

export function checkAccountGate({ targetDir, target } = {}) {
  if (!targetDir) {
    return { ok: false, error: "targetDir wajib diisi agar gate scope/policy akun bisa diperiksa" };
  }
  const dir = path.resolve(String(targetDir));
  const scope = readJson(path.join(dir, "scope.json"));
  if (!scope) return { ok: false, error: "scope.json tidak ada atau invalid di targetDir" };
  if (!Array.isArray(scope.in_scope) || scope.in_scope.length === 0) {
    return { ok: false, error: "scope.json in_scope masih kosong" };
  }
  const host = String(target || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (!host) return { ok: false, error: "target wajib diisi (domain tempat akun dibuat)" };
  const allowed = scope.in_scope.some((p) => hostMatches(host, hostOfPattern(p)));
  if (!allowed) return { ok: false, error: `target ${host} tidak ada di scope.json in_scope` };

  const rulesText = readText(path.join(dir, "PROGRAM-RULES.md"));
  if (!rulesText) return { ok: false, error: "PROGRAM-RULES.md tidak ada di targetDir" };
  const dec = decisions(rulesText);
  const missing = DECISIONS.filter((k) => !dec[k]);
  if (missing.length) {
    return { ok: false, error: `PROGRAM-RULES.md belum lengkap: ${missing.join(", ")}` };
  }
  if (dec.MULTI_ACCOUNT_ALLOWED !== "ya") {
    return { ok: false, error: "MULTI_ACCOUNT_ALLOWED bukan 'ya'" };
  }

  const evidenceFiles = [
    "NEXT.md",
    "PROBES.md",
    "HUNT_LOG.md",
    "RADAR.md",
    "RECON-NOTES.md",
    "PHASE0-INVENTORY.md",
  ];
  const exhausted = evidenceFiles.some((name) =>
    /UNAUTH_EXHAUSTED\W*:\W*ya\b/i.test(readText(path.join(dir, name))),
  );
  if (!exhausted) {
    return {
      ok: false,
      error: "bukti UNAUTH_EXHAUSTED tidak ditemukan di ledger (NEXT/PROBES/HUNT_LOG/RADAR/RECON-NOTES)",
    };
  }
  return { ok: true, targetDir: dir, target: host };
}