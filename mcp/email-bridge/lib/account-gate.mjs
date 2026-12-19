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

// Default jumlah peran akun uji per target bila program tidak menetapkan batas:
// 2 untuk IDOR (attacker/victim) + 1 untuk RBAC/privilege (role ketiga).
export const DEFAULT_MAX_TEST_ACCOUNTS = 3;

function decisions(text) {
  const out = {};
  for (const line of String(text || "").split(/\r?\n/)) {
    const m = line.match(/^\s*[-*]\s*`?(AUTOMATION_ALLOWED|MULTI_ACCOUNT_ALLOWED|DOS_ALLOWED|WAF_BYPASS_ALLOWED|CREDENTIAL_ATTACK_ALLOWED|MAX_TEST_ACCOUNTS)`?\s*:\s*`?([^`\n]+?)`?\s*$/i);
    if (!m) continue;
    const value = m[2].trim().replace(/^['"]|['"]$/g, "").toLowerCase();
    if (m[1].toUpperCase() === "MAX_TEST_ACCOUNTS") {
      if (/^\d+$/.test(value) && Number(value) > 0) out.MAX_TEST_ACCOUNTS = Number(value);
    } else if (value === "ya" || value === "tidak") out[m[1].toUpperCase()] = value;
  }
  return out;
}

function hostOfTarget(target) {
  return String(target || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
}

// existing: daftar akun dari email_list ({label, target}). Yang dihitung adalah PERAN
// (label) berbeda per target — alamat pengganti untuk peran yang sama (domain diblokir,
// provider down) tidak menambah hitungan.
export function checkAccountGate({ targetDir, target, label, existing = [] } = {}) {
  if (!targetDir) {
    return { ok: false, error: "targetDir wajib diisi agar gate scope/policy akun bisa diperiksa" };
  }
  const dir = path.resolve(String(targetDir));
  const scope = readJson(path.join(dir, "scope.json"));
  if (!scope) return { ok: false, error: "scope.json tidak ada atau invalid di targetDir" };
  if (!Array.isArray(scope.in_scope) || scope.in_scope.length === 0) {
    return { ok: false, error: "scope.json in_scope masih kosong" };
  }
  const host = hostOfTarget(target);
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
  const role = String(label || "").trim().toLowerCase() || "tester";
  const roles = new Set(
    (Array.isArray(existing) ? existing : [])
      .filter((r) => hostOfTarget(r?.target) === host)
      .map((r) => String(r?.label || "").trim().toLowerCase() || "tester"),
  );
  if (!roles.has(role)) {
    // Akun pertama selalu boleh (gate anonim + scope sudah lulus). Akun peran ke-2 dst.
    // hanya ditolak bila program MELARANG multi-akun secara eksplisit.
    if (roles.size >= 1 && dec.MULTI_ACCOUNT_ALLOWED === "tidak") {
      return { ok: false, error: "MULTI_ACCOUNT_ALLOWED: tidak — program melarang multi-akun; pakai akun yang ada" };
    }
    const max = dec.MAX_TEST_ACCOUNTS || DEFAULT_MAX_TEST_ACCOUNTS;
    if (roles.size >= max) {
      return {
        ok: false,
        error: `batas ${max} peran akun uji untuk ${host} tercapai (${[...roles].join(", ")}); reuse akun yang ada atau naikkan MAX_TEST_ACCOUNTS bila program mengizinkan`,
      };
    }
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