import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync, chmodSync } from "node:fs";
import { dirname } from "node:path";
import { statePath } from "./paths.mjs";

// Format state v2:
// { version: 2,
//   addresses: { "<addr>": { provider, label, target, createdAt, secret:{...}, backend } },
//   health:    { "<provider>": { fails, lastError, lastErrorAt, until, lastOkAt } },
//   blocked:   { "<target>": ["domain", ...] } }
// v1 (hanya addresses + backend "mailtm"/"imap(...)") dimigrasi saat load.

function migrate(raw) {
  const s = { version: 2, addresses: {}, health: {}, blocked: {} };
  for (const [addr, rec] of Object.entries(raw.addresses || {})) {
    const r = { ...rec };
    if (!r.provider) {
      const b = String(r.backend || "");
      r.provider = b.startsWith("imap") ? "imap" : b || "mailtm";
    }
    if (!r.secret) {
      r.secret = {};
      if (r.password) r.secret.password = r.password;
    }
    delete r.password;
    s.addresses[addr] = r;
  }
  s.health = raw.health || {};
  s.blocked = raw.blocked || {};
  return s;
}

export function loadState() {
  const p = statePath();
  if (!existsSync(p)) return migrate({});
  try {
    return migrate(JSON.parse(readFileSync(p, "utf8")));
  } catch {
    return migrate({});
  }
}

export function saveState(state) {
  const p = statePath();
  try {
    mkdirSync(dirname(p), { recursive: true });
    const tmp = `${p}.tmp`;
    writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
    renameSync(tmp, p);
    try { chmodSync(p, 0o600); } catch { /* Windows: best-effort */ }
  } catch (e) {
    console.error(`[email-bridge] gagal simpan state: ${e.message}`);
  }
}
