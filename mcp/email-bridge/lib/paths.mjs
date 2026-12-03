// Lokasi config/state. Urutan:
//   1. EMAIL_CONFIG / EMAIL_STATE (file eksplisit)
//   2. EMAIL_BRIDGE_HOME (direktori)
//   3. lokasi lama ~/.config/opencode/mcp-email (bila sudah berisi config/state)
//   4. default baru ~/.config/bughunt/email-bridge
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const LEGACY_DIR = join(homedir(), ".config", "opencode", "mcp-email");
const DEFAULT_DIR = join(homedir(), ".config", "bughunt", "email-bridge");

export function bridgeHome() {
  if (process.env.EMAIL_BRIDGE_HOME) return process.env.EMAIL_BRIDGE_HOME;
  if (existsSync(join(LEGACY_DIR, "config.json")) || existsSync(join(LEGACY_DIR, "state.json"))) {
    return LEGACY_DIR;
  }
  return DEFAULT_DIR;
}

export const configPath = () => process.env.EMAIL_CONFIG || join(bridgeHome(), "config.json");
export const statePath = () => process.env.EMAIL_STATE || join(bridgeHome(), "state.json");
