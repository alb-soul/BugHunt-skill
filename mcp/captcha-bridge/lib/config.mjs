import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PROVIDERS, providerIds } from "./providers.mjs";

const ENV_KEYS = {
  twocaptcha: "TWOCAPTCHA_API_KEY",
  anticaptcha: "ANTICAPTCHA_API_KEY",
  capsolver: "CAPSOLVER_API_KEY",
  capmonster: "CAPMONSTER_API_KEY",
  yescaptcha: "YESCAPTCHA_API_KEY",
  nopecha: "NOPECHA_API_KEY",
};

export function defaultConfigPath() {
  return path.join(os.homedir(), ".config", "bughunt", "captcha-bridge", "config.json");
}

export function loadConfig() {
  const configPath = process.env.CAPTCHA_CONFIG || defaultConfigPath();
  let file = {};
  try {
    file = JSON.parse(fs.readFileSync(configPath, "utf8"));
  } catch {
    file = {};
  }
  const providers = {};
  for (const id of providerIds()) {
    const fromFile = file?.providers?.[id] || {};
    const apiKey = String(fromFile.apiKey || process.env[ENV_KEYS[id]] || "").trim();
    providers[id] = {
      label: PROVIDERS[id].label,
      apiKey,
      configured: !!apiKey,
      disabled: !!fromFile.disabled,
    };
  }
  return {
    configPath,
    providers,
    order: Array.isArray(file.order) && file.order.length ? file.order : providerIds(),
    defaultProvider: file.defaultProvider || null,
    flaresolverr: {
      url: String(process.env.FLARESOLVERR_URL || file?.flaresolverr?.url || "http://127.0.0.1:8191").replace(/\/$/, ""),
    },
  };
}
