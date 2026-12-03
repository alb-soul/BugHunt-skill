import { readFileSync, existsSync } from "node:fs";
import { configPath } from "./paths.mjs";

// Urutan default fallback. Provider yang belum "ready" (mis. butuh API key) dilewati otomatis.
// Prioritas: inbox privat/ber-key (domain jarang diblokir, tidak bisa dibaca orang lain)
// -> API publik tanpa key -> inbox publik (siapa pun bisa membaca; hindari untuk akun sensitif).
export const DEFAULT_ORDER = [
  "freecustom",
  "boomlify",
  "tempmailorg",
  "addy",
  "simplelogin",
  "firefoxrelay",
  "imap",
  "mailtm",
  "mailgw",
  "tempmailio",
  "guerrilla",
  "maildrop",
  "mailinator",
];

const DEFAULTS = {
  // Kompatibel v1: "mailtm" | "imap". Bila "imap", provider imap dinaikkan ke depan.
  backend: "",
  providerOrder: null,
  disabled: [],
  cooldownSec: 300,
  maxCooldownSec: 3600,
  pollIntervalMs: 3000,
  defaultTimeoutSec: 120,
  httpTimeoutMs: 15000,
  mailtm: { apiBase: "https://api.mail.tm" },
  mailgw: { apiBase: "https://api.mail.gw" },
  freecustom: { apiKey: "", apiBase: "https://api2.freecustom.email/v1", domain: "" },
  boomlify: { apiKey: "", apiBase: "https://v1.boomlify.com", time: "" },
  tempmailorg: { rapidApiKey: "", host: "privatix-temp-mail-v1.p.rapidapi.com" },
  addy: { apiKey: "", domain: "anonaddy.me", format: "random_characters" },
  simplelogin: { apiKey: "" },
  firefoxrelay: { apiKey: "" },
  imap: {
    host: "",
    port: 993,
    secure: true,
    user: "",
    password: "",
    mailbox: "INBOX",
    baseAddress: "",
  },
};

const ENV_KEYS = {
  FREECUSTOM_API_KEY: ["freecustom", "apiKey"],
  BOOMLIFY_API_KEY: ["boomlify", "apiKey"],
  RAPIDAPI_KEY: ["tempmailorg", "rapidApiKey"],
  ADDY_API_KEY: ["addy", "apiKey"],
  SIMPLELOGIN_API_KEY: ["simplelogin", "apiKey"],
  FIREFOX_RELAY_API_KEY: ["firefoxrelay", "apiKey"],
  IMAP_HOST: ["imap", "host"],
  IMAP_USER: ["imap", "user"],
  IMAP_PASSWORD: ["imap", "password"],
  IMAP_BASE_ADDRESS: ["imap", "baseAddress"],
};

function merge(base, extra) {
  const out = { ...base };
  for (const [k, v] of Object.entries(extra || {})) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && base[k] && typeof base[k] === "object"
      ? { ...base[k], ...v }
      : v;
  }
  return out;
}

export function loadConfig() {
  let file = {};
  const p = configPath();
  if (existsSync(p)) {
    try {
      file = JSON.parse(readFileSync(p, "utf8"));
    } catch (e) {
      console.error(`[email-bridge] config.json parse error (${p}): ${e.message}`);
    }
  }
  const cfg = merge(DEFAULTS, file);
  for (const [env, [section, key]] of Object.entries(ENV_KEYS)) {
    if (process.env[env]) cfg[section] = { ...cfg[section], [key]: process.env[env] };
  }
  if (process.env.EMAIL_BACKEND) cfg.backend = process.env.EMAIL_BACKEND;
  if (process.env.EMAIL_PROVIDER_ORDER) {
    cfg.providerOrder = process.env.EMAIL_PROVIDER_ORDER.split(",").map((s) => s.trim()).filter(Boolean);
  }
  cfg.order = resolveOrder(cfg);
  cfg.configPath = p;
  return cfg;
}

export function resolveOrder(cfg) {
  let order = Array.isArray(cfg.providerOrder) && cfg.providerOrder.length ? [...cfg.providerOrder] : [...DEFAULT_ORDER];
  if (cfg.backend === "imap") order = ["imap", ...order.filter((x) => x !== "imap")];
  if (cfg.backend === "mailtm" && !cfg.providerOrder) {
    // v1 default: mailtm duluan, sisanya tetap jadi cadangan.
    order = ["mailtm", ...order.filter((x) => x !== "mailtm")];
  }
  const disabled = new Set(cfg.disabled || []);
  return [...new Set(order)].filter((x) => !disabled.has(x));
}
