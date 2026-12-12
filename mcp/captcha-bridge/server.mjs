#!/usr/bin/env node
// captcha-bridge — MCP stdio server: solver token CAPTCHA multi-provider
// (2Captcha, Anti-Captcha, CapSolver, CapMonster, YesCaptcha, NopeCHA) +
// FlareSolverr untuk Cloudflare challenge.
//
//   node server.mjs            jalankan sebagai MCP server (stdio)
//   node server.mjs --doctor   cetak status config/service lalu keluar
//
// Config: ~/.config/bughunt/captcha-bridge/config.json (atau $CAPTCHA_CONFIG)
// Env key: TWOCAPTCHA_API_KEY, ANTICAPTCHA_API_KEY, CAPSOLVER_API_KEY,
//          CAPMONSTER_API_KEY, YESCAPTCHA_API_KEY, NOPECHA_API_KEY,
//          FLARESOLVERR_URL (default http://127.0.0.1:8191)
import { createStdio } from "./lib/stdio.mjs";
import { loadConfig } from "./lib/config.mjs";
import { PROVIDERS, TYPES, providerIds } from "./lib/providers.mjs";
import { pickProvider, solve, getResult, getBalance } from "./lib/client.mjs";
import { solveCloudflare, flareStatus } from "./lib/flaresolverr.mjs";
import { checkScopeGate } from "./lib/scope-gate.mjs";

const VERSION = "1.0.0";
const cfg = loadConfig();

const TOOLS = [
  {
    name: "captcha_ready",
    description:
      "Cek kesiapan: provider mana yang punya API key, tipe yang didukung, dan status FlareSolverr (Cloudflare).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "captcha_providers",
    description:
      "Tabel provider: env key, endpoint, tipe CAPTCHA yang didukung, status configured/disabled, dan provider default.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "captcha_solve",
    description:
      "Selesaikan CAPTCHA dan kembalikan token. Tipe: recaptcha_v2, recaptcha_v3, hcaptcha, turnstile, image, " +
      "cloudflare (FlareSolverr, mengembalikan cookies+UA). Default menunggu sampai token siap (timeout 120s). " +
      "Gunakan hanya pada target yang authorized oleh program.",
    inputSchema: {
      type: "object",
      required: ["type"],
      additionalProperties: false,
      properties: {
        type: { type: "string", enum: TYPES },
        targetDir: { type: "string", description: "Direktori hunt berisi scope.json (wajib)" },
        url: { type: "string", description: "URL halaman yang memuat CAPTCHA (wajib kecuali image; harus in-scope)" },
        sitekey: { type: "string", description: "sitekey/render key (wajib kecuali image/cloudflare)" },
        action: { type: "string", description: "recaptcha_v3 pageAction / turnstile action" },
        minScore: { type: "number", description: "recaptcha_v3 min score (default 0.7)" },
        images: { type: "array", items: { type: "string" }, description: "base64 gambar untuk tipe image (1 item)" },
        provider: { type: "string", description: "paksa provider (twocaptcha/anticaptcha/capsolver/capmonster/yescaptcha/nopecha)" },
        wait: { type: "boolean", description: "tunggu sampai token siap (default true)" },
        timeoutSec: { type: "number", description: "batas tunggu detik (default 120, maks 600)" },
        returnHtml: { type: "boolean", description: "cloudflare: sertakan HTML penuh (default hanya preview)" },
      },
    },
  },
  {
    name: "captcha_task",
    description: "Cek hasil task yang dibuat dengan wait=false (polling manual). Mengembalikan token bila sudah ready.",
    inputSchema: {
      type: "object",
      required: ["provider", "taskId"],
      additionalProperties: false,
      properties: {
        provider: { type: "string" },
        taskId: { type: "string" },
      },
    },
  },
  {
    name: "captcha_balance",
    description: "Saldo provider (semua yang terkonfigurasi bila `provider` kosong).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: { provider: { type: "string" } },
    },
  },
];

const txt = (data) => ({
  content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }],
});

async function providerStatus() {
  const rows = providerIds().map((id) => ({
    provider: id,
    label: PROVIDERS[id].label,
    configured: cfg.providers[id].configured,
    disabled: cfg.providers[id].disabled,
    endpoint: PROVIDERS[id].endpoint,
    types: Object.keys(PROVIDERS[id].types),
  }));
  return {
    config: cfg.configPath,
    defaultProvider: cfg.defaultProvider,
    order: cfg.order,
    providers: rows,
    flaresolverr: await flareStatus(cfg.flaresolverr.url),
  };
}

const DISPATCH = {
  captcha_ready: async () => {
    const status = await providerStatus();
    const configured = status.providers.filter((p) => p.configured && !p.disabled).map((p) => p.provider);
    return {
      ok: configured.length > 0 || status.flaresolverr.ok,
      configuredProviders: configured,
      flaresolverr: status.flaresolverr,
      config: status.config,
      note: configured.length ? undefined : "Belum ada API key; isi config.json atau env (lihat captcha_providers).",
    };
  },
  captcha_providers: async () => providerStatus(),
  captcha_solve: async (args) => {
    if (!TYPES.includes(args.type)) throw new Error(`tipe tidak dikenal: ${args.type}`);
    const gate = checkScopeGate({
      targetDir: args.targetDir,
      url: args.url,
      requireUrl: args.type !== "image",
    });
    if (!gate.ok) return { ok: false, gate: "SCOPE", error: gate.error };
    if (args.type === "cloudflare") {
      return solveCloudflare({
        url: args.url,
        flareUrl: cfg.flaresolverr.url,
        returnHtml: !!args.returnHtml,
      });
    }
    const provider = pickProvider(cfg, args.type, args.provider);
    return solve(cfg, provider, args.type, args, { wait: args.wait, timeoutSec: args.timeoutSec });
  },
  captcha_task: async (args) => {
    if (!PROVIDERS[args.provider]) throw new Error(`provider tidak dikenal: ${args.provider}`);
    if (PROVIDERS[args.provider].direct) {
      throw new Error("provider direct (NopeCHA) mengembalikan token langsung; gunakan captcha_solve");
    }
    if (!args.taskId) throw new Error("taskId wajib");
    const r = await getResult(cfg, args.provider, args.taskId);
    if (r.ready) return { ok: true, provider: args.provider, ...r.solution };
    return { ok: true, pending: true, provider: args.provider, status: r.status };
  },
  captcha_balance: async (args) => {
    const ids = args.provider ? [args.provider] : providerIds().filter((id) => cfg.providers[id].configured);
    if (!ids.length) throw new Error("belum ada provider terkonfigurasi");
    const results = [];
    for (const id of ids) {
      try {
        results.push(await getBalance(cfg, id));
      } catch (e) {
        results.push({ provider: id, error: String(e?.message || e) });
      }
    }
    return { ok: results.some((r) => !r.error), balances: results };
  },
};

async function doctor() {
  console.log(JSON.stringify(await providerStatus(), null, 2));
  process.exit(0);
}

if (process.argv.slice(2).includes("--doctor")) {
  doctor();
} else {
  const io = createStdio();
  io.onMessage(async (msg) => {
    const { id, method, params } = msg || {};
    try {
      if (method === "initialize") {
        io.send({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: params?.protocolVersion || "2025-06-18",
            capabilities: { tools: {} },
            serverInfo: { name: "captcha-bridge", version: VERSION },
          },
        });
        return;
      }
      if (method === "notifications/initialized" || method === "initialized") return;
      if (method === "ping") {
        io.send({ jsonrpc: "2.0", id, result: {} });
        return;
      }
      if (method === "tools/list") {
        io.send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
        return;
      }
      if (method === "prompts/list" || method === "resources/list" || method === "resources/templates/list") {
        io.send({ jsonrpc: "2.0", id, result: {} });
        return;
      }
      if (method === "tools/call") {
        const name = params?.name;
        const fn = DISPATCH[name];
        if (!fn) throw new Error(`tool tidak dikenal: ${name}`);
        let result;
        try {
          result = txt(await fn(params?.arguments || {}));
        } catch (e) {
          result = txt({ ok: false, error: String(e?.message || e) });
        }
        io.send({ jsonrpc: "2.0", id, result });
        return;
      }
      if (id !== undefined) {
        io.send({ jsonrpc: "2.0", id, error: { code: -32601, message: `method tidak didukung: ${method}` } });
      }
    } catch (e) {
      if (id !== undefined) io.send({ jsonrpc: "2.0", id, error: { code: -32603, message: String(e?.message || e) } });
    }
  });
}
