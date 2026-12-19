#!/usr/bin/env node
// email-bridge v2 — MCP stdio server: alamat burner untuk akun test yang DIIZINKAN program,
// dengan fallback multi-provider. Lihat README.md di direktori ini.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { loadConfig } from "./lib/config.mjs";
import { Registry } from "./lib/registry.mjs";
import { extractCodes } from "./lib/util.mjs";
import { checkAccountGate } from "./lib/account-gate.mjs";

const cfg = loadConfig();
const reg = new Registry(cfg);

const txt = (data) => ({ content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }] });
const safe = (fn) => async (args) => {
  try {
    return txt(await fn(args || {}));
  } catch (e) {
    return txt({ ok: false, error: String(e?.message || e) });
  }
};

const server = new McpServer({ name: "email-bridge", version: "2.0.0" });

server.tool(
  "email_ready",
  "Cek kesiapan bridge: provider otomatis mana yang siap, mana yang cooldown/butuh key.",
  {},
  safe(async () => {
    const rows = reg.status();
    const ready = rows.filter((r) => r.ready && r.inFallbackOrder && !r.coolingUntil).map((r) => r.id);
    return {
      ok: ready.length > 0,
      readyInOrder: ready,
      cooling: rows.filter((r) => r.coolingUntil).map((r) => ({ id: r.id, until: r.coolingUntil, lastError: r.lastError })),
      needsConfig: rows.filter((r) => !r.ready && r.kind !== "manual").map((r) => ({ id: r.id, reason: r.reason })),
      config: cfg.configPath,
    };
  }),
);

server.tool(
  "email_providers",
  "Tabel lengkap provider: urutan fallback, jenis (auto/keyed/alias/manual), inbox publik atau tidak, status cooldown & error terakhir.",
  {},
  safe(async () => ({ ok: true, order: cfg.order, providers: reg.status() })),
);

server.tool(
  "email_new_address",
  "Buat alamat email test (burner) dengan FALLBACK otomatis antar-provider: bila satu provider error/down/rate-limit, " +
    "provider berikutnya dicoba dan provider yang gagal di-cooldown. Bisa dipanggil berkali-kali (attacker/victim). " +
    "Domain yang pernah dilaporkan diblokir target (email_report_blocked) otomatis dihindari.",
  {
    label: z.string().optional().describe("Peran akun: attacker, victim, admin, user-a, ..."),
    target: z.string().optional().describe("Domain target tempat akun didaftarkan (wajib, harus ada di scope.json)"),
    targetDir: z.string().optional().describe("Direktori hunt berisi scope.json, PROGRAM-RULES.md, dan bukti UNAUTH_EXHAUSTED (wajib)"),
    provider: z.string().optional().describe("Paksa provider tertentu dulu (id dari email_providers), mis. 'mailgw' atau 'yopmail'"),
    fallback: z.boolean().optional().describe("Saat provider dipaksa: tetap fallback ke provider lain bila gagal (default true)"),
    exclude: z.array(z.string()).optional().describe("Provider id atau domain yang dihindari, mis. ['mailtm','uberip.com']"),
    preferPrivate: z.boolean().optional().describe("Lewati inbox publik (default true; false hanya bila policy/user mengizinkan)"),
  },
  safe((a) => {
    const gate = checkAccountGate({ ...a, existing: reg.list() });
    if (!gate.ok) return { ok: false, gate: "UNAUTH_EXHAUSTED", error: gate.error };
    return reg.newAddress({ ...a, preferPrivate: a.preferPrivate !== false });
  }),
);

server.tool(
  "email_manual_add",
  "Daftarkan alamat yang didapat manual dari browser (provider ber-captcha: tmailor, emailondeck, 10minutemail, dll.) supaya tercatat di email_list.",
  {
    address: z.string(),
    provider: z.string().describe("id provider manual (lihat email_providers) atau bebas"),
    label: z.string().optional(),
    target: z.string().optional(),
  },
  safe(async (a) => reg.addManual(a)),
);

server.tool(
  "email_list",
  "Daftar akun test yang pernah dibuat (address, provider, label, target). Pakai untuk REUSE dan membedakan peran. Bertahan antar restart.",
  {},
  safe(async () => {
    const addresses = reg.list();
    return { ok: true, count: addresses.length, addresses };
  }),
);

server.tool(
  "email_inbox",
  "Lihat isi inbox sekarang (tanpa menunggu). Ringkasan pesan: id, from, subject, date.",
  { address: z.string(), limit: z.number().optional() },
  safe((a) => reg.inbox(a.address, { limit: a.limit })),
);

server.tool(
  "email_read",
  "Baca satu pesan lengkap berdasarkan id dari email_inbox.",
  { address: z.string(), id: z.string() },
  safe((a) => reg.read(a.address, a.id)),
);

server.tool(
  "email_wait",
  "Polling inbox sampai email verifikasi/OTP yang cocok masuk, return pesan lengkap. Default ikut memeriksa pesan yang sudah ada. " +
    "Bila provider alamat ini bermasalah, hasil memuat saran membuat alamat baru di provider lain.",
  {
    address: z.string().describe("Alamat dari email_new_address / email_list"),
    subject: z.string().optional(),
    from: z.string().optional(),
    contains: z.string().optional(),
    timeoutSec: z.number().optional().describe(`Maksimal tunggu (default ${cfg.defaultTimeoutSec}s)`),
    onlyNew: z.boolean().optional().describe("Abaikan pesan yang sudah ada saat mulai menunggu"),
  },
  safe((a) =>
    reg.waitFor(
      a.address,
      { subject: a.subject, from: a.from, contains: a.contains, onlyNew: a.onlyNew },
      (a.timeoutSec || cfg.defaultTimeoutSec) * 1000,
    ),
  ),
);

server.tool(
  "email_extract",
  "Ekstrak link verifikasi (diurutkan: verify/confirm/token dulu) + kandidat OTP dari teks email.",
  { text: z.string().describe("Teks email (field text hasil email_wait/email_read)") },
  safe(async ({ text }) => ({ ok: true, ...extractCodes(text) })),
);

server.tool(
  "email_report_blocked",
  "Catat bahwa target menolak domain email tertentu ('email not allowed', 'disposable'). Pembuatan alamat berikutnya untuk target itu otomatis menghindari domain tsb.",
  {
    target: z.string().describe("Domain target, atau '*' untuk semua target"),
    address: z.string().optional(),
    domain: z.string().optional(),
  },
  safe(async (a) => ({ ok: true, ...reg.reportBlocked(a) })),
);

await server.connect(new StdioServerTransport());
