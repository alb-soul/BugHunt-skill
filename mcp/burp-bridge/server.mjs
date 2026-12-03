#!/usr/bin/env node
// burp-bridge — MCP stdio bridge ke ekstensi "MCP Server" Burp Suite.
//
//   node server.mjs            jalankan sebagai MCP server (stdio)
//   node server.mjs --doctor   cetak diagnosa koneksi lalu keluar
//
// Env:
//   BURP_MCP_URL          daftar URL eksplisit, dipisah koma (mis. http://127.0.0.1:9876/mcp)
//   BURP_MCP_PORT         port ekstensi MCP (default 9876)
//   BURP_PROXY_PORT       port proxy listener Burp untuk diagnosa (default 8080)
//   BURP_BRIDGE_MODE      auto | native | windows   (WSL: windows = selalu relay via node.exe)
//   BURP_BRIDGE_POLL_SEC  interval cek Burp hidup/mati (default 10)
//   BURP_BRIDGE_WIN_NODE  path node.exe Windows (dari WSL) bila tidak di lokasi standar
//   BURP_BRIDGE_DEBUG=1   log ke stderr
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Bridge } from "./lib/proxy.mjs";
import { detectPlatform, windowsHostCandidates, findWindowsNode, toWindowsPath, tcpProbe } from "./lib/platform.mjs";

const VERSION = "1.0.0";
const args = process.argv.slice(2);
const DOCTOR = args.includes("--doctor");
const log = (...a) => (process.env.BURP_BRIDGE_DEBUG || DOCTOR ? console.error("[burp-bridge]", ...a) : undefined);

const port = Number(process.env.BURP_MCP_PORT || 9876);
const explicit = (process.env.BURP_MCP_URL || "").split(",").map((s) => s.trim()).filter(Boolean);
const mode = (process.env.BURP_BRIDGE_MODE || "auto").toLowerCase();
const plat = detectPlatform();

function candidates() {
  if (explicit.length) return explicit;
  const list = [`http://127.0.0.1:${port}`, `http://localhost:${port}`];
  if (plat.wsl && plat.networking !== "mirrored") {
    for (const ip of windowsHostCandidates()) list.push(`http://${ip}:${port}`);
  }
  return [...new Set(list)];
}

// WSL NAT: 127.0.0.1 Windows (tempat Burp Windows listen) tidak terjangkau dari WSL.
// Solusi tanpa mengubah jaringan: jalankan bridge yang SAMA dengan node.exe Windows via interop.
async function shouldRelay() {
  if (process.env.BURP_BRIDGE_CHILD || !plat.wsl || explicit.length || mode === "native") return false;
  if (mode === "windows") return true;
  if (plat.networking === "mirrored") return false;
  if (await tcpProbe("127.0.0.1", port, 700)) return false; // Burp berjalan di dalam WSL sendiri
  return true;
}

function relayToWindows() {
  const winNode = findWindowsNode();
  if (!winNode || !plat.interop) {
    log(`relay Windows tidak tersedia (node.exe: ${winNode || "tidak ada"}, interop: ${plat.interop})`);
    return false;
  }
  let script;
  try {
    script = toWindowsPath(fileURLToPath(import.meta.url));
  } catch (e) {
    log(`wslpath gagal: ${e.message}`);
    return false;
  }
  const pass = ["BURP_BRIDGE_CHILD", "BURP_BRIDGE_CALLER", "BURP_BRIDGE_RELAY", "BURP_MCP_PORT", "BURP_PROXY_PORT", "BURP_BRIDGE_POLL_SEC", "BURP_BRIDGE_DEBUG"];
  const env = {
    ...process.env,
    BURP_BRIDGE_CHILD: "1",
    BURP_BRIDGE_CALLER: plat.label,
    BURP_BRIDGE_RELAY: "windows-node",
    WSLENV: [process.env.WSLENV, ...pass].filter(Boolean).join(":"),
  };
  log(`relay: ${winNode} ${script}`);
  const child = spawn(winNode, [script, ...args], { stdio: "inherit", env });
  let started = false;
  child.once("spawn", () => (started = true));
  child.once("error", (e) => {
    log(`relay gagal start (${e.message}) -> mode native`);
    if (!started) runNative();
  });
  child.once("exit", (code) => process.exit(code ?? 0));
  return true;
}

function makeBridge(write) {
  return new Bridge({
    write,
    candidates: candidates(),
    platform: plat,
    caller: process.env.BURP_BRIDGE_CALLER || null,
    relay: process.env.BURP_BRIDGE_RELAY || null,
    pollMs: Number(process.env.BURP_BRIDGE_POLL_SEC || 10) * 1000,
    proxyPort: Number(process.env.BURP_PROXY_PORT || 8080),
    log,
    version: VERSION,
  });
}

let nativeStarted = false;
function runNative() {
  if (nativeStarted) return;
  nativeStarted = true;
  if (DOCTOR) {
    const b = makeBridge(() => {});
    b.status().then(async (s) => {
      console.log(JSON.stringify(s, null, 2));
      await b.stop();
      process.exitCode = s.connected ? 0 : 1;
      setTimeout(() => process.exit(), 50).unref();
    });
    return;
  }
  const bridge = makeBridge((m) => process.stdout.write(`${JSON.stringify(m)}\n`));
  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        log(`JSON tidak valid dari klien: ${line.slice(0, 120)}`);
        continue;
      }
      bridge.handleClient(msg).catch((e) => log(`handle error: ${e.stack || e}`));
    }
  });
  process.stdin.on("end", async () => {
    await bridge.stop();
    setTimeout(() => process.exit(0), 50).unref();
  });
  bridge.start();
  log(`siap (${plat.label}); kandidat: ${bridge.candidates.join(", ")}`);
}

if (await shouldRelay()) {
  if (!relayToWindows()) runNative();
} else {
  runNative();
}
