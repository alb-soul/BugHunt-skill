// Uji offline dengan Burp MCP palsu: start saat Burp tertutup, Burp dibuka belakangan,
// Burp ditutup, sesi kedaluwarsa (Burp restart), dan fallback transport SSE.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { Bridge } from "../lib/proxy.mjs";

const plat = { label: "test", wsl: false };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((res) => {
    const s = net.createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => res(port));
    });
  });
}

function readBody(req) {
  return new Promise((res) => {
    let b = "";
    req.on("data", (d) => (b += d));
    req.on("end", () => res(b ? JSON.parse(b) : null));
  });
}

const TOOLS = [{ name: "get_proxy_http_history", inputSchema: { type: "object" } }];
const initResult = { protocolVersion: "2025-06-18", capabilities: { tools: { listChanged: false } }, serverInfo: { name: "burp-suite", version: "fake" } };

function handle(msg) {
  if (msg.method === "initialize") return { jsonrpc: "2.0", id: msg.id, result: initResult };
  if (msg.method === "tools/list") return { jsonrpc: "2.0", id: msg.id, result: { tools: TOOLS } };
  if (msg.method === "tools/call") return { jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: `ok:${msg.params.name}` }] } };
  return { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "nope" } };
}

// Streamable HTTP palsu di /mcp
function startHttpBurp(port) {
  const srv = { sid: `s${Math.random()}` };
  srv.server = http.createServer(async (req, res) => {
    if (req.url !== "/mcp" || req.method !== "POST") return res.writeHead(404).end();
    const msg = await readBody(req);
    if (msg.id === undefined) return res.writeHead(202).end();
    if (msg.method === "initialize") {
      res.writeHead(200, { "content-type": "application/json", "mcp-session-id": srv.sid });
      return res.end(JSON.stringify(handle(msg)));
    }
    if (req.headers["mcp-session-id"] !== srv.sid) return res.writeHead(404).end();
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(handle(msg)));
  });
  return new Promise((r) => srv.server.listen(port, "127.0.0.1", () => r(srv)));
}

// SSE lama palsu di / (tanpa /mcp)
function startSseBurp(port) {
  let stream = null;
  const server = http.createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/") {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("event: endpoint\r\ndata: ?sessionId=abc\r\n\r\n");
      stream = res;
      return;
    }
    if (req.method === "POST" && req.url === "/?sessionId=abc") {
      const msg = await readBody(req);
      res.writeHead(202).end();
      if (msg.id !== undefined) stream?.write(`event: message\ndata: ${JSON.stringify(handle(msg))}\n\n`);
      return;
    }
    res.writeHead(404).end();
  });
  return new Promise((r) => server.listen(port, "127.0.0.1", () => r({ server })));
}

function stop(srv) {
  srv.server.closeAllConnections?.();
  return new Promise((r) => srv.server.close(() => r()));
}

function harness(port, extra = {}) {
  const out = [];
  const bridge = new Bridge({
    write: (m) => out.push(m),
    candidates: [`http://127.0.0.1:${port}`],
    platform: plat,
    pollMs: 40,
    initWaitMs: 300,
    ...extra,
  });
  let id = 0;
  const waitFor = async (pred, ms = 3000) => {
    const t0 = Date.now();
    while (Date.now() - t0 < ms) {
      const hit = out.find(pred);
      if (hit) return hit;
      await sleep(10);
    }
    throw new Error("timeout menunggu pesan");
  };
  const req = async (method, params) => {
    const myId = ++id;
    await bridge.handleClient({ jsonrpc: "2.0", id: myId, method, params });
    return waitFor((m) => m.id === myId);
  };
  const changes = () => out.filter((m) => m.method === "notifications/tools/list_changed").length;
  return { out, bridge, req, waitFor, changes };
}

async function initClient(h) {
  const init = await h.req("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } });
  await h.bridge.handleClient({ jsonrpc: "2.0", method: "notifications/initialized" });
  h.bridge.start();
  return init;
}

test("start saat Burp tertutup -> Burp dibuka -> tool muncul -> Burp ditutup -> restart", async () => {
  const port = await freePort();
  const h = harness(port);
  const init = await initClient(h);
  assert.equal(init.result.serverInfo.name, "burp-bridge");
  assert.equal(init.result.capabilities.tools.listChanged, true);

  let tl = await h.req("tools/list", {});
  assert.deepEqual(tl.result.tools.map((t) => t.name), ["burp_status"]);
  let call = await h.req("tools/call", { name: "get_proxy_http_history", arguments: {} });
  assert.equal(call.result.isError, true);

  // Burp dibuka
  let burp = await startHttpBurp(port);
  await h.waitFor(() => h.changes() >= 1);
  tl = await h.req("tools/list", {});
  assert.deepEqual(tl.result.tools.map((t) => t.name), ["get_proxy_http_history", "burp_status"]);
  call = await h.req("tools/call", { name: "get_proxy_http_history", arguments: {} });
  assert.equal(call.result.content[0].text, "ok:get_proxy_http_history");

  // Burp ditutup
  await stop(burp);
  await h.waitFor(() => h.changes() >= 2);
  call = await h.req("tools/call", { name: "get_proxy_http_history", arguments: {} });
  assert.equal(call.result.isError, true);

  // Burp dibuka lagi (sesi baru)
  burp = await startHttpBurp(port);
  await h.waitFor(() => h.changes() >= 3);
  call = await h.req("tools/call", { name: "get_proxy_http_history", arguments: {} });
  assert.equal(call.result.content[0].text, "ok:get_proxy_http_history");
  h.bridge.stop();
  await stop(burp);
});

test("sesi upstream kedaluwarsa (ekstensi restart, port tetap) -> reconnect transparan", async () => {
  const port = await freePort();
  const burp = await startHttpBurp(port);
  const h = harness(port);
  const init = await initClient(h);
  assert.equal(init.result.serverInfo.name, "burp-suite");
  burp.sid = "rotated"; // sesi lama jadi 404
  const call = await h.req("tools/call", { name: "get_proxy_http_history", arguments: {} });
  assert.equal(call.result.content[0].text, "ok:get_proxy_http_history");
  h.bridge.stop();
  await stop(burp);
});

test("fallback ke transport SSE bila /mcp tidak ada", async () => {
  const port = await freePort();
  const burp = await startSseBurp(port);
  const h = harness(port);
  await initClient(h);
  assert.equal(h.bridge.transport, "sse");
  const tl = await h.req("tools/list", {});
  assert.ok(tl.result.tools.some((t) => t.name === "get_proxy_http_history"));
  const call = await h.req("tools/call", { name: "get_proxy_http_history", arguments: {} });
  assert.equal(call.result.content[0].text, "ok:get_proxy_http_history");
  h.bridge.stop();
  await stop(burp);
});

test("burp_status offline memberi hint (termasuk shell WSL NAT)", async () => {
  const port = await freePort();
  const h = harness(port, { caller: "wsl-nat", proxyPort: port });
  await initClient(h);
  const r = await h.req("tools/call", { name: "burp_status", arguments: {} });
  const s = JSON.parse(r.result.content[0].text);
  assert.equal(s.connected, false);
  assert.ok(s.hints.some((x) => /MCP Server/.test(x)));
  assert.ok(s.hints.some((x) => /curl\.exe -x/.test(x)));
  h.bridge.stop();
});
