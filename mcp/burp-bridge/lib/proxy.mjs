// Proxy MCP transparan: klien (stdio) <-> Burp MCP Server (HTTP/SSE).
// - Tidak pernah gagal saat start: bila Burp tertutup, sesi tetap jalan dengan tool burp_status.
// - Saat Burp dibuka/ditutup/restart: reconnect otomatis + notifications/tools/list_changed.
import { HttpUpstream, SseUpstream, UpstreamError, transportsFor } from "./upstream.mjs";
import { tcpProbe, hostPort } from "./platform.mjs";

export const STATUS_TOOL = {
  name: "burp_status",
  description:
    "Diagnosa koneksi Burp Suite MCP: platform (Windows/Linux/macOS/WSL), endpoint & transport yang dipakai, " +
    "port yang listen, proxy listener (8080), dan langkah perbaikan. Panggil saat tool Burp tidak muncul/gagal. " +
    "reconnect:true memaksa sambung ulang.",
  inputSchema: {
    type: "object",
    properties: { reconnect: { type: "boolean", description: "Paksa putus & sambung ulang ke Burp" } },
    additionalProperties: false,
  },
};

const DEFAULT_INIT = { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "burp-bridge", version: "1.0.0" } };

const ONLINE_NOTE =
  "Via burp-bridge: koneksi ke Burp dikelola otomatis (reconnect saat Burp dibuka/ditutup/restart). " +
  "Tool burp_status menampilkan diagnosa platform & endpoint.";
const OFFLINE_NOTE =
  "Burp Suite MCP belum terhubung. Tool Burp muncul otomatis (notifications/tools/list_changed) begitu Burp + " +
  "ekstensi MCP Server aktif — tidak perlu restart sesi. Panggil burp_status untuk diagnosa. Jangan blokir kerja: " +
  "lanjut dengan curl/alat lain.";

const OFFLINE_EMPTY = {
  "resources/list": { resources: [] },
  "resources/templates/list": { resourceTemplates: [] },
  "prompts/list": { prompts: [] },
};

export class Bridge {
  constructor({ write, candidates, platform, caller, relay, pollMs = 10_000, proxyPort = 8080, initWaitMs = 3500, log = () => {}, version = "1.0.0" }) {
    Object.assign(this, { write, candidates, platform, caller, relay, pollMs, proxyPort, initWaitMs, log, version });
    this.upstream = null;
    this.upstreamInit = null;
    this.endpoint = null;
    this.transport = null;
    this.clientInit = null;
    this.clientReady = false;
    this.pending = new Map();
    this.internal = new Map();
    this.seq = 0;
    this.connecting = null;
    this.lastError = null;
  }

  get connected() {
    return Boolean(this.upstream);
  }

  start() {
    this.timer = setInterval(() => this.tick().catch(() => {}), this.pollMs);
    this.timer.unref?.();
  }

  async stop() {
    clearInterval(this.timer);
    try {
      await this.upstream?.close();
    } catch {
      /* ignore */
    }
  }

  // ------------------------------------------------------------------ koneksi
  async tick() {
    if (!this.clientReady || this.connecting) return;
    if (this.upstream) {
      const { host, port } = hostPort(this.endpoint);
      if (!(await tcpProbe(host, port))) this.drop("port Burp MCP tertutup (Burp ditutup / ekstensi dimatikan)");
      return;
    }
    for (const c of this.candidates) {
      const { host, port } = hostPort(c);
      if (await tcpProbe(host, port)) {
        await this.ensureConnected(8000);
        return;
      }
    }
  }

  async ensureConnected(timeoutMs) {
    if (this.upstream) return true;
    if (!this.connecting) this.connecting = this.connect().finally(() => (this.connecting = null));
    const ok = await Promise.race([
      this.connecting,
      new Promise((r) => {
        const t = setTimeout(() => r(false), timeoutMs);
        t.unref?.();
      }),
    ]);
    return Boolean(ok && this.upstream);
  }

  async connect() {
    let anyListening = false;
    for (const base of this.candidates) {
      const { host, port } = hostPort(base);
      if (!(await tcpProbe(host, port))) continue;
      anyListening = true;
      for (const t of transportsFor(base)) {
        let up = null;
        const onMessage = (m) => this.onUpstreamMessage(up, m);
        up = t.kind === "http"
          ? new HttpUpstream(t.url, { onMessage })
          : new SseUpstream(t.url, { onMessage, onClose: (why) => this.upstream === up && this.drop(why) });
        try {
          await up.open();
          const init = await this.internalRequest(up, "initialize", this.clientInit || DEFAULT_INIT, 8000);
          if (up.kind === "streamable-http") up.protocolVersion = init?.protocolVersion || null;
          await up.send({ jsonrpc: "2.0", method: "notifications/initialized" }).catch(() => {});
          this.upstream = up;
          this.upstreamInit = init;
          this.endpoint = t.url;
          this.transport = up.kind;
          this.lastError = null;
          this.log(`terhubung ke ${t.url} (${up.kind})`);
          this.notifyToolsChanged();
          return true;
        } catch (e) {
          this.lastError = `${t.url}: ${e.message}`;
          Promise.resolve(up.close()).catch(() => {});
        }
      }
    }
    if (!anyListening) this.lastError = `tidak ada yang listen di ${this.candidates.join(", ")}`;
    return false;
  }

  drop(reason) {
    if (!this.upstream) return;
    const up = this.upstream;
    this.upstream = null;
    this.upstreamInit = null;
    this.lastError = reason;
    this.log(`terputus: ${reason}`);
    Promise.resolve(up.close()).catch(() => {});
    for (const p of this.pending.values()) this.replyFailure(p.msg, reason);
    this.pending.clear();
    this.notifyToolsChanged();
  }

  notifyToolsChanged() {
    if (this.clientReady) this.write({ jsonrpc: "2.0", method: "notifications/tools/list_changed" });
  }

  internalRequest(up, method, params, timeoutMs) {
    const id = `burp-bridge-${++this.seq}`;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        this.internal.delete(id);
        reject(new UpstreamError(`${method}: timeout ${timeoutMs}ms`));
      }, timeoutMs);
      this.internal.set(id, (m) => {
        clearTimeout(t);
        if (m.error) reject(new UpstreamError(`${method}: ${m.error.message}`));
        else resolve(m.result);
      });
      up.send({ jsonrpc: "2.0", id, method, params }).catch((e) => {
        clearTimeout(t);
        this.internal.delete(id);
        reject(e);
      });
    });
  }

  onUpstreamMessage(up, m) {
    const isResponse = m && !m.method && m.id !== undefined && m.id !== null;
    if (isResponse && this.internal.has(m.id)) {
      const f = this.internal.get(m.id);
      this.internal.delete(m.id);
      f(m);
      return;
    }
    if (up !== this.upstream) return; // pesan dari koneksi lama
    if (isResponse) {
      const p = this.pending.get(m.id);
      this.pending.delete(m.id);
      if (p?.method === "tools/list" && m.result) {
        m = { ...m, result: { ...m.result, tools: [...(m.result.tools || []), STATUS_TOOL] } };
      }
    }
    this.write(m);
  }

  // ------------------------------------------------------------------ dari klien
  async handleClient(msg) {
    if (Array.isArray(msg)) {
      for (const m of msg) await this.handleClient(m);
      return;
    }
    if (!msg || typeof msg !== "object") return;
    if (!msg.method) {
      // respons klien atas request dari Burp (sampling/elicitation)
      this.upstream?.send(msg).catch(() => {});
      return;
    }
    const isNotification = msg.id === undefined || msg.id === null;
    if (isNotification) {
      if (msg.method === "notifications/initialized") {
        this.clientReady = true; // upstream sudah menerima initialized dari bridge
        return;
      }
      this.upstream?.send(msg).catch(() => {});
      return;
    }

    switch (msg.method) {
      case "initialize": {
        this.clientInit = msg.params || DEFAULT_INIT;
        if (await this.ensureConnected(this.initWaitMs)) {
          const r = structuredClone(this.upstreamInit || {});
          r.capabilities = { ...(r.capabilities || {}), tools: { ...(r.capabilities?.tools || {}), listChanged: true } };
          r.instructions = [r.instructions, ONLINE_NOTE].filter(Boolean).join("\n\n");
          return this.reply(msg.id, r);
        }
        return this.reply(msg.id, {
          protocolVersion: this.clientInit.protocolVersion || DEFAULT_INIT.protocolVersion,
          capabilities: { tools: { listChanged: true } },
          serverInfo: { name: "burp-bridge", version: this.version },
          instructions: OFFLINE_NOTE,
        });
      }
      case "ping":
        return this.reply(msg.id, {});
      case "tools/list":
        if (!(await this.ensureConnected(2500))) return this.reply(msg.id, { tools: [STATUS_TOOL] });
        return this.forward(msg);
      case "tools/call":
        if (msg.params?.name === STATUS_TOOL.name) return this.reply(msg.id, await this.statusResult(msg.params?.arguments || {}));
        if (!(await this.ensureConnected(2500))) return this.replyFailure(msg);
        return this.forward(msg);
      default:
        if (!(await this.ensureConnected(1500))) return this.replyFailure(msg);
        return this.forward(msg);
    }
  }

  forward(msg, retried = false) {
    const up = this.upstream;
    this.pending.set(msg.id, { method: msg.method, msg });
    up.send(msg).catch(async (e) => {
      if (!this.pending.has(msg.id)) return; // sudah dijawab (mis. via drop)
      this.pending.delete(msg.id);
      if ((e.down || e.expired) && !retried) {
        if (this.upstream === up) this.drop(e.message);
        if (await this.ensureConnected(6000)) return this.forward(msg, true);
      }
      this.replyFailure(msg, e.message);
    });
  }

  reply(id, result) {
    this.write({ jsonrpc: "2.0", id, result });
  }

  replyFailure(msg, reason) {
    const why = reason || this.lastError || "Burp tidak terhubung";
    if (msg.method === "tools/call") {
      return this.reply(msg.id, {
        isError: true,
        content: [{ type: "text", text: `Burp MCP tidak tersedia: ${why}. Jalankan burp_status untuk diagnosa; sementara lanjutkan dengan curl/alat lain.` }],
      });
    }
    if (OFFLINE_EMPTY[msg.method]) return this.reply(msg.id, OFFLINE_EMPTY[msg.method]);
    this.write({ jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: `Burp MCP tidak tersedia: ${why}` } });
  }

  // ------------------------------------------------------------------ diagnosa
  async status({ reconnect = false } = {}) {
    if (reconnect && this.upstream) this.drop("reconnect diminta");
    const ok = await this.ensureConnected(8000);
    const candidates = [];
    for (const c of this.candidates) {
      const { host, port } = hostPort(c);
      candidates.push({ url: c, listening: await tcpProbe(host, port) });
    }
    const proxy = { url: `http://127.0.0.1:${this.proxyPort}`, listeningFromBridge: await tcpProbe("127.0.0.1", this.proxyPort) };
    return {
      connected: ok,
      endpoint: ok ? this.endpoint : null,
      transport: ok ? this.transport : null,
      burpServer: this.upstreamInit?.serverInfo || null,
      bridge: {
        version: this.version,
        runtime: this.platform.label,
        relay: this.relay || "none",
        callerShell: this.caller || this.platform.label,
        pollSec: Math.round(this.pollMs / 1000),
      },
      candidates,
      proxyListener: proxy,
      lastError: ok ? null : this.lastError,
      hints: this.hints(ok, candidates, proxy),
    };
  }

  async statusResult(args) {
    return { content: [{ type: "text", text: JSON.stringify(await this.status(args), null, 2) }] };
  }

  hints(ok, candidates, proxy) {
    const h = [];
    const caller = this.caller || this.platform.label;
    if (!ok && !candidates.some((c) => c.listening)) {
      h.push(
        "Burp MCP belum listen. Di Burp: Extensions → BApp Store → 'MCP Server' (PortSwigger) → tab MCP → Enabled " +
          "(default 127.0.0.1:9876). Bridge tersambung otomatis dalam beberapa detik — tidak perlu restart sesi agent.",
      );
      if (/^wsl-/.test(this.platform.label) && this.relay !== "windows-node") {
        h.push(
          "Bridge berjalan di WSL tanpa relay: 127.0.0.1 WSL (NAT) bukan 127.0.0.1 Windows. Pasang Node.js di Windows " +
            "(relay otomatis), atau set networkingMode=mirrored di %USERPROFILE%\\.wslconfig lalu `wsl --shutdown`, " +
            "atau set BURP_MCP_URL ke alamat yang bisa dijangkau.",
        );
      }
    } else if (!ok) {
      h.push(`Port terbuka tapi handshake MCP gagal (${this.lastError}). Pastikan port itu milik ekstensi MCP Server (bukan proxy listener ${this.proxyPort}).`);
    }
    if (!proxy.listeningFromBridge) {
      h.push(`Proxy listener Burp ${proxy.url} tidak terdeteksi dari runtime bridge (cek Proxy → Proxy settings → Proxy listeners).`);
    }
    if (/^wsl-(nat|unknown)/.test(caller)) {
      h.push(
        `Shell agent ada di WSL (NAT): proxy Burp ${proxy.url} milik Windows tidak terjangkau dari WSL. ` +
          `Lewatkan traffic dengan curl Windows via interop: \`curl.exe -x ${proxy.url} -k <url>\`, ` +
          "atau aktifkan networkingMode=mirrored supaya 127.0.0.1 dibagi antara Windows dan WSL.",
      );
    }
    return h;
  }
}
