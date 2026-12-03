// Klien transport MCP menuju Burp: Streamable HTTP (/mcp) dan SSE lama (/).
const UA = "burp-bridge/1.0"; // ekstensi Burp menolak User-Agent mirip browser ("Mozilla")

export class UpstreamError extends Error {
  constructor(message, { down = false, expired = false, status = 0 } = {}) {
    super(message);
    this.down = down; // koneksi/port gagal -> Burp kemungkinan tertutup
    this.expired = expired; // sesi upstream tidak dikenal lagi (Burp restart)
    this.status = status;
  }
}

// Parser SSE minimal: panggil onEvent({event, data}) per event.
export async function readSse(body, onEvent) {
  const reader = body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  let ev = { event: "message", data: [] };
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.search(/\r?\n/)) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(buf[i] === "\r" ? i + 2 : i + 1);
      if (line === "") {
        if (ev.data.length) onEvent({ event: ev.event, data: ev.data.join("\n") });
        ev = { event: "message", data: [] };
      } else if (line.startsWith("data:")) ev.data.push(line.slice(5).replace(/^ /, ""));
      else if (line.startsWith("event:")) ev.event = line.slice(6).trim();
    }
  }
}

function parseMessages(data, onMessage) {
  if (!data || !data.trim()) return;
  const parsed = JSON.parse(data);
  for (const m of Array.isArray(parsed) ? parsed : [parsed]) onMessage(m);
}

function netError(e, url) {
  const code = e?.cause?.code || e?.code || e?.name || "";
  return new UpstreamError(`${url}: ${code || e?.message || e}`, { down: true });
}

export class HttpUpstream {
  constructor(url, { onMessage }) {
    this.url = url;
    this.kind = "streamable-http";
    this.onMessage = onMessage;
    this.sessionId = null;
    this.protocolVersion = null;
  }

  async open() {
    /* stateless sampai initialize */
  }

  async send(msg, timeoutMs = 600_000) {
    const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream", "User-Agent": UA };
    if (this.sessionId) headers["mcp-session-id"] = this.sessionId;
    if (this.protocolVersion) headers["mcp-protocol-version"] = this.protocolVersion;
    let res;
    try {
      res = await fetch(this.url, { method: "POST", headers, body: JSON.stringify(msg), signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      throw netError(e, this.url);
    }
    const sid = res.headers.get("mcp-session-id");
    if (sid) this.sessionId = sid;
    if (res.status === 202 || res.status === 204) return;
    if (res.status === 404 && headers["mcp-session-id"]) {
      throw new UpstreamError("sesi upstream kedaluwarsa (Burp/ekstensi di-restart)", { expired: true, status: 404 });
    }
    if (!res.ok) {
      const t = await res.text().catch(() => "");
      throw new UpstreamError(`HTTP ${res.status} dari ${this.url}: ${t.slice(0, 200)}`, { status: res.status, down: res.status >= 500 });
    }
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("text/event-stream")) {
      await readSse(res.body, (ev) => parseMessages(ev.data, this.onMessage));
    } else {
      parseMessages(await res.text(), this.onMessage);
    }
  }

  // Await-able: di Windows, process.exit() saat fetch masih berjalan memicu crash libuv.
  close() {
    if (!this.sessionId) return Promise.resolve();
    const sid = this.sessionId;
    this.sessionId = null;
    return fetch(this.url, { method: "DELETE", headers: { "mcp-session-id": sid, "User-Agent": UA }, signal: AbortSignal.timeout(1500) })
      .then((r) => r.arrayBuffer())
      .catch(() => {});
  }
}

export class SseUpstream {
  constructor(url, { onMessage, onClose }) {
    this.url = url;
    this.kind = "sse";
    this.onMessage = onMessage;
    this.onClose = onClose;
    this.postUrl = null;
    this.ac = new AbortController();
    this.closed = false;
  }

  async open(timeoutMs = 5000) {
    let res;
    try {
      res = await fetch(this.url, { headers: { Accept: "text/event-stream", "User-Agent": UA }, signal: this.ac.signal });
    } catch (e) {
      throw netError(e, this.url);
    }
    const ct = res.headers.get("content-type") || "";
    if (!res.ok || !ct.includes("text/event-stream")) {
      this.ac.abort();
      throw new UpstreamError(`SSE ${this.url} -> HTTP ${res.status} (${ct || "no content-type"})`, { status: res.status });
    }
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new UpstreamError(`SSE ${this.url}: event 'endpoint' tidak diterima`)), timeoutMs);
      readSse(res.body, (ev) => {
        if (ev.event === "endpoint") {
          this.postUrl = new URL(ev.data.trim(), this.url).toString();
          clearTimeout(t);
          resolve();
        } else {
          try {
            parseMessages(ev.data, this.onMessage);
          } catch {
            /* event non-JSON diabaikan */
          }
        }
      })
        .catch(() => {})
        .finally(() => {
          clearTimeout(t);
          if (!this.closed) {
            this.closed = true;
            this.onClose?.("stream SSE berakhir");
          }
        });
    });
  }

  async send(msg) {
    let res;
    try {
      res = await fetch(this.postUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": UA },
        body: JSON.stringify(msg),
        signal: AbortSignal.timeout(30_000),
      });
    } catch (e) {
      throw netError(e, this.postUrl);
    }
    if (res.status === 404) throw new UpstreamError("sesi SSE kedaluwarsa", { expired: true, status: 404 });
    if (!res.ok) throw new UpstreamError(`POST ${this.postUrl} -> HTTP ${res.status}`, { status: res.status });
  }

  close() {
    this.closed = true;
    this.ac.abort();
    return Promise.resolve();
  }
}

// Urutan transport untuk satu base URL.
export function transportsFor(base) {
  const u = new URL(base);
  const p = u.pathname.replace(/\/+$/, "");
  if (p.endsWith("/mcp")) return [{ kind: "http", url: u.toString() }];
  if (p.endsWith("/sse")) return [{ kind: "sse", url: u.toString() }];
  const root = `${u.origin}${p}`;
  return [
    { kind: "http", url: `${root}/mcp` },
    { kind: "sse", url: `${root}/` },
  ];
}
