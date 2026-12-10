// Newline-delimited JSON-RPC over stdio (MCP stdio transport).
export function createStdio() {
  let buf = "";
  const handlers = [];
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      for (const h of handlers) h(msg);
    }
  });
  return {
    onMessage(fn) {
      handlers.push(fn);
    },
    send(msg) {
      process.stdout.write(JSON.stringify(msg) + "\n");
    },
  };
}
