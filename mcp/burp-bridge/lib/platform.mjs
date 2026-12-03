// Deteksi platform & jalur jaringan menuju Burp.
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import net from "node:net";

export function detectPlatform() {
  if (process.platform === "win32") return { os: "windows", wsl: false, label: "windows" };
  if (process.platform === "darwin") return { os: "macos", wsl: false, label: "macos" };
  let wsl = Boolean(process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP);
  if (!wsl) {
    try {
      wsl = /microsoft|wsl/i.test(readFileSync("/proc/sys/kernel/osrelease", "utf8"));
    } catch {
      /* bukan Linux standar */
    }
  }
  if (!wsl) return { os: "linux", wsl: false, label: "linux" };
  const networking = wslNetworkingMode();
  return {
    os: "linux",
    wsl: true,
    distro: process.env.WSL_DISTRO_NAME || "",
    networking,
    interop: interopEnabled(),
    label: `wsl-${networking}`,
  };
}

// "nat" | "mirrored" | "virtioproxy" | "none" | "unknown"
export function wslNetworkingMode() {
  if (process.env.BURP_BRIDGE_WSL_NETWORKING) return process.env.BURP_BRIDGE_WSL_NETWORKING;
  try {
    const out = execFileSync("wslinfo", ["--networking-mode"], { encoding: "utf8", timeout: 3000, stdio: ["ignore", "pipe", "ignore"] })
      .trim()
      .toLowerCase();
    if (out) return out;
  } catch {
    /* wslinfo tidak ada di WSL lama */
  }
  return "unknown";
}

export function interopEnabled() {
  return existsSync("/proc/sys/fs/binfmt_misc/WSLInterop") || existsSync("/proc/sys/fs/binfmt_misc/WSLInterop-late") || Boolean(process.env.WSL_INTEROP);
}

// IP host Windows dilihat dari WSL NAT (gateway default + nameserver bila bukan DNS tunneling).
// Catatan: hanya berguna bila Burp MCP listen di 0.0.0.0 — default Burp bind 127.0.0.1.
export function windowsHostCandidates() {
  const out = new Set();
  try {
    for (const line of readFileSync("/proc/net/route", "utf8").split("\n").slice(1)) {
      const f = line.trim().split(/\s+/);
      if (f[1] === "00000000" && f[2] && f[2] !== "00000000") {
        out.add([3, 2, 1, 0].map((i) => parseInt(f[2].substr(i * 2, 2), 16)).join("."));
      }
    }
  } catch {
    /* ignore */
  }
  try {
    const m = readFileSync("/etc/resolv.conf", "utf8").match(/^nameserver\s+(\d+\.\d+\.\d+\.\d+)/m);
    if (m && !m[1].startsWith("10.255.255.") && !m[1].startsWith("127.")) out.add(m[1]);
  } catch {
    /* ignore */
  }
  return [...out];
}

export function findWindowsNode() {
  const cands = [process.env.BURP_BRIDGE_WIN_NODE, "/mnt/c/Program Files/nodejs/node.exe"];
  for (const dir of (process.env.PATH || "").split(":")) if (dir.startsWith("/mnt/")) cands.push(`${dir}/node.exe`);
  return cands.find((p) => p && existsSync(p)) || null;
}

export function toWindowsPath(p) {
  return execFileSync("wslpath", ["-w", p], { encoding: "utf8", timeout: 3000 }).trim();
}

export function tcpProbe(host, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port: Number(port) });
    const done = (ok) => {
      s.removeAllListeners();
      s.destroy();
      resolve(ok);
    };
    s.setTimeout(timeoutMs, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}

export function hostPort(url) {
  const u = new URL(url);
  return { host: u.hostname.replace(/^\[|\]$/g, ""), port: Number(u.port || (u.protocol === "https:" ? 443 : 80)) };
}
