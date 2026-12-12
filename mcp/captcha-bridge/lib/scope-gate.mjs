// Gate scope untuk CAPTCHA/FlareSolverr: URL target harus ada di scope.json.
import fs from "node:fs";
import path from "node:path";

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function splitPattern(pattern) {
  const raw = String(pattern || "").trim();
  if (!raw) return null;
  if (raw.includes("://")) {
    try {
      const u = new URL(raw);
      const scheme = u.protocol.replace(":", "").toLowerCase();
      const defaultPort = scheme === "https" ? "443" : scheme === "http" ? "80" : "";
      return {
        scheme,
        host: u.hostname.toLowerCase(),
        port: u.port || defaultPort,
        path: u.pathname || "/",
      };
    } catch {
      return null;
    }
  }
  return { scheme: "", host: raw.split("/")[0].split(":")[0].toLowerCase(), port: "", path: "/" };
}

function hostMatches(host, pattern) {
  const p = String(pattern || "").toLowerCase();
  if (p.startsWith("*.")) {
    const base = p.slice(2);
    return host.endsWith("." + base) && host !== base;
  }
  return host === p;
}

function pathMatches(valuePath, patternPath) {
  if (!patternPath || patternPath === "/") return true;
  if (patternPath.endsWith("*")) {
    const base = patternPath.slice(0, -1);
    return valuePath.startsWith(base);
  }
  return valuePath === patternPath || valuePath.startsWith(patternPath.replace(/\/$/, "") + "/");
}

function inScope(scope, url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  const host = u.hostname.toLowerCase();
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  const valuePath = u.pathname || "/";
  const check = (pattern) => {
    const p = splitPattern(pattern);
    if (!p || !hostMatches(host, p.host)) return false;
    if (p.scheme && p.scheme !== u.protocol.replace(":", "").toLowerCase()) return false;
    if (p.port && p.port !== port) return false;
    return pathMatches(valuePath, p.path);
  };
  if ((scope.out_of_scope || []).some(check)) return false;
  return (scope.in_scope || []).some(check);
}

export function checkScopeGate({ targetDir, url, requireUrl = true } = {}) {
  if (!targetDir) return { ok: false, error: "targetDir wajib diisi agar scope bisa diperiksa" };
  const dir = path.resolve(String(targetDir));
  const scope = readJson(path.join(dir, "scope.json"));
  if (!scope) return { ok: false, error: "scope.json tidak ada atau invalid di targetDir" };
  if (!Array.isArray(scope.in_scope) || scope.in_scope.length === 0) {
    return { ok: false, error: "scope.json in_scope masih kosong" };
  }
  if (!requireUrl) return { ok: true, targetDir: dir };
  if (!url) return { ok: false, error: "url wajib diisi untuk tipe CAPTCHA ini" };
  if (!inScope(scope, url)) return { ok: false, error: `URL di luar scope.json: ${url}` };
  return { ok: true, targetDir: dir, url };
}