const CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";

export function randToken(len = 8) {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < len; i++) out += CHARS[bytes[i] % CHARS.length];
  return out;
}

// Local-part burner: huruf dulu (beberapa form menolak awalan angka).
export const randLocal = (prefix = "qa") => `${prefix}${randToken(9)}`;

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class ProviderError extends Error {
  constructor(provider, message, { status = 0, retryable = true } = {}) {
    super(`${provider}: ${message}`);
    this.provider = provider;
    this.status = status;
    this.retryable = retryable;
  }
}

const UA = "bughunt-email-bridge/2.0 (+authorized security testing)";

const TRANSIENT = new Set([429, 502, 503, 504]);

// fetch JSON dengan timeout + retry untuk status sementara (rate-limit / gateway),
// menghormati Retry-After (maks 6 detik). Lempar ProviderError untuk status non-2xx.
export async function http(provider, method, url, opts = {}) {
  const retries = opts.retries ?? 2;
  for (let attempt = 0; ; attempt++) {
    try {
      return await httpOnce(provider, method, url, opts);
    } catch (e) {
      if (!(e instanceof ProviderError) || !TRANSIENT.has(e.status) || attempt >= retries) throw e;
      const ra = Number(e.retryAfter);
      await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 6000) : 1500 * (attempt + 1));
    }
  }
}

async function httpOnce(provider, method, url, { body, headers = {}, timeoutMs = 15000, form = false, raw = false } = {}) {
  const h = { Accept: "application/json", "User-Agent": UA, ...headers };
  let payload;
  if (body !== undefined) {
    if (form) {
      h["Content-Type"] = "application/x-www-form-urlencoded";
      payload = new URLSearchParams(body).toString();
    } else {
      h["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
  }
  let res;
  try {
    res = await fetch(url, { method, headers: h, body: payload, signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) {
    const why = e?.name === "TimeoutError" ? `timeout ${timeoutMs}ms` : e?.cause?.code || e?.message || String(e);
    throw new ProviderError(provider, `${method} ${hostOf(url)} gagal: ${why}`);
  }
  const text = await res.text();
  if (!res.ok) {
    const retryable = res.status === 429 || res.status >= 500 || res.status === 403;
    const err = new ProviderError(provider, `${method} ${hostOf(url)} -> HTTP ${res.status}: ${text.slice(0, 200)}`, {
      status: res.status,
      retryable,
    });
    err.retryAfter = res.headers.get("retry-after");
    err.body = text.slice(0, 500);
    throw err;
  }
  if (raw) return text;
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new ProviderError(provider, `${method} ${hostOf(url)} -> respons bukan JSON (kemungkinan challenge/captcha): ${text.slice(0, 120)}`);
  }
}

function hostOf(url) {
  try { return new URL(url).host; } catch { return url; }
}

export function htmlToText(html = "") {
  return String(html)
    .replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h\d)>/gi, "\n")
    .replace(/<a [^>]*href=["']([^"']+)["'][^>]*>/gi, " $1 ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/[ \t]+/g, " ")
    .replace(/\n\s*\n+/g, "\n")
    .trim();
}

export function msgMatches(msg, match) {
  if (!match) return true;
  const hay = `${msg.subject ?? ""} ${msg.from ?? ""} ${msg.text ?? ""}`.toLowerCase();
  for (const k of ["subject", "from", "contains"]) {
    if (match[k] && !hay.includes(String(match[k]).toLowerCase())) return false;
  }
  return true;
}

export function domainOf(address = "") {
  return String(address).split("@")[1]?.toLowerCase() || "";
}

export function extractCodes(text = "") {
  const links = text.match(/https?:\/\/[^\s"'<>()\[\]{}]+/g) || [];
  const uniq = (a) => [...new Set(a)];
  const codes = uniq([
    ...(text.match(/\b\d{8}\b/g) || []),
    ...(text.match(/\b\d{6}\b/g) || []),
    ...(text.match(/\b\d{4}\b/g) || []),
    ...(text.match(/\b[A-Z0-9]{6}\b/g) || []).filter((c) => /\d/.test(c) && /[A-Z]/.test(c)),
  ]);
  const ranked = uniq(links).sort((a, b) => score(b) - score(a));
  return { links: ranked.slice(0, 30), otpCandidates: codes.slice(0, 10) };
}

function score(url) {
  return /verif|confirm|activat|token|magic|reset|signup|register|validate|otp|code/i.test(url) ? 1 : 0;
}
