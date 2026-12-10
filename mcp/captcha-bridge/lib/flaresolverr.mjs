// FlareSolverr: solver Cloudflare managed challenge (service lokal, bukan MCP).
export async function flareStatus(flareUrl) {
  try {
    const res = await fetch(flareUrl, { signal: AbortSignal.timeout(3000) });
    const text = (await res.text()).slice(0, 120);
    return { ok: res.ok, url: flareUrl, status: res.status, text };
  } catch (e) {
    return { ok: false, url: flareUrl, error: String(e?.message || e) };
  }
}

export async function solveCloudflare({ url, flareUrl, returnHtml = false, maxTimeoutMs = 60000 }) {
  if (!url) throw new Error("argumen `url` wajib untuk tipe cloudflare");
  const res = await fetch(`${flareUrl}/v1`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ cmd: "request.get", url, maxTimeout: maxTimeoutMs }),
    signal: AbortSignal.timeout(maxTimeoutMs + 20000),
  });
  const body = await res.json().catch(() => ({}));
  if (body.status !== "ok") {
    throw new Error(`FlareSolverr: ${body.message || JSON.stringify(body).slice(0, 300)}`);
  }
  const s = body.solution || {};
  const cookies = Object.fromEntries((s.cookies || []).map((c) => [c.name, c.value]));
  const html = s.response || "";
  return {
    ok: true,
    provider: "flaresolverr",
    type: "cloudflare",
    finalUrl: s.url,
    status: s.status,
    userAgent: s.userAgent,
    cookies,
    cookieHeader: Object.entries(cookies).map(([k, v]) => `${k}=${v}`).join("; "),
    htmlLength: html.length,
    ...(returnHtml ? { html } : { htmlPreview: html.slice(0, 2000) }),
  };
}
