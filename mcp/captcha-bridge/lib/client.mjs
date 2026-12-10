import { PROVIDERS, buildTask, normalizeSolution, supports } from "./providers.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function readJson(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`respons bukan JSON (HTTP ${res.status}): ${text.slice(0, 200)}`);
  }
}

async function postJson(url, body, timeout = 30000) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeout),
  });
  return readJson(res);
}

async function getJson(url, timeout = 15000) {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeout) });
  return readJson(res);
}

function keyOf(cfg, providerId) {
  const p = PROVIDERS[providerId];
  if (!p) throw new Error(`provider tidak dikenal: ${providerId}`);
  const entry = cfg.providers[providerId];
  if (!entry?.apiKey) {
    throw new Error(`${p.label} belum dikonfigurasi (isi API key di ${cfg.configPath} atau env)`);
  }
  return entry.apiKey;
}

export function pickProvider(cfg, type, requested) {
  if (requested) {
    if (!PROVIDERS[requested]) throw new Error(`provider tidak dikenal: ${requested}`);
    if (!supports(requested, type)) throw new Error(`${PROVIDERS[requested].label} tidak mendukung tipe ${type}`);
    return requested;
  }
  const ordered = [...cfg.order, ...Object.keys(PROVIDERS)];
  for (const id of ordered) {
    if (!PROVIDERS[id] || cfg.providers[id]?.disabled) continue;
    if (cfg.providers[id]?.configured && supports(id, type)) return id;
  }
  throw new Error(`tidak ada provider terkonfigurasi untuk tipe ${type}; isi API key (capsolver/2captcha/anticaptcha/capmonster/yescaptcha/nopecha)`);
}

export async function createTask(cfg, providerId, type, args = {}) {
  const p = PROVIDERS[providerId];
  const key = keyOf(cfg, providerId);
  if (!supports(providerId, type)) throw new Error(`${p.label} tidak mendukung tipe ${type}`);

  if (p.direct) {
    // NopeCHA Token API: POST /token { key, type, sitekey, url } -> { data: token }
    const body = { key, type: p.types[type] };
    if (type === "image") {
      body.image_data = String(args.images?.[0] || args.image || "").replace(/^data:image\/\w+;base64,/, "");
    } else {
      if (!args.url) throw new Error("argumen `url` wajib untuk tipe ini");
      if (!args.sitekey) throw new Error("argumen `sitekey` wajib untuk tipe ini");
      body.sitekey = args.sitekey;
      body.url = args.url;
      if (type === "recaptcha_v3") {
        body.action = args.action || "verify";
        body.min_score = typeof args.minScore === "number" ? args.minScore : 0.7;
      }
    }
    const res = await postJson(`${p.endpoint}/token`, body, 90000);
    if (res.data) return { immediate: true, token: res.data, raw: res };
    throw new Error(`NopeCHA: ${res.message || res.error || JSON.stringify(res).slice(0, 200)}`);
  }

  const task = buildTask(providerId, type, args);
  const res = await postJson(`${p.endpoint}/createTask`, { clientKey: key, task });
  if (res.errorId) throw new Error(`${p.label}: ${res.errorCode || "ERROR"} ${res.errorDescription || ""}`.trim());
  if (!res.taskId) throw new Error(`${p.label}: respons tanpa taskId`);
  return { taskId: res.taskId, raw: res };
}

export async function getResult(cfg, providerId, taskId) {
  const p = PROVIDERS[providerId];
  const key = keyOf(cfg, providerId);
  const res = await postJson(`${p.endpoint}/getTaskResult`, { clientKey: key, taskId }, 30000);
  if (res.errorId) throw new Error(`${p.label}: ${res.errorCode || "ERROR"} ${res.errorDescription || ""}`.trim());
  if (res.status === "ready") return { ready: true, solution: res.solution || res.data || {} };
  return { ready: false, status: res.status || "processing" };
}

export async function solve(cfg, providerId, type, args = {}, opts = {}) {
  const wait = opts.wait !== false;
  const timeoutSec = Math.max(10, Math.min(Number(opts.timeoutSec || 120), 600));
  const created = await createTask(cfg, providerId, type, args);

  if (created.immediate) {
    return { ok: true, provider: providerId, type, token: created.token, raw: created.raw };
  }
  if (!wait) {
    return { ok: true, pending: true, provider: providerId, type, taskId: created.taskId };
  }

  const deadline = Date.now() + timeoutSec * 1000;
  while (Date.now() < deadline) {
    await sleep(3000);
    const r = await getResult(cfg, providerId, created.taskId);
    if (r.ready) {
      const sol = normalizeSolution(providerId, type, r.solution);
      return { ok: true, provider: providerId, type, taskId: created.taskId, ...sol };
    }
  }
  throw new Error(`timeout ${timeoutSec}s menunggu ${providerId} (taskId ${created.taskId}); panggil captcha_task untuk cek lagi`);
}

export async function getBalance(cfg, providerId) {
  const p = PROVIDERS[providerId];
  const key = keyOf(cfg, providerId);
  if (p.direct) {
    const res = await getJson(`${p.endpoint}/status?key=${encodeURIComponent(key)}`);
    return { provider: providerId, label: p.label, balance: res.credit ?? res.balance ?? null, raw: res };
  }
  let res;
  if (p.balance.method === "GET") {
    res = await getJson(`${p.endpoint}${p.balance.path}${encodeURIComponent(key)}`);
  } else {
    res = await postJson(`${p.endpoint}${p.balance.path}`, { clientKey: key });
  }
  if (res.errorId) throw new Error(`${p.label}: ${res.errorCode || "ERROR"} ${res.errorDescription || ""}`.trim());
  return { provider: providerId, label: p.label, balance: res[p.balance.field] ?? res.balance ?? null, raw: res };
}
