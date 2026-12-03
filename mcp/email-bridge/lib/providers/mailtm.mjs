// Mail.tm dan Mail.gw memakai API Hydra yang identik -> satu factory.
import { http, randLocal, randToken, htmlToText, ProviderError } from "../util.mjs";

function mailtmLike({ id, name, site, cfgKey }) {
  const tokens = new Map(); // address -> bearer (memori saja; login ulang setelah restart)
  let domains = null;
  let domainsAt = 0;

  const base = (ctx) => ctx.cfg[cfgKey]?.apiBase;

  async function getDomains(ctx) {
    if (domains && Date.now() - domainsAt < 10 * 60_000) return domains;
    const data = await http(id, "GET", `${base(ctx)}/domains`, { timeoutMs: ctx.timeoutMs });
    const raw = Array.isArray(data) ? data : data?.["hydra:member"] || [];
    domains = raw.filter((d) => d.isActive !== false && !d.isPrivate).map((d) => d.domain).filter(Boolean);
    domainsAt = Date.now();
    if (!domains.length) throw new ProviderError(id, "tidak ada domain publik aktif");
    return domains;
  }

  async function login(ctx, address, password) {
    const tok = await http(id, "POST", `${base(ctx)}/token`, { body: { address, password }, timeoutMs: ctx.timeoutMs });
    if (!tok?.token) throw new ProviderError(id, "login gagal (token kosong)");
    tokens.set(address, tok.token);
    return tok.token;
  }

  async function authed(ctx, rec, method, path) {
    const address = rec.address;
    let token = tokens.get(address) || (await login(ctx, address, rec.secret?.password));
    try {
      return await http(id, method, `${base(ctx)}${path}`, { headers: { Authorization: `Bearer ${token}` }, timeoutMs: ctx.timeoutMs });
    } catch (e) {
      if (e.status !== 401) throw e;
      token = await login(ctx, address, rec.secret?.password);
      return http(id, method, `${base(ctx)}${path}`, { headers: { Authorization: `Bearer ${token}` }, timeoutMs: ctx.timeoutMs });
    }
  }

  return {
    id,
    name,
    site,
    kind: "auto",
    publicInbox: false,
    ready: () => ({ ok: true }),

    async create(ctx, opts = {}) {
      const list = await getDomains(ctx);
      const avoid = new Set(opts.avoidDomains || []);
      const usable = list.filter((d) => !avoid.has(d.toLowerCase()));
      if (!usable.length) throw new ProviderError(id, `semua domain (${list.join(", ")}) dikecualikan`, { retryable: false });
      const domain = usable[Math.floor(Math.random() * usable.length)];
      const address = `${randLocal()}@${domain}`;
      const password = `Qa-${randToken(14)}!9`;
      await http(id, "POST", `${base(ctx)}/accounts`, { body: { address, password }, timeoutMs: ctx.timeoutMs });
      await login(ctx, address, password);
      return { address, secret: { password } };
    },

    async list(ctx, rec) {
      const data = await authed(ctx, rec, "GET", "/messages?page=1");
      const arr = Array.isArray(data) ? data : data?.["hydra:member"] || [];
      return arr.map((m) => ({
        id: m.id,
        from: m.from?.address || "",
        subject: m.subject || "",
        date: m.createdAt || "",
        preview: m.intro || "",
      }));
    },

    async read(ctx, rec, msgId) {
      const m = await authed(ctx, rec, "GET", `/messages/${encodeURIComponent(msgId)}`);
      const html = Array.isArray(m.html) ? m.html.join("\n") : m.html || "";
      return {
        id: m.id,
        from: m.from?.address || "",
        subject: m.subject || "",
        date: m.createdAt || "",
        text: m.text || htmlToText(html),
        html,
      };
    },
  };
}

export const mailtm = mailtmLike({ id: "mailtm", name: "Mail.tm", site: "https://mail.tm", cfgKey: "mailtm" });
export const mailgw = mailtmLike({ id: "mailgw", name: "Mail.gw", site: "https://mail.gw", cfgKey: "mailgw" });
