// Relay alias: addy.io, SimpleLogin, Firefox Relay.
// Alias diteruskan ke mailbox asli user -> pembacaan memakai IMAP (wajib dikonfigurasi).
// Kelebihan: domain relay jarang diblokir seperti domain disposable, dan inbox tidak publik.
import { http, ProviderError } from "../util.mjs";
import { imapReady, imapList, imapRead } from "./imap.mjs";

function aliasProvider({ id, name, site, keyPath, createAlias }) {
  return {
    id,
    name,
    site,
    kind: "alias",
    publicInbox: false,
    ready(cfg) {
      if (!cfg[id]?.apiKey) return { ok: false, reason: `butuh ${id}.apiKey / ${keyPath}` };
      const im = imapReady(cfg);
      return im.ok ? { ok: true } : { ok: false, reason: `alias butuh IMAP untuk membaca: ${im.reason}` };
    },
    async create(ctx, opts = {}) {
      const note = `qa test account${opts.label ? ` (${opts.label})` : ""}${opts.target ? ` @ ${opts.target}` : ""}`;
      const { address, id: aliasId } = await createAlias(ctx, note, opts);
      if (!address) throw new ProviderError(id, "API tidak mengembalikan alamat alias");
      if ((opts.avoidDomains || []).includes(address.split("@")[1]?.toLowerCase())) {
        throw new ProviderError(id, `domain ${address.split("@")[1]} dikecualikan`, { retryable: false });
      }
      return { address, secret: { aliasId: aliasId ? String(aliasId) : "" } };
    },
    list: (ctx, rec) => imapList(ctx.cfg, rec.address),
    read: (ctx, rec, msgId) => imapRead(ctx.cfg, msgId),
  };
}

// https://app.addy.io/docs/#aliases-POSTapi-v1-aliases
export const addy = aliasProvider({
  id: "addy",
  name: "Addy.io",
  site: "https://addy.io",
  keyPath: "ADDY_API_KEY",
  async createAlias(ctx, note) {
    const c = ctx.cfg.addy;
    const r = await http("addy", "POST", "https://app.addy.io/api/v1/aliases", {
      headers: { Authorization: `Bearer ${c.apiKey}`, "X-Requested-With": "XMLHttpRequest" },
      body: { domain: c.domain || "anonaddy.me", description: note, format: c.format || "random_characters" },
      timeoutMs: ctx.timeoutMs,
    });
    return { address: r?.data?.email, id: r?.data?.id };
  },
});

// https://github.com/simple-login/app/blob/master/docs/api.md  (header "Authentication")
export const simplelogin = aliasProvider({
  id: "simplelogin",
  name: "SimpleLogin",
  site: "https://simplelogin.io",
  keyPath: "SIMPLELOGIN_API_KEY",
  async createAlias(ctx, note, opts) {
    const q = opts.target ? `?hostname=${encodeURIComponent(opts.target)}` : "";
    const r = await http("simplelogin", "POST", `https://app.simplelogin.io/api/alias/random/new${q}`, {
      headers: { Authentication: ctx.cfg.simplelogin.apiKey },
      body: { note },
      timeoutMs: ctx.timeoutMs,
    });
    return { address: r?.alias || r?.email, id: r?.id };
  },
});

// https://relay.firefox.com/api/v1/docs/  (header "Authorization: Token <key>")
export const firefoxrelay = aliasProvider({
  id: "firefoxrelay",
  name: "Firefox Relay",
  site: "https://relay.firefox.com",
  keyPath: "FIREFOX_RELAY_API_KEY",
  async createAlias(ctx, note) {
    const r = await http("firefoxrelay", "POST", "https://relay.firefox.com/api/v1/relayaddresses/", {
      headers: { Authorization: `Token ${ctx.cfg.firefoxrelay.apiKey}` },
      body: { enabled: true, description: note.slice(0, 64) },
      timeoutMs: ctx.timeoutMs,
    });
    return { address: r?.full_address, id: r?.id };
  },
});
