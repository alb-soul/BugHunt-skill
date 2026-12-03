// Provider dengan API resmi yang butuh API key: FreeCustom.Email, Boomlify, Temp-Mail.org (RapidAPI).
// Dilewati otomatis bila key belum diisi (lihat config.example.json / env).
import { createHash } from "node:crypto";
import { http, randLocal, htmlToText, ProviderError } from "../util.mjs";

const need = (val, what) => (val ? { ok: true } : { ok: false, reason: `butuh ${what}` });

// ---------------------------------------------------------------- FreeCustom.Email
// Docs: https://www.freecustom.email/api/docs  (Authorization: Bearer fce_...)
export const freecustom = {
  id: "freecustom",
  name: "FreeCustom.Email",
  site: "https://www.freecustom.email",
  kind: "keyed",
  publicInbox: false,
  ready: (cfg) => need(cfg.freecustom?.apiKey, "freecustom.apiKey / FREECUSTOM_API_KEY"),
  _h: (ctx) => ({ Authorization: `Bearer ${ctx.cfg.freecustom.apiKey}` }),
  async create(ctx, opts = {}) {
    const base = ctx.cfg.freecustom.apiBase;
    let domain = ctx.cfg.freecustom.domain;
    if (!domain) {
      const r = await http("freecustom", "GET", `${base}/domains`, { headers: this._h(ctx), timeoutMs: ctx.timeoutMs });
      const avoid = new Set(opts.avoidDomains || []);
      const list = (r?.data || []).map((d) => d.domain).filter((d) => d && !avoid.has(d.toLowerCase()));
      if (!list.length) throw new ProviderError("freecustom", "tidak ada domain tersedia/tersisa", { retryable: false });
      domain = list[Math.floor(Math.random() * list.length)];
    }
    const inbox = `${randLocal()}@${domain}`;
    await http("freecustom", "POST", `${base}/inboxes`, { headers: this._h(ctx), body: { inbox, isTesting: true }, timeoutMs: ctx.timeoutMs });
    return { address: inbox, secret: {} };
  },
  async list(ctx, rec) {
    const r = await http("freecustom", "GET", `${ctx.cfg.freecustom.apiBase}/inboxes/${encodeURIComponent(rec.address)}/messages`, {
      headers: this._h(ctx),
      timeoutMs: ctx.timeoutMs,
    });
    return (r?.data || []).map((m) => ({
      id: m.id,
      from: m.from || "",
      subject: m.subject || "",
      date: m.date || "",
      otp: m.otp && m.otp !== "__DETECTED__" ? m.otp : undefined,
      verificationLink: m.verificationLink && m.verificationLink !== "__DETECTED__" ? m.verificationLink : undefined,
    }));
  },
  async read(ctx, rec, id) {
    const r = await http(
      "freecustom",
      "GET",
      `${ctx.cfg.freecustom.apiBase}/inboxes/${encodeURIComponent(rec.address)}/messages/${encodeURIComponent(id)}`,
      { headers: this._h(ctx), timeoutMs: ctx.timeoutMs },
    );
    const m = r?.data || {};
    return {
      id: m.id || id,
      from: m.from || "",
      subject: m.subject || "",
      date: m.date || "",
      text: m.text || htmlToText(m.html || ""),
      html: m.html || "",
      otp: m.otp && m.otp !== "__DETECTED__" ? m.otp : undefined,
      verificationLink: m.verificationLink && m.verificationLink !== "__DETECTED__" ? m.verificationLink : undefined,
    };
  },
};

// ---------------------------------------------------------------- Boomlify
// Docs: https://boomlify.com/temp-mail-api-docs  (Base https://v1.boomlify.com, header X-API-Key)
// Bentuk respons tidak dipublikasikan rinci -> parsing defensif.
function pickEmail(obj) {
  const o = obj?.data ?? obj?.email ?? obj;
  if (typeof o === "string") return { address: o };
  const address = o?.address || o?.email || o?.email_address || obj?.address || obj?.email_address;
  const id = o?.id || o?.email_id || obj?.id;
  return { address: typeof address === "string" ? address : address?.address, id };
}

function pickMessages(obj) {
  const arr = Array.isArray(obj) ? obj : obj?.messages || obj?.data?.messages || obj?.data || [];
  return (Array.isArray(arr) ? arr : []).map((m) => {
    const html = m.body_html || m.html || m.html_body || "";
    return {
      id: String(m.id ?? m.message_id ?? m.uid ?? ""),
      from: m.from_email || m.from?.address || m.from || m.sender || "",
      subject: m.subject || "",
      date: m.received_at || m.created_at || m.date || "",
      full: null,
      _text: m.body_text || m.text || m.text_body || m.body || htmlToText(html),
      _html: html,
    };
  });
}

export const boomlify = {
  id: "boomlify",
  name: "Boomlify",
  site: "https://boomlify.com",
  kind: "keyed",
  publicInbox: false,
  ready: (cfg) => need(cfg.boomlify?.apiKey, "boomlify.apiKey / BOOMLIFY_API_KEY"),
  _h: (ctx) => ({ "X-API-Key": ctx.cfg.boomlify.apiKey }),
  async create(ctx, opts = {}) {
    const q = new URLSearchParams();
    if (ctx.cfg.boomlify.time) q.set("time", ctx.cfg.boomlify.time);
    const r = await http("boomlify", "POST", `${ctx.cfg.boomlify.apiBase}/api/v1/emails/create${q.size ? `?${q}` : ""}`, {
      headers: this._h(ctx),
      timeoutMs: ctx.timeoutMs,
    });
    const { address, id } = pickEmail(r);
    if (!address || !id) throw new ProviderError("boomlify", `format respons tidak dikenali: ${JSON.stringify(r).slice(0, 160)}`, { retryable: false });
    if ((opts.avoidDomains || []).includes(address.split("@")[1]?.toLowerCase())) {
      throw new ProviderError("boomlify", `domain ${address.split("@")[1]} dikecualikan`, { retryable: false });
    }
    return { address, secret: { id: String(id) } };
  },
  async list(ctx, rec) {
    const r = await http("boomlify", "GET", `${ctx.cfg.boomlify.apiBase}/api/v1/emails/${encodeURIComponent(rec.secret.id)}/messages`, {
      headers: this._h(ctx),
      timeoutMs: ctx.timeoutMs,
    });
    return pickMessages(r).map((m) => ({
      ...m,
      full: { id: m.id, from: m.from, subject: m.subject, date: m.date, text: m._text, html: m._html },
    }));
  },
  async read(ctx, rec, id) {
    const hit = (await this.list(ctx, rec)).find((m) => m.id === id);
    if (!hit) throw new ProviderError("boomlify", `pesan ${id} tidak ditemukan`, { retryable: false });
    return hit.full;
  },
};

// ---------------------------------------------------------------- Temp-Mail.org (API resmi via RapidAPI)
// Web temp-mail.org dilindungi Cloudflare challenge -> hanya jalur API ber-key yang dipakai.
const md5 = (s) => createHash("md5").update(s).digest("hex");

export const tempmailorg = {
  id: "tempmailorg",
  name: "Temp-Mail.org (RapidAPI)",
  site: "https://temp-mail.org",
  kind: "keyed",
  publicInbox: false,
  ready: (cfg) => need(cfg.tempmailorg?.rapidApiKey, "tempmailorg.rapidApiKey / RAPIDAPI_KEY"),
  _h: (ctx) => ({ "X-RapidAPI-Key": ctx.cfg.tempmailorg.rapidApiKey, "X-RapidAPI-Host": ctx.cfg.tempmailorg.host }),
  async create(ctx, opts = {}) {
    const doms = await http("tempmailorg", "GET", `https://${ctx.cfg.tempmailorg.host}/request/domains/`, { headers: this._h(ctx), timeoutMs: ctx.timeoutMs });
    const avoid = new Set(opts.avoidDomains || []);
    const list = (Array.isArray(doms) ? doms : []).map((d) => String(d).replace(/^@/, "")).filter((d) => !avoid.has(d.toLowerCase()));
    if (!list.length) throw new ProviderError("tempmailorg", "tidak ada domain tersisa", { retryable: false });
    return { address: `${randLocal()}@${list[Math.floor(Math.random() * list.length)]}`, secret: {} };
  },
  async list(ctx, rec) {
    const r = await http("tempmailorg", "GET", `https://${ctx.cfg.tempmailorg.host}/request/mail/id/${md5(rec.address.toLowerCase())}/`, {
      headers: this._h(ctx),
      timeoutMs: ctx.timeoutMs,
    });
    const arr = Array.isArray(r) ? r : [];
    return arr.map((m) => ({
      id: String(m.mail_id || m._id?.$oid || ""),
      from: m.mail_from || "",
      subject: m.mail_subject || "",
      date: m.mail_timestamp ? new Date(Number(m.mail_timestamp) * 1000).toISOString() : "",
      full: {
        id: String(m.mail_id || m._id?.$oid || ""),
        from: m.mail_from || "",
        subject: m.mail_subject || "",
        date: m.mail_timestamp ? new Date(Number(m.mail_timestamp) * 1000).toISOString() : "",
        text: m.mail_text_only || m.mail_text || htmlToText(m.mail_html || ""),
        html: m.mail_html || "",
      },
    }));
  },
  async read(ctx, rec, id) {
    const hit = (await this.list(ctx, rec)).find((m) => m.id === id);
    if (!hit) throw new ProviderError("tempmailorg", `pesan ${id} tidak ditemukan`, { retryable: false });
    return hit.full;
  },
};
