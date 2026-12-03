// Provider publik tanpa API key: temp-mail.io, Guerrilla Mail, Maildrop, Mailinator.
// Catatan keamanan: Guerrilla/Maildrop/Mailinator = inbox PUBLIK (siapa pun yang menebak
// nama inbox bisa membaca). Cocok untuk akun throwaway; hindari untuk akun yang menyimpan
// data sensitif — pakai preferPrivate:true.
import { http, randLocal, htmlToText, ProviderError } from "../util.mjs";

// ---------------------------------------------------------------- temp-mail.io
const TMIO = "https://api.internal.temp-mail.io/api/v3";

export const tempmailio = {
  id: "tempmailio",
  name: "Temp-Mail.io",
  site: "https://temp-mail.io",
  kind: "auto",
  publicInbox: false,
  ready: () => ({ ok: true }),
  async create(ctx, opts = {}) {
    const avoid = new Set(opts.avoidDomains || []);
    for (let i = 0; i < 3; i++) {
      const r = await http("tempmailio", "POST", `${TMIO}/email/new`, {
        body: { min_name_length: 10, max_name_length: 10 },
        timeoutMs: ctx.timeoutMs,
      });
      if (!r?.email) throw new ProviderError("tempmailio", "respons tanpa field email");
      if (!avoid.has(r.email.split("@")[1]?.toLowerCase())) return { address: r.email, secret: { token: r.token || "" } };
    }
    throw new ProviderError("tempmailio", "domain hasil generate selalu dikecualikan", { retryable: false });
  },
  async list(ctx, rec) {
    let arr;
    try {
      arr = await http("tempmailio", "GET", `${TMIO}/email/${encodeURIComponent(rec.address)}/messages`, { timeoutMs: ctx.timeoutMs });
    } catch (e) {
      // Inbox baru butuh beberapa detik sebelum terdaftar untuk dibaca ("Email not found").
      if (e.status === 400 && /not found/i.test(e.body || "")) {
        const age = Date.now() - Date.parse(rec.createdAt || 0);
        if (age < 120_000) return [];
        throw new ProviderError("tempmailio", "alamat sudah kedaluwarsa di Temp-Mail.io", { status: 400, retryable: false });
      }
      throw e;
    }
    return (Array.isArray(arr) ? arr : []).map((m) => ({
      id: m.id,
      from: m.from || "",
      subject: m.subject || "",
      date: m.created_at || "",
      full: {
        id: m.id,
        from: m.from || "",
        subject: m.subject || "",
        date: m.created_at || "",
        text: m.body_text || htmlToText(m.body_html || ""),
        html: m.body_html || "",
      },
    }));
  },
  async read(ctx, rec, id) {
    const all = await this.list(ctx, rec);
    const hit = all.find((m) => m.id === id);
    if (!hit) throw new ProviderError("tempmailio", `pesan ${id} tidak ditemukan`, { retryable: false });
    return hit.full;
  },
};

// ---------------------------------------------------------------- Guerrilla Mail
const GM = "https://api.guerrillamail.com/ajax.php";

async function gm(ctx, params) {
  const q = new URLSearchParams({ ip: "127.0.0.1", agent: "email-bridge", ...params });
  return http("guerrilla", "GET", `${GM}?${q}`, { timeoutMs: ctx.timeoutMs });
}

async function gmSession(ctx, rec) {
  // sid_token kedaluwarsa ~1 jam tanpa aktivitas -> pulihkan dengan set_email_user.
  const local = rec.address.split("@")[0];
  let r = await gm(ctx, { f: "get_email_address", sid_token: rec.secret?.sid || "" });
  if (!r?.email_addr || r.email_addr.split("@")[0] !== local) {
    r = await gm(ctx, { f: "set_email_user", email_user: local, sid_token: r?.sid_token || rec.secret?.sid || "" });
  }
  if (r?.sid_token) rec.secret = { ...rec.secret, sid: r.sid_token };
  return rec.secret.sid;
}

export const guerrilla = {
  id: "guerrilla",
  name: "Guerrilla Mail",
  site: "https://www.guerrillamail.com",
  kind: "auto",
  publicInbox: true,
  ready: () => ({ ok: true }),
  async create(ctx, opts = {}) {
    let r = await gm(ctx, { f: "get_email_address", lang: "en" });
    if (!r?.sid_token) throw new ProviderError("guerrilla", "tidak dapat sid_token");
    r = await gm(ctx, { f: "set_email_user", email_user: randLocal(), sid_token: r.sid_token });
    const address = r.email_addr;
    if (!address) throw new ProviderError("guerrilla", "tidak dapat alamat");
    if ((opts.avoidDomains || []).includes(address.split("@")[1]?.toLowerCase())) {
      throw new ProviderError("guerrilla", `domain ${address.split("@")[1]} dikecualikan`, { retryable: false });
    }
    return { address, secret: { sid: r.sid_token } };
  },
  async list(ctx, rec) {
    const sid = await gmSession(ctx, rec);
    const r = await gm(ctx, { f: "get_email_list", offset: "0", sid_token: sid });
    return (r?.list || [])
      .filter((m) => !/guerrillamail\.com$/i.test(m.mail_from || "") || !/welcome/i.test(m.mail_subject || ""))
      .map((m) => ({
        id: String(m.mail_id),
        from: m.mail_from || "",
        subject: m.mail_subject || "",
        date: m.mail_timestamp ? new Date(Number(m.mail_timestamp) * 1000).toISOString() : "",
        preview: m.mail_excerpt || "",
      }));
  },
  async read(ctx, rec, id) {
    const sid = await gmSession(ctx, rec);
    const m = await gm(ctx, { f: "fetch_email", email_id: id, sid_token: sid });
    if (!m || m === false) throw new ProviderError("guerrilla", `pesan ${id} tidak ditemukan`, { retryable: false });
    return {
      id: String(m.mail_id ?? id),
      from: m.mail_from || "",
      subject: m.mail_subject || "",
      date: m.mail_timestamp ? new Date(Number(m.mail_timestamp) * 1000).toISOString() : "",
      text: htmlToText(m.mail_body || ""),
      html: m.mail_body || "",
    };
  },
};

// ---------------------------------------------------------------- Maildrop (GraphQL)
const MD = "https://api.maildrop.cc/graphql";

async function mdq(ctx, query, variables) {
  const r = await http("maildrop", "POST", MD, { body: { query, variables }, timeoutMs: ctx.timeoutMs });
  if (r?.errors?.length) throw new ProviderError("maildrop", r.errors.map((e) => e.message).join("; "));
  return r?.data || {};
}

export const maildrop = {
  id: "maildrop",
  name: "Maildrop",
  site: "https://maildrop.cc",
  kind: "auto",
  publicInbox: true,
  ready: () => ({ ok: true }),
  async create(ctx, opts = {}) {
    if ((opts.avoidDomains || []).includes("maildrop.cc")) {
      throw new ProviderError("maildrop", "domain maildrop.cc dikecualikan", { retryable: false });
    }
    const local = randLocal();
    await mdq(ctx, "query($m:String!){ inbox(mailbox:$m){ id } }", { m: local }); // health check
    return { address: `${local}@maildrop.cc`, secret: {} };
  },
  async list(ctx, rec) {
    const local = rec.address.split("@")[0];
    const d = await mdq(ctx, "query($m:String!){ inbox(mailbox:$m){ id headerfrom subject date } }", { m: local });
    return (d.inbox || []).map((m) => ({ id: m.id, from: m.headerfrom || "", subject: m.subject || "", date: m.date || "" }));
  },
  async read(ctx, rec, id) {
    const local = rec.address.split("@")[0];
    const d = await mdq(ctx, "query($m:String!,$id:String!){ message(mailbox:$m,id:$id){ id headerfrom subject date html } }", { m: local, id });
    const m = d.message;
    if (!m) throw new ProviderError("maildrop", `pesan ${id} tidak ditemukan`, { retryable: false });
    return { id: m.id, from: m.headerfrom || "", subject: m.subject || "", date: m.date || "", text: htmlToText(m.html || ""), html: m.html || "" };
  },
};

// ---------------------------------------------------------------- Mailinator (domain publik)
const MI = "https://www.mailinator.com/api/v2/domains/public/inboxes";

export const mailinator = {
  id: "mailinator",
  name: "Mailinator (public)",
  site: "https://www.mailinator.com",
  kind: "auto",
  publicInbox: true,
  ready: () => ({ ok: true }),
  async create(ctx, opts = {}) {
    if ((opts.avoidDomains || []).includes("mailinator.com")) {
      throw new ProviderError("mailinator", "domain mailinator.com dikecualikan", { retryable: false });
    }
    const local = randLocal();
    await http("mailinator", "GET", `${MI}/${local}`, { timeoutMs: ctx.timeoutMs }); // health check
    return { address: `${local}@mailinator.com`, secret: {} };
  },
  async list(ctx, rec) {
    const local = rec.address.split("@")[0];
    const r = await http("mailinator", "GET", `${MI}/${encodeURIComponent(local)}`, { timeoutMs: ctx.timeoutMs });
    return (r?.msgs || []).map((m) => ({
      id: m.id,
      from: m.fromfull || m.from || "",
      subject: m.subject || "",
      date: m.time ? new Date(m.time).toISOString() : "",
    }));
  },
  async read(ctx, rec, id) {
    const local = rec.address.split("@")[0];
    const m = await http("mailinator", "GET", `${MI}/${encodeURIComponent(local)}/messages/${encodeURIComponent(id)}`, { timeoutMs: ctx.timeoutMs });
    const parts = m?.parts || [];
    const html = parts.find((p) => /html/i.test(p.headers?.["content-type"] || ""))?.body || "";
    const plain = parts.find((p) => /plain/i.test(p.headers?.["content-type"] || ""))?.body || "";
    return {
      id: m?.id || id,
      from: m?.fromfull || m?.from || "",
      subject: m?.subject || "",
      date: m?.time ? new Date(m.time).toISOString() : "",
      text: plain || htmlToText(html),
      html,
    };
  },
};
