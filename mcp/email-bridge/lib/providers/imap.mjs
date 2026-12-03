// IMAP read-only: membaca mailbox milik user (app-password) untuk
//  - provider "imap"  : plus-addressing (user+tag@domain)
//  - provider alias   : addy.io / SimpleLogin / Firefox Relay meneruskan ke mailbox ini.
// Hanya SEARCH + FETCH dengan mailbox dibuka readOnly (tidak mengubah flag \Seen,
// tidak ada send/delete/move).
import { ImapFlow } from "imapflow";
import { simpleParser } from "mailparser";
import { randToken, htmlToText, ProviderError } from "../util.mjs";

export function imapReady(cfg) {
  const im = cfg.imap || {};
  const missing = ["host", "user", "password"].filter((k) => !String(im[k] || "").trim());
  return missing.length
    ? { ok: false, reason: `IMAP belum lengkap (${missing.join(", ")}); pakai app-password, bukan password login` }
    : { ok: true };
}

async function withClient(cfg, fn) {
  const im = cfg.imap;
  const client = new ImapFlow({
    host: im.host,
    port: im.port || 993,
    secure: im.secure !== false,
    auth: { user: im.user, pass: im.password },
    logger: false,
  });
  try {
    await client.connect();
  } catch (e) {
    throw new ProviderError("imap", `koneksi IMAP gagal: ${e.message}`);
  }
  try {
    const lock = await client.getMailboxLock(im.mailbox || "INBOX", { readOnly: true });
    try {
      return await fn(client);
    } finally {
      lock.release();
    }
  } finally {
    await client.logout().catch(() => {});
  }
}

const SINCE_DAYS = 3;

// Daftar pesan yang ditujukan ke `address` (header To/Cc/Delivered-To/X-Original-To).
export async function imapList(cfg, address) {
  const since = new Date(Date.now() - SINCE_DAYS * 86400_000);
  return withClient(cfg, async (client) => {
    const uids = new Set();
    for (const q of [{ to: address }, { header: { "delivered-to": address } }, { header: { "x-original-to": address } }]) {
      try {
        for (const u of (await client.search({ ...q, since }, { uid: true })) || []) uids.add(u);
      } catch {
        /* beberapa server tidak mendukung SEARCH HEADER tertentu */
      }
    }
    const list = [...uids].sort((a, b) => b - a).slice(0, 25);
    if (!list.length) return [];
    const out = [];
    for await (const m of client.fetch(list, { envelope: true, uid: true }, { uid: true })) {
      out.push({
        id: String(m.uid),
        from: m.envelope?.from?.[0]?.address || "",
        subject: m.envelope?.subject || "",
        date: m.envelope?.date ? new Date(m.envelope.date).toISOString() : "",
      });
    }
    return out;
  });
}

export async function imapRead(cfg, uid) {
  return withClient(cfg, async (client) => {
    const m = await client.fetchOne(String(uid), { source: true, uid: true }, { uid: true });
    if (!m?.source) throw new ProviderError("imap", `pesan uid ${uid} tidak ditemukan`, { retryable: false });
    const p = await simpleParser(m.source);
    const html = typeof p.html === "string" ? p.html : "";
    return {
      id: String(uid),
      from: p.from?.value?.[0]?.address || "",
      subject: p.subject || "",
      date: p.date ? p.date.toISOString() : "",
      text: p.text || htmlToText(html),
      html,
    };
  });
}

export const imap = {
  id: "imap",
  name: "IMAP (plus-addressing, mailbox sendiri)",
  site: "",
  kind: "keyed",
  publicInbox: false,
  ready: (cfg) => imapReady(cfg),
  async create(ctx) {
    const im = ctx.cfg.imap;
    const tag = randToken(8);
    const base = im.baseAddress || im.user;
    let address;
    if (base.includes("@")) {
      const [local, dom] = base.split("@");
      address = `${local.replace(/\+$/, "")}+${tag}@${dom}`;
    } else {
      const dom = im.user.split("@")[1];
      if (!dom) throw new ProviderError("imap", "imap.user harus alamat lengkap atau isi baseAddress", { retryable: false });
      address = `${base.replace(/\+$/, "")}+${tag}@${dom}`;
    }
    return { address, secret: {} };
  },
  list: (ctx, rec) => imapList(ctx.cfg, rec.address),
  read: (ctx, rec, id) => imapRead(ctx.cfg, id),
};
