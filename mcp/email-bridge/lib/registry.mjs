import { mailtm, mailgw } from "./providers/mailtm.mjs";
import { tempmailio, guerrilla, maildrop, mailinator } from "./providers/public.mjs";
import { freecustom, boomlify, tempmailorg } from "./providers/keyed.mjs";
import { addy, simplelogin, firefoxrelay } from "./providers/alias.mjs";
import { imap } from "./providers/imap.mjs";
import { MANUAL } from "./providers/manual.mjs";
import { loadState, saveState } from "./store.mjs";
import { sleep, msgMatches, domainOf, ProviderError } from "./util.mjs";

export const ALL_PROVIDERS = [
  mailtm, mailgw, tempmailio, guerrilla, maildrop, mailinator,
  freecustom, boomlify, tempmailorg,
  addy, simplelogin, firefoxrelay, imap,
  ...MANUAL,
];

export class Registry {
  constructor(cfg, { providers = ALL_PROVIDERS, state } = {}) {
    this.cfg = cfg;
    this.providers = new Map(providers.map((p) => [p.id, p]));
    this.state = state || loadState();
    this.persist = state ? () => {} : () => saveState(this.state);
    this.ctx = { cfg, timeoutMs: cfg.httpTimeoutMs || 15000 };
  }

  // ------------------------------------------------------------------ health / circuit breaker
  health(id) {
    return this.state.health[id] || { fails: 0 };
  }

  cooling(id, now = Date.now()) {
    const h = this.health(id);
    return h.until && Date.parse(h.until) > now ? h.until : null;
  }

  markFail(id, err) {
    const h = { ...this.health(id) };
    h.fails = (h.fails || 0) + 1;
    h.lastError = String(err?.message || err).slice(0, 300);
    h.lastErrorAt = new Date().toISOString();
    if (err?.retryable !== false) {
      const sec = Math.min((this.cfg.cooldownSec || 300) * 2 ** (h.fails - 1), this.cfg.maxCooldownSec || 3600);
      h.until = new Date(Date.now() + sec * 1000).toISOString();
    }
    this.state.health[id] = h;
    this.persist();
  }

  markOk(id) {
    this.state.health[id] = { fails: 0, lastOkAt: new Date().toISOString() };
    this.persist();
  }

  // ------------------------------------------------------------------ status
  status() {
    const order = this.cfg.order;
    const rows = [];
    for (const p of this.providers.values()) {
      const r = p.ready(this.cfg);
      const h = this.health(p.id);
      rows.push({
        id: p.id,
        name: p.name,
        site: p.site,
        kind: p.kind,
        publicInbox: p.publicInbox,
        inFallbackOrder: order.includes(p.id) ? order.indexOf(p.id) + 1 : null,
        ready: r.ok && p.kind !== "manual",
        reason: p.kind === "manual" ? p.note : r.reason || null,
        coolingUntil: this.cooling(p.id),
        fails: h.fails || 0,
        lastError: h.lastError || null,
      });
    }
    rows.sort((a, b) => (a.inFallbackOrder ?? 99) - (b.inFallbackOrder ?? 99));
    return rows;
  }

  // ------------------------------------------------------------------ address lifecycle
  blockedFor(target) {
    if (!target) return [];
    return this.state.blocked[String(target).toLowerCase()] || [];
  }

  reportBlocked({ target, domain, address }) {
    const t = String(target || "*").toLowerCase();
    const d = (domain || domainOf(address)).toLowerCase();
    if (!d) throw new Error("isi domain atau address");
    const set = new Set(this.state.blocked[t] || []);
    set.add(d);
    this.state.blocked[t] = [...set];
    this.persist();
    return { target: t, blockedDomains: this.state.blocked[t] };
  }

  candidates({ provider, exclude = [], preferPrivate = false } = {}) {
    if (provider) return [provider];
    const ex = new Set(exclude.map((x) => String(x).toLowerCase()));
    return this.cfg.order.filter((id) => {
      const p = this.providers.get(id);
      if (!p || p.kind === "manual" || ex.has(id)) return false;
      if (preferPrivate && p.publicInbox) return false;
      return true;
    });
  }

  async newAddress(opts = {}) {
    const { label = "", target = "", provider, fallback = true } = opts;
    const exclude = (opts.exclude || []).map((x) => String(x).toLowerCase());
    const avoidDomains = [...new Set([
      ...exclude.filter((x) => x.includes(".")),
      ...this.blockedFor(target),
      ...this.blockedFor("*"),
    ])];
    const attempts = [];

    let ids = this.candidates({ provider, exclude, preferPrivate: opts.preferPrivate });
    if (provider && fallback) {
      ids = [provider, ...this.candidates({ exclude: [...exclude, provider], preferPrivate: opts.preferPrivate })];
    }

    for (const id of ids) {
      const p = this.providers.get(id);
      if (!p) {
        attempts.push({ provider: id, skipped: "provider tidak dikenal" });
        continue;
      }
      const r = p.ready(this.cfg);
      if (!r.ok) {
        attempts.push({ provider: id, skipped: r.reason });
        continue;
      }
      const cool = this.cooling(id);
      if (cool && id !== provider) {
        attempts.push({ provider: id, skipped: `cooldown sampai ${cool}` });
        continue;
      }
      if (p.kind === "manual" && !p.canGenerate) {
        attempts.push({ provider: id, skipped: "manual: ambil alamat di browser lalu email_manual_add", inboxUrl: p.site });
        continue;
      }
      try {
        const res = await p.create(this.ctx, { label, target, avoidDomains });
        if (!res?.address) throw new ProviderError(id, "tidak ada alamat");
        const address = res.address.toLowerCase();
        if (avoidDomains.includes(domainOf(address))) {
          attempts.push({ provider: id, skipped: `domain ${domainOf(address)} diblokir untuk target ini` });
          continue;
        }
        this.state.addresses[address] = {
          provider: id,
          backend: id,
          label,
          target,
          createdAt: new Date().toISOString(),
          secret: res.secret || {},
        };
        if (p.kind !== "manual") this.markOk(id);
        else this.persist();
        attempts.push({ provider: id, ok: true });
        return {
          ok: true,
          address,
          provider: id,
          providerName: p.name,
          domain: domainOf(address),
          publicInbox: p.publicInbox,
          manualRead: p.kind === "manual" ? p.inboxUrl({ address }) : undefined,
          label,
          target,
          attempts,
        };
      } catch (e) {
        this.markFail(id, e);
        attempts.push({ provider: id, error: String(e.message || e) });
      }
    }
    return {
      ok: false,
      error: "semua provider otomatis gagal / tidak siap",
      attempts,
      manualOptions: [...this.providers.values()]
        .filter((p) => p.kind === "manual")
        .map((p) => ({ id: p.id, name: p.name, url: p.site, note: p.note })),
      hint:
        "Isi API key provider ber-key (FreeCustom/Boomlify/addy.io/SimpleLogin/Firefox Relay + IMAP) di config, " +
        "atau pakai provider manual via browser lalu daftarkan alamatnya dengan email_manual_add.",
    };
  }

  addManual({ provider, address, label = "", target = "" }) {
    const p = this.providers.get(provider);
    const addr = String(address || "").trim().toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(addr)) throw new Error(`alamat tidak valid: ${address}`);
    this.state.addresses[addr] = {
      provider: p ? provider : "manual",
      backend: p ? provider : "manual",
      label,
      target,
      createdAt: new Date().toISOString(),
      secret: {},
      manual: true,
    };
    this.persist();
    return { ok: true, address: addr, provider: p ? provider : "manual", inboxUrl: p?.inboxUrl ? p.inboxUrl({ address: addr }) : p?.site };
  }

  list() {
    return Object.entries(this.state.addresses).map(([address, r]) => ({
      address,
      provider: r.provider,
      label: r.label || "",
      target: r.target || "",
      createdAt: r.createdAt || "",
      publicInbox: this.providers.get(r.provider)?.publicInbox ?? null,
    }));
  }

  record(address) {
    const addr = String(address || "").toLowerCase();
    const rec = this.state.addresses[addr];
    if (!rec) throw new Error(`alamat ${address} tidak dikenal (buat via email_new_address / email_manual_add, cek email_list)`);
    return { ...rec, address: addr };
  }

  _provider(rec) {
    const p = this.providers.get(rec.provider);
    if (!p) throw new Error(`provider ${rec.provider} tidak tersedia`);
    return p;
  }

  _manualResult(p, rec) {
    return {
      ok: false,
      kind: "manual",
      provider: p.id,
      inboxUrl: p.inboxUrl ? p.inboxUrl(rec) : p.site,
      hint: "Inbox ini dibaca lewat browser (provider tanpa API / ber-captcha). Buka inboxUrl, salin isi email, lalu pakai email_extract.",
    };
  }

  // Simpan perubahan secret (mis. sid Guerrilla diperbarui) setelah operasi provider.
  _sync(rec) {
    const cur = this.state.addresses[rec.address];
    if (cur && JSON.stringify(cur.secret) !== JSON.stringify(rec.secret)) {
      cur.secret = rec.secret;
      this.persist();
    }
  }

  async inbox(address, { limit = 10 } = {}) {
    const rec = this.record(address);
    const p = this._provider(rec);
    if (p.kind === "manual") return this._manualResult(p, rec);
    try {
      const msgs = await p.list(this.ctx, rec);
      this._sync(rec);
      return { ok: true, address: rec.address, provider: p.id, count: msgs.length, messages: msgs.slice(0, limit).map(strip) };
    } catch (e) {
      this.markFail(p.id, e);
      return { ok: false, provider: p.id, error: String(e.message || e), hint: suggestion(p) };
    }
  }

  async read(address, id) {
    const rec = this.record(address);
    const p = this._provider(rec);
    if (p.kind === "manual") return this._manualResult(p, rec);
    const m = await p.read(this.ctx, rec, id);
    this._sync(rec);
    return { ok: true, provider: p.id, ...m };
  }

  async waitFor(address, match = {}, timeoutMs = 120_000) {
    const rec = this.record(address);
    const p = this._provider(rec);
    if (p.kind === "manual") return this._manualResult(p, rec);

    const start = Date.now();
    const poll = this.cfg.pollIntervalMs || 3000;
    const seen = new Set();
    // Default: pesan yang SUDAH ada ikut dicek (email verifikasi sering tiba sebelum
    // email_wait dipanggil). onlyNew:true = abaikan isi inbox saat mulai menunggu.
    let consecutiveErrors = 0;
    let first = true;
    while (Date.now() - start < timeoutMs) {
      let msgs;
      try {
        msgs = await p.list(this.ctx, rec);
        this._sync(rec);
        consecutiveErrors = 0;
      } catch (e) {
        consecutiveErrors++;
        if (consecutiveErrors >= 3 || e.retryable === false) {
          this.markFail(p.id, e);
          return { ok: false, kind: "provider-error", provider: p.id, error: String(e.message || e), hint: suggestion(p) };
        }
        await sleep(poll);
        continue;
      }
      for (const m of msgs) {
        if (seen.has(m.id)) continue;
        seen.add(m.id);
        if (first && match.onlyNew) continue;
        const full = m.full || (await p.read(this.ctx, rec, m.id));
        const msg = { ...full, otp: full.otp ?? m.otp, verificationLink: full.verificationLink ?? m.verificationLink };
        if (msgMatches(msg, match)) {
          this.markOk(p.id);
          return { ok: true, kind: "message", provider: p.id, address: rec.address, ...msg };
        }
      }
      first = false;
      await sleep(poll);
    }
    return {
      ok: false,
      kind: "timeout",
      provider: p.id,
      error: `tidak ada email cocok dalam ${Math.round(timeoutMs / 1000)}s`,
      hint:
        "Resend verifikasi di target SEKALI. Bila tetap kosong, kemungkinan domain ditolak/difilter target: " +
        "email_report_blocked({target, address}) lalu email_new_address lagi (provider/domain lain otomatis dipilih).",
    };
  }
}

function strip(m) {
  const { full, _text, _html, ...rest } = m;
  return rest;
}

function suggestion(p) {
  return `Provider ${p.id} bermasalah. Buat alamat baru: email_new_address({..., exclude:["${p.id}"]}) — registry otomatis memilih provider berikutnya.`;
}
