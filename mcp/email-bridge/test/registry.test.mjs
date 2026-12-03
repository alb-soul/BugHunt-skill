// Unit test offline (tanpa jaringan): fallback, cooldown, blocked domain, wait, migrasi state v1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Registry } from "../lib/registry.mjs";
import { ProviderError } from "../lib/util.mjs";

function cfgWith(order, extra = {}) {
  return { order, cooldownSec: 60, maxCooldownSec: 600, pollIntervalMs: 5, httpTimeoutMs: 1000, ...extra };
}

function fake(id, { fail, domain = `${id}.test`, publicInbox = false, ready = true, msgs = [] } = {}) {
  const p = {
    id,
    name: id,
    site: "",
    kind: "auto",
    publicInbox,
    calls: 0,
    ready: () => (ready ? { ok: true } : { ok: false, reason: "no key" }),
    async create() {
      p.calls++;
      if (fail) throw new ProviderError(id, fail, { retryable: true });
      return { address: `u${p.calls}@${domain}`, secret: { n: p.calls } };
    },
    async list() {
      if (p.listFail) throw new ProviderError(id, "list down");
      return msgs;
    },
    async read(_c, _r, mid) {
      return msgs.find((m) => m.id === mid);
    },
  };
  return p;
}

const emptyState = () => ({ version: 2, addresses: {}, health: {}, blocked: {} });

test("fallback ke provider berikutnya dan cooldown provider yang gagal", async () => {
  const a = fake("a", { fail: "HTTP 503" });
  const b = fake("b");
  const reg = new Registry(cfgWith(["a", "b"]), { providers: [a, b], state: emptyState() });
  const r = await reg.newAddress({ label: "attacker", target: "t.com" });
  assert.equal(r.ok, true);
  assert.equal(r.provider, "b");
  assert.match(r.attempts[0].error, /503/);
  assert.ok(reg.cooling("a"), "a harus cooldown");
  // panggilan kedua: a dilewati tanpa dipanggil
  const r2 = await reg.newAddress({});
  assert.equal(r2.provider, "b");
  assert.equal(a.calls, 1);
  assert.match(r2.attempts[0].skipped, /cooldown/);
});

test("provider belum siap (butuh key) dilewati", async () => {
  const k = fake("k", { ready: false });
  const b = fake("b");
  const reg = new Registry(cfgWith(["k", "b"]), { providers: [k, b], state: emptyState() });
  const r = await reg.newAddress({});
  assert.equal(r.provider, "b");
  assert.equal(k.calls, 0);
});

test("semua gagal -> ok:false + manualOptions", async () => {
  const reg = new Registry(cfgWith(["a"]), { providers: [fake("a", { fail: "down" })], state: emptyState() });
  const r = await reg.newAddress({});
  assert.equal(r.ok, false);
  assert.ok(Array.isArray(r.manualOptions));
});

test("domain yang dilaporkan diblokir target dihindari", async () => {
  const a = fake("a", { domain: "blocked.test" });
  const b = fake("b", { domain: "fine.test" });
  const reg = new Registry(cfgWith(["a", "b"]), { providers: [a, b], state: emptyState() });
  reg.reportBlocked({ target: "Target.com", domain: "blocked.test" });
  const r = await reg.newAddress({ target: "target.com" });
  assert.equal(r.domain, "fine.test");
  // target lain tidak terpengaruh
  const r2 = await reg.newAddress({ target: "other.com" });
  assert.equal(r2.domain, "blocked.test");
});

test("exclude provider & preferPrivate", async () => {
  const pub = fake("pub", { publicInbox: true });
  const priv = fake("priv");
  const reg = new Registry(cfgWith(["pub", "priv"]), { providers: [pub, priv], state: emptyState() });
  assert.equal((await reg.newAddress({ preferPrivate: true })).provider, "priv");
  assert.equal((await reg.newAddress({ exclude: ["priv"] })).provider, "pub");
});

test("provider dipaksa tetap fallback kecuali fallback:false", async () => {
  const a = fake("a", { fail: "x" });
  const b = fake("b");
  const reg = new Registry(cfgWith(["b", "a"]), { providers: [a, b], state: emptyState() });
  assert.equal((await reg.newAddress({ provider: "a" })).provider, "b");
  const r = await reg.newAddress({ provider: "a", fallback: false });
  assert.equal(r.ok, false);
});

test("waitFor menemukan pesan yang sudah ada; onlyNew mengabaikannya", async () => {
  const msg = { id: "m1", from: "no-reply@t.com", subject: "Verify your email", text: "code 123456" };
  const a = fake("a", { msgs: [msg] });
  const reg = new Registry(cfgWith(["a"]), { providers: [a], state: emptyState() });
  const { address } = await reg.newAddress({});
  const hit = await reg.waitFor(address, { subject: "verify" }, 200);
  assert.equal(hit.ok, true);
  assert.equal(hit.id, "m1");
  const miss = await reg.waitFor(address, { subject: "verify", onlyNew: true }, 60);
  assert.equal(miss.kind, "timeout");
});

test("waitFor: provider error berulang -> provider-error + saran", async () => {
  const a = fake("a");
  const reg = new Registry(cfgWith(["a"]), { providers: [a], state: emptyState() });
  const { address } = await reg.newAddress({});
  a.listFail = true;
  const r = await reg.waitFor(address, {}, 1000);
  assert.equal(r.kind, "provider-error");
  assert.match(r.hint, /exclude/);
});

test("http(): retry 429 dengan Retry-After lalu sukses", async () => {
  const { http: httpFn } = await import("../lib/util.mjs");
  const { createServer } = await import("node:http");
  let hits = 0;
  const srv = createServer((req, res) => {
    hits++;
    if (hits === 1) {
      res.writeHead(429, { "retry-after": "0" });
      return res.end("slow down");
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const r = await httpFn("x", "GET", `http://127.0.0.1:${srv.address().port}/`);
  srv.close();
  assert.deepEqual(r, { ok: true });
  assert.equal(hits, 2);
});

test("migrasi state v1 (backend mailtm + password)", async () => {
  const { loadState } = await import("../lib/store.mjs");
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "eb-"));
  const p = path.join(dir, "state.json");
  fs.writeFileSync(p, JSON.stringify({ version: 1, addresses: { "x@y.z": { backend: "mailtm", password: "pw", label: "victim" } } }));
  process.env.EMAIL_STATE = p;
  const s = loadState();
  delete process.env.EMAIL_STATE;
  assert.equal(s.version, 2);
  assert.equal(s.addresses["x@y.z"].provider, "mailtm");
  assert.equal(s.addresses["x@y.z"].secret.password, "pw");
  assert.equal(s.addresses["x@y.z"].password, undefined);
});
