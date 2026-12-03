#!/usr/bin/env node
// LIVE smoke test (opt-in, butuh internet): untuk tiap provider, buat SATU inbox burner
// lalu baca inbox-nya (harus array, biasanya kosong). Tidak mengirim email apa pun.
// State ditulis ke direktori sementara, bukan state.json asli.
//
//   node scripts/smoke.mjs                 # semua provider otomatis yang siap
//   node scripts/smoke.mjs mailtm guerrilla
//   node scripts/smoke.mjs --fallback      # uji jalur fallback penuh (tanpa paksa provider)
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.EMAIL_BRIDGE_HOME ||= mkdtempSync(join(tmpdir(), "email-bridge-smoke-"));
const { loadConfig } = await import("../lib/config.mjs");
const { Registry } = await import("../lib/registry.mjs");

const cfg = loadConfig();
const reg = new Registry(cfg);
const argv = process.argv.slice(2);

if (argv.includes("--fallback")) {
  const r = await reg.newAddress({ label: "smoke", target: "smoke.invalid" });
  console.log(JSON.stringify(r, null, 2));
  process.exit(r.ok ? 0 : 1);
}

const ids = argv.length ? argv : cfg.order.filter((id) => reg.providers.get(id)?.ready(cfg).ok);
let failed = 0;
for (const id of ids) {
  const t0 = Date.now();
  const r = await reg.newAddress({ provider: id, fallback: false, label: "smoke", target: "smoke.invalid" });
  if (!r.ok) {
    failed++;
    const why = r.attempts?.map((a) => a.error || a.skipped).join(" | ");
    console.log(`FAIL  ${id.padEnd(12)} create: ${why}`);
    continue;
  }
  const inbox = await reg.inbox(r.address);
  const ms = Date.now() - t0;
  if (inbox.ok) {
    console.log(`OK    ${id.padEnd(12)} ${r.address}  inbox=${inbox.count}  ${ms}ms${r.publicInbox ? "  (public)" : ""}`);
  } else if (inbox.kind === "manual") {
    console.log(`MAN   ${id.padEnd(12)} ${r.address}  baca via ${inbox.inboxUrl}`);
  } else {
    failed++;
    console.log(`FAIL  ${id.padEnd(12)} ${r.address}  inbox: ${inbox.error}`);
  }
}
console.log(`\nstate sementara: ${process.env.EMAIL_BRIDGE_HOME}`);
process.exit(failed ? 1 : 0);
