import test from "node:test";
import assert from "node:assert/strict";
import { PROVIDERS, TYPES, buildTask, supports, normalizeSolution } from "../lib/providers.mjs";

test("semua provider mendukung 5 tipe token", () => {
  for (const id of Object.keys(PROVIDERS)) {
    for (const type of ["recaptcha_v2", "recaptcha_v3", "hcaptcha", "turnstile", "image"]) {
      assert.ok(supports(id, type), `${id} harus mendukung ${type}`);
    }
  }
});

test("TYPES memuat cloudflare", () => {
  assert.ok(TYPES.includes("cloudflare"));
  assert.ok(!TYPES.includes("recaptcha_v1"));
});

test("buildTask recaptcha_v3 mengisi pageAction dan minScore", () => {
  const task = buildTask("twocaptcha", "recaptcha_v3", { url: "https://a.test", sitekey: "SK", action: "login", minScore: 0.9 });
  assert.equal(task.type, "RecaptchaV3TaskProxyless");
  assert.equal(task.pageAction, "login");
  assert.equal(task.minScore, 0.9);
});

test("buildTask image membersihkan prefix data URL", () => {
  const task = buildTask("capsolver", "image", { images: ["data:image/png;base64,QUJD"] });
  assert.equal(task.body, "QUJD");
});

test("provider tanpa sitekey/url ditolak", () => {
  assert.throws(() => buildTask("yescaptcha", "turnstile", { url: "https://a.test" }), /sitekey/);
});

test("normalizeSolution memilih token yang tersedia", () => {
  assert.equal(normalizeSolution("x", "turnstile", { token: "T" }).token, "T");
  assert.equal(normalizeSolution("x", "recaptcha_v2", { gRecaptchaResponse: "G" }).token, "G");
  assert.equal(normalizeSolution("x", "image", { text: "ABC" }).text, "ABC");
});
