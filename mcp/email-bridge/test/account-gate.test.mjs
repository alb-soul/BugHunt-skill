import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkAccountGate } from "../lib/account-gate.mjs";

const POLICY = [
  "- `AUTOMATION_ALLOWED`: `ya`",
  "- `MULTI_ACCOUNT_ALLOWED`: `ya`",
  "- `DOS_ALLOWED`: `tidak`",
  "- `WAF_BYPASS_ALLOWED`: `tidak`",
  "- `CREDENTIAL_ATTACK_ALLOWED`: `tidak`",
].join("\n");

function fixture({ marker = true, multi = "ya" } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "email-gate-"));
  fs.writeFileSync(
    path.join(dir, "scope.json"),
    JSON.stringify({
      policy_url: "https://example.com/policy",
      authorization_note: "public program",
      in_scope: ["example.com", "*.example.com"],
      out_of_scope: [],
    }),
  );
  fs.writeFileSync(path.join(dir, "PROGRAM-RULES.md"), POLICY.replace("`MULTI_ACCOUNT_ALLOWED`: `ya`", `\`MULTI_ACCOUNT_ALLOWED\`: \`${multi}\``));
  if (marker) fs.writeFileSync(path.join(dir, "NEXT.md"), "UNAUTH_EXHAUSTED: ya — bukti U1..U8\n");
  return dir;
}

test("targetDir wajib", () => {
  const result = checkAccountGate({ target: "example.com" });
  assert.equal(result.ok, false);
  assert.match(result.error, /targetDir/);
});

test("scope + policy + UNAUTH_EXHAUSTED lengkap", () => {
  const dir = fixture();
  const result = checkAccountGate({ targetDir: dir, target: "example.com" });
  assert.equal(result.ok, true, result.error);
});

test("tanpa UNAUTH_EXHAUSTED ditolak", () => {
  const dir = fixture({ marker: false });
  const result = checkAccountGate({ targetDir: dir, target: "example.com" });
  assert.equal(result.ok, false);
  assert.match(result.error, /UNAUTH_EXHAUSTED/);
});

test("placeholder template UNAUTH_EXHAUSTED tidak dianggap lulus", () => {
  const dir = fixture({ marker: false });
  fs.writeFileSync(path.join(dir, "NEXT.md"), "- UNAUTH_EXHAUSTED: <belum | ya — bukti U1..U8>\n");
  const result = checkAccountGate({ targetDir: dir, target: "example.com" });
  assert.equal(result.ok, false);
  assert.match(result.error, /UNAUTH_EXHAUSTED/);
});

test("multi-account tidak diizinkan ditolak", () => {
  const dir = fixture({ multi: "tidak" });
  const result = checkAccountGate({ targetDir: dir, target: "example.com" });
  assert.equal(result.ok, false);
  assert.match(result.error, /MULTI_ACCOUNT_ALLOWED/);
});

test("target di luar scope ditolak", () => {
  const dir = fixture();
  const result = checkAccountGate({ targetDir: dir, target: "evil.test" });
  assert.equal(result.ok, false);
  assert.match(result.error, /scope/);
});