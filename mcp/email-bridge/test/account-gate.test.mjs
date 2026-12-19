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
  "- `WAF_BYPASS_ALLOWED`: `ya`",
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

test("akun pertama tetap boleh walau multi-akun dilarang", () => {
  const dir = fixture({ multi: "tidak" });
  const result = checkAccountGate({ targetDir: dir, target: "example.com", label: "tester" });
  assert.equal(result.ok, true, result.error);
});

test("peran kedua ditolak hanya bila multi-akun dilarang eksplisit", () => {
  const dir = fixture({ multi: "tidak" });
  const existing = [{ label: "attacker", target: "example.com" }];
  const result = checkAccountGate({ targetDir: dir, target: "example.com", label: "victim", existing });
  assert.equal(result.ok, false);
  assert.match(result.error, /MULTI_ACCOUNT_ALLOWED/);
});

test("sampai 3 peran boleh secara default, peran ke-4 ditolak", () => {
  const dir = fixture();
  const two = [
    { label: "attacker", target: "example.com" },
    { label: "victim", target: "https://example.com/" },
  ];
  assert.equal(checkAccountGate({ targetDir: dir, target: "example.com", label: "admin", existing: two }).ok, true);
  const three = [...two, { label: "admin", target: "example.com" }];
  const result = checkAccountGate({ targetDir: dir, target: "example.com", label: "user-c", existing: three });
  assert.equal(result.ok, false);
  assert.match(result.error, /batas 3/);
});

test("alamat pengganti untuk peran yang sama tidak menambah hitungan", () => {
  const dir = fixture();
  const three = ["attacker", "victim", "admin"].map((label) => ({ label, target: "example.com" }));
  const result = checkAccountGate({ targetDir: dir, target: "example.com", label: "victim", existing: three });
  assert.equal(result.ok, true, result.error);
});

test("akun di target lain tidak dihitung dan MAX_TEST_ACCOUNTS bisa dinaikkan", () => {
  const dir = fixture();
  fs.appendFileSync(path.join(dir, "PROGRAM-RULES.md"), "\n- `MAX_TEST_ACCOUNTS`: `4`\n");
  const existing = [
    ...["attacker", "victim", "admin"].map((label) => ({ label, target: "example.com" })),
    { label: "x", target: "other.example.org" },
  ];
  const result = checkAccountGate({ targetDir: dir, target: "example.com", label: "user-c", existing });
  assert.equal(result.ok, true, result.error);
});

test("target di luar scope ditolak", () => {
  const dir = fixture();
  const result = checkAccountGate({ targetDir: dir, target: "evil.test" });
  assert.equal(result.ok, false);
  assert.match(result.error, /scope/);
});