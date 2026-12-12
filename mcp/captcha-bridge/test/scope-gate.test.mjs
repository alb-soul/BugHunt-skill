import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkScopeGate } from "../lib/scope-gate.mjs";

function fixture(scope) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "captcha-gate-"));
  fs.writeFileSync(path.join(dir, "scope.json"), JSON.stringify(scope));
  return dir;
}

const SCOPE = {
  in_scope: ["https://api.example.com/v1/*"],
  out_of_scope: ["https://api.example.com/v1/private*"],
};

test("targetDir wajib", () => {
  const result = checkScopeGate({ url: "https://api.example.com/v1/users" });
  assert.equal(result.ok, false);
  assert.match(result.error, /targetDir/);
});

test("URL in-scope diterima", () => {
  const dir = fixture(SCOPE);
  const result = checkScopeGate({ targetDir: dir, url: "https://api.example.com/v1/users" });
  assert.equal(result.ok, true, result.error);
});

test("URL di luar path scope ditolak", () => {
  const dir = fixture(SCOPE);
  const result = checkScopeGate({ targetDir: dir, url: "https://api.example.com/v0/users" });
  assert.equal(result.ok, false);
  assert.match(result.error, /scope/);
});

test("deny path menang", () => {
  const dir = fixture(SCOPE);
  const result = checkScopeGate({ targetDir: dir, url: "https://api.example.com/v1/private/x" });
  assert.equal(result.ok, false);
});

test("scheme berbeda ditolak", () => {
  const dir = fixture(SCOPE);
  const result = checkScopeGate({ targetDir: dir, url: "http://api.example.com/v1/users" });
  assert.equal(result.ok, false);
});

test("port non-default ditolak untuk pola https", () => {
  const dir = fixture(SCOPE);
  const result = checkScopeGate({ targetDir: dir, url: "https://api.example.com:8443/v1/users" });
  assert.equal(result.ok, false);
});