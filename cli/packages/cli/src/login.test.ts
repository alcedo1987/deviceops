import assert from "node:assert/strict";
import { test } from "node:test";
import { renderLoginPage, resolveCallback } from "./login.js";

test("resolveCallback ignores non-/cb paths", () => {
  assert.deepEqual(resolveCallback({ pathname: "/favicon.ico", token: "x", expired: false }), {
    kind: "not-found",
  });
});

test("resolveCallback renders friendly timeout page when expired", () => {
  // 超时优先级高于 token:旧标签即便带 token 回来也显示超时页(P3 友好页)。
  const outcome = resolveCallback({ pathname: "/cb", token: "late-token", expired: true });
  assert.equal(outcome.kind, "expired");
  if (outcome.kind === "expired") {
    assert.match(outcome.html, /登录已超时/);
    assert.match(outcome.html, /\/login/); // 引导用户回终端重新 /login
  }
});

test("resolveCallback passes token through on success", () => {
  const outcome = resolveCallback({ pathname: "/cb", token: "tok-123", expired: false });
  assert.equal(outcome.kind, "success");
  if (outcome.kind === "success") {
    assert.equal(outcome.token, "tok-123");
    assert.match(outcome.html, /登录成功/);
  }
});

test("resolveCallback reports missing token", () => {
  assert.deepEqual(resolveCallback({ pathname: "/cb", token: null, expired: false }), {
    kind: "missing-token",
  });
});

test("renderLoginPage embeds title and body in valid HTML", () => {
  const html = renderLoginPage("标题X", "<h2>正文Y</h2>");
  assert.match(html, /^<!doctype html>/);
  assert.match(html, /<title>标题X<\/title>/);
  assert.match(html, /<h2>正文Y<\/h2>/);
});
