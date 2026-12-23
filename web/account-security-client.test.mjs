import assert from "node:assert/strict";
import { test } from "node:test";
import { changeAccountPassword, readAccountSessions, revokeAccountSession } from "./account-security-client.mjs";

const uuid = "48ac3750-2ed1-4330-8824-cd1b8b759067";
const timestamp = "2026-11-25T02:00:00Z";
const row = { session_id: uuid, kind: "browser", current: true, created_at: timestamp, expires_at: timestamp,
  last_seen_at: null, client_summary: null, client_ip_prefix: null };
const page = { sessions: [row], current_session_id: uuid, page: 1, page_size: 10, total: 1 };
const paging = { page: 1, pageSize: 10 };
const json = (body, status = 200) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });

test("本人会话只发固定同源 GET 并裁剪响应字段", async t => {
  const signal = new AbortController().signal;
  t.mock.method(globalThis, "fetch", async (path, request) => {
    assert.equal(path, "/api/v1/ops/auth/sessions?page=1&page_size=10");
    assert.deepEqual(request, { method: "GET", mode: "same-origin", credentials: "same-origin", redirect: "error",
      cache: "no-store", headers: { Accept: "application/json" }, signal, body: undefined });
    return json({ ...page, sessions: [{ ...row, token_hash: "synthetic-field-outside-contract" }] });
  });
  assert.deepEqual(await readAccountSessions(paging, signal), { items: [row], total: 1 });
});

test("会话投影拒绝错页、当前标记不一致、分享类型和结构化摘要", async t => {
  for (const altered of [{ ...page, page: 2 }, { ...page, sessions: [{ ...row, current: false }] },
    { ...page, sessions: [{ ...row, kind: "share" }] }, { ...page, sessions: [{ ...row, client_summary: {} }] }]) {
    const request = t.mock.method(globalThis, "fetch", async () => json(altered));
    await assert.rejects(readAccountSessions(paging), /会话列表无法核对/);
    request.mock.restore();
  }
});

test("改密只提交契约字段并保留原字节，需要确认 Cookie 轮换回执", async t => {
  const signal = new AbortController().signal;
  const old = " Synthetic-current ";
  const next = " 合成-Synthetic-next ";
  const fixture = { changed: true, revoked_sessions: 0, session_rotated: true };
  const request = t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(path, "/api/v1/ops/auth/password");
    assert.equal(options.method, "POST");
    assert.equal(options.headers["Content-Type"], "application/json");
    assert.equal(options.signal, signal);
    assert.deepEqual(JSON.parse(options.body), { current_password: old, new_password: next, confirm_password: next });
    return json(fixture);
  });
  await changeAccountPassword(old, next, next, signal);
  fixture.session_rotated = false;
  await assert.rejects(changeAccountPassword(old, next, next, signal), /无法确认改密结果/);
  assert.equal(request.mock.callCount(), 2);
});

test("表单 422 与认证 401 分离，错误不转发服务端原文", async t => {
  let status = 422;
  t.mock.method(globalThis, "fetch", async () => json({
    error: status === 422 ? "CURRENT_PASSWORD_INVALID" : "UNAUTHORIZED", message: "synthetic private server text",
  }, status));
  await assert.rejects(changeAccountPassword("synthetic-a", "synthetic-b", "synthetic-b"),
    { status: 422, code: "CURRENT_PASSWORD_INVALID", message: "当前口令不正确。" });
  status = 401;
  await assert.rejects(readAccountSessions(paging), { status: 401, code: "UNAUTHORIZED" });
});

test("吊销拒绝构造路径并只接受 no-store 204", async t => {
  let cache = "no-store";
  const request = t.mock.method(globalThis, "fetch", async (path, options) => {
    assert.equal(path, "/api/v1/ops/auth/sessions/" + uuid);
    assert.equal(options.method, "DELETE");
    assert.equal(options.body, undefined);
    return new Response(null, { status: 204, headers: { "Cache-Control": cache } });
  });
  assert.throws(() => revokeAccountSession("../password"), /会话引用无效/);
  assert.equal(request.mock.callCount(), 0);
  await revokeAccountSession(uuid);
  cache = "public";
  await assert.rejects(revokeAccountSession(uuid), /响应无法核对/);
});
