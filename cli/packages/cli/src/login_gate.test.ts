import assert from "node:assert/strict";
import { test } from "node:test";
import {
  checkLoginStatus,
  clearValidateCache,
  ensureLoggedIn,
  logoutCurrentSession,
  validateToken,
} from "./login_gate.js";

// 构造一个 fake fetch:按预设状态码返回最小 Response,并计数调用次数。
function fakeFetch(status: number) {
  let calls = 0;
  const impl = (async () => {
    calls += 1;
    return { status, ok: status >= 200 && status < 300 } as unknown as Response;
  }) as unknown as typeof fetch;
  return { impl, get calls() { return calls; } };
}

test("validateToken caches whoami result within TTL and refetches after TTL", async () => {
  clearValidateCache();
  let clock = 1000;
  const f = fakeFetch(200);
  const opts = { fetchImpl: f.impl, now: () => clock, ttlMs: 5000 };

  assert.equal(await validateToken("tok", "http://h", opts), true);
  assert.equal(await validateToken("tok", "http://h", opts), true); // TTL 内命中缓存
  assert.equal(f.calls, 1, "TTL 内应只打一次 whoami");

  clock += 6000; // 超过 TTL
  assert.equal(await validateToken("tok", "http://h", opts), true);
  assert.equal(f.calls, 2, "超过 TTL 后应重新 whoami");
});

test("validateToken caches 401 (invalid) result too", async () => {
  clearValidateCache();
  const f = fakeFetch(401);
  const opts = { fetchImpl: f.impl, now: () => 0, ttlMs: 5000 };
  assert.equal(await validateToken("bad", "http://h", opts), false);
  assert.equal(await validateToken("bad", "http://h", opts), false);
  assert.equal(f.calls, 1, "401 也应缓存,避免重复打 whoami");
});

test("validateToken does not cache unexpected status (throws, refetches)", async () => {
  clearValidateCache();
  const f = fakeFetch(500);
  const opts = { fetchImpl: f.impl, now: () => 0, ttlMs: 5000 };
  await assert.rejects(validateToken("x", "http://h", opts), /HTTP 500/);
  await assert.rejects(validateToken("x", "http://h", opts), /HTTP 500/);
  assert.equal(f.calls, 2, "非预期状态码不缓存,每次都重试");
});

test("logoutCurrentSession clears validate cache", async () => {
  clearValidateCache();
  const f = fakeFetch(200);
  const opts = { fetchImpl: f.impl, now: () => 0, ttlMs: 60000 };
  assert.equal(await validateToken("tok", "http://h", opts), true);
  assert.equal(f.calls, 1);

  await logoutCurrentSession({
    loadToken: () => "tok",
    revoke: async () => true,
    deleteToken: () => {},
  });

  // 登出清缓存后,即便仍在 TTL 内,同 token 也会重新校验。
  assert.equal(await validateToken("tok", "http://h", opts), true);
  assert.equal(f.calls, 2, "登出后缓存应失效,需重新 whoami");
});

test("checkLoginStatus reports missing token without starting login", async () => {
  const status = await checkLoginStatus({
    loadToken: () => undefined,
    validate: async () => {
      throw new Error("validate should not run");
    },
  });

  assert.deepEqual(status, { authenticated: false, reason: "missing" });
});

test("checkLoginStatus validates persisted token", async () => {
  const valid = await checkLoginStatus({
    loadToken: () => "persisted",
    validate: async (candidate) => candidate === "persisted",
  });
  const invalid = await checkLoginStatus({
    loadToken: () => "expired",
    validate: async () => false,
  });

  assert.deepEqual(valid, { authenticated: true, token: "persisted" });
  assert.deepEqual(invalid, { authenticated: false, reason: "invalid" });
});

test("ensureLoggedIn skips login when persisted token is valid", async () => {
  let loginCalled = false;
  const token = await ensureLoggedIn({
    loadToken: () => "persisted",
    validate: async (candidate) => candidate === "persisted",
    login: async () => {
      loginCalled = true;
      return "new-token";
    },
    reachable: async () => true,
    log: () => {},
  });

  assert.equal(token, "persisted");
  assert.equal(loginCalled, false);
});

test("ensureLoggedIn prompts login when no token exists", async () => {
  let reached = false;
  let loginCalled = false;
  const token = await ensureLoggedIn({
    loadToken: () => undefined,
    validate: async (candidate) => candidate === "new-token",
    reachable: async () => {
      reached = true;
      return true;
    },
    login: async () => {
      loginCalled = true;
      return "new-token";
    },
    log: () => {},
  });

  assert.equal(token, "new-token");
  assert.equal(reached, true);
  assert.equal(loginCalled, true);
});

test("ensureLoggedIn reauthenticates when persisted token is invalid", async () => {
  const validated: string[] = [];
  const token = await ensureLoggedIn({
    loadToken: () => "expired",
    validate: async (candidate) => {
      validated.push(candidate);
      return candidate === "fresh";
    },
    reachable: async () => true,
    login: async () => "fresh",
    log: () => {},
  });

  assert.equal(token, "fresh");
  assert.deepEqual(validated, ["expired", "fresh"]);
});

test("ensureLoggedIn reports server startup guidance when login is needed but server is down", async () => {
  await assert.rejects(
    ensureLoggedIn({
      baseUrl: "http://127.0.0.1:18080",
      loadToken: () => undefined,
      validate: async () => false,
      reachable: async () => false,
      login: async () => "unused",
      log: () => {},
    }),
    /请先启动 server/
  );
});

test("logoutCurrentSession revokes server token and always deletes local token", async () => {
  let revokedToken = "";
  let deleted = false;
  const result = await logoutCurrentSession({
    loadToken: () => "persisted",
    revoke: async (token) => {
      revokedToken = token;
      return true;
    },
    deleteToken: () => {
      deleted = true;
    },
  });

  assert.deepEqual(result, { revoked: true, hadToken: true });
  assert.equal(revokedToken, "persisted");
  assert.equal(deleted, true);
});
