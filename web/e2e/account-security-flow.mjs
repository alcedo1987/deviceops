import assert from "node:assert/strict";

export const accountSessionsPath = "/api/v1/ops/auth/sessions";
export const accountPasswordPath = "/api/v1/ops/auth/password";
const dashboardCookie = "dashboard_auth_token_v1";
const profile = "/dashboard/recovery-preview?view=profile";
const whoami = "/api/v1/ops/auth/whoami";

const button = (scope, name) => scope.getByRole("button", { name, exact: true });
export function expectedPasswordConsoleError(path, text) {
  return path === accountPasswordPath && /^Failed to load resource: the server responded with a status of 422\b/.test(text);
}

export async function fillPassword(input, value) {
  try { await input.fill(value); }
  catch { throw new Error("Could not fill the synthetic password fixture"); }
}

async function login(page, origin, username, password) {
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(profile));
  await page.locator('input[name="username"]').fill(username);
  await fillPassword(page.locator('input[name="password"]'), password);
  await button(page, "登录").click();
  await page.waitForURL(origin + profile);
  await page.getByText("当前会话", { exact: true }).waitFor();
}

async function status(context, origin, path, expected) {
  const response = await context.request.get(origin + path, { maxRedirects: 0 });
  try {
    assert.equal(response.status(), expected, path);
    if (expected === 200) return await response.json();
  } finally { await response.dispose(); }
}

async function cookies(context) {
  const values = (await context.cookies()).filter(cookie => cookie.name === dashboardCookie);
  assert.deepEqual(values.map(cookie => cookie.path).sort(), ["/api/v1/ops", "/dashboard"]);
  assert.ok(values.every(cookie => cookie.httpOnly && cookie.sameSite === "Lax"));
  assert.ok(values[0].value === values[1].value, "the two paths use the same credential");
  return values;
}

function waitResponse(page, method, path) {
  return page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === method);
}

async function proveRotation({ page, context, origin, peer, beforeList, before, save, permit }) {
  permit("POST", accountPasswordPath);
  const accepted = waitResponse(page, "POST", accountPasswordPath);
  const authorityRead = waitResponse(page, "GET", whoami);
  const sessionsRead = waitResponse(page, "GET", accountSessionsPath);
  await save.click();
  const updated = await accepted;
  assert.equal(updated.status(), 200);
  assert.deepEqual(await updated.json(), { changed: true, revoked_sessions: beforeList.total - 1, session_rotated: true });
  assert.equal((await authorityRead).status(), 200);
  const rebound = await sessionsRead;
  assert.equal(rebound.status(), 200);
  const reboundList = await rebound.json();
  assert.equal(reboundList.total, 1);
  assert.ok(reboundList.current_session_id !== beforeList.current_session_id, "the mounted list reread with the rotated session");
  await page.getByText("口令已修改，其他登录会话已下线。", { exact: true }).waitFor();
  await page.getByText("当前会话", { exact: true }).waitFor();
  assert.equal(await button(page, "下线").count(), 0);
  const after = await cookies(context);
  assert.ok(after.every(cookie => cookie.value !== before.find(old => old.path === cookie.path).value),
    "both cookie paths rotated");
  await status(peer, origin, whoami, 401);
  return reboundList;
}

export async function checkMatrixAccountRotation({ page, context, newPeerContext, origin, username, password, nextPassword, permit, checkpoint }) {
  const peer = await newPeerContext();
  try {
    let loggedIn;
    try {
      loggedIn = await peer.request.post(origin + "/login", {
        form: { username, password, redirect: profile }, maxRedirects: 0,
      });
    } catch { throw new Error("Could not create the isolated peer browser session"); }
    try { assert.equal(loggedIn.status(), 302); }
    finally { await loggedIn.dispose(); }
    await status(peer, origin, whoami, 200);
    const peerSession = (await status(peer, origin, accountSessionsPath, 200)).current_session_id;
    const document = await page.goto(origin + profile);
    assert.equal(document.status(), 200);
    await page.getByText("当前会话", { exact: true }).waitFor();
    const beforeList = await status(context, origin, accountSessionsPath, 200);
    assert.ok(beforeList.sessions.some(row => row.session_id === peerSession && !row.current));
    const before = await cookies(context);
    await button(page, "修改口令").click();
    const dialog = page.getByRole("dialog", { name: "修改口令", exact: true });
    await fillPassword(dialog.getByLabel("当前口令", { exact: true }), password);
    await fillPassword(dialog.getByLabel("新口令", { exact: true }), nextPassword);
    await fillPassword(dialog.getByLabel("确认新口令", { exact: true }), nextPassword);
    await proveRotation({ page, context, origin, peer, beforeList, before, save: button(dialog, "保存口令"), permit });
    await checkpoint("account-security:matrix-rotation-and-peer-expiry");
    return { rotatedCookiePaths: 2, otherSessionExpired: 1 };
  } finally { await peer.close(); }
}

// Each runner supplies a dedicated fixture account and a guarded, isolated browser context.
export async function checkAccountSecurity({ page, context, newPeerContext, origin, username, password, permit, checkpoint }) {
  const peer = await newPeerContext();
  try {
    const peerPage = await peer.newPage();
    peerPage.setDefaultTimeout(10000);
    await login(peerPage, origin, username, password);
    await login(page, origin, username, password);
    assert.equal(await page.locator('meta[name="deviceops-profile-only"][content="1"]').count(), 1);
    assert.equal(await page.locator('meta[name="deviceops-account-security"][content="1"]').count(), 1);
    await status(context, origin, "/api/v1/ops/devices", 403);
    const original = await status(context, origin, accountSessionsPath, 200);
    const peerSession = (await status(peer, origin, accountSessionsPath, 200)).current_session_id;
    assert.equal(original.total, 2);
    assert.ok(original.sessions.some(row => row.session_id === peerSession && !row.current));
    for (const row of original.sessions) assert.deepEqual(Object.keys(row).sort(),
      ["client_ip_prefix", "client_summary", "created_at", "current", "expires_at", "kind", "last_seen_at", "session_id"]);
    await checkpoint("account-security:two-browser-sessions");

    await button(page, "下线").click();
    const revoke = page.getByRole("dialog", { name: "下线设备会话", exact: true });
    await button(revoke, "取消").click();
    await revoke.waitFor({ state: "hidden" });
    await status(peer, origin, whoami, 200);
    await button(page, "下线").click();
    const revokePath = accountSessionsPath + "/" + peerSession;
    permit("DELETE", revokePath);
    const revoked = waitResponse(page, "DELETE", revokePath);
    await button(revoke, "确认下线").click();
    assert.equal((await revoked).status(), 204);
    await page.getByText("会话已下线。", { exact: true }).waitFor();
    await status(peer, origin, whoami, 401);

    await peer.clearCookies();
    await login(peerPage, origin, username, password);
    const refreshed = waitResponse(page, "GET", accountSessionsPath);
    await page.reload();
    const pageSessions = await refreshed;
    assert.equal(pageSessions.status(), 200);
    const beforeList = await pageSessions.json();
    assert.equal(beforeList.total, 2);
    await button(page, "下线").waitFor();
    const before = await cookies(context);
    await button(page, "修改口令").click();
    const dialog = page.getByRole("dialog", { name: "修改口令", exact: true });
    const current = dialog.getByLabel("当前口令", { exact: true });
    const next = dialog.getByLabel("新口令", { exact: true });
    const confirmation = dialog.getByLabel("确认新口令", { exact: true });
    const save = button(dialog, "保存口令");
    const replacement = "合成-DeviceOps-W1a-Local-23!";
    await fillPassword(current, "Synthetic-W1a-Wrong-Only");
    await fillPassword(next, "测".repeat(25));
    await fillPassword(confirmation, "测".repeat(25));
    await dialog.getByText("75 / 72 字节", { exact: true }).waitFor();
    assert.equal(await save.isDisabled(), true);
    await fillPassword(next, replacement);
    await fillPassword(confirmation, replacement);
    permit("POST", accountPasswordPath, 422);
    const rejected = waitResponse(page, "POST", accountPasswordPath);
    await save.click();
    const rejection = await rejected;
    assert.equal(rejection.status(), 422);
    assert.equal((await rejection.json()).error, "CURRENT_PASSWORD_INVALID");
    await dialog.getByText("当前口令不正确。", { exact: true }).waitFor();
    assert.equal(await current.getAttribute("aria-invalid"), "true");
    await status(context, origin, whoami, 200);

    await fillPassword(current, password);
    const reboundList = await proveRotation({ page, context, origin, peer, beforeList, before, save, permit });
    const latest = await status(context, origin, accountSessionsPath, 200);
    assert.equal(latest.total, 1);
    assert.ok(latest.current_session_id === reboundList.current_session_id, "current session public id remains stable");
    await peerPage.bringToFront();
    await peerPage.evaluate(() => dispatchEvent(new Event("focus")));
    await peerPage.getByText("登录会话已失效。", { exact: true }).waitFor();
    await peer.clearCookies();
    await peer.addCookies(before);
    await status(peer, origin, whoami, 401);
    await status(context, origin, "/api/v1/ops/devices", 403);

    const document = await page.reload();
    assert.equal(document.status(), 200);
    await page.getByText("当前会话", { exact: true }).waitFor();
    await checkpoint("account-security:rotated-and-isolated");
    return { manuallyRevoked: 1, rotatedCookiePaths: 2, otherSessionExpired: 1, wrongPasswordFormError: 1 };
  } finally { await peer.close(); }
}
