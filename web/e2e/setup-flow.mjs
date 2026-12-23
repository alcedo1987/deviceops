import assert from "node:assert/strict";
import { login } from "./phase1-flows.mjs";
import { preview } from "./phase1-fixtures.mjs";

const api = "/api/v1/ops/setup";
const consolePath = preview + "?view=enrollment&tab=fast";
const codePattern = /^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{3}-[23456789ABCDEFGHJKMNPQRSTVWXYZ]{3}$/;
const button = (page, name) => page.getByRole("button", { name, exact: true });

function call(page, path, method = "GET") {
  return page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === method);
}

async function geometry(page, field = false) {
  const sizes = await page.evaluate(isField => {
    const width = document.documentElement.clientWidth;
    const panel = document.querySelector(isField ? ".setup-card:not([hidden])" : ".fast-enrollment-card");
    const rect = panel?.getBoundingClientRect();
    const contained = rect && rect.left >= -1 && rect.right <= width + 1;
    const tables = [...document.querySelectorAll(".fast-enrollment-card .shared-table")];
    const violations = tables.reduce((count, table) => {
      const bounds = table.getBoundingClientRect();
      if (!bounds.width || !bounds.height) return count;
      return count + Number(bounds.left < -1 || bounds.right > width + 1);
    }, 0);
    const overlays = [...document.querySelectorAll("dialog[open]")];
    const outside = overlays.filter(dialog => {
      const bounds = dialog.getBoundingClientRect();
      return bounds.left < -1 || bounds.right > width + 1 || bounds.top < -1 || bounds.bottom > document.documentElement.clientHeight + 1;
    }).length;
    return { width, maxWidth: document.documentElement.scrollWidth, contained: Boolean(contained), violations, outside };
  }, field);
  assert.ok(sizes.contained, "setup content outside viewport");
  assert.ok(sizes.maxWidth <= sizes.width + 1, "horizontal document overflow");
  assert.equal(sizes.violations, 0, "table scroll basins stay in viewport");
  assert.equal(sizes.outside, 0, "dialog or drawer outside viewport");
}

export async function verifyManagement(state) {
  const { page, context, fixture, origin, role, prompts, requested } = state;
  const identity = await login(state, consolePath);
  const action = key => identity.actions.includes(key);
  assert.equal(await page.locator('meta[name="deviceops-setup"][content="1"]').count(), 1);
  await page.getByRole("table", { name: "装机安全码", exact: true }).waitFor();
  const table = page.getByRole("table", { name: "装机进度", exact: true });
  await table.waitFor();
  await geometry(page);
  assert.equal(await button(page, "生成装机安全码").count(), Number(action("setup.issue")), "issue-code action controls the button");
  assert.equal(await button(page, "上传装机包").count(), Number(action("setup.kit.upload")), "kit-upload action controls the button");
  assert.equal(await button(page, "批量批准入网").count(), Number(action("setup.approve")), "approval action controls the button");
  assert.ok(!await page.getByText("装机安全码查询随 Phase 2 开放。", { exact: true }).isVisible());
  assert.ok(!await page.getByText("原型合成数据 · 本机演示", { exact: true }).isVisible());
  if (fixture.hiddenOrgLabel && !role.global) assert.equal(await page.getByText(fixture.hiddenOrgLabel, { exact: true }).count(), 0);
  if (fixture.hiddenSessionID && !role.global) {
    const response = await context.request.get(origin + api + "/sessions/" + fixture.hiddenSessionID, { maxRedirects: 0 });
    try { assert.equal(response.status(), 404); } finally { await response.dispose(); }
  }
  const current = fixture.allowedSessionID ? table.getByRole("row").filter({
    has: page.locator('[title="' + fixture.allowedSessionID + '"]'),
  }) : table.getByRole("row").filter({ has: page.getByRole("button", { name: "查看日志", exact: true }) }).first();
  await current.waitFor();
  const log = button(current, "查看日志");
  const detail = fixture.allowedSessionID ? call(page, api + "/sessions/" + fixture.allowedSessionID) : null;
  await log.click();
  if (detail) assert.equal((await detail).status(), 200);
  const drawer = page.getByRole("dialog", { name: "装机日志", exact: false });
  await drawer.getByRole("list", { name: "五步装机日志" }).waitFor();
  assert.equal(await drawer.getByRole("listitem").count(), 5);
  await geometry(page);
  await button(drawer, "关闭").last().click();
  await drawer.waitFor({ state: "hidden" });
  assert.equal(await log.evaluate(node => node === document.activeElement), true, "return focus to log opener");
  await button(page, "按机构分组").click();
  await page.locator(".fast-enrollment-group").first().waitFor();
  await geometry(page);
  await button(page, "平铺列表").click();
  if (action("setup.issue")) {
    await button(page, "生成装机安全码").click();
    const dialog = page.getByRole("dialog", { name: "生成装机安全码" });
    await dialog.waitFor();
    assert.equal(await dialog.getByRole("spinbutton", { name: "有效期（分钟）" }).inputValue(), "15");
    await dialog.getByRole("combobox", { name: "审批策略" }).click();
    assert.equal(await page.getByRole("option", { name: "自动批准", exact: true }).count(),
      Number(identity.scopes["setup.issue"].global), "automatic approval requires global issue-code authority");
    await page.keyboard.press("Escape");
    await geometry(page);
    await button(dialog, "取消").click();
  }
  assert.equal(prompts.length, 0);
  assert.equal(requested.filter(row => row.method !== "GET" && row.path.startsWith(api)).length, 0);
}

async function chooseOrganization(page, label, id) {
  const dialog = page.getByRole("dialog").last();
  if (id) assert.match(id, /^[a-f0-9]{64}$/);
  await dialog.getByRole("searchbox", { name: "搜索设备组织" }).fill(id ? "A" : label);
  const item = id ? dialog.locator('[data-organization-row="' + id + '"] > .shared-org-row > [data-org-choose]') :
    dialog.getByRole("button", { name: label, exact: true });
  await item.click();
  await button(dialog, "确定选择").click();
}

export async function issueViaConsole(state, uploadFirst = false) {
  const { page, fixture } = state;
  await button(page, "生成装机安全码").click();
  const dialog = page.getByRole("dialog", { name: "生成装机安全码" });
  await button(dialog, "请选择目标设备组织").click();
  await chooseOrganization(page, fixture.allowedOrgLabel, fixture.allowedOrgID);
  if (uploadFirst && fixture.upload) {
    await button(dialog, "上传新装机包").click();
    const upload = page.getByRole("dialog", { name: "上传装机包", exact: true });
    await upload.getByLabel("选择发布制品").setInputFiles({
      name: fixture.upload.name, mimeType: "application/octet-stream", buffer: Buffer.from(fixture.upload.bytes, "base64"),
    });
    await upload.getByLabel("制品版本").fill(fixture.upload.version);
    await upload.getByLabel("制品签名（Base64URL）").fill(fixture.upload.signature);
    await upload.getByText("SHA-256 已计算", { exact: true }).waitFor();
    const uploadReceipt = call(page, api + "/kits", "POST");
    await button(upload, "确认上传").click();
    assert.equal((await uploadReceipt).status(), 201);
    await dialog.getByText("装机包已入库并选中。", { exact: true }).waitFor();
    await button(dialog, "按终端系统自动匹配（推荐）").click();
  }
  const receiptWait = call(page, api + "/codes", "POST");
  await button(dialog, "确认生成").click();
  assert.equal((await receiptWait).status(), 201);
  const receipt = page.getByRole("dialog", { name: "装机安全码已签发" });
  const code = await receipt.getByText(codePattern).innerText();
  assert.ok(codePattern.test(code), "one-time code display format");
  await geometry(page);
  await button(receipt, "完成").click();
  await receipt.waitFor({ state: "hidden" });
  assert.equal(await page.getByText(code, { exact: true }).count(), 0, "code retained in management DOM");
  return code;
}

export async function approveViaConsole(state) {
  const { page, fixture } = state;
  const single = fixture.pending ?? (fixture.pendingSessionID ? {
    id: fixture.pendingSessionID, shortCode: fixture.pendingShortCode, overrideOrgLabel: fixture.overrideOrgLabel,
  } : null);
  if (single) {
    const row = page.getByRole("row").filter({ has: page.locator('[title="' + single.id + '"]') });
    await button(row, "批准入网").click();
    const dialog = page.getByRole("dialog", { name: "核对并批准入网" });
    if (single.overrideOrgLabel) {
      await button(dialog, "修改组织归属").click();
      await chooseOrganization(page, single.overrideOrgLabel, fixture.overrideOrgID);
    }
    await dialog.getByLabel("设备端短码").fill(single.shortCode);
    await dialog.getByLabel("处理原因").fill("隔离浏览器验证");
    const approval = call(page, api + "/sessions/approve", "POST");
    await button(dialog, "确认批准").click();
    assert.equal((await approval).status(), 200);
    await row.getByText("已批准 · 等首条认证心跳", { exact: true }).waitFor();
    assert.equal(await row.getByText("已完成", { exact: true }).count(), 0);
  }
  const batch = fixture.batch ?? [];
  if (batch.length) {
    for (const item of batch) await page.getByRole("row").filter({
      has: page.locator('[title="' + item.id + '"]'),
    }).getByRole("checkbox").check();
    await button(page, "批量批准入网").click();
    const dialog = page.getByRole("dialog", { name: "批量批准入网" });
    for (const item of batch) await dialog.locator('input[name="short_code:' + item.id + '"]').fill(item.shortCode);
    await dialog.getByLabel("处理原因").fill("隔离验证逐项设备短码");
    await geometry(page);
    const response = call(page, api + "/sessions/approve", "POST");
    await button(dialog, "确认批准").click();
    assert.equal((await response).status(), 200);
    for (const item of batch) await page.getByRole("row").filter({
      has: page.locator('[title="' + item.id + '"]'),
    }).getByText("已批准 · 等首条认证心跳", { exact: true }).waitFor();
  }
}

export async function verifyPublic(state, platform, code) {
  const { page, origin, requested, fixture } = state;
  const document = await page.goto(origin + "/setup");
  assert.equal(document.status(), 200);
  const headers = document.headers();
  for (const [header, value] of [["cache-control", "no-store"], ["referrer-policy", "no-referrer"],
    ["x-content-type-options", "nosniff"], ["x-frame-options", "DENY"]]) assert.equal(headers[header], value);
  const csp = headers["content-security-policy"] || "";
  for (const policy of ["default-src 'none'", "script-src 'self'", "connect-src 'self'", "form-action 'self'", "frame-ancestors 'none'"]) {
    assert.ok(csp.includes(policy), "setup CSP missing required directive");
  }
  assert.ok(!/unsafe-inline|unsafe-eval/.test(csp));
  assert.ok(headers["permissions-policy"]);
  await page.getByRole("heading", { name: "输入装机安全码" }).waitFor();
  await geometry(page, true);
  assert.equal(await page.locator('script[src^="/dashboard"], a[href^="/dashboard"]').count(), 0);
  if (code) {
    await page.getByRole("textbox", { name: "装机安全码", exact: true }).fill(code);
    await page.getByRole("combobox", { name: "终端平台", exact: true }).selectOption(platform);
    const response = call(page, "/setup/api/redeem", "POST");
    const firstStatus = page.waitForResponse(reply => new URL(reply.url()).pathname.startsWith("/setup/api/status/"));
    await button(page, "验证安全码").click();
    assert.equal((await response).status(), 201);
    const download = page.waitForEvent("download");
    await button(page, platform === "android" ? "下载 APK" : "下载引导文件").click();
    const file = await download;
    assert.equal(await file.failure(), null, "setup attachment download did not complete");
    if (platform === "android") {
      assert.match(file.suggestedFilename(), /\.apk$/i);
      const pairing = page.getByLabel("Android 配对回执");
      await pairing.waitFor();
      const valid = await pairing.evaluate(input => {
        const data = JSON.parse(input.value);
        return /^[a-f0-9-]{36}$/.test(data.install_session_id) && /^[A-Za-z0-9_-]{43,64}$/.test(data.pairing_ticket);
      });
      assert.ok(valid, "missing explicitly bound Android pairing receipt");
      if (fixture.androidKitName) assert.equal(file.suggestedFilename(), fixture.androidKitName);
      if (fixture.androidKitBytesBase64) {
        const stream = await file.createReadStream();
        const chunks = [];
        for await (const chunk of stream) chunks.push(chunk);
        assert.ok(Buffer.concat(chunks).equals(Buffer.from(fixture.androidKitBytesBase64, "base64")), "installed fixture bytes changed");
      }
    } else assert.equal(file.suggestedFilename(), "deviceops-setup.json");
    assert.equal((await firstStatus).status(), 200);
    assert.equal(await page.locator("#setup-steps li").count(), 5);
    assert.equal(await page.locator('#setup-steps li[data-stage="complete"][data-complete="true"]').count(), 0);
    assert.equal(await page.locator("#setup-code").inputValue(), "");
    await geometry(page, true);
    await button(page, "清除本页会话").click();
    assert.equal(await page.locator("#setup-pairing").inputValue(), "");
  }
  for (const row of requested) {
    assert.ok(row.path === "/setup" || row.path.startsWith("/setup/"), "public page fetched outside the setup namespace");
    assert.ok(!row.cookie, "public fetch sent cookies");
    assert.equal(row.search, "", "public fetch put state in query string");
  }
}

export async function verifyForbiddenSetupCookie(state, entry) {
  const { origin, page, context, permitConsoleHTTPError } = state;
  assert.ok(["share", "service", "noScope"].includes(entry.kind) &&
    typeof entry.name === "string" && typeof entry.value === "string" && entry.value.length > 0);
  assert.equal(entry.expect, entry.kind === "noScope" ? 403 : 401);
  const document = await page.goto(origin + "/setup");
  assert.equal(document.status(), 200);
  await context.addCookies([{ name: entry.name, value: entry.value, url: origin, httpOnly: true, secure: true, sameSite: "Strict" }]);
  const target = api + "/sessions";
  permitConsoleHTTPError(target, entry.expect);
  const pending = call(page, target);
  await page.evaluate(path => { setTimeout(() => location.assign(path), 0); }, target);
  const response = await pending;
  const headers = await response.request().allHeaders();
  assert.ok(headers.cookie?.split(";").some(value => value.trim().startsWith(entry.name + "=")),
    "synthetic denied cookie did not reach the setup management request");
  assert.equal(response.status(), entry.expect);
  assert.equal(response.headers()["x-deviceops-management-write"], undefined);
  const body = await response.json();
  assert.ok(typeof body?.error === "string" && !("session" in body) && !("items" in body) && !("total" in body), "setup management disclosed business data");
}
