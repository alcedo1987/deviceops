import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { chromium } from "playwright-core";
import { login } from "./phase1-flows.mjs";
import { ops, preview, roles, viewports } from "./phase1-fixtures.mjs";

const fixture = JSON.parse(process.env.DEVICEOPS_CONFIG_BROWSER_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_CONFIG_BROWSER_PASSWORD;
const api = "/api/v1/ops/config-deployments";
const operations = ops + "/operation-requests";
const policy = ops + "/operation-review/policy";
const approvals = preview + "?view=operations&tab=approvals";
const filesAPI = ops + "/catalog/files";
const privateUploadName = "w2c-private-browser.json";
const westOperator = { ...roles.operator, key: "westOperator", grantValue: "B", label: "restricted west operator" };
const configHref = preview + "?view=release&tab=config";
const detailHref = id => configHref + "&config_task_id=" + id;
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (scope, name) => scope.getByRole("heading", { name, exact: true });
const dialog = (scope, name) => scope.getByRole("dialog", { name, exact: true });
const reason = "C-2 离线合成浏览器核验";
const results = { matrix: [], runtime: 0, business: 0, digestOnly: 0, verifiedDiff: 0, rollback: 0,
  rollbackConflict: 0, scopeDenied: 0, profileOnly: 0, credentials: 0, ota: 0, externalRequests: 0, cspViolations: 0,
  legacyInline: 0, legacyUpload: 0, crossOrgPrivateHidden: 0, crossOrgPrivateDenied: 0, catalogLinksHidden: 0,
  nativeModes: 0, agentModes: 0 };

async function call(page, path, method = "GET", body) {
  return page.evaluate(async ({ path, method, body }) => {
    const response = await fetch(path, { method, mode: "same-origin", credentials: "same-origin", cache: "no-store",
      redirect: "error", ...(body ? { headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(body) } : {}) });
    const text = await response.text();
    let payload;
    try { payload = JSON.parse(text); } catch { payload = text; }
    return { status: response.status, body: payload };
  }, { path, method, body });
}

async function responded(page, path, status, trigger) {
  const reply = page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === "POST");
  reply.catch(() => {});
  await trigger();
  const response = await reply;
  const body = await response.json();
  assert.equal(response.status(), status, `${path} ${body.error ?? ""}`);
  return body;
}

async function geometry(page) {
  const value = await page.evaluate(() => {
    const visible = node => node.getClientRects().length && getComputedStyle(node).visibility === "visible";
    const workspace = document.querySelector("dialog[open]") || document.querySelector(".rp-config-workspace");
    const tables = [...workspace.querySelectorAll(".shared-table")].filter(visible).map(element => {
      const before = element.scrollLeft;
      element.scrollLeft = Math.max(0, element.scrollWidth - element.clientWidth);
      const scrolled = element.scrollLeft;
      element.scrollLeft = before;
      return { client: element.clientWidth, scroll: element.scrollWidth, scrolled, overflowX: getComputedStyle(element).overflowX };
    });
    const nodes = [...workspace.querySelectorAll("button")].filter(visible);
    const rects = nodes.map(node => node.getBoundingClientRect());
    let overlap = 0;
    for (let i = 0; i < rects.length; i++) {
      for (let j = i + 1; j < rects.length; j++) {
        const a = rects[i], b = rects[j];
        if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
            Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) overlap++;
      }
    }
    const width = document.documentElement.clientWidth;
    return { width, overflow: Math.max(0, document.documentElement.scrollWidth - width, document.body.scrollWidth - width),
      overlap, outside: rects.filter(rect => rect.left < -1 || rect.right > width + 1).length, tables };
  });
  assert.equal(value.overflow, 0, "document horizontal overflow");
  assert.equal(value.overlap, 0, "overlapping controls");
  assert.equal(value.outside, 0, "controls outside visible width");
  for (const table of value.tables) {
    assert.match(table.overflowX, /^(?:auto|scroll)$/);
    if (table.scroll > table.client) assert.ok(table.scrolled > 0, "local table scroll path");
  }
  return value;
}

async function openRole(browser, viewport, role, work, origin = fixture.baseURL, entry = configHref) {
  const context = await browser.newContext({ viewport, serviceWorkers: "block" });
  const external = [], errors = [], requests = [];
  const csp = [];
  await context.exposeBinding("__countC2CSP", (_source) => csp.push("violation"));
  await context.addInitScript(() => {
    window.addEventListener("securitypolicyviolation", () => { void globalThis.__countC2CSP(); });
  });
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    external.push(url.origin);
    return route.abort();
  });
  const page = await context.newPage();
  page.on("pageerror", error => errors.push(error.message));
  page.on("request", request => requests.push({ path: new URL(request.url()).pathname, method: request.method() }));
  const state = { context, page, viewport, role, requests, fixture, password, origin };
  try {
    await login(state, role.key === "profileOnly" ? preview + "?view=profile" : entry);
    return await work(state);
  } finally {
    await context.close();
    results.externalRequests += external.length;
    results.cspViolations += csp.length;
    assert.deepEqual(external, [], `${role.label} external requests`);
    assert.deepEqual(csp, [], `${role.label} CSP violations`);
    assert.deepEqual(errors, [], `${role.label} page errors`);
  }
}

async function chooseDevice(wizard, id) {
  try {
    await wizard.getByRole("checkbox", { name: new RegExp(id) }).check({ timeout: 4500 });
  } catch (error) {
    const diagnostic = await wizard.getByRole("alert").allTextContents();
    throw new Error(`Expected a synthetic device choice (${diagnostic.join("; ")})`, { cause: error });
  }
}

async function confirm(page, text = reason, business = false) {
  const pane = dialog(page, "核对配置预检");
  await pane.getByLabel("下发原因").fill(text);
  await pane.getByRole("checkbox", { name: "已核对目标设备、跳过结果和预检摘要" }).check();
  if (business) {
    const operations = "/api/v1/ops/operation-requests";
    await responded(page, operations + "/preview", 200, () => button(pane, "核对复核方式").click());
    assert.equal(await pane.getByTestId("operation-mode").getAttribute("data-mode"), "self_confirm");
    const order = await responded(page, operations, 202, () => pane.getByTestId("operation-submit").click());
    assert.equal(order.state, "awaiting_confirmation");
    assert.equal(await pane.getByLabel("确认说明", { exact: true }).inputValue(), text);
    const receipt = await responded(page, operations + "/" + order.request_id + "/confirm", 202,
      () => pane.getByTestId("operation-confirm").click());
    assert.equal(receipt.request_id, order.request_id);
    const detail = await call(page, operations + "/" + order.request_id);
    assert.equal(detail.status, 200);
    const task = detail.body.domain_receipt?.config_task_id;
    assert.match(task, /^[a-f0-9-]{36}$/);
    await page.waitForURL(url => url.pathname === preview && url.searchParams.get("config_task_id") === task);
    await heading(page, "配置下发详情").waitFor();
    const domain = await call(page, api + "/" + task);
    assert.equal(domain.status, 200);
    assert.equal(domain.body.task?.reason ?? domain.body.reason, text);
    return task;
  }
  const data = await responded(page, api, 202, () => button(pane, "确认下发").click());
  assert.equal(data.reason, text);
  await page.waitForURL(url => url.pathname === preview && url.searchParams.get("config_task_id") === data.task_id);
  await heading(page, "配置下发详情").waitFor();
  return data.task_id;
}

async function targetTable(page, id, state) {
  const table = page.getByRole("table", { name: "设备回执", exact: true });
  const row = table.getByRole("row").filter({ hasText: id });
  try {
    await row.getByText(state, { exact: true }).waitFor({ timeout: 12000 });
  } catch (error) {
    const task = new URL(page.url()).searchParams.get("config_task_id");
    const actual = await call(page, `${api}/${task}/targets`);
    const phases = actual.body.items?.map(({ state, phase, error_code }) => ({ state, phase, error_code }));
    const tables = await page.getByRole("table").allTextContents();
    throw new Error(`Expected ${state}; targets HTTP ${actual.status} ${JSON.stringify(phases)}, tables ${JSON.stringify(tables)}`, { cause: error });
  }
  return row;
}

async function runtimeViaConsole(page) {
  const options = await call(page, api + "/options");
  assert.equal(options.status, 200, `options ${options.body.error ?? ""}`);
  assert.ok(options.body.devices.some(row => row.device_id === fixture.deviceID && row.runtime_supported));
  await button(page, "新建运行参数任务").click();
  const wizard = dialog(page, "新建运行参数任务");
  await chooseDevice(wizard, fixture.deviceID);
  await wizard.getByRole("checkbox", { name: /Agent 日志级别/ }).check();
  await wizard.getByRole("combobox", { name: "Agent 日志级别", exact: true }).selectOption({ label: "warn" });
  await responded(page, api + "/previews", 201, () => button(wizard, "执行预检").click());
  const review = dialog(page, "核对配置预检");
  await review.locator("summary").filter({ hasText: fixture.deviceID }).click();
  await review.getByRole("cell", { name: '"info"', exact: true }).waitFor();
  await review.getByRole("cell", { name: '"warn"', exact: true }).waitFor();
  const id = await confirm(page);
  await targetTable(page, fixture.deviceID, "参数已应用");
  results.runtime++;
  return id;
}

async function businessViaConsole(page, { content, verified, includeMac, mode, upload = false }) {
  await page.goto(fixture.baseURL + configHref);
  await button(page, "新建业务配置文件任务").click();
  const wizard = dialog(page, "新建业务配置文件任务");
  await chooseDevice(wizard, fixture.deviceID);
  if (includeMac) {
    await wizard.getByText(/macOS · 当前不支持此类型/).waitFor();
    await chooseDevice(wizard, fixture.macDeviceID);
  }
  const optionsQuery = new URLSearchParams([fixture.deviceID, ...(includeMac ? [fixture.macDeviceID] : [])]
    .map(deviceID => ["device_id", deviceID]));
  const options = await call(page, api + "/options?" + optionsQuery);
  assert.equal(options.status, 200, `business options ${options.body.error ?? ""}`);
  assert.ok(options.body.profiles.some(profile => profile.id === fixture.profileID), "scoped business profile is selectable");
  await wizard.getByLabel("业务配置档案", { exact: true }).selectOption(fixture.profileID);
  await wizard.getByLabel("登记路径", { exact: true }).selectOption({ label: "settings.json" });
  await wizard.getByLabel("生效方式", { exact: true }).selectOption(mode);
  if (mode !== "reboot_required") await wizard.getByLabel("登记服务", { exact: true }).selectOption({ label: "browser-config.service" });
  await wizard.getByLabel("配置来源", { exact: true }).selectOption(upload ? "upload" : "text");
  let uploaded;
  if (upload) {
    assert.equal(options.body.file_scopes[0].mode, "legacy_global");
    await wizard.getByLabel("文件分区", { exact: true }).selectOption({ label: "全局私有（仅全局管理员）" });
    await wizard.getByLabel("本地配置文件", { exact: true }).setInputFiles({
      name: privateUploadName, mimeType: "application/json", buffer: Buffer.from(content),
    });
    uploaded = await responded(page, filesAPI, 201, () => button(wizard, "上传配置制品").click());
    assert.equal(uploaded.scope_mode, "legacy_global");
    assert.equal(uploaded.purpose, "business_config");
    await wizard.getByRole("status").getByText(new RegExp(privateUploadName)).waitFor();
    results.legacyUpload++;
  } else {
    await wizard.getByLabel("在线配置内容").fill(content);
  }
  await responded(page, api + "/previews", 201, () => button(wizard, "执行预检").click());
  const review = dialog(page, "核对配置预检");
  const device = review.locator("details").filter({ hasText: fixture.deviceID });
  await device.locator("summary").click();
  if (verified) {
    const diff = device.getByLabel("已核对的文本差异");
    await diff.getByText(/<b>literal<\/b>/).waitFor();
    assert.equal(await diff.locator("b").count(), 0, "configuration is rendered as literal text");
    results.verifiedDiff++;
  } else {
    await device.getByText(/文本不可预览/).waitFor();
    assert.equal(await device.getByLabel("已核对的文本差异").count(), 0);
    results.digestOnly++;
  }
  if (includeMac) await review.locator("summary").filter({ hasText: fixture.macDeviceID }).getByText("设备不支持或当前不可用").waitFor();
  // An exact match regresses byte-substring routing. The quoted text covers
  // a normal reason that mentions the proof field in prose.
  const id = await confirm(page, upload ? 'C-2 核对 "preview_proof" 字段说明' : "preview_proof", true);
  await targetTable(page, fixture.deviceID, mode === "reboot_required" ? "待设备重启生效" : "已生效");
  results.business++;
  if (uploaded) return { id, fileId: uploaded.file_id };
  const fileQuery = new URLSearchParams({ purpose: "business_config", scope_mode: "legacy_global" });
  const catalog = await call(page, filesAPI + "?" + fileQuery);
  assert.equal(catalog.status, 200);
  const inline = catalog.body.files.find(file => file.sha256 === createHash("sha256").update(content).digest("hex"));
  assert.equal(inline?.scope_mode, "legacy_global");
  results.legacyInline++;
  return { id, fileId: inline.file_id };
}

async function setConfigReviewMode(page, mode) {
  const { status, body: p } = await call(page, policy);
  assert.equal(status, 200);
  const changed = await call(page, policy, "PUT", {
    expected_policy_version: p.policy_version, expected_authz_version: p.authz_version, reason,
    defaults: p.defaults.map(row => row.kind === "config_file_deploy" ? { ...row, mode } : row),
    rules: p.rules ?? [], protection_sets: p.protection_sets ?? [],
  });
  assert.equal(changed.status, 200, JSON.stringify(changed.body));
}

async function prepareStep5CConfigInWizard(page, value) {
  await page.goto(fixture.baseURL + configHref);
  await button(page, "新建业务配置文件任务").click();
  const wizard = dialog(page, "新建业务配置文件任务");
  await chooseDevice(wizard, fixture.deviceID);
  await wizard.getByLabel("业务配置档案", { exact: true }).selectOption(fixture.profileID);
  await wizard.getByLabel("登记路径", { exact: true }).selectOption({ label: "settings.json" });
  await wizard.getByLabel("生效方式", { exact: true }).selectOption("hot_reload");
  await wizard.getByLabel("登记服务", { exact: true }).selectOption({ label: "browser-config.service" });
  await wizard.getByLabel("配置来源", { exact: true }).selectOption("text");
  await wizard.getByLabel("在线配置内容").fill(JSON.stringify({ state: value }) + "\n");
  const result = await responded(page, api + "/previews", 201, () => button(wizard, "执行预检").click());
  assert.match(result.preview_id, /^[a-f0-9-]{36}$/);
  return result;
}

async function approveStep5CConfig(checker, order, frozenPreview) {
  await checker.getByTestId("operation-request-" + order.request_id).click();
  const drawer = checker.getByTestId("operation-approval-drawer");
  const target = drawer.getByTestId("operation-target-change-" + fixture.deviceID);
  await target.getByText(fixture.deviceID, { exact: true }).waitFor();
  const frozen = frozenPreview.targets.find(row => row.device_id === fixture.deviceID);
  assert.match(frozen.baseline_sha256, /^[a-f0-9]{64}$/);
  assert.match(frozen.target_sha256, /^[a-f0-9]{64}$/);
  await target.getByText(frozen.baseline_sha256, { exact: true }).waitFor();
  await target.getByText(frozen.target_sha256, { exact: true }).waitFor();
  const page = await call(checker, operations + "/" + order.request_id + "/targets?limit=1");
  assert.equal(page.status, 200);
  assert.deepEqual(page.body.device_ids, [fixture.deviceID]);
  assert.deepEqual(page.body.target_changes, [{ device_id: fixture.deviceID, state: "eligible",
    baseline_sha256: frozen.baseline_sha256, target_sha256: frozen.target_sha256 }]);
  await drawer.getByText(/标准 30 分钟/).waitFor();
  await drawer.getByTestId("operation-approval-reason").fill(reason);
  const receipt = await responded(checker, operations + "/" + order.request_id + "/decision", 202,
    () => drawer.getByTestId("operation-approval-approve").click());
  assert.equal(receipt.state, "queued");
}

async function startStep5CConfig(page, checker, mode, source) {
  const prior = await prepareStep5CConfigInWizard(page, "5c-" + source + "-" + mode);
  let surface;
  if (source === "native") {
    surface = dialog(page, "核对配置预检");
    await surface.getByLabel("下发原因").fill(reason);
    await surface.getByRole("checkbox", { name: "已核对目标设备、跳过结果和预检摘要" }).check();
    await responded(page, operations + "/preview", 200, () => button(surface, "核对复核方式").click());
  } else {
    const seeded = await call(page, ops + "/__step5c_config_fixture/candidate", "POST", {
      preview_id: prior.preview_id, preview_sha256: prior.preview_sha256,
    });
    assert.equal(seeded.status, 201, JSON.stringify(seeded.body));
    const thread = seeded.body.thread_id;
    assert.match(thread, /^[a-f0-9-]{36}$/);
    const turns = await call(page, ops + "/jarvis/agent/threads/" + thread + "/turns?limit=20");
    assert.equal(turns.status, 200, JSON.stringify(turns.body));
    assert.deepEqual(turns.body.items?.map(turn => turn.result_payload),
      [{ operation_candidate_kind: "config_file_deploy" }], "typed history source projection");
    const identity = await call(page, ops + "/auth/whoami");
    for (const action of ["agent.thread.read", "operation.config_file_deploy.draft.create",
      "agent.action_draft.create", "agent.action_draft.confirm"]) {
      assert.ok(identity.body.actions?.includes(action), action);
    }
    const previewResponse = page.waitForResponse(response => new URL(response.url()).pathname === operations + "/preview" &&
      response.request().method() === "POST");
    previewResponse.catch(() => {});
    await page.goto(fixture.baseURL + preview + "?view=agent&id=" + thread);
    surface = page.getByTestId("agent-operation-card");
    await surface.waitFor();
    const outcome = await previewResponse;
    assert.equal(outcome.status(), 200, await outcome.text());
  }
  await surface.getByTestId("operation-mode").waitFor();
  assert.equal(await surface.getByTestId("operation-mode").getAttribute("data-mode"), mode);
  const order = await responded(page, operations, 202, () => surface.getByTestId("operation-submit").click());
  if (mode === "dual_review") {
    assert.equal(order.state, "awaiting_review");
    await approveStep5CConfig(checker, order, prior);
  } else if (mode === "self_confirm") {
    assert.equal(order.state, "awaiting_confirmation");
    await surface.getByLabel("确认说明", { exact: true }).fill(reason);
    const confirmed = await responded(page, operations + "/" + order.request_id + "/confirm", 202,
      () => surface.getByTestId("operation-confirm").click());
    assert.equal(confirmed.state, "queued");
  } else {
    assert.equal(order.state, "queued");
  }
  const detail = await call(page, operations + "/" + order.request_id);
  assert.equal(detail.status, 200);
  assert.equal(detail.body.source, source === "agent" ? "agent_draft" : source);
  const task = detail.body.domain_receipt?.config_task_id;
  assert.match(task, /^[a-f0-9-]{36}$/);
  await page.goto(fixture.baseURL + detailHref(task));
  await targetTable(page, fixture.deviceID, "已生效");
}

async function step5CConfigModes(browser) {
  let nativeModes = 1; // Both inherited native runs prove self_confirm.
  let agentModes = 0;
  const checkerRole = { key: "checker", label: "isolated Step 5C configuration reviewer" };
  await openRole(browser, viewports[0], checkerRole, async ({ page: checker }) => {
    await openRole(browser, viewports[0], roles.admin, async ({ page: maker }) => {
      for (const mode of ["direct", "self_confirm", "dual_review"]) {
        await setConfigReviewMode(maker, mode);
        if (mode !== "self_confirm") {
          await startStep5CConfig(maker, checker, mode, "native");
          nativeModes++;
        }
        await startStep5CConfig(maker, checker, mode, "agent");
        agentModes++;
      }
    });
  }, fixture.reviewerURL, approvals);
  return { nativeModes, agentModes };
}

async function checkWestPrivateFiles(page, privateIds) {
  const options = await call(page, api + "/options?" + new URLSearchParams({ device_id: fixture.otherDeviceID }));
  assert.equal(options.status, 200);
  const profile = options.body.profiles.find(item => item.id === fixture.westProfileID);
  assert.ok(profile, "restricted account can select its own business profile");
  const settings = profile.paths.find(item => item.label === "settings.json");
  const common = { kind: "business_config", device_ids: [fixture.otherDeviceID], profile_id: profile.id,
    profile_revision: profile.revision, path_option_id: settings.id, activation_mode: "reboot_required" };
  for (const fileId of privateIds) {
    assert.equal(options.body.files.some(file => file.id === fileId), false);
    results.crossOrgPrivateHidden++;
    const response = await call(page, api + "/previews", "POST", { ...common, file_id: fileId });
    assert.equal(response.status, 404);
    assert.equal(response.body.error, "CONFIG_NOT_FOUND");
    assert.equal(Object.hasOwn(response.body, "targets"), false);
    results.crossOrgPrivateDenied++;
  }
}

async function checkCatalogWithoutDownloads(page) {
  await page.goto(fixture.baseURL + preview + "?view=files&tab=published&purpose=business_config");
  const table = page.getByRole("table", { name: "制品", exact: true });
  const row = table.getByRole("row").filter({ hasText: privateUploadName });
  await row.getByText(privateUploadName, { exact: true }).waitFor();
  assert.equal(await row.locator("a[download]").count(), 0);
  results.catalogLinksHidden++;
  await button(row, "详情").click();
  const drawer = dialog(page, privateUploadName);
  await drawer.getByText("SHA-256", { exact: true }).waitFor();
  assert.equal(await drawer.getByRole("link", { name: "下载", exact: true }).count(), 0);
  results.catalogLinksHidden++;
}

async function createHidden(page) {
  const posted = await call(page, api + "/previews", "POST", { kind: "runtime_parameters", device_ids: [fixture.otherDeviceID],
    selected_keys: ["agent_log_level"], parameters: { agent_log_level: "error" } });
  assert.equal(posted.status, 201);
  assert.equal(posted.body.targets[0].status, "READY");
  const task = await call(page, api, "POST", { preview_id: posted.body.preview_id, preview_sha256: posted.body.preview_sha256,
    idempotency_key: randomUUID(), reason });
  assert.equal(task.status, 202);
  await page.goto(fixture.baseURL + detailHref(task.body.task_id));
  await targetTable(page, fixture.otherDeviceID, "参数已应用");
  return task.body.task_id;
}

async function rollbackViaConsole(page, id) {
  const row = await targetTable(page, fixture.deviceID, "待设备重启生效");
  const prior = await call(page, `${api}/${id}/targets`);
  assert.equal(prior.status, 200);
  const current = prior.body.items.find(item => item.device_id === fixture.deviceID);
  assert.equal(current.can_rollback, true);
  const path = `${api}/${id}/targets/${encodeURIComponent(fixture.deviceID)}/rollback`;
  const rejected = await call(page, path, "POST", { row_version: String(BigInt(current.row_version) + 1n),
    original_command_id: current.original_command_id, backup_sha256: current.backup_sha256, idempotency_key: randomUUID(), reason });
  assert.equal(rejected.status, 409);
  results.rollbackConflict++;
  await button(row, "回滚").click();
  const pane = dialog(page, "确认回滚设备配置");
  await pane.getByText(current.backup_sha256, { exact: true }).waitFor();
  await pane.getByLabel("回滚原因").fill(reason);
  await pane.getByRole("checkbox", { name: "已核对目标设备和备份摘要" }).check();
  await responded(page, path, 202, () => button(pane, "确认回滚").click());
  await targetTable(page, fixture.deviceID, "已回滚");
  results.rollback++;
}

async function matrixEntry({ page, role, viewport, requests }, task, hidden) {
  const list = page.getByRole("table", { name: "配置下发任务", exact: true });
  const target = list.getByRole("link", { name: task, exact: true });
  await target.waitFor();
  const listBounds = await geometry(page);
  const open = button(page, "新建运行参数任务");
  let dialogBounds = null;
  if (role.writes) {
    await open.click();
    const pane = dialog(page, "新建运行参数任务");
    await pane.getByRole("checkbox", { name: new RegExp(fixture.deviceID) }).waitFor();
    assert.equal(await pane.evaluate(node => node.contains(document.activeElement)), true);
    dialogBounds = await geometry(page);
    await page.keyboard.press("Escape");
    await pane.waitFor({ state: "hidden" });
    assert.equal(await open.evaluate(node => document.activeElement === node), true);
  } else {
    assert.equal(await open.count(), 0);
    assert.equal(await button(page, "新建业务配置文件任务").count(), 0);
    assert.equal(requests.some(request => request.path === api + "/options"), false);
  }
  if (!role.global) {
    assert.equal(await list.getByRole("link", { name: hidden, exact: true }).count(), 0);
    for (const suffix of ["", "/targets", "/audit"]) {
      assert.equal((await call(page, `${api}/${hidden}${suffix}`)).status, 404);
      results.scopeDenied++;
    }
    if (role.writes) {
      assert.equal((await call(page, api + "/previews", "POST", { kind: "runtime_parameters", device_ids: [fixture.otherDeviceID],
        selected_keys: ["agent_log_level"], parameters: { agent_log_level: "warn" } })).status, 404);
      results.scopeDenied++;
    } else {
      assert.equal((await call(page, api + "/previews", "POST", {})).status, 403);
      results.credentials++;
    }
  }
  await target.click();
  await targetTable(page, fixture.deviceID, "参数已应用");
  await page.getByRole("table", { name: "配置审计", exact: true }).waitFor();
  const detailBounds = await geometry(page);
  if (viewport.width === 1024) assert.ok(detailBounds.tables.some(table => table.scrolled > 0), "wide audit remained locally scrollable");
  const grouped = page.getByLabel("可见设备回执分组");
  for (const text of ["执行中或成功", "待生效或重载失败", "已跳过", "失败", "状态未知"]) {
    await grouped.getByText(text, { exact: true }).waitFor();
  }
  await page.getByRole("link", { name: "返回配置任务列表", exact: true }).click();
  await heading(page, "配置下发任务").waitFor();
  results.matrix.push({ role: role.key, viewport: `${viewport.width}x${viewport.height}`, listBounds, detailBounds, dialogBounds });
}

async function main() {
  assert.match(fixture?.baseURL || "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.match(fixture?.reviewerURL || "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.notEqual(fixture.baseURL, fixture.reviewerURL);
  assert.ok(password);
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH ||
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run", "--no-proxy-server",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"] });
  try {
    const { task, hidden, privateIds } = await openRole(browser, viewports[0], roles.admin, async ({ page, context, requests }) => {
      const runtime = await runtimeViaConsole(page);
      const other = await createHidden(page);
      const first = await businessViaConsole(page, { content: '{"state":"first"}\n', verified: false, includeMac: true, mode: "hot_reload" });
      const second = await businessViaConsole(page, { content: '{"state":"<b>literal</b>"}\n', verified: true, mode: "reboot_required", upload: true });
      await rollbackViaConsole(page, second.id);
      const cross = await context.request.post(fixture.baseURL + api + "/previews", { data: {}, headers: { Origin: "http://127.0.0.1:1" } });
      assert.equal(cross.status(), 403);
      results.credentials++;
      const since = requests.length;
      assert.equal(await page.getByRole("link", { name: "系统与固件升级（OTA）", exact: true }).count(), 0);
      const ota = await context.request.get(fixture.baseURL + preview + "?view=release&tab=ota", { maxRedirects: 0 });
      assert.equal(ota.status(), 403, "an inactive OTA module denies its direct route");
      await ota.dispose();
      assert.equal(requests.slice(since).filter(request => request.path.startsWith(api)).length, 0);
      results.ota++;
      return { task: runtime, hidden: other, privateIds: [first.fileId, second.fileId] };
    });
    for (const viewport of viewports) {
      for (const role of [roles.admin, roles.operator, roles.viewer]) {
        await openRole(browser, viewport, role, state => matrixEntry(state, task, hidden));
      }
    }
    await openRole(browser, viewports[1], roles.profileOnly, async ({ page }) => {
      assert.equal((await call(page, api)).status, 403);
      results.profileOnly++;
    });
    await openRole(browser, viewports[1], westOperator, ({ page }) => checkWestPrivateFiles(page, privateIds));
    await openRole(browser, viewports[1], roles.globalViewer, async ({ page }) => {
      await heading(page, "配置下发任务").waitFor();
      const options = await call(page, api + "/options");
      assert.equal(options.status, 403);
      assert.equal(await button(page, "新建运行参数任务").count(), 0);
      results.credentials++;
      await checkCatalogWithoutDownloads(page);
    });
    const guest = await browser.newContext();
    try {
      for (const headers of [{}, { Authorization: "Bearer synthetic-rejected-config-browser" }]) {
        const response = await guest.request.get(fixture.baseURL + api, { headers, maxRedirects: 0 });
        assert.equal(response.status(), 401);
        results.credentials++;
      }
    } finally { await guest.close(); }
    assert.equal(results.matrix.length, 12);
    Object.assign(results, await step5CConfigModes(browser));
    console.log("W2C_CONFIG_BROWSER_PASS", JSON.stringify(results));
  } finally { await browser.close(); }
}

await main();
