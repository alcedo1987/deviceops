import assert from "node:assert/strict";

const preview = "/dashboard/recovery-preview";
const catalog = "/api/v1/ops/catalog/terminal-";
export const terminalPolicyPaths = Object.freeze({
  pull: catalog + "file-pull-policies", apps: catalog + "app-config-profiles", params: catalog + "parameter-definitions",
  templates: catalog + "parameter-templates", audit: catalog + "policy-audit",
});
export const terminalPolicyHref = tab => preview + "?view=terminal-policy&tab=" + tab;
export const terminalProjectionPath = id => "/api/v1/ops/devices/" + id + "/terminal-file-pull-policies";
const projectionHref = id => preview + "?view=devices&tab=terminal-files&device_id=" + id;
const matchingName = "Chrome 匹配拉取白名单";
const otherName = "Chrome 不适用拉取白名单";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const field = (scope, name) => scope.getByLabel(name, { exact: true });
const dialog = (page, name) => page.getByRole("dialog", { name, exact: true });
const table = (page, name) => page.getByRole("table", { name, exact: true });
const policyTableNames = { pull: "文件拉取白名单", apps: "业务应用配置档案", params: "参数字典" };
const policyWriteLabels = ["新增拉取白名单目录", "新建业务应用配置档案", "注册新参数定义", "新建参数模板", "编辑", "启用", "停用", "删除"];

export async function checkTerminalPolicyTab(page, tab, writable) {
  const workspace = page.locator(".terminal-policy-workspace");
  await workspace.getByRole("heading", { name: "终端策略与白名单", exact: true }).waitFor();
  await table(workspace, policyTableNames[tab]).waitFor();
  await table(workspace, "策略变更审计日志").waitFor();
  assert.equal(await workspace.getByText("原型合成数据", { exact: true }).count(), 0);
  if (tab === "pull") {
    await table(workspace, policyTableNames.pull).getByText(matchingName, { exact: true }).waitFor();
    await table(workspace, policyTableNames.pull).getByText(otherName, { exact: true }).waitFor();
  }
  if (tab === "params") {
    await table(workspace, "参数字典").getByText("screen_brightness", { exact: true }).waitFor();
    await table(workspace, "参数模板").waitFor();
    assert.equal(await table(workspace, "参数模板").getByText("门诊窗口标准", { exact: true }).count(), 0);
  }
  if (writable) await button(workspace, policyWriteLabels[{ pull: 0, apps: 1, params: 2 }[tab]]).waitFor();
  else for (const label of policyWriteLabels) assert.equal(await button(workspace, label).count(), 0, label);
}

export async function checkTerminalPolicyReadOnly({ page, origin, checkpoint }) {
  for (const tab of ["pull", "apps", "params"]) {
    const document = await page.goto(origin + terminalPolicyHref(tab));
    assert.equal(document.status(), 200);
    await checkTerminalPolicyTab(page, tab, false);
    await checkpoint("terminal-policy:readonly-" + tab);
  }
  return { terminalPolicyReadOnlyTabs: 3 };
}

export async function checkTerminalProjection({ page, context, origin, deviceID, go = false }) {
  if (go) assert.equal((await page.goto(origin + projectionHref(deviceID))).status(), 200);
  const projection = table(page, "适用的拉取白名单策略");
  await projection.getByText(matchingName, { exact: true }).waitFor();
  assert.equal(await projection.getByText(otherName, { exact: true }).count(), 0);
  assert.deepEqual(await projection.getByRole("columnheader").allTextContents(), ["规则名称", "允许扩展名", "单次上限", "留存时长"]);
  assert.equal(await page.locator(".dd-file-source code").count(), 0);
  assert.equal(await button(page, "发起拉取").count(), 0);
  await checkTerminalProjectionAPI({ context, origin, deviceID });
}

export async function checkTerminalProjectionAPI({ context, origin, deviceID }) {
  const response = await context.request.get(origin + terminalProjectionPath(deviceID) + "?page=1&page_size=10", { maxRedirects: 0 });
  try {
    assert.equal(response.status(), 200);
    const result = await response.json();
    assert.ok(result.policies.some(rule => rule.name === matchingName));
    assert.ok(result.policies.every(rule => rule.name !== otherName));
    for (const rule of result.policies) assert.deepEqual(Object.keys(rule).sort(),
      ["extensions", "id", "max_mb", "name", "retention_hours", "revision"]);
  } finally { await response.dispose(); }
}

async function write({ page, permit }, opened, action, method, path, reason, status) {
  await field(opened, "修改原因").fill(reason);
  permit(method, path);
  const response = page.waitForResponse(item => new URL(item.url()).pathname === path && item.request().method() === method);
  await button(opened, action).click();
  const received = await response;
  assert.equal(received.status(), status, method + " " + path);
  assert.equal(received.request().postDataJSON().reason, reason);
  await opened.waitFor({ state: "hidden" });
  return status === 204 ? null : received.json();
}

async function pickOrganization(page, editor) {
  await button(editor, "选择设备组织").click();
  const picker = dialog(page, "选择适用设备组织");
  await picker.getByText("已登记的项目根和组织节点可绑定。按设备推导的节点仅可浏览。", { exact: true }).waitFor();
  const candidate = picker.locator("button[data-org-choose]").first();
  await candidate.waitFor();
  const expected = await candidate.evaluate(node => node.closest("[data-organization-row]").dataset.organizationRow);
  assert.match(expected, /^[a-f0-9]{64}$/);
  await candidate.click();
  await button(picker, "确定选择").click();
  await picker.waitFor({ state: "hidden" });
  return expected;
}

export async function checkTerminalPolicyWrites(state) {
  const { page, origin, checkpoint } = state;
  const audit = table(page, "策略变更审计日志");
  const pull = table(page, "文件拉取白名单");
  const reason = "Chrome 合成策略验收";
  const names = { pull: "Chrome 新建拉取规则", apps: "Chrome 配置档案", params: "Chrome 参数定义", templates: "Chrome 参数模板" };
  const target = (source, name) => source.getByRole("row").filter({ has: page.getByText(name, { exact: true }) });
  await page.goto(origin + terminalPolicyHref("pull"));
  await checkTerminalPolicyTab(page, "pull", true);
  await button(page, "新增拉取白名单目录").click();
  const create = dialog(page, "新增拉取白名单目录");
  await create.getByText("规则名称对有权访问匹配设备的运维人员可见。", { exact: true }).waitFor();
  await field(create, "规则名称").fill(names.pull);
  await field(create, "白名单目录路径").fill("C:\\DeviceOps\\ChromeSmoke");
  await field(create, "允许扩展名").fill("*.log");
  await button(create, "保存规则").click();
  const missingReason = create.getByRole("alert");
  await missingReason.waitFor();
  assert.match(await missingReason.innerText(), /修改原因/);
  await checkpoint("terminal-policy:required-reason");
  const bound = await pickOrganization(page, create);
  const created = await write(state, create, "保存规则", "POST", terminalPolicyPaths.pull, reason + "新增", 201);
  assert.equal(created.org_node_id, bound);
  assert.equal(created.revision, "1");
  const pullRow = target(pull, names.pull);
  await pullRow.waitFor();
  await button(pullRow, "编辑").click();
  const edit = dialog(page, "编辑拉取白名单目录");
  await field(edit, "单次体积上限（MB）").fill("73");
  const edited = await write(state, edit, "保存规则", "PUT", terminalPolicyPaths.pull, reason + "编辑", 200);
  assert.equal(edited.revision, "2");
  assert.equal(edited.max_mb, 73);
  await button(pullRow, "停用").click();
  const disabled = await write(state, dialog(page, "停用"), "确认停用", "PUT", terminalPolicyPaths.pull, reason + "停用", 200);
  assert.equal(disabled.revision, "3");
  assert.equal(disabled.enabled, false);
  await button(pullRow, "删除").click();
  await write(state, dialog(page, "删除规则"), "确认删除", "DELETE", terminalPolicyPaths.pull, reason + "删除", 204);
  await table(page, "文件拉取白名单").getByText(matchingName, { exact: true }).waitFor();
  assert.equal(await pullRow.count(), 0);
  for (const action of ["新增", "编辑", "停用", "删除"]) await audit.getByText(reason + action, { exact: true }).waitFor();
  await checkpoint("terminal-policy:pull-audit");

  await page.goto(origin + terminalPolicyHref("apps"));
  await checkTerminalPolicyTab(page, "apps", true);
  await button(page, "新建业务应用配置档案").click();
  const app = dialog(page, "新建业务应用配置档案");
  await field(app, "应用名称").fill(names.apps);
  await pickOrganization(page, app);
  await field(app, "允许落盘的业务根目录").fill("C:\\DeviceOps\\ChromeApp");
  await field(app, "配置文件相对路径 1").fill("fixture.json");
  assert.equal(await button(app, "从终端服务列表选择").isDisabled(), true);
  await write(state, app, "保存档案", "POST", terminalPolicyPaths.apps, reason + "新增档案", 201);
  const appRow = target(table(page, policyTableNames.apps), names.apps);
  await button(appRow, "删除").click();
  await write(state, dialog(page, "删除配置档案"), "确认删除", "DELETE", terminalPolicyPaths.apps, reason + "删除档案", 204);
  await audit.getByText(reason + "删除档案", { exact: true }).waitFor();
  await checkpoint("terminal-policy:apps-audit");

  await page.goto(origin + terminalPolicyHref("params"));
  await checkTerminalPolicyTab(page, "params", true);
  await button(page, "注册新参数定义").click();
  const definition = dialog(page, "注册新参数定义");
  await field(definition, "参数中文名").fill(names.params);
  await field(definition, "参数 Key").fill("chrome_policy_fixture_param");
  await write(state, definition, "保存参数定义", "POST", terminalPolicyPaths.params, reason + "新增定义", 201);
  await button(page, "新建参数模板").click();
  const template = dialog(page, "新建参数模板");
  await field(template, "模板名称").fill(names.templates);
  await template.getByRole("checkbox", { name: names.params, exact: true }).check();
  await write(state, template, "保存模板", "POST", terminalPolicyPaths.templates, reason + "新增模板", 201);
  await button(target(table(page, "参数模板"), names.templates), "删除").click();
  await write(state, dialog(page, "删除参数模板"), "确认删除", "DELETE", terminalPolicyPaths.templates, reason + "删除模板", 204);
  await button(target(table(page, "参数字典"), names.params), "删除").click();
  await write(state, dialog(page, "删除参数定义"), "确认删除", "DELETE", terminalPolicyPaths.params, reason + "删除定义", 204);
  await audit.getByText(reason + "删除定义", { exact: true }).waitFor();
  await checkpoint("terminal-policy:parameters-audit");
  return { terminalPolicyAuditedWrites: 10 };
}
