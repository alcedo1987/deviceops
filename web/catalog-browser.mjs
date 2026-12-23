import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";
import { chooseRoundOption } from "./round-select-browser.mjs";

const origin = process.env.UI_FIXTURE_ORIGIN;
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--no-first-run", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
try {
  const context = await browser.newContext({ serviceWorkers: "block", viewport: { width: 1440, height: 600 } });
  await context.route("**/*", route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const nav = page.getByRole("navigation", { name: "控制台主导航" });
  const routes = {
    "设备告警": ["告警与日志", "设备告警"], "设备日志": ["告警与日志", "设备日志"],
    "标签字典": ["设备组织结构", "标签字典"], "项目分组": ["设备组织结构", "项目维度定义"],
    "P2P 策略": ["分发与 P2P", "P2P 策略"], "用户与权限": ["人员组织与权限", "组织与成员"],
  };
  const button = (parent, name) => parent.getByRole("button", { name, exact: true });
  const row = text => page.getByRole("row").filter({ hasText: text });
  const region = name => page.getByRole("region", { name, exact: true });
  async function login(username) {
    await page.goto(origin + "/login");
    await page.locator("[name=username]").fill(username);
    await page.locator("[name=password]").fill(process.env.UI_FIXTURE_PASSWORD);
    await button(page, "登录").click();
    await page.getByRole("heading", { name: "运维总览", exact: true }).first().waitFor();
  }
  async function select(name) {
    const [parent, tab] = routes[name] || [name];
    const system = button(nav, "组织与系统");
    if (["设备组织结构", "分发与 P2P", "人员组织与权限"].includes(parent) &&
        await system.getAttribute("aria-expanded") === "false") await system.click();
    const link = nav.getByRole("link", { name: parent, exact: true });
    await link.click();
    const workspace = ["设备组织结构", "告警与日志", "人员组织与权限", "分发与 P2P"].includes(parent);
    const tabs = workspace ? page.getByRole("navigation", { name: parent + "页签", exact: true }) : page.locator(".ops-tabs");
    if (tab) await tabs.getByRole("link", { name: tab, exact: true }).click();
    const title = workspace ? parent : name;
    await page.getByRole("heading", { name: title, exact: true, level: 1 }).waitFor();
    assert.equal(await link.getAttribute("aria-current"), "page");
  }
  async function open(parent, name, title = name) {
    await button(parent, name).click();
    const dialog = page.getByRole("dialog", { name: title, exact: true });
    await dialog.waitFor();
    return dialog;
  }
  async function confirm(dialog, method, endpoint, status, label = "确认") {
    const [response] = await Promise.all([
      page.waitForResponse(res => new URL(res.url()).pathname === endpoint && res.request().method() === method),
      button(dialog, label).click(),
    ]);
    assert.equal(response.status(), status);
  }

  await login("stage3-admin");
  assert.equal(await button(nav, "组织与系统").getAttribute("aria-expanded"), "false");
  await select("运维总览");
  await page.getByText("设备总数", { exact: true }).waitFor();
  await select("设备告警");
  await page.getByRole("searchbox", { name: "关键词", exact: true }).waitFor();
  await select("设备日志");
  await page.getByRole("searchbox", { name: "关键词", exact: true }).waitFor();

  const prefix = "/api/v1/ops/catalog/";
  await select("文件库");
  let dialog = await open(page, "上传制品");
  const fileName = "catalog-browser.exe";
  const contents = Buffer.from("synthetic catalog payload");
  const digest = createHash("sha256").update(contents).digest("hex");
  await dialog.getByLabel("制品文件", { exact: true })
    .setInputFiles({ name: fileName, mimeType: "application/octet-stream", buffer: contents });
  await chooseRoundOption(dialog.getByRole("combobox", { name: "制品用途", exact: true }), "business_app");
  await chooseRoundOption(dialog.getByRole("combobox", { name: "适配平台", exact: true }), "windows");
  await dialog.getByLabel("制品版本", { exact: true }).fill("1.2.3");
  await dialog.getByText("SHA-256 已计算", { exact: true }).waitFor();
  const [uploaded] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname === prefix + "files" && res.request().method() === "POST"),
    button(dialog, "确认上传").click(),
  ]);
  assert.equal(uploaded.status(), 201);
  const file = await uploaded.json();
  assert.equal(file.sha256, digest);
  const uploadedRow = row(fileName);
  await uploadedRow.getByText("1.2.3", { exact: true }).waitFor();
  await uploadedRow.getByText(digest, { exact: true }).waitFor();
  const artifactDetail = await open(uploadedRow, "详情", fileName);
  const downloadLink = artifactDetail.getByRole("link", { name: "下载", exact: true });
  assert.equal(await downloadLink.getAttribute("href"), prefix + "file-download?file_id=" + file.file_id);
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    downloadLink.click(),
  ]);
  assert.deepEqual(await readFile(await download.path()), contents);
  await button(artifactDetail, "关闭").click();

  await select("标签字典");
  dialog = await open(page, "新增标签键");
  await dialog.getByLabel("标签键").fill("catalog-browser-key");
  await confirm(dialog, "POST", prefix + "label-keys", 200);
  const valueCatalog = await open(row("catalog-browser-key"), "管理", "管理允许值 · catalog-browser-key");
  await valueCatalog.getByLabel("添加允许值", { exact: true }).fill("catalog-value");
  dialog = await open(valueCatalog, "添加", "新增允许值");
  await confirm(dialog, "POST", prefix + "label-values", 200);
  await valueCatalog.getByText("catalog-value", { exact: true }).waitFor();
  await button(valueCatalog, "取消").click();

  await select("项目分组");
  dialog = await open(page, "新增项目");
  await dialog.getByLabel("项目 ID").fill("catalog-project");
  await dialog.getByLabel("项目名称").fill("网页项目样例");
  await button(dialog, "新增维度").click();
  await chooseRoundOption(dialog.getByRole("combobox", { name: "第 1 层维度", exact: true }), "catalog-browser-key");
  await confirm(dialog, "POST", prefix + "projects", 200, "保存维度");
  await region("项目分组").getByText("网页项目样例").waitFor();

  await select("P2P 策略");
  dialog = await open(page, "新建 P2P 策略");
  await dialog.getByLabel("策略名称").fill("网页策略样例");
  await dialog.getByText("高级策略设置", { exact: true }).click();
  await chooseRoundOption(dialog.getByRole("combobox", { name: "P2P 下载", exact: true }), "false");
  await confirm(dialog, "POST", prefix + "p2p-policies", 201, "保存策略");
  dialog = await open(row("网页策略样例"), "编辑", "编辑 P2P 策略");
  await dialog.getByRole("checkbox", { name: "启用此策略", exact: true }).uncheck();
  await confirm(dialog, "PUT", prefix + "p2p-policies", 200, "保存策略");
  dialog = await open(row("网页策略样例"), "删除", "删除 P2P 策略");
  await confirm(dialog, "DELETE", prefix + "p2p-policies", 200, "确认删除");

  assert.equal(await nav.getByRole("link", { name: "人员组织与权限", exact: true }).count(), 0,
    "the catalog fixture leaves RBAC administration disabled");
  await page.setViewportSize({ width: 390, height: 844 });
  const removedRequests = [];
  page.on("request", request => {
    if (new URL(request.url()).pathname.startsWith("/api/v1/ops/bootstrap-links")) removedRequests.push(request.url());
  });
  await page.goto(origin + "/dashboard/recovery-preview?view=bootstrap-links");
  await page.getByRole("heading", { name: "自动化装机密钥", exact: true }).waitFor();
  assert.match(page.url(), /view=enrollment&tab=credentials$/);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  assert.deepEqual(removedRequests, []);
  await button(page, "账号菜单").click();
  await button(page, "退出会话").click();
  await button(page.getByRole("dialog", { name: "退出当前会话" }), "确认退出").click();
  await page.waitForURL(origin + "/login");

  await page.setViewportSize({ width: 1440, height: 600 });
  await login("stage3-scoped");
  const system = button(nav, "组织与系统");
  await system.click();
  assert.equal(await nav.getByRole("link", { name: "人员组织与权限", exact: true }).count(), 0);
  assert.equal((await context.request.get(origin + "/dashboard/recovery-preview?view=enrollment&tab=credentials")).status(), 403);
  await select("文件库");
  dialog = await open(page, "上传制品");
  await dialog.getByRole("searchbox", { name: "搜索设备组织", exact: true }).waitFor();
  assert.equal(await dialog.getByLabel("文件分区", { exact: true }).count(), 0);
  assert.equal(await button(dialog, "确认上传").isDisabled(), true);
  await button(dialog, "关闭").last().click();
  assert.deepEqual(errors, []);
  console.log("Scoped navigation, catalog writes, same-origin download and the narrow-screen credential alias passed");
} finally {
  await browser.close();
}
