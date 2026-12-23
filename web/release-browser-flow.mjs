import assert from "node:assert/strict";

const api = "/api/v1/ops/releases";
const catalog = "/api/v1/ops/catalog/files";
const name = "浏览器合成升级草稿";
const file = "shell-synthetic-update.exe";
const version = "9.8.7-fixture";
const device = "DEV-001";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const dialog = (scope, name) => scope.getByRole("dialog", { name, exact: true });
const awaitPost = (page, path) => page.waitForResponse(response =>
  new URL(response.url()).pathname === path && response.request().method() === "POST");

export async function checkReleaseBrowserFlow({ page, checkViewport, origin, preview }) {
  const taskDetails = [];
  const watchDetails = request => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET" && path.startsWith(api + "/")) taskDetails.push(path);
  };
  page.on("request", watchDetails);
  await page.goto(origin + preview + "?view=tasks");
  await page.waitForURL(url => url.searchParams.get("view") === "release" && url.searchParams.get("tab") === "software");
  await page.getByRole("heading", { name: "升级与下发", exact: true }).waitFor();
  await page.getByText("管理软件、配置与系统制品的分发任务。", { exact: true }).waitFor();
  const tabs = page.getByRole("navigation", { name: "升级与下发页签", exact: true });
  assert.equal(await tabs.getByRole("link", { name: "配置文件下发" }).count(), 0);
  assert.equal(await tabs.getByRole("link", { name: "系统与固件升级（OTA）" }).count(), 0);
  const release = page.getByRole("table", { name: "升级任务", exact: true });
  await release.getByText("版本未登记", { exact: true }).first().waitFor();
  assert.deepEqual(await release.getByRole("columnheader").allTextContents(),
    ["任务名称", "软件包与升级类型", "覆盖范围", "状态", "安装进度", "更新时间", "操作"]);
  const listedTask = release.getByRole("row").filter({ hasText: "合成交互安装任务" });
  await listedTask.getByText("50%", { exact: true }).waitFor();
  assert.equal(await listedTask.getByRole("progressbar").getAttribute("aria-valuenow"), "50");
  assert.ok((await listedTask.getByRole("link", { name: "查看详情" }).getAttribute("href")).includes("task_id=synthetic-task-a"));
  const resultCount = page.getByRole("navigation", { name: "升级任务分页" }).locator(".shared-pagination-count");
  const unfilteredCount = await resultCount.textContent();
  const keyword = page.getByRole("searchbox", { name: "搜索升级任务", exact: true });
  await keyword.fill("合成交互安装任务");
  await page.waitForURL(url => url.searchParams.get("q") === "合成交互安装任务");
  await page.getByText("第 1 / 1 页 · 共 1 条", { exact: true }).waitFor();
  assert.equal(await release.getByRole("row").count(), 2);
  await keyword.fill("");
  await page.waitForURL(url => !url.searchParams.has("q"));
  await page.getByText(unfilteredCount, { exact: true }).waitFor();
  await checkViewport();
  assert.deepEqual(taskDetails, [], "release list progress must not fetch per-task details");
  page.off("request", watchDetails);

  await button(page, "新建升级任务").click();
  const wizard = dialog(page, "新建升级任务");
  await wizard.getByText("第 1 步 · 制品与参数", { exact: true }).waitFor();
  const bounds = await wizard.boundingBox();
  const viewport = page.viewportSize();
  assert.equal(bounds.width, Math.min(670, viewport.width));
  assert.equal(bounds.x + bounds.width, viewport.width);
  assert.equal(bounds.height, viewport.height);
  await wizard.getByRole("textbox", { name: "任务名称", exact: true }).fill(name);
  const args = wizard.getByRole("textbox", { name: "静默安装参数", exact: true });
  await args.fill("/quiet /norestart");
  await button(wizard, "从文件库选择").click();
  const picker = dialog(page, "从文件库选择");
  const scopeTrigger = button(picker, "选择文件分区");
  if (page.viewportSize().width < 721) {
    await scopeTrigger.click();
    const scopes = dialog(page, "选择文件分区");
    await button(scopes, "全部").click();
    await scopes.waitFor({ state: "hidden" });
  }
  await page.keyboard.press("Escape");
  await picker.waitFor({ state: "hidden" });
  await button(wizard, "上传新软件包并绑定").click();
  const upload = dialog(page, "上传制品");
  await upload.locator('input[type="file"]').setInputFiles({ name: file, mimeType: "application/octet-stream",
    buffer: Buffer.from("synthetic installer fixture for a draft-only browser smoke") });
  await upload.getByRole("textbox", { name: "制品版本", exact: true }).fill(version);
  await upload.getByText("SHA-256 已计算", { exact: true }).waitFor();
  await checkViewport();
  const uploading = awaitPost(page, catalog);
  await button(upload, "确认上传").click();
  const uploaded = await uploading;
  assert.equal(uploaded.status(), 201, await uploaded.text());
  const receipt = await uploaded.json();
  await upload.waitFor({ state: "hidden" });
  assert.equal(await wizard.getByRole("textbox", { name: "任务名称", exact: true }).inputValue(), name);
  assert.equal(await args.inputValue(), "/quiet /norestart");
  await wizard.getByText(file, { exact: true }).waitFor();
  await wizard.getByText(receipt.sha256, { exact: true }).waitFor();
  const expected = wizard.getByRole("textbox", { name: "预期 SHA-256（选填）", exact: true });
  const result = wizard.locator(".rp-digest-check [role=status]");
  assert.equal(await expected.inputValue(), "");
  await expected.fill(receipt.sha256.slice(1));
  await result.getByText(/格式有误/).waitFor();
  await expected.fill(receipt.sha256.toUpperCase());
  await result.getByText(/与制品登记的 SHA-256 一致/).waitFor();
  await button(wizard, "下一步").click();
  await wizard.getByText("第 2 步 · 发布目标", { exact: true }).waitFor();
  assert.equal(await expected.inputValue(), receipt.sha256.toUpperCase());
  assert.equal(await button(wizard, "组织节点").getAttribute("aria-pressed"), "true");
  await button(wizard, "浏览器合成组织").click();
  await wizard.getByText("已选 1 个组织节点", { exact: true }).waitFor();
  await wizard.getByText(/^预估 [1-9]\d* 台设备$/).waitFor();
  const count = await wizard.getByText(/^预估 [1-9]\d* 台设备$/).textContent();
  await button(wizard, "展开 浏览器合成组织").click();
  await button(wizard, "A").click();
  await wizard.getByText("已选 2 个组织节点", { exact: true }).waitFor();
  await wizard.getByText(count, { exact: true }).waitFor();
  await button(wizard, "标签条件").click();
  const targetLabel = wizard.getByRole("textbox", { name: "目标设备标签", exact: true });
  await targetLabel.fill("file-acl-partition=A");
  await targetLabel.press("Enter");
  await wizard.getByText("预估 2 台设备", { exact: true }).waitFor();
  await targetLabel.fill("file-acl-partition=不存在");
  await button(wizard, "匹配设备").click();
  await wizard.getByText("预估 0 台设备", { exact: true }).waitFor();
  await button(wizard, "具体设备").click();
  const row = wizard.getByRole("row").filter({ hasText: device });
  await row.getByRole("button", { name: /^选择 / }).click();
  await wizard.getByText("预估 1 台设备", { exact: true }).waitFor();
  await wizard.getByText(receipt.sha256, { exact: true }).waitFor();
  await button(wizard, "下一步").click();
  await wizard.getByText("第 3 步 · 批次节奏", { exact: true }).waitFor();
  await wizard.getByText(receipt.sha256, { exact: true }).waitFor();
  assert.equal(await expected.inputValue(), receipt.sha256.toUpperCase());
  await button(wizard, "清除").click();
  assert.equal(await wizard.getByText(receipt.sha256, { exact: true }).count(), 0);
  await button(wizard, "从文件库选择").click();
  await button(picker, `选择 ${file}`).click();
  await wizard.getByText(receipt.sha256, { exact: true }).waitFor();
  assert.equal(await expected.inputValue(), "");
  const different = (receipt.sha256[0] === "0" ? "1" : "0") + receipt.sha256.slice(1);
  await expected.fill(different);
  await result.getByText(/不一致/).waitFor();
  assert.equal(await wizard.getByRole("spinbutton", { name: "每批设备数", exact: true }).inputValue(), "10");
  assert.equal(await wizard.getByRole("spinbutton", { name: "批次间隔（分钟）", exact: true }).inputValue(), "15");
  await wizard.getByText("更多发布参数（选填）", { exact: true }).click();
  await wizard.getByRole("textbox", { name: "任务描述（选填）", exact: true }).fill("草稿描述");
  await wizard.getByRole("spinbutton", { name: "每批设备数", exact: true }).fill("1");
  await wizard.getByRole("spinbutton", { name: "批次间隔（分钟）", exact: true }).fill("15");
  await checkViewport();
  const creating = awaitPost(page, api);
  await button(wizard, "创建草稿").click();
  const created = await creating;
  assert.equal(created.status(), 201, await created.text());
  const payload = created.request().postDataJSON();
  assert.deepEqual(payload.target, { type: "ids", value: device });
  assert.equal(payload.file_id, receipt.file_id);
  assert.ok(!JSON.stringify(payload).includes(different));
  assert.equal(payload.upgrade_kind, "business_app");
  assert.equal(payload.batch_size, 1);
  assert.equal(payload.batch_interval_minutes, 15);
  assert.equal(payload.description, "草稿描述");
  assert.equal(payload.install_args, "/quiet /norestart");
  const task = await created.json();
  await page.waitForURL(url => url.searchParams.get("task_id") === task.task_id);
  await page.getByRole("heading", { name, exact: true }).waitFor();
  await page.getByText(file + " · " + version, { exact: true }).waitFor();
  const releaseStatus = page.getByRole("region", { name: "发布状态", exact: true });
  await releaseStatus.getByText("0%", { exact: true }).waitFor();
  await releaseStatus.getByText("待分发 1", { exact: true }).waitFor();
  assert.equal(await releaseStatus.getByRole("progressbar").getAttribute("aria-valuenow"), "0");
  await page.getByRole("navigation", { name: "发布路径", exact: true }).getByText(task.task_id, { exact: true }).waitFor();
  await page.getByRole("heading", { name: "发布批次", exact: true }).waitFor();
  await checkViewport();
  // Only a live authority can grant review_plan. The synthetic store must
  // never expose the retired direct start path, even to its global admin.
  assert.equal(await button(page, "启动").count(), 0);
  assert.equal(await dialog(page, "确认启动").count(), 0);

  const releaseURL = origin + api + "/" + task.task_id;
  let taskReads = 0, finishPoll;
  const pendingPoll = new Promise(resolve => { finishPoll = resolve; });
  await page.route(releaseURL, async route => {
    const response = await route.fetch();
    const data = await response.json();
    if (++taskReads === 1) {
      data.task.status = "running";
    } else {
      await pendingPoll;
      Object.assign(data.task, { status: "completed", pending_devices: 0, succeeded_devices: 1 });
      Object.assign(data.batches[0], { status: "completed", pending_devices: 0, succeeded_devices: 1 });
    }
    await route.fulfill({ response, json: data });
  });
  try {
    await page.reload();
    await page.getByText(/任务已启动，尚未开始分发。/).waitFor();
    const batches = page.getByRole("table", { name: "发布批次", exact: true });
    const batchRow = batches.getByRole("row").filter({ hasText: "第 1 批" });
    await button(batchRow, "推进批次").click();
    const push = dialog(page, "确认推进批次");
    await push.getByText("第 1 批", { exact: true }).waitFor();
    assert.equal(await button(push, "确认推进批次").isEnabled(), false);
    await push.getByRole("textbox", { name: "输入任务名称", exact: true }).fill(name);
    assert.equal(await button(push, "确认推进批次").isEnabled(), true);
    const nextRead = page.waitForRequest(request => request.method() === "GET" && request.url() === releaseURL);
    await button(push, "取消").click();
    const manualRefresh = button(page, "刷新并核对");
    await manualRefresh.focus();
    await nextRead;
    assert.equal(await batchRow.isVisible(), true, "background refresh replaced the existing batch table");
    assert.equal(await manualRefresh.evaluate(element => document.activeElement === element), true);
    finishPoll();
    await releaseStatus.getByText("100%", { exact: true }).waitFor();
    assert.equal(await batchRow.getByText("已完成", { exact: true }).isVisible(), true);
    assert.equal(await manualRefresh.evaluate(element => document.activeElement === element), true);
  } finally {
    finishPoll();
    await page.unroute(releaseURL);
  }

  await page.goto(origin + preview + "?view=tasks&task_id=synthetic-task-a&batch_id=synthetic-batch-a");
  await page.waitForURL(url => url.searchParams.get("view") === "release" && url.searchParams.get("batch_id") === "synthetic-batch-a");
  await page.getByRole("heading", { name: "合成交互安装任务", exact: true }).waitFor();
  const batchDetail = page.getByRole("region", { name: "批次详情", exact: true });
  const filter = batchDetail.getByRole("navigation", { name: "安装值守筛选", exact: true });
  await filter.getByRole("link", { name: "人工接管中 0", exact: true }).waitFor();
  await filter.getByRole("link", { name: "需人工接管 1", exact: true }).click();
  await page.waitForURL(url => url.searchParams.get("attendance") === "needs_attended");
  await page.getByRole("heading", { name: "安装值守审计", exact: true }).waitFor();
  // Only PG-backed approval may offer attend_install. The separate
  // management flow exercises attendance with the simulated device stream.
  assert.equal(await button(page, "接管安装").count(), 0);
  assert.equal(await dialog(page, "确认接管安装").count(), 0);
  await checkViewport();
}
