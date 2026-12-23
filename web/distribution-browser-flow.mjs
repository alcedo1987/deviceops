import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const reports = "/api/v1/ops/reports";
const policyImport = "/api/v1/ops/catalog/policy-import";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (scope, name) => scope.getByRole("heading", { name, exact: true });
const readResponse = (page, path, verb = "GET") => page.waitForResponse(response =>
  new URL(response.url()).pathname === path && response.request().method() === verb);

export async function checkDistributionBrowserFlow({ page, origin, preview, checkViewport }) {
  const [monitorResponse] = await Promise.all([readResponse(page, reports + "/p2p"), page.goto(origin + preview + "?view=p2p")]);
  assert.equal(monitorResponse.status(), 200);
  const rolling = await monitorResponse.json();
  assert.equal(Date.parse(rolling.to) - Date.parse(rolling.from), 7 * 86400000);
  await heading(page, "分发与 P2P").waitFor();
  await page.getByText("分发总命中率", { exact: true }).waitFor();
  await page.getByText("精确省流量", { exact: true }).waitFor();
  await page.getByText("估算省流量", { exact: true }).waitFor();
  await heading(page, "蜂窝上传守门").waitFor();
  await checkViewport();

  const from = "2026-01-01T00:00:00Z", to = "2026-01-07T00:00:00Z";
  await page.locator("[name=from]").fill(from);
  await page.locator("[name=to]").fill(to);
  const [fixedResponse] = await Promise.all([readResponse(page, reports + "/p2p"), button(page, "查询").click()]);
  assert.equal(fixedResponse.status(), 200);
  const fixed = await fixedResponse.json();
  assert.deepEqual([fixed.from, fixed.to], [from, to]);
  await page.waitForURL(url => url.searchParams.get("from") === from && url.searchParams.get("to") === to);
  const [restored] = await Promise.all([readResponse(page, reports + "/p2p"),
    page.getByRole("link", { name: "恢复 7 天滚动窗口", exact: true }).click()]);
  assert.equal(restored.status(), 200);
  assert.equal(new URL(restored.url()).searchParams.has("from"), false);

  await page.goto(origin + preview + "?view=bandwidth");
  await page.waitForURL(url => url.searchParams.get("tab") === "bandwidth");
  await heading(page, "带宽采样").waitFor();
  await page.getByText("基准限速", { exact: true }).waitFor();
  const samples = page.getByRole("table", { name: "采样", exact: true });
  await samples.getByRole("columnheader", { name: "令牌等待次数", exact: true }).waitFor();
  assert.equal(await samples.getByRole("row").count(), 11);
  const pager = page.getByRole("navigation", { name: "采样分页", exact: true });
  await button(pager, "下一页").click();
  assert.equal(await pager.getByText("第 2 / 2 页", { exact: true }).textContent(), "第 2 / 2 页");
  assert.equal(await samples.getByRole("row").count(), 2);
  await checkViewport();

  await page.goto(origin + preview + "?view=p2p-policies");
  await page.waitForURL(url => url.searchParams.get("tab") === "policy");
  await heading(page, "分发策略").waitFor();
  const fixturePolicy = { name: "离线分发合成策略", priority: 10, network: "wifi", enabled: true,
    config: { p2p_enabled: false, max_upload_peers: 0 }, selectors: [] };
  await button(page, "导入策略").click();
  const modal = page.getByRole("dialog", { name: "导入 P2P 策略", exact: true });
  await button(modal, "粘贴 JSON").click();
  const data = { replace: false, policies: [fixturePolicy] };
  const draft = modal.getByRole("textbox", { name: "策略 JSON", exact: true });
  await draft.fill(JSON.stringify(data));
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  try {
    assert.equal(await draft.inputValue(), JSON.stringify(data));
  } finally {
    await page.evaluate(() => {
      delete document.visibilityState;
      document.dispatchEvent(new Event("visibilitychange"));
    });
  }
  assert.equal(await draft.inputValue(), JSON.stringify(data));
  await button(modal, "预检").click();
  await heading(modal, "预检完成").waitFor();
  await checkViewport();
  const [appended] = await Promise.all([readResponse(page, policyImport, "POST"), button(modal, "确认导入").click()]);
  assert.equal(appended.status(), 200);
  assert.deepEqual(appended.request().postDataJSON(), data);
  await page.getByRole("table", { name: "P2P 策略", exact: true }).getByText(fixturePolicy.name, { exact: true }).waitFor();
  const search = page.getByRole("searchbox", { name: "搜索策略", exact: true });
  const exportButton = button(page, "导出全部策略");
  await search.fill(fixturePolicy.name);
  assert.equal(await exportButton.isDisabled(), true);
  await button(page, "清除筛选").click();
  const [download] = await Promise.all([page.waitForEvent("download"), exportButton.click()]);
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.deepEqual(Object.keys(exported).sort(), ["policies", "replace"]);
  assert.equal(exported.replace, false);
  assert.deepEqual(exported.policies.find(row => row.name === fixturePolicy.name), fixturePolicy);
  assert.ok(exported.policies.every(row => !Object.hasOwn(row, "id") && !Object.hasOwn(row, "updated_at")));

  let replacementPosts = 0;
  const trackPosts = request => {
    if (new URL(request.url()).pathname === policyImport && request.method() === "POST") replacementPosts++;
  };
  page.on("request", trackPosts);
  try {
    await button(page, "导入策略").click();
    await modal.locator('input[type="file"]').setInputFiles({ name: "replace-synthetic.json", mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify({ replace: true, policies: [fixturePolicy] })) });
    await button(modal, "预检").click();
    await heading(modal, "预检完成").waitFor();
    await modal.getByText(/先删除全部现有策略/).waitFor();
    const confirm = button(modal, "确认导入");
    assert.equal(await confirm.isDisabled(), true);
    await modal.getByRole("checkbox", { name: "我确认替换全部现有策略", exact: true }).check();
    assert.equal(await confirm.isEnabled(), true);
    await checkViewport();
    await button(modal, "取消").click();
    assert.equal(replacementPosts, 0);
  } finally {
    page.off("request", trackPosts);
  }
}

export async function checkReadOnlyDistribution({ page, origin, preview, checkViewport }) {
  await page.goto(origin + preview + "?view=p2p&tab=policy");
  await heading(page, "分发策略").waitFor();
  await button(page, "导出全部策略").waitFor();
  assert.equal(await button(page, "新建 P2P 策略").count(), 0);
  assert.equal(await button(page, "导入策略").count(), 0);
  assert.equal(await button(page, "编辑").count(), 0);
  assert.equal(await button(page, "删除").count(), 0);
  await checkViewport();
  await page.goto(origin + preview + "?view=p2p&tab=bandwidth");
  await page.getByText("基准限速", { exact: true }).waitFor();
  await checkViewport();
}
