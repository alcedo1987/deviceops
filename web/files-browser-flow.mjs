import assert from "node:assert/strict";
import { chooseRoundOption } from "./round-select-browser.mjs";

const knownName = "合成交互安装包.exe";
const knownID = "synthetic-exe";
const button = (scope, name) => scope.getByRole("button", { name, exact: true });

export async function checkFileBrowserFlow({ page, checkViewport, origin, preview }) {
  await page.goto(origin + preview + "?view=files");
  await page.getByRole("heading", { name: "文件库", exact: true }).waitFor();
  await page.waitForURL(url => url.searchParams.get("view") === "files" && url.searchParams.get("tab") === "published");
  const table = page.getByRole("table", { name: "制品", exact: true });
  const knownFile = table.getByRole("row").filter({ hasText: knownName });
  await knownFile.waitFor();
  assert.deepEqual(await table.getByRole("columnheader").allTextContents(),
    ["文件名", "用途", "所属分区", "平台", "版本", "大小", "SHA-256", "状态", "操作"]);
  await knownFile.getByText("版本未登记", { exact: true }).waitFor();
  await knownFile.getByText("业务软件", { exact: true }).waitFor();
  await knownFile.getByText("兼容推断", { exact: true }).waitFor();
  await button(knownFile, "详情").click();
  const detail = page.getByRole("dialog", { name: knownName, exact: true });
  await detail.waitFor();
  const { width, height } = page.viewportSize();
  const bounds = await detail.boundingBox();
  assert.equal(Math.round(bounds.x + bounds.width), width);
  assert.equal(Math.round(bounds.height), height);
  const download = detail.getByRole("link", { name: "下载", exact: true });
  assert.equal(await download.getAttribute("href"), "/api/v1/ops/catalog/file-download?file_id=" + knownID);
  assert.equal(await download.getAttribute("download"), "");
  await button(detail, "编辑元数据 " + knownName).waitFor();
  await checkViewport();
  await page.keyboard.press("Escape");
  await detail.waitFor({ state: "hidden" });

  const mobile = page.viewportSize().width < 721;
  const trigger = button(page, "选择文件分区");
  let tree = page.getByRole("navigation", { name: "制品分区", exact: true });
  if (mobile) {
    await trigger.click();
    const drawer = page.getByRole("dialog", { name: "选择文件分区", exact: true });
    await drawer.waitFor();
    assert.equal(await drawer.evaluate(node => node.matches(":modal")), true);
    tree = drawer.getByRole("navigation", { name: "制品分区", exact: true });
    await tree.getByRole("searchbox", { name: "搜索设备组织", exact: true }).waitFor();
    await checkViewport();
  } else {
    await button(page, "收起分区树").click();
    await tree.waitFor({ state: "hidden" });
    await button(page, "展开分区树").click();
  }
  await button(tree, "全局共享制品").click();
  await page.waitForURL(url => url.searchParams.get("scope_mode") === "global_shared");
  await knownFile.waitFor();
  if (mobile) {
    assert.equal(await page.getByRole("dialog", { name: "选择文件分区", exact: true }).count(), 0);
    assert.equal(await trigger.evaluate(node => node === document.activeElement), true);
  }

  await page.getByText("更多筛选", { exact: true }).click();
  await chooseRoundOption(page.getByRole("combobox", { name: "交付格式", exact: true }), "windows_app");
  await page.waitForURL(url => url.searchParams.get("file_type") === "windows_app" &&
    url.searchParams.get("scope_mode") === "global_shared");
  const search = page.getByRole("searchbox", { name: "搜索制品", exact: true });
  await search.fill(knownName);
  await button(page, "筛选").click();
  await page.waitForURL(url => url.searchParams.get("q") === knownName &&
    url.searchParams.get("file_type") === "windows_app" && url.searchParams.get("scope_mode") === "global_shared");
  await knownFile.waitFor();
  assert.equal(await table.getByRole("row").count(), 2);
  const pager = page.getByRole("navigation", { name: "制品分页", exact: true });
  await pager.getByText("共 1 条", { exact: false }).waitFor();
  if (!mobile) assert.equal(await button(pager, "第 1 页").getAttribute("aria-current"), "page");
  await chooseRoundOption(pager.getByRole("combobox", { name: "每页条数", exact: true }), "20");
  await knownFile.waitFor();
  await checkViewport();
}
