import { chooseRoundOption, openRoundList, roundValue } from "./round-select-browser.mjs";
import assert from "node:assert/strict";

const catalog = "/api/v1/ops/catalog/";
const batchRoute = "/api/v1/ops/grouping/batch-label";
const projectName = "浏览器合成组织";
const dimension = "file-acl-partition";
const newNodeName = "浏览器预建新分区";
const label = "fixture-view-label";
const labelValue = "批量归组回读";
const target = "DEV-001";
const dimensionNames = [
  { key: "region", name: "区域", description: "" },
  { key: "city", name: "城市", description: "" },
  { key: "browser-dimension-team", name: "维修班组", description: "维修班组" },
  { key: "zhen", name: "zhen", description: "" },
];
const button = (scope, name) => scope.getByRole("button", { name, exact: true });

async function submit(page, dialog, path, label) {
  const [response] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname === path && res.request().method() === "POST"),
    button(dialog, label).click(),
  ]);
  assert.equal(response.status(), 200);
  return { payload: response.request().postDataJSON(), body: await response.json() };
}

async function checkProjectDimensions(page, origin, projects, checkViewport) {
  const id = "browser-dictionary-dimensions";
  const projectName = "浏览器合成维度项目";
  const dimensionField = (dialog, index) => dialog.getByRole("combobox", { name: `第 ${index + 1} 层维度`, exact: true });
  const project = projects.getByRole("article").filter({ has: page.getByRole("heading", { name: projectName, exact: true }) });
  const projectPath = catalog + "projects";
  const keysPath = catalog + "label-keys";
  const labelKeys = await page.request.get(origin + keysPath);
  assert.equal(labelKeys.status(), 200);
  const initialOrder = (await labelKeys.json()).keys.filter(row => row.kind === "dimension").map(row => row.key);
  const newDimensions = dimensionNames.filter(({ key }) => !initialOrder.includes(key));
  assert.ok(initialOrder.length > 0 && newDimensions.length > 0);

  async function assertCenteredAdd(dialog) {
    const add = button(dialog, "新增维度");
    await add.waitFor();
    await dialog.getByText("正在读取维度定义…", { exact: true }).waitFor({ state: "hidden" });
    assert.ok(await add.evaluate(element => {
      const target = element.getBoundingClientRect();
      const field = element.parentElement.getBoundingClientRect();
      return Math.abs(target.left + target.width / 2 - field.left - field.width / 2) <= 2;
    }), "新增维度应在维度列表下方居中");
    assert.equal(await dialog.locator("textarea").count(), 0);
    assert.equal(await dialog.getByText("批量输入维度", { exact: true }).count(), 0);
  }

  await button(projects, "新增项目").click();
  const create = page.getByRole("dialog", { name: "新增项目", exact: true });
  await create.getByLabel("项目名称", { exact: true }).fill(projectName);
  await create.getByLabel("项目 ID", { exact: true }).fill(id);
  await assertCenteredAdd(create);
  for (const [index, key] of initialOrder.entries()) {
    await button(create, "新增维度").click();
    const field = dimensionField(create, index);
    if (index === 0) {
      const options = await openRoundList(field);
      const optionKeys = await options.getByRole("option").evaluateAll(rows => rows.map(row => row.dataset.value).filter(Boolean));
      assert.deepEqual(new Set(optionKeys), new Set(initialOrder));
      await options.getByRole("option", { name: "分区", exact: true }).waitFor();
    }
    await chooseRoundOption(field, key);
  }
  await checkViewport();
  const created = await submit(page, create, projectPath, "保存维度");
  assert.deepEqual(created.payload, { id, display_name: projectName, dimensions: initialOrder });
  assert.deepEqual(created.body, { saved: true, id });
  await project.waitFor();

  await button(project, "编辑维度").click();
  const editor = page.getByRole("dialog", { name: "编辑项目与维度", exact: true });
  await assertCenteredAdd(editor);
  assert.match(await editor.getAttribute("class"), /shared-overlay--right-drawer/);
  assert.equal(await button(editor, "保存维度").isEnabled(), false);
  const editedName = editor.getByLabel("项目名称", { exact: true });
  const unsavedName = projectName + "待保存";
  await editedName.fill(unsavedName);
  await button(editor, "新增维度").click();
  await editor.getByText("没有可添加的维度。请先在标签字典新增维度标签。", { exact: true }).waitFor();
  const goToDictionary = editor.getByRole("link", { name: "前往标签字典", exact: true });
  await goToDictionary.waitFor();
  assert.equal(await dimensionField(editor, initialOrder.length).count(), 0);
  await checkViewport();
  const [dictionary] = await Promise.all([page.context().waitForEvent("page"), goToDictionary.click()]);
  try {
    await dictionary.waitForURL(url => url.origin === origin && url.searchParams.get("tab") === "labels");
    for (const { key, description } of newDimensions) {
      await button(dictionary, "新增标签键").click();
      const keyEditor = dictionary.getByRole("dialog", { name: "新增标签键", exact: true });
      await keyEditor.getByLabel("标签键", { exact: true }).fill(key);
      await keyEditor.getByLabel("说明", { exact: true }).fill(description);
      await keyEditor.getByRole("checkbox", { name: "启用受控词表", exact: true }).check();
      const savedKey = await submit(dictionary, keyEditor, keysPath, "确认");
      assert.deepEqual(savedKey.payload, { key, kind: "dimension", controlled: true, description });
      assert.deepEqual(savedKey.body, { saved: true, key });
      await keyEditor.waitFor({ state: "hidden" });
    }
  } finally {
    await dictionary.close();
  }
  assert.equal(await editedName.inputValue(), unsavedName);
  const [refreshed] = await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === keysPath && response.request().method() === "GET"),
    button(editor, "刷新可选维度").click(),
  ]);
  assert.equal(refreshed.status(), 200);
  const refreshedKeys = (await refreshed.json()).keys;
  for (const { key, description } of newDimensions) {
    assert.ok(refreshedKeys.some(row => row.key === key && row.kind === "dimension" && (row.description ?? "") === description));
  }
  await editor.getByText("正在读取维度定义…", { exact: true }).waitFor({ state: "hidden" });
  await editedName.fill(projectName);
  for (const [offset, { key, name }] of newDimensions.entries()) {
    await button(editor, "新增维度").click();
    const field = dimensionField(editor, initialOrder.length + offset);
    const options = await openRoundList(field);
    const option = options.getByRole("option", { name, exact: true }).and(options.locator(`[data-value=${JSON.stringify(key)}]`));
    await option.waitFor();
    await chooseRoundOption(field, key);
  }
  const orderBeforeMove = [...initialOrder, ...newDimensions.map(({ key }) => key)];
  const rows = editor.getByRole("list", { name: "有序维度列表", exact: true }).getByRole("listitem");
  await button(rows.last(), "上移").click();
  assert.equal(await roundValue(dimensionField(editor, orderBeforeMove.length - 2)), orderBeforeMove.at(-1));
  assert.equal(await roundValue(dimensionField(editor, orderBeforeMove.length - 1)), orderBeforeMove.at(-2));
  assert.equal(await button(editor, "保存维度").isEnabled(), false);
  await editor.getByRole("checkbox", { name: "我已核对项目维度调整的影响", exact: true }).check();
  await checkViewport();
  const finalOrder = [...orderBeforeMove.slice(0, -2), orderBeforeMove.at(-1), orderBeforeMove.at(-2)];
  const saved = await submit(page, editor, projectPath, "保存维度");
  assert.deepEqual(saved.payload, { id, display_name: projectName, dimensions: finalOrder });
  assert.deepEqual(saved.body, { saved: true, id });

  await page.reload();
  await project.getByText("维修班组", { exact: true }).waitFor();
  const chips = project.locator('[aria-label="项目维度"] > span');
  for (const { key, name } of [...dimensionNames, { key: dimension, name: "分区" }]) {
    assert.equal(await chips.nth(finalOrder.indexOf(key)).innerText(), name);
  }
  const response = await page.request.get(origin + projectPath);
  assert.equal(response.status(), 200);
  const projectRow = (await response.json()).projects.find(row => row.id === id);
  assert.deepEqual(projectRow?.dimensions, finalOrder);
  await checkViewport();
}

export async function checkOrganizationBrowserFlow({ page, origin, preview, checkViewport }) {
  await page.goto(origin + preview + "?view=organization&tab=tree");
  await page.getByRole("heading", { name: "设备组织结构", exact: true, level: 1 }).waitFor();
  const organization = page.getByRole("region", { name: "组织树", exact: true });
  const allDevices = button(organization, "全部设备");
  const members = await page.request.get(origin + "/api/v1/ops/devices?page=1&page_size=10");
  assert.equal(members.status(), 200);
  const visibleTotal = (await members.json()).total;
  assert.ok(visibleTotal > 0);
  const allCount = allDevices.locator(".shared-org-count").filter({ hasText: new RegExp(`^${visibleTotal}$`) });
  assert.match(await allDevices.getAttribute("class"), /\bshared-org-row\b/);
  await allDevices.locator(".lucide-layers").waitFor();
  await allCount.waitFor();
  const targetButton = button(organization, projectName);
  const search = organization.getByRole("searchbox", { name: "搜索设备组织", exact: true });
  await search.fill("浏览器合成");
  await page.waitForURL(url => url.searchParams.get("q") === "浏览器合成");
  await targetButton.click();
  await page.waitForURL(url => /^[a-f0-9]{64}$/.test(url.searchParams.get("org_node_id") ?? ""));
  assert.equal(new URL(page.url()).searchParams.get("q"), "浏览器合成");
  const rows = page.getByRole("table", { name: "组织成员设备", exact: true });
  const deviceRow = rows.getByRole("row").filter({ hasText: target });
  await deviceRow.waitFor();
  const deviceHref = await deviceRow.getByRole("link").getAttribute("href");
  assert.equal(new URL(deviceHref, origin).searchParams.get("device_id"), target);
  assert.equal(new URL(deviceHref, origin).searchParams.get("tab"), "running");
  await checkViewport();

  const valueURL = origin + catalog + "label-values?" + new URLSearchParams({ key: dimension });
  const originalValues = await page.request.get(valueURL);
  assert.equal(originalValues.status(), 200);
  assert.equal((await originalValues.json()).values.includes(newNodeName), false);
  await button(page, "预建节点").click();
  const prebuild = page.getByRole("dialog", { name: "预建组织节点", exact: true });
  await prebuild.getByText("下一维度", { exact: true }).waitFor();
  await prebuild.getByText("分区", { exact: true }).waitFor();
  const name = prebuild.getByLabel("节点名称", { exact: true });
  assert.equal(await name.getAttribute("placeholder"), "输入名称");
  assert.equal(await button(prebuild, "创建节点").isEnabled(), false);
  await name.fill(newNodeName);
  const { payload: shape, body: previewNode } = await submit(page, prebuild, catalog + "organization-tree", "创建节点");
  assert.deepEqual(shape, { project_id: "shell-lab", path: [{ key: dimension, value: newNodeName }], create_leaf_value: true });
  assert.equal(previewNode.created, true);
  assert.equal(previewNode.node.device_count, 0);
  await page.waitForURL(url => url.searchParams.get("org_node_id") === previewNode.node.id);
  await page.getByText("当前所选组织暂无可见设备。", { exact: true }).waitFor();
  await button(organization, newNodeName).waitFor();
  await page.reload();
  await button(organization, newNodeName).waitFor();
  await allCount.waitFor();
  const registeredValues = await page.request.get(valueURL);
  assert.equal(registeredValues.status(), 200);
  assert.ok((await registeredValues.json()).values.includes(newNodeName));
  await checkViewport();

  await button(page, "批量移动 / 调整归组").click();
  const batch = page.getByRole("dialog", { name: "批量移动 / 调整归组", exact: true });
  await batch.getByRole("searchbox", { name: "搜索设备", exact: true }).fill(target);
  await batch.getByRole("row").filter({ hasText: target }).getByRole("button", { name: /^选择 / }).click();
  await chooseRoundOption(batch.getByLabel("受控标签键", { exact: true }), label);
  await chooseRoundOption(batch.getByLabel("受控标签值", { exact: true }), labelValue);
  assert.equal(await button(batch, "应用归组").isEnabled(), false);
  await batch.getByRole("checkbox", { name: "确认将该单一标签映射应用于已选设备", exact: true }).check();
  const { payload, body } = await submit(page, batch, batchRoute, "应用归组");
  assert.deepEqual(payload, { device_ids: [target], key: label, value: labelValue, source: "manual" });
  assert.deepEqual(body, { matched: 1, updated: 1 });
  await page.getByText("服务端匹配 1 台设备，已更新 1 台。", { exact: true }).waitFor();
  const readBack = await page.request.get(origin + "/api/v1/ops/grouping/devices/" + target);
  assert.equal(readBack.status(), 200);
  assert.ok((await readBack.json()).labels.some(row => row.key === label && row.value === labelValue && row.source === "manual"));
  await checkViewport();

  await page.goto(origin + preview + "?view=projects");
  const tabs = page.getByRole("navigation", { name: "设备组织结构页签" });
  const dimensions = tabs.getByRole("link", { name: "项目维度定义", exact: true });
  await dimensions.waitFor();
  assert.equal(await dimensions.getAttribute("aria-current"), "page");
  await checkProjectDimensions(page, origin, page.getByRole("region", { name: "项目分组", exact: true }), checkViewport);
  await tabs.getByRole("link", { name: "标签字典", exact: true }).click();
  await page.getByRole("heading", { name: "标签键与词表", exact: true }).waitFor();
  const dictionaryPager = page.getByRole("navigation", { name: "标签字典分页", exact: true });
  await chooseRoundOption(dictionaryPager.getByRole("combobox", { name: "每页条数", exact: true }), "50");
  const dictionary = page.getByRole("table", { name: "标签字典", exact: true });
  await dictionary.getByRole("columnheader", { name: "名称 / 标签键", exact: true }).waitFor();
  const dictionaryRows = dictionary.getByRole("row");
  const rowByKey = key => dictionaryRows.filter({ has: page.getByText(key, { exact: true }) });
  for (const { key, name } of [...dimensionNames, { key: dimension, name: "分区" }]) {
    const row = rowByKey(key);
    const nameCell = row.locator(".org-catalog-label-name");
    assert.equal(await nameCell.locator("strong").innerText(), name);
    if (name === key) {
      assert.equal(await nameCell.getByText(key, { exact: true }).count(), 1);
      assert.equal(await nameCell.locator("code").count(), 0);
    } else {
      assert.equal(await nameCell.locator("code.org-catalog-label-key").innerText(), key);
    }
    await row.getByText("维度标签", { exact: true }).waitFor();
  }
  await button(rowByKey("city"), "管理").click();
  const cityValues = page.getByRole("dialog", { name: "管理允许值 · 城市", exact: true });
  await cityValues.waitFor();
  await button(cityValues, "取消").click();
  const keyRow = dictionaryRows.filter({ hasText: label });
  await button(keyRow, "管理").click();
  const values = page.getByRole("dialog", { name: `管理允许值 · ${label}`, exact: true });
  await values.getByText(labelValue, { exact: true }).waitFor();
  await checkViewport();
  await button(values, "取消").click();
}
