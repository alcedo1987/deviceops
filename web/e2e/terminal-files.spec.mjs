import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { readFile } from "node:fs/promises";
import { login } from "./phase1-flows.mjs";
import { preview, roles, viewports } from "./phase1-fixtures.mjs";

const fixture = JSON.parse(process.env.DEVICEOPS_TERMINAL_FILES_BROWSER_FIXTURE ?? "null");
const password = process.env.DEVICEOPS_TERMINAL_FILES_BROWSER_PASSWORD;
const records = "/api/v1/ops/terminal-file-pulls";
const expectedNotFound = "TERMINAL_FILE_PULL_NOT_FOUND";
const knownUUID = "43100000-0000-4000-8000-000000000000";
const calls = { matrix: 0, checkpoints: 0, raw: 0, zip: 0, viewer: 0, hidden: 0, scopes: 0, disabled: 0, profileOnly: 0,
  globalViewer: 0, geometry: [] };
const wait = time => new Promise(resolve => setTimeout(resolve, time));
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const dialog = (scope, name) => scope.getByRole("dialog", { name, exact: true });
const rows = (scope, key) => scope.getByRole("row").filter({ hasText: key });
const pageURL = params => preview + "?" + new URLSearchParams(params);
const files = params => pageURL({ view: "files", tab: "pulls", ...params });
const device = deviceID => pageURL({ view: "devices", tab: "terminal-files", device_id: deviceID });
const deviceAPI = (deviceID, resource) => `/api/v1/ops/devices/${encodeURIComponent(deviceID)}/terminal-file-${resource}`;
const c4URL = path => path === records || path.startsWith(records + "/") ||
  /\/terminal-file-(?:listings|pulls)(?:\/|$)/.test(path);

function identified(response, path, method) {
  return new URL(response.url()).pathname === path && response.request().method() === method;
}

async function checkpoint(page, { tableName, requiredText = [] } = {}) {
  if (tableName) {
    const table = page.getByRole("table", { name: tableName, exact: true });
    for (const text of requiredText) await table.getByText(text, { exact: true }).first().waitFor();
  }
  const result = await page.evaluate(({ tableName, requiredText }) => {
    const { clientWidth: width, scrollWidth: scroll } = document.documentElement;
    if (innerWidth < 641) return { width, scroll, tables: [] };
    const range = document.createRange();
    const clips = new Set(["hidden", "clip", "scroll", "auto"]);
    const styles = new WeakMap();
    function styleOf(element) {
      if (!styles.has(element)) styles.set(element, getComputedStyle(element));
      return styles.get(element);
    }
    function inLayout(element) {
      if (styleOf(element).visibility !== "visible" || ![...element.getClientRects()].some(rect => rect.width && rect.height)) return false;
      for (let ancestor = element; ancestor; ancestor = ancestor.parentElement) {
        const style = styleOf(ancestor);
        if (ancestor.hidden || style.display === "none" || style.opacity === "0" || style.contentVisibility === "hidden") return false;
      }
      return true;
    }
    function visibleBox(rect, node, ancestor, cell) {
      if (styleOf(node).visibility !== "visible" || styleOf(node).opacity === "0") return null;
      let { left, right, top, bottom } = rect;
      // Honor each local clip for text. The table's outer scroll wrapper cannot
      // conceal an overrun into the next column or remove off-screen columns.
      for (let parent = ancestor; parent && parent !== cell.parentElement; parent = parent.parentElement) {
        const style = styleOf(parent);
        if (parent.hidden || style.display === "none" || style.opacity === "0" || style.contentVisibility === "hidden") return null;
        if (style.display === "inline" || style.display === "contents") continue;
        if (!clips.has(style.overflowX) && !clips.has(style.overflowY)) continue;
        const boundary = parent.getBoundingClientRect();
        if (clips.has(style.overflowX)) {
          left = Math.max(left, boundary.left + parent.clientLeft);
          right = Math.min(right, boundary.left + parent.clientLeft + parent.clientWidth);
        }
        if (clips.has(style.overflowY)) {
          top = Math.max(top, boundary.top + parent.clientTop);
          bottom = Math.min(bottom, boundary.top + parent.clientTop + parent.clientHeight);
        }
      }
      return right > left && bottom > top ? { left, right } : null;
    }

    const tables = [...document.querySelectorAll(".shared-table table")].filter(inLayout).map(table => {
      const name = table.getAttribute("aria-label");
      const required = name === tableName ? requiredText : [];
      const visibleText = new Set();
      const outOfCell = [], overlaps = [];
      let cellCount = 0, boxes = 0, pairs = 0;
      const dataRows = [...table.tBodies].flatMap(body => [...body.rows]).filter(inLayout);
      for (const [rowIndex, row] of dataRows.entries()) {
        let previous = null;
        for (const [column, cell] of [...row.cells].entries()) {
          if (!inLayout(cell)) {
            previous = null;
            continue;
          }
          cellCount++;
          const cellRight = cell.getBoundingClientRect().right;
          const content = { left: Infinity, right: -Infinity };
          function inspect(rects, node, ancestor, text) {
            for (const rect of rects) {
              const painted = visibleBox(rect, node, ancestor, cell);
              if (!painted) continue;
              const box = text === undefined ? rect : painted;
              boxes++;
              if (required.includes(text)) visibleText.add(text);
              content.left = Math.min(content.left, box.left);
              content.right = Math.max(content.right, box.right);
              if (box.right > cellRight + 1) outOfCell.push({ row: rowIndex, column, node: node.tagName, right: box.right, cellRight });
            }
          }
          for (const element of cell.querySelectorAll("*")) inspect(element.getClientRects(), element, element.parentElement);
          const texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
          while (texts.nextNode()) {
            const text = texts.currentNode.nodeValue.trim();
            if (!text) continue;
            const parent = texts.currentNode.parentElement;
            range.selectNodeContents(texts.currentNode);
            inspect(range.getClientRects(), parent, parent, text);
          }
          if (Number.isFinite(previous?.right) && Number.isFinite(content.left)) {
            pairs++;
            if (previous.right > content.left + 1) overlaps.push({ row: rowIndex, columns: [column - 1, column],
              leftRight: previous.right, rightLeft: content.left });
          }
          previous = content;
        }
      }
      return { name, rows: dataRows.length, cells: cellCount, boxes, pairs, outOfCell, overlaps,
        missing: required.filter(text => !visibleText.has(text)) };
    });
    return { width, scroll, tables };
  }, { tableName, requiredText });
  const { width } = page.viewportSize();
  assert.ok(result.scroll <= result.width + 1, `${width}px document scroll width ${result.scroll} exceeds ${result.width}`);
  for (const table of result.tables) {
    const label = `${width}px ${table.name ?? "table"}`;
    assert.deepEqual(table.outOfCell, [], `${label} visible content extends outside its cell`);
    assert.deepEqual(table.overlaps, [], `${label} adjacent content overlaps`);
  }
  if (tableName) {
    const table = result.tables.find(candidate => candidate.name === tableName);
    const label = `${width}px ${tableName}`;
    assert.ok(table?.rows > 0 && table.boxes > 0 && table.pairs > 0, `${label} must measure populated adjacent cells`);
    assert.deepEqual(table.missing, [], `${label} missing visible layout fixtures`);
    calls.geometry.push({ width, table: tableName, rows: table.rows, cells: table.cells, boxes: table.boxes, pairs: table.pairs });
  }
  calls.checkpoints++;
}

async function getJSON(context, origin, path, expected) {
  const response = await context.request.get(origin + path, { maxRedirects: 0 });
  try {
    assert.equal(response.status(), expected);
    return await response.json();
  } finally { await response.dispose(); }
}

async function openRole(browser, viewport, role, origin, callback, landing) {
  const context = await browser.newContext({ viewport, serviceWorkers: "block" });
  const external = [], errors = [], requests = [];
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    external.push(url.origin);
    return route.abort();
  });
  await context.routeWebSocket("**/*", socket => {
    external.push(new URL(socket.url()).origin);
    return socket.close({ code: 1008, reason: "Browser fixture only" });
  });
  await context.addInitScript(() => {
    let value = "visible";
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => value });
    window.__w1dVisibility = next => {
      value = next;
      document.dispatchEvent(new Event("visibilitychange"));
    };
  });
  context.on("request", request => {
    const url = new URL(request.url());
    requests.push({ path: url.pathname, method: request.method() });
  });
  const page = await context.newPage();
  page.on("pageerror", error => errors.push(error.message.replace(/[0-9a-f]{64}/gi, "[redacted]")));
  page.setDefaultTimeout(18_000);
  try {
    await login({ page, context, fixture, role, origin, password },
      landing ?? (role.key === "profileOnly" ? pageURL({ view: "profile" }) : device(fixture.deviceID)));
    await callback({ page, context, origin, requests });
    assert.deepEqual(errors, [], "zero browser page errors");
    assert.deepEqual(external, [], "zero requests outside isolated origin");
  } finally { await context.close(); }
}

async function proveEarlyExpired(page) {
  const entry = rows(page.getByRole("table", { name: "本机拉取记录", exact: true }), fixture.earlyExpiredPullID);
  const detail = page.waitForResponse(response => identified(response, records + "/" + fixture.earlyExpiredPullID, "GET"));
  const audit = page.waitForResponse(response => identified(response, records + "/" + fixture.earlyExpiredPullID + "/audit", "GET"));
  await button(entry, "审计 " + fixture.earlyExpiredPullID).click();
  assert.equal((await detail).status(), 200);
  assert.equal((await audit).status(), 200);
  const layer = dialog(page, "拉取审计");
  const steps = layer.getByRole("list", { name: "拉取阶段" }).getByRole("listitem");
  await layer.locator(".terminal-pull-audit-meta").waitFor();
  assert.match(await layer.locator(".terminal-pull-audit-meta").textContent(), /合成提前到期/);
  assert.equal(await steps.count(), 4);
  assert.equal(await steps.nth(0).getAttribute("data-complete"), "true");
  for (let index = 1; index < 4; index++) assert.equal(await steps.nth(index).getAttribute("data-complete"), null);
  await checkpoint(page);
  await layer.getByRole("button", { name: "关闭", exact: true }).last().click();
}

async function proveWrites(state, { zip, checkHidden, geometry }) {
  const { page, context, origin, requests } = state;
  const { deviceID, longPolicyName, longFileName, readyPullID } = fixture;
  const policyTable = page.getByRole("table", { name: "适用的拉取白名单策略", exact: true });
  await policyTable.getByText(longPolicyName, { exact: true }).waitFor();
  assert.equal(await policyTable.getByText("Chrome 不适用拉取白名单").count(), 0);
  if (geometry) {
    await checkpoint(page, { tableName: "适用的拉取白名单策略", requiredText: [longPolicyName] });
    await checkpoint(page, { tableName: "本机拉取记录", requiredText: [readyPullID, longPolicyName, longFileName] });
    assert.equal(await button(page.getByRole("table", { name: "本机拉取记录", exact: true }), "审计 " + readyPullID).getAttribute("title"), readyPullID);
  }
  const listing = page.waitForResponse(response => identified(response, deviceAPI(deviceID, "listings"), "POST"));
  await button(page, "列举文件").click();
  const listResponse = await listing;
  assert.equal(listResponse.status(), 202);
  assert.deepEqual(Object.keys(listResponse.request().postDataJSON()), ["policy_id"]);
  const app = page.getByRole("checkbox", { name: "选择 app.log", exact: true });
  await app.check();
  if (geometry) await checkpoint(page, { tableName: "白名单文件", requiredText: [longFileName] });
  if (zip) await page.getByRole("checkbox", { name: "选择 service.log", exact: true }).check();
  await button(page, "发起拉取").click();
  const confirmation = dialog(page, "发起拉取");
  const zipBox = confirmation.getByRole("checkbox", { name: "自动打包为 ZIP", exact: true });
  assert.equal(await zipBox.isDisabled(), zip);
  assert.equal(await zipBox.isChecked(), zip);
  await confirmation.getByRole("textbox", { name: "拉取原因（留审计）", exact: true }).fill("离线合成浏览器核验");
  await checkpoint(page);
  const created = page.waitForResponse(response => identified(response, deviceAPI(deviceID, "pulls"), "POST"));
  await button(confirmation, "确认拉取").click();
  const createResponse = await created;
  assert.equal(createResponse.status(), 202);
  const input = createResponse.request().postDataJSON();
  assert.deepEqual(Object.keys(input).sort(), ["entry_ids", "listing_id", "policy_id", "reason", "zip"]);
  assert.equal(input.entry_ids.length, zip ? 2 : 1);
  assert.equal(input.zip, zip);
  const { pull_id: pullID } = await createResponse.json();
  const deviceTable = page.getByRole("table", { name: "本机拉取记录", exact: true });
  const deviceEntry = rows(deviceTable, pullID);
  await deviceEntry.waitFor();
  if (checkHidden) {
    assert.equal(await button(deviceEntry, "预览").count(), 0, "the job must still be in flight before hiding");
    await page.evaluate(() => window.__w1dVisibility("hidden"));
    const count = requests.filter(item => item.path === records && item.method === "GET").length;
    await wait(4500);
    assert.equal(requests.filter(item => item.path === records && item.method === "GET").length, count);
    const resumed = page.waitForResponse(response => identified(response, records, "GET"));
    await page.evaluate(() => window.__w1dVisibility("visible"));
    await resumed;
    calls.hidden++;
  }
  await deviceEntry.getByText("已就绪", { exact: true }).waitFor();
  await checkpoint(page);
  await page.getByRole("link", { name: "终端拉取文件", exact: true }).last().click();
  const libraryEntry = rows(page.getByRole("table", { name: "终端拉取文件", exact: true }), pullID);
  await libraryEntry.getByText("已就绪", { exact: true }).waitFor();
  if (geometry) {
    await checkpoint(page, { tableName: "终端拉取文件", requiredText: [readyPullID, longPolicyName, longFileName] });
    assert.equal(await button(page.getByRole("table", { name: "终端拉取文件", exact: true }), "审计 " + readyPullID).getAttribute("title"), readyPullID);
  }
  await button(libraryEntry, "预览").click();
  const content = dialog(page, "在线预览");
  await content.getByRole("heading", { name: "受限头部片段", exact: true }).waitFor();
  if (zip) {
    await content.getByRole("heading", { name: "文件清单", exact: true }).waitFor();
    await content.getByText("app.log", { exact: true }).waitFor();
    await content.getByText("service.log", { exact: true }).waitFor();
  } else {
    assert.match(await content.locator("pre").textContent(), /synthetic <script>/);
    assert.equal(await page.evaluate(() => Boolean(window.__w1dExecuted)), false);
  }
  await checkpoint(page);
  const download = page.waitForEvent("download");
  await content.getByRole("link", { name: "下载到本地", exact: true }).click();
  const attachment = await download;
  assert.equal(attachment.suggestedFilename(), zip ? "terminal-files.zip" : "app.log");
  const downloaded = await readFile(await attachment.path());
  if (zip) assert.equal(downloaded.subarray(0, 2).toString(), "PK");
  else assert.match(downloaded.toString(), /synthetic <script>/);
  await content.getByRole("button", { name: "关闭", exact: true }).last().click();
  const latest = await getJSON(context, origin, records + "/" + pullID, 200);
  assert.ok(latest.created_at && latest.packing_at && latest.uploading_at && latest.ready_at);
  await button(libraryEntry, "删除拉取记录 " + pullID).click();
  const removal = dialog(page, "删除拉取记录");
  const removed = page.waitForResponse(response => identified(response, records + "/" + pullID, "DELETE"));
  await button(removal, "确认删除").click();
  assert.equal((await removed).status(), 202);
  await libraryEntry.waitFor({ state: "hidden" });
  await page.goto(origin + device(deviceID));
  await page.getByRole("table", { name: "本机拉取记录", exact: true }).waitFor();
  assert.equal(await rows(page.getByRole("table", { name: "本机拉取记录", exact: true }), pullID).count(), 0);
  await page.goto(origin + files({ id: pullID }));
  const audit = dialog(page, "拉取审计");
  const ledger = await getJSON(context, origin, records + "/" + pullID + "/audit?page=1&page_size=50", 200);
  assert.ok(ledger.items.some(item => item.action === "deleted"));
  await audit.getByRole("list", { name: "拉取阶段" }).waitFor();
  await checkpoint(page);
  calls[zip ? "zip" : "raw"]++;
}

async function proveReadOnly({ page, context, origin, requests }) {
  const policy = page.getByRole("table", { name: "适用的拉取白名单策略", exact: true });
  await policy.getByText(fixture.longPolicyName, { exact: true }).waitFor();
  assert.equal(await button(page, "列举文件").count(), 0);
  const ready = rows(page.getByRole("table", { name: "本机拉取记录", exact: true }), fixture.readyPullID);
  await ready.getByText("已就绪", { exact: true }).waitFor();
  assert.equal(await button(ready, "预览").count(), 0);
  assert.equal(await button(ready, "删除拉取记录 " + fixture.readyPullID).count(), 0);
  assert.equal(await ready.getByRole("link", { name: "下载", exact: true }).count(), 0);
  await proveEarlyExpired(page);
  assert.equal(await button(page, "预览").count(), 0);
  assert.equal(await page.getByRole("link", { name: "下载", exact: true }).count(), 0);
  assert.equal(requests.filter(item => c4URL(item.path) && item.method !== "GET").length, 0);
  const noContent = await getJSON(context, origin, records + "/" + fixture.readyPullID + "/preview", 403);
  assert.equal(noContent.error, "FORBIDDEN");
  assert.equal((await getJSON(context, origin, records + "/" + fixture.readyPullID + "/download", 403)).error, "FORBIDDEN");
  calls.viewer++;
}

async function proveScope({ page, context, origin }) {
  const hidden = records + "/" + fixture.outOfScopePullID;
  const unknown = await getJSON(context, origin, records + "/" + knownUUID, 404);
  const forbidden = await getJSON(context, origin, hidden, 404);
  assert.equal(forbidden.error, expectedNotFound);
  assert.deepEqual(forbidden, unknown);
  assert.equal((await getJSON(context, origin, hidden + "/audit?page=1&page_size=10", 404)).error, expectedNotFound);
  await page.goto(origin + files({ device_id: fixture.outOfScopeDeviceID, org_node_id: fixture.outOfScopeOrgID }));
  await page.getByText("暂无符合条件的拉取记录。", { exact: true }).waitFor();
  await page.goto(origin + device(fixture.outOfScopeDeviceID));
  await page.getByText("设备不可见或已不存在。", { exact: true }).waitFor();
  await checkpoint(page);
  calls.scopes++;
}

async function proveOld({ page, origin, requests }) {
  await page.goto(origin + device(fixture.oldDeviceID));
  await page.getByText("此终端未声明受控文件拉取能力。", { exact: true }).waitFor();
  assert.equal(await button(page, "列举文件").count(), 0);
  assert.equal(requests.filter(item => c4URL(item.path) && item.method !== "GET").length, 0);
  await checkpoint(page);
}

async function main() {
  assert.match(fixture?.baseURL ?? "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.match(fixture?.disabledBaseURL ?? "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.match(fixture?.readyPullID ?? "", /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  assert.ok([...fixture.longPolicyName].length >= 30 && /\p{Script=Han}/u.test(fixture.longPolicyName));
  assert.ok(fixture.longFileName.length >= 120);
  assert.ok(password);
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH ||
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run", "--no-proxy-server",
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"] });
  try {
    for (const [index, viewport] of viewports.entries()) {
      for (const role of [roles.admin, roles.operator, roles.viewer]) {
        const geometry = role.key === "admin" && viewport.width >= 1024;
        await openRole(browser, viewport, role, fixture.baseURL, async state => {
          if (role.writes) {
            if (index === 0) {
              await proveOld(state);
              await state.page.goto(state.origin + device(fixture.deviceID));
              await proveEarlyExpired(state.page);
            }
            await proveWrites(state, { zip: role.key === "admin", checkHidden: index === 0 && role.key === "admin", geometry });
          } else {
            await proveReadOnly(state);
          }
          if (role.key !== "admin") await proveScope(state);
        });
        calls.matrix++;
        console.log(JSON.stringify({ suite: "phase2-terminal-files", role: role.key, viewport: `${viewport.width}x${viewport.height}`, status: "passed" }));
      }
    }
    assert.equal(calls.geometry.length, 12, "four C-4 tables measured at each of the three desktop widths");
    await openRole(browser, viewports.at(-1), roles.globalViewer, fixture.baseURL, async state => {
      await proveReadOnly(state);
      calls.globalViewer++;
    });
    await openRole(browser, viewports.at(-1), roles.profileOnly, fixture.baseURL, async ({ page, context, origin, requests }) => {
      await page.getByRole("heading", { name: "我的", exact: true }).waitFor();
      assert.equal(await page.locator('meta[name="deviceops-profile-only"][content="1"]').count(), 1);
      assert.equal(await page.getByRole("link", { name: "终端拉取文件", exact: true }).count(), 0);
      const denied = await context.request.get(origin + files({}), { maxRedirects: 0 });
      assert.equal(denied.status(), 403);
      await denied.dispose();
      assert.equal(requests.filter(item => c4URL(item.path)).length, 0);
      await checkpoint(page);
      calls.profileOnly++;
    });
    await openRole(browser, viewports.at(-1), roles.admin, fixture.disabledBaseURL, async ({ page, context, origin, requests }) => {
      await page.getByRole("heading", { name: "文件库", exact: true }).waitFor();
      assert.equal(await page.getByRole("link", { name: "终端拉取文件", exact: true }).count(), 0);
      for (const path of [device(fixture.deviceID), files({})]) {
        const denied = await context.request.get(origin + path, { maxRedirects: 0 });
        assert.equal(denied.status(), 403, "disabled terminal file pages reject deep links");
        await denied.dispose();
      }
      assert.equal(requests.filter(item => c4URL(item.path)).length, 0);
      await checkpoint(page);
      calls.disabled++;
    }, pageURL({ view: "files", tab: "published" }));
    console.log(JSON.stringify({ suite: "phase2-terminal-files", status: "passed", ...calls, external: 0 }));
  } finally { await browser.close(); }
}

if (fixture) await main();
