import { chooseRoundOption, openRoundList, roundValue } from "../round-select-browser.mjs";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { governance, legacyEntries, ops, preview, remainingEntries, whoami } from "./phase1-fixtures.mjs";
import { localStatus } from "./phase1-assertions.mjs";
import { accountSessionsPath, fillPassword } from "./account-security-flow.mjs";
import { checkTerminalPolicyTab, checkTerminalPolicyWrites, checkTerminalProjectionAPI,
  terminalPolicyHref, terminalPolicyPaths, terminalProjectionPath } from "./terminal-policy-flow.mjs";

const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (scope, name) => scope.getByRole("heading", { name, exact: true });
const link = (scope, name) => scope.getByRole("link", { name, exact: true });
const field = (scope, name) => scope.getByLabel(name, { exact: true });
const row = (scope, text) => scope.getByRole("row").filter({ hasText: text });
const dialog = (scope, name) => scope.getByRole("dialog", { name, exact: true });
const mathTime = () => Math.floor(Date.now() / 1000);
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const digest = data => createHash("sha256").update(data).digest("hex");
const deferredAllowedRead = new Set([whoami, governance + "/capabilities"]);
const readOnlyActions = ["新建升级任务", "生成装机安全码", "推进批次", "接管安装", "远程桌面", "发起故障恢复", "创建恢复提案", "校验摘要并审批", "派发受控重启",
  "提交健康核验", "创建事件", "创建评审计划", "创建观测规则", "触发规则评估", "登记签名条目", "登记签名公钥", "撤回条目",
  "查看提案原件", "查看清单原件", "上传制品", "上传新装机包", "审批", "批准入网", "批量批准", "批量拒绝", "拒绝", "吊销", "预建节点", "批量归组", "新增项目", "新增标签键",
  "新建 P2P 策略", "导入策略", "编辑单设备受控标签", "快速连接远程桌面"];

function href(view, params = {}) { return preview + "?" + new URLSearchParams({ view, ...params }); }

async function localJSON(state, path) {
  assert.ok(path.startsWith(ops + "/"));
  const response = await state.context.request.get(state.origin + path, { maxRedirects: 0 });
  try {
    assert.equal(response.status(), 200, path);
    return await response.json();
  } finally { await response.dispose(); }
}

export async function login(state, target = "/dashboard/") {
  const { origin, password, fixture, page, role } = state;
  await page.goto(origin + "/login?redirect=" + encodeURIComponent(target));
  await page.locator('[name="username"]').fill(fixture.users[role.key]);
  await fillPassword(page.locator('[name="password"]'), password);
  const signedIn = page.waitForURL(url => url.pathname !== "/login");
  await button(page, "登录").click();
  await signedIn;
  const identity = await localJSON(state, whoami);
  assert.equal(identity.username, fixture.users[role.key]);
  assert.match(identity.authz_version, /^[1-9]\d*$/u);
  assert.match(identity.capabilities_sha256, /^[0-9a-f]{64}$/u);
  assert.ok(Array.isArray(identity.actions));
  const profile = ["profileOnly", "accountSecurity"].includes(role.key);
  const required = role.requiredActions ?? (profile ? [] : ["device.read"]);
  for (const action of ["account.session.read", ...required]) assert.ok(identity.actions.includes(action), action);
  for (const action of role.forbiddenActions ?? (profile ? ["device.read"] : [])) {
    assert.ok(!identity.actions.includes(action), action);
  }
  return identity;
}

function primary(page, path) {
  return page.waitForResponse(response => new URL(response.url()).pathname === path && response.request().method() === "GET");
}

function pageAllowed(role, entry) {
  return !(entry.admin && role.key !== "admin" || entry.global && !role.global);
}

async function walkEntry(state, entry, category) {
  const { page, origin, role, context, fixture, requests, checkpoint } = state;
  const source = entry.input.startsWith("/") ? entry.input : preview + "?view=" + entry.input;
  if (entry.disabled) {
    await localStatus(context, origin, source, 403);
    return { allowed: false };
  }
  if (!pageAllowed(role, entry)) {
    await localStatus(context, origin, source, 403);
    return { allowed: false };
  }
  const before = requests.length;
  const initialRead = entry.api && primary(page, entry.api).catch(error => {
    throw new Error(`Expected ${entry.api} after opening ${source}: ${error.message}`, { cause: error });
  });
  const [api, document] = await Promise.all([initialRead, page.goto(origin + source)]);
  assert.equal(document.status(), 200, source);
  if (api) assert.equal(api.status(), 200, entry.api);
  await page.waitForURL(url => url.pathname === preview && url.searchParams.get("view") === entry.view &&
    url.searchParams.get("tab") === entry.tab);
  const canonical = new URL(page.url());
  for (const [key, value] of Object.entries(entry.kept ?? {})) assert.equal(canonical.searchParams.get(key), value, source);
  if (entry.heading === fixture.deviceID) await page.locator("h1 .shared-atomic-value").filter({ hasText: fixture.deviceID }).waitFor();
  else if (entry.heading) await heading(page, entry.heading).first().waitFor();
  else await page.getByRole("navigation", { name: "安装值守筛选", exact: true }).waitFor();
  if (entry.text) await page.getByText(entry.text, { exact: true }).first().waitFor();
  if (entry.view === "devices" && entry.tab === "running") {
    const tile = title => page.locator(".dd-running-tile").filter({ has: heading(page, title) });
    await tile("CPU").locator(".dd-running-metric strong").filter({ hasText: /^未采集$/ }).waitFor();
    await tile("内存").locator(".dd-running-metric strong").filter({ hasText: /^31\.5$/ }).waitFor();
    await tile("可用空间").getByText("约 48 GiB", { exact: true }).waitFor();
    await tile("综合健康度").getByText("健康评分暂未采集 · Phase 2", { exact: true }).waitFor();
    await tile("综合健康度").getByText("本次开机已连续运行 0 秒", { exact: true }).waitFor();
    await tile("网络与 P2P").getByText("累计接收 0 B", { exact: true }).waitFor();
    await tile("网络与 P2P").getByText("累计发送 960 B", { exact: true }).waitFor();
  }
  if (entry.view === "profile") {
    for (const title of ["个人资料", "我的权限与管辖范围", "账号安全与会话管理", "工作台个人偏好"]) {
      await heading(page, title).waitFor();
    }
    assert.equal(await page.getByRole("navigation", { name: "我的页签", exact: true }).count(), 0);
    await page.locator("#profile-security").getByText("当前会话", { exact: true }).waitFor();
  }
  if (entry.c5) await checkTerminalPolicyTab(page, entry.tab, role.key === "admin");
  await checkpoint(`${category}:${entry.input}`);
  if (entry.c5 || entry.view === "profile") {
    assert.deepEqual(requests.slice(before).filter(({ path, method }) => path.startsWith("/api/") &&
      !deferredAllowedRead.has(path) && !(method === "GET" &&
        (entry.reads?.includes(path) || entry.view === "profile" && path === accountSessionsPath))), [],
      `${entry.input} issued an unexpected business request`);
  }
  if (!role.writes) {
    const forbidden = await page.locator("#console-content button, #console-content a, dialog button").evaluateAll((elements, actions) =>
      elements.map(element => element.getAttribute("aria-label") || element.textContent.trim()).filter(text => actions.includes(text)), readOnlyActions);
    assert.deepEqual(forbidden, [], `${role.label} ${entry.view} write controls`);
  }
  return { allowed: true };
}

async function openDialog(state, triggerName, title, scope = state.page) {
  await button(scope, triggerName).click();
  const opened = dialog(state.page, title);
  await opened.waitFor();
  assert.equal(await opened.evaluate(node => node.matches(":modal")), true);
  return opened;
}

async function escape(state, opened) {
  await state.page.keyboard.press("Escape");
  await opened.waitFor({ state: "hidden" });
}

async function floatingControls(state) {
  const { page, origin, role, fixture, viewport, checkpoint, requests } = state;
  await page.goto(origin + href("overview"));
  await heading(page, "运维总览").waitFor();
  const typography = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    const overview = getComputedStyle(document.querySelector(".operations-overview"));
    return { root: root.fontSize, body: overview.fontFamily, heading: getComputedStyle(document.querySelector("#overview-title")).fontSize };
  });
  assert.equal(typography.root, "14px");
  assert.match(typography.body, /PingFang SC/);
  assert.doesNotMatch(typography.body, /Figtree/);
  assert.equal(typography.heading, viewport.width === 390 ? "25px" : "31px");
  const work = page.getByRole("region", { name: "当前待处置", exact: true });
  await work.getByText(/^[1-9]\d* 项待处置$/).waitFor();
  const rows = work.locator(".work-item");
  await rows.first().getByRole("link", { name: "前往处理", exact: true }).waitFor();
  assert.ok(await rows.count() > 0 && await rows.count() < 5, "the overview renders only nonempty queues");
  const columns = await work.locator(".work-list").evaluate(list => {
    const css = getComputedStyle(list);
    return css.display === "grid" ? css.gridTemplateColumns.split(" ").length : 1;
  });
  assert.equal(columns, viewport.width >= 1100 ? 2 : 1);
  await checkpoint("overview:pending-work-rows");

  await button(page, "账号菜单").click();
  const menu = page.locator(".ops-account-popover");
  assert.deepEqual(await menu.locator("a, button").allTextContents(), ["我的主页", "修改口令", "退出会话"]);
  assert.equal(await link(menu, "我的主页").getAttribute("href"), href("profile"));
  const password = await openDialog(state, "修改口令", "修改口令", menu);
  await password.getByText("修改后，当前浏览器保持登录，其他会话将下线。", { exact: true }).waitFor();
  await password.getByText("0 / 72 字节", { exact: true }).waitFor();
  for (const label of ["当前口令", "新口令", "确认新口令"]) {
    const input = field(password, label);
    assert.equal(await input.getAttribute("type"), "password");
    assert.equal(await input.isEnabled(), true);
  }
  assert.equal(await button(password, "保存口令").isDisabled(), true);
  await checkpoint("overlay:w1a-password-form");
  await escape(state, password);

  const trigger = button(page, "打开命令面板");
  await trigger.focus();
  await page.keyboard.press("Control+k");
  const command = dialog(page, "命令面板");
  await command.waitFor();
  await command.getByRole("textbox", { name: "搜索模块与页签" }).fill("设备管理");
  await command.getByRole("button", { name: /设备管理/ }).first().waitFor();
  await checkpoint("overlay:command");
  await escape(state, command);
  assert.equal(await trigger.evaluate(node => node === document.activeElement), true);
  const drawerTrigger = button(page, "打开导航");
  if (await drawerTrigger.isVisible()) {
    const drawer = await openDialog(state, "打开导航", "控制台导航");
    await checkpoint("overlay:mobile-navigation");
    await escape(state, drawer);
    assert.equal(await drawerTrigger.evaluate(node => node === document.activeElement), true);
  } else {
    await button(page, "收起侧栏").click();
    const sidebar = page.locator(".ops-sidebar");
    await button(page, "展开侧栏").waitFor();
    assert.equal((await sidebar.boundingBox()).width, 64);
    await checkpoint("shell:collapsed-sidebar");
    await button(page, "展开侧栏").click();
  }
  assert.equal(await button(page, "生成装机安全码").count(), 0,
    "the disabled setup feature cannot open a mutation dialog");
  if (role.writes) {
    const quick = await openDialog(state, "快速连接远程桌面", "快速连接远程桌面");
    const filter = button(quick, "设备组织筛选");
    assert.equal(await filter.getAttribute("aria-expanded"), "false");
    assert.equal(await button(quick, "开始预检").isDisabled(), true);
    await filter.click();
    await quick.getByRole("searchbox", { name: "搜索设备组织", exact: true }).waitFor();
    await checkpoint("overlay:quick-desktop-organization");
    await filter.click();
    await pickDevice(quick, fixture.deviceID, true);
    await quick.getByRole("region", { name: "已选设备", exact: true }).getByText("Windows", { exact: true }).waitFor();
    assert.equal(await button(quick, "开始预检").isEnabled(), true);
    await checkpoint("overlay:quick-desktop-device");
    await escape(state, quick);

    const wizard = await openDialog(state, "新建升级任务", "新建升级任务");
    assert.equal(new URL(page.url()).searchParams.get("view"), "overview");
    await field(wizard, "任务名称").fill("合成矩阵草稿");
    const picker = await openDialog(state, "从文件库选择", "从文件库选择", wizard);
    await checkpoint("overlay:nested-artifact-picker");
    const scopeTrigger = button(picker, "选择文件分区");
    if (await scopeTrigger.isVisible()) {
      const tree = await openDialog(state, "选择文件分区", "选择文件分区", picker);
      await checkpoint("overlay:mobile-artifact-partitions");
      await escape(state, tree);
    }
    await escape(state, picker);
    assert.equal(await field(wizard, "任务名称").inputValue(), "合成矩阵草稿");
    await escape(state, wizard);
    if (role.key === "admin") {
      const beforeRecovery = requests.length;
      const recovery = await openDialog(state, "发起故障恢复", "创建恢复提案");
      const createProposal = button(recovery, "创建恢复提案");
      assert.equal(await createProposal.isDisabled(), true);
      const proposalTTL = field(recovery, "提案有效期");
      assert.equal(await roundValue(proposalTTL), "1200");
      assert.deepEqual(await (await openRoundList(proposalTTL)).getByRole("option").evaluateAll(options => options.map(option => option.dataset.value)),
        ["600", "1200", "3600"]);
      await proposalTTL.press("Escape");
      await pickDevice(recovery, fixture.deviceID, true);
      await field(recovery, "提案标题").fill("合成恢复草稿");
      assert.equal(await createProposal.isDisabled(), true);
      await field(recovery, "处置依据").fill("合成处置依据");
      assert.equal(await createProposal.isEnabled(), true);
      await checkpoint("overlay:overview-recovery-proposal");
      await escape(state, recovery);
      assert.equal(new URL(page.url()).searchParams.get("view"), "overview");
      assert.deepEqual(requests.slice(beforeRecovery).filter(item => !["GET", "HEAD"].includes(item.method)), []);
    } else {
      assert.equal(await button(page, "发起故障恢复").count(), 0,
        "the custom release and desktop role cannot create a native recovery proposal");
    }
  } else {
    await page.goto(origin + href("alerts", { tab: "logs" }));
    const picker = await openDialog(state, "选择设备", "按设备筛选");
    await checkpoint("overlay:scoped-device-picker");
    await escape(state, picker);
  }
}

async function scopeBoundaries(state) {
  const { role, origin, fixture, context } = state;
  const app = preview + "?view=";
  await localStatus(context, origin, app + "release&tab=software&batch_id=" + fixture.batchID, 404);
  await localStatus(context, origin, app + "devices&device_id=broken%2Fdevice", 404);
  if (!role.global) {
    const query = "?" + new URLSearchParams({ keyword: fixture.otherDeviceID, page: 1, page_size: 10 });
    const search = await localJSON(state, ops + "/devices" + query);
    assert.equal(search.total, 0);
    assert.deepEqual(search.devices, []);
    await localStatus(context, origin, `${ops}/devices/${fixture.otherDeviceID}/terminal`, 404);
    await localStatus(context, origin, `${ops}/catalog/file-download?file_id=${fixture.otherFileID}`, 404);
    const p2p = await localJSON(state, `${ops}/reports/p2p?label.${fixture.labelKey}=B`);
    assert.equal(p2p.total_completed, 0, "cross-node P2P filters may only return the empty intersection");
    assert.ok((p2p.paths ?? []).every(bucket => bucket.count === 0));
    const treeQuery = value => `${ops}/catalog/organization-tree?` + new URLSearchParams({ project_id: fixture.projectID, q: value, page: 1, page_size: 10 });
    const tree = await localJSON(state, treeQuery("B"));
    assert.deepEqual(tree.nodes, [], "restricted organization search must hide sibling B");
    assert.deepEqual((await localJSON(state, treeQuery("西区"))).nodes, [], "restricted scope must hide the West organization");
    assert.ok((await localJSON(state, treeQuery("东区"))).nodes.some(node => node.name === "东区"), "approved East organization must remain reachable");
    await localStatus(context, origin, terminalPolicyPaths.pull, 403);
    await localStatus(context, origin, terminalProjectionPath(fixture.otherDeviceID), 404);
    assert.equal(await state.page.locator('nav a[href*="view=terminal-policy"]').count(), 0);
  }
  if (!role.writes) await localStatus(context, origin, ops + "/releases/" + fixture.taskID + "/start", 403, {
    method: "POST", headers: { Origin: origin, "Sec-Fetch-Site": "same-origin" }, data: {},
  });
}

export async function runMatrixCase(state) {
  await login(state);
  await heading(state.page, "运维总览").waitFor();
  let legacyShown = 0, legacyDenied = 0, pageShown = 0, pageDenied = 0;
  for (const route of legacyEntries(state.fixture)) {
    if ((await walkEntry(state, route, "legacy")).allowed) legacyShown++;
    else legacyDenied++;
  }
  for (const route of remainingEntries(state.fixture)) {
    if ((await walkEntry(state, route, "page")).allowed) pageShown++;
    else pageDenied++;
  }
  await floatingControls(state);
  await scopeBoundaries(state);
  return { legacyFamilies: legacyShown + legacyDenied, legacyShown, legacyDenied, pageShown, pageDenied };
}

export async function runProfileOnly(state) {
  const { page, origin, context, requests, checkpoint, fixture } = state;
  await login(state, href("profile", { tab: "permissions" }));
  await heading(page, "我的").waitFor();
  await page.getByText("当前账号暂未分配组织范围", { exact: true }).waitFor();
  await page.getByText("当前账号可使用本人账号安全功能。", { exact: true }).waitFor();
  assert.equal(await page.locator('meta[name="deviceops-profile-only"][content="1"]').count(), 1);
  assert.equal(await page.locator('meta[name="deviceops-account-security"][content="1"]').count(), 1);
  await page.locator("#profile-security").getByText("当前会话", { exact: true }).waitFor();
  await checkpoint("profile:zero-scope");
  await localStatus(context, origin, href("devices"), 403);
  await localStatus(context, origin, terminalPolicyHref("pull"), 403);
  await localStatus(context, origin, terminalPolicyPaths.pull, 403);
  await localStatus(context, origin, terminalProjectionPath(fixture.deviceID), 403);
  assert.ok(requests.some(item => item.path === whoami));
  assert.deepEqual(new Set(requests.filter(({ path }) => path.startsWith("/api/")).map(({ path }) => path)),
    new Set([whoami, accountSessionsPath]));
  return { permittedOwnAccountReads: [whoami, accountSessionsPath] };
}

export async function runGlobalOperatorPolicies(state) {
  await login(state);
  await localStatus(state.context, state.origin, terminalPolicyHref("pull"), 403);
  await localStatus(state.context, state.origin, terminalPolicyPaths.pull, 403);
  await checkTerminalProjectionAPI({ ...state, deviceID: state.fixture.deviceID });
  await state.page.goto(state.origin + href("devices"));
  await heading(state.page, "设备管理").waitFor();
  await row(state.page, state.fixture.deviceID).waitFor();
  await state.checkpoint("terminal-policy:global-operator-device-projection");
  return { deniedPolicyManagement: true, terminalPolicyDeviceProjection: 1 };
}

async function write(state, opened, label, path, expected, method = "POST") {
  state.permit(method, path);
  const [response] = await Promise.all([state.page.waitForResponse(item =>
    new URL(item.url()).pathname === path && item.request().method() === method), button(opened, label).click()]);
  const data = await response.json();
  assert.equal(response.status(), expected, `${method} ${path} ${data.error ?? ""}`);
  return { data, payload: response.request().headers()["content-type"]?.startsWith("application/json")
    ? response.request().postDataJSON() : undefined };
}

async function pickDevice(opened, id, compact = false) {
  await field(opened, "搜索设备").fill(id);
  if (compact) await opened.getByRole("radio", { name: "选择 " + id, exact: true }).check();
  else await row(opened, id).getByRole("button", { name: /^选择 / }).click();
}

function localTime(delta) {
  const date = new Date(Date.now() + delta);
  date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 16);
}

async function registerSigner(state, pair, track, key, purpose) {
  const { origin, page, checkpoint } = state;
  await page.goto(origin + href("signing", { tab: "signers" }));
  const signer = await openDialog(state, "登记签名公钥", "登记签名公钥");
  await field(signer, "轨道").fill(track);
  await field(signer, "签名者 Key ID").fill(key);
  await chooseRoundOption(signer.getByRole("combobox"), purpose);
  await field(signer, "Ed25519 公钥 Base64").fill(pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64"));
  await field(signer, "生效时间（本地）").fill(localTime(-3_600_000));
  await field(signer, "失效时间（本地）").fill(localTime(7_200_000));
  await checkpoint("overlay:signer-registration");
  await write(state, signer, "登记公钥", governance + "/catalog/signers", 201);
  await signer.waitFor({ state: "hidden" });
}

function signMaterial(pair, domain, json) {
  const raw = Buffer.from(JSON.stringify(json));
  return { raw, signature: sign(null, Buffer.concat([Buffer.from(domain + "\0"), raw]), pair.privateKey) };
}

async function materialFiles(opened, title, material) {
  const original = opened.getByRole("group", { name: title + "来源", exact: true });
  const proof = opened.getByRole("group", { name: /^(?:Ed25519 )?签名来源$/ });
  await button(original, "上传文件（推荐）").click();
  await button(proof, "上传文件（推荐）").click();
  await field(opened, title + "文件").setInputFiles({ name: "phase1-original.json", mimeType: "application/json", buffer: material.raw });
  await opened.getByLabel(/^(?:Ed25519 )?签名文件$/).setInputFiles({ name: "phase1-signature.bin", mimeType: "application/octet-stream", buffer: material.signature });
  await opened.getByText(/签名格式校验通过/).waitFor();
}

async function recoveryProof(state) {
  const { page, origin, fixture, checkpoint, requests } = state;
  await login(state, href("recovery"));
  const observer = generateKeyPairSync("ed25519");
  const key = "phase1-reboot-observer";
  await registerSigner(state, observer, "jarvis-recovery", key, "observer");
  await page.goto(origin + href("overview"));
  const proposalPath = governance + "/recovery";
  const title = "隔离环境合成恢复提案";
  const reason = "Phase 1 隔离环境核对提案与独立健康证据";
  const expectedEvidence = `提案标题：${title}\n\n处置依据：${reason}`;
  const create = await openDialog(state, "发起故障恢复", "创建恢复提案");
  assert.equal(await roundValue(field(create, "提案有效期")), "1200");
  await pickDevice(create, fixture.deviceID, true);
  await field(create, "提案标题").fill(`  ${title}  `);
  await field(create, "处置依据").fill(`  ${reason}  `);
  assert.equal(requests.some(item => item.path === proposalPath && item.method === "POST"), false);
  await checkpoint("overlay:single-device-recovery");
  const { data: job, payload } = await write(state, create, "创建恢复提案", proposalPath, 201);
  assert.deepEqual(payload, { device_id: fixture.deviceID, action: "reboot", reason: expectedEvidence, ttl_seconds: 1200 });
  assert.deepEqual([job.device_id, job.action, job.state], [fixture.deviceID, "reboot", "PROPOSED"]);
  const path = `${governance}/recovery/${job.id}`;
  await page.waitForURL(url => url.searchParams.get("view") === "recovery" && url.searchParams.get("id") === job.id);

  const originalURL = url => url.origin === origin && url.pathname === path + "/proposal";
  const replaceOriginal = async route => {
    const upstream = await route.fetch({ maxRedirects: 0 });
    assert.equal(upstream.status(), 200);
    const exact = await upstream.body();
    assert.equal(digest(exact), job.proposal_sha256);
    assert.equal(JSON.parse(exact).reason, expectedEvidence);
    await route.fulfill({ response: upstream, body: Buffer.concat([exact, Buffer.from("\n")]) });
  };
  await page.route(originalURL, replaceOriginal, { times: 1 });
  let approval;
  try {
    approval = await openDialog(state, "校验摘要并审批", "校验摘要并审批");
    await approval.getByText(/SHA-256.*不一致/).waitFor();
    assert.equal(await button(approval, "确认审批").isDisabled(), true);
    assert.equal(await approval.getByRole("checkbox").isDisabled(), true);
    await checkpoint("overlay:tampered-recovery-original-blocked");
    await escape(state, approval);
  } finally { await page.unroute(originalURL, replaceOriginal); }
  approval = await openDialog(state, "校验摘要并审批", "校验摘要并审批");
  await approval.getByText("原件 SHA-256 核对一致", { exact: true }).waitFor();
  await approval.getByRole("tab", { name: "精确原件", exact: true }).click();
  assert.equal(digest(Buffer.from(await field(approval, "审批提案原件").textContent())), job.proposal_sha256);
  assert.equal(await button(approval, "确认审批").isDisabled(), true);
  await approval.getByRole("checkbox", { name: "我已核对原文、完整 SHA-256、目标与有效期", exact: true }).check();
  const approved = await write(state, approval, "确认审批", path + "/approve", 200);
  assert.deepEqual(approved.payload, { proposal_sha256: job.proposal_sha256 });
  assert.equal(approved.data.state, "APPROVED");
  await checkpoint("recovery:named-approval");

  const dispatch = await openDialog(state, "派发受控重启", "派发受控重启");
  await dispatch.getByRole("checkbox", { name: "已确认目标设备和现场重启条件", exact: true }).check();
  const queued = await write(state, dispatch, "确认派发", path + "/dispatch", 202);
  assert.equal(queued.data.state, "QUEUED");
  let execution;
  for (let attempt = 0; attempt < 40; attempt++) {
    execution = await localJSON(state, path + "/execution");
    if (execution.state === "SCHEDULED" && mathTime() >= Math.floor(Date.parse(execution.reserved_at) / 1000) + 3) break;
    await wait(250);
  }
  assert.equal(execution?.state, "SCHEDULED");
  assert.equal(await page.getByText("VERIFIED", { exact: true }).count(), 0);
  await button(page, "刷新").click();
  const health = await openDialog(state, "提交健康核验", "提交独立健康核验");
  const reserved = Math.floor(Date.parse(execution.reserved_at) / 1000);
  const material = signMaterial(observer, "DeviceOps-Jarvis-Reboot-Health-v1", {
    job_id: job.id, device_id: fixture.deviceID, command_id: execution.command_id, proposal_sha256: job.proposal_sha256,
    key_id: key, verdict: "HEALTHY", observed_at: mathTime() - 1, boot_before: reserved - 100, boot_after: reserved + 1,
    evidence_sha256: "a".repeat(64),
  });
  await materialFiles(health, "健康核验原件", material);
  await checkpoint("overlay:independent-health-material");
  const verified = await write(state, health, "提交健康核验", path + "/health", 200);
  assert.equal(verified.data.state, "VERIFIED");
  await page.getByText("VERIFIED", { exact: true }).first().waitFor();
  await checkpoint("recovery:independent-verified");
  return { tamperedOriginalRejected: true, signedEvidenceVerified: true, syntheticMtlsReceipt: "SCHEDULED" };
}



async function catalogAndCanary(state) {
  const { page, origin, fixture, checkpoint } = state;
  await login(state, href("signing", { tab: "signers" }));
  const track = "phase1-browser-stable";
  const publisher = generateKeyPairSync("ed25519"), observer = generateKeyPairSync("ed25519");
  await registerSigner(state, publisher, track, "phase1-publisher", "publisher");
  await registerSigner(state, observer, track, "phase1-observer", "observer");
  await page.goto(origin + href("signing", { tab: "entries" }));
  const entries = [];
  for (const [sequence, file_id, artifact_sha256] of [[1, fixture.priorFileID, fixture.priorFileSHA], [2, fixture.fileID, fixture.fileSHA]]) {
    const material = signMaterial(publisher, "DeviceOps-Jarvis-Business-Manifest-v1", {
      track, sequence, key_id: "phase1-publisher", file_id, artifact_sha256, expires_at: mathTime() + 1800,
    });
    const registration = await openDialog(state, "登记签名条目", "登记签名条目");
    await materialFiles(registration, "清单原件", material);
    await checkpoint(`overlay:manifest-preflight-${sequence}`);
    const { data } = await write(state, registration, "确认登记", governance + "/catalog", 201);
    assert.equal(data.manifest_sha256, digest(material.raw));
    entries.push({ ...data, raw: material.raw });
    const details = dialog(page, "签名条目详情");
    await details.waitFor();
    if (sequence === 2) {
      const original = await openDialog(state, "查看清单原件", "签名条目原件", details);
      await original.getByText("原件 SHA-256 核对一致", { exact: true }).waitFor();
      await checkpoint("overlay:manifest-original-bytes");
      const [download] = await Promise.all([page.waitForEvent("download"), button(original, "下载原件").click()]);
      assert.deepEqual(await readFile(await download.path()), material.raw);
      await escape(state, original);
    }
    await escape(state, details);
  }

  await page.goto(origin + href("canary"));
  const creation = await openDialog(state, "创建评审计划", "创建评审计划");
  const title = "合成灰度评审计划";
  await field(creation, "评审标题").fill(`  ${title}  `);
  await button(creation, "设备组织筛选").waitFor();
  await chooseRoundOption(field(creation, "发布任务"), fixture.taskID);
  await chooseRoundOption(field(creation, "正式批次"), fixture.batchID);
  await pickDevice(creation, fixture.deviceID, true);
  await chooseRoundOption(field(creation, "正向条目"), { label: `${track} / 2` });
  await chooseRoundOption(field(creation, "回退条目"), { label: `${track} / 1` });
  assert.equal(await creation.getByRole("radio", { name: "选择 " + fixture.otherDeviceID, exact: true }).count(), 0);
  await checkpoint("overlay:canary-representative");
  const created = await write(state, creation, "创建草稿", governance + "/canary", 201);
  assert.deepEqual(Object.keys(created.payload).sort(), ["title", "task_id", "batch_id", "track", "sequence", "rollback_sequence",
    "manifest_sha256", "rollback_manifest_sha256", "min_success_percent", "observation_seconds"].sort());
  assert.deepEqual(created.data.target_ids, [fixture.deviceID]);
  assert.equal(created.data.state, "DRAFT");
  assert.equal(created.data.title, title);
  const details = dialog(page, "评审详情");
  await details.getByText(new RegExp(title)).waitFor();
  await details.getByText("本次核对的代表设备", { exact: true }).waitFor();
  await checkpoint("overlay:canary-frozen-membership");
  const transitionPath = `${governance}/canary/${created.data.id}/advance`;
  const observing = await openDialog(state, "开始观察", "开始观察", details);
  const started = await write(state, observing, "开始观察", transitionPath, 200);
  assert.equal(started.data.state, "OBSERVING");
  const pass = await openDialog(state, "提交证据并通过", "提交证据并通过评审", details);
  const health = signMaterial(observer, "DeviceOps-Jarvis-Business-Canary-Health-v1", {
    plan_id: created.data.id, revision: started.data.revision, manifest_sha256: entries[1].manifest_sha256,
    rollback_manifest_sha256: entries[0].manifest_sha256, key_id: "phase1-observer", observed_at: mathTime() - 2,
    healthy_device_ids: [fixture.deviceID],
  });
  await materialFiles(pass, "健康证据原件", health);
  const passed = await write(state, pass, "通过评审", transitionPath, 200);
  assert.deepEqual([passed.data.state, passed.data.evidence.healthy, passed.data.evidence.targets], ["PASSED", 1, 1]);
  await details.getByRole("progressbar", { name: "签名证据健康达标率" }).waitFor();
  await checkpoint("overlay:canary-signed-health");
  const proof = await openDialog(state, "查看健康证据原件", "Canary 健康证据原件", details);
  await proof.getByRole("tab", { name: "精确原件", exact: true }).click();
  assert.equal(digest(Buffer.from(await field(proof, "原件内容").textContent())), digest(health.raw));
  await checkpoint("overlay:canary-original-evidence");
  await escape(state, proof);

  await page.goto(origin + href("signing", { tab: "entries", track, sequence: "2" }));
  const signingDetail = dialog(page, "签名条目详情");
  const withdraw = await openDialog(state, "撤回条目", "提交签名撤回", signingDetail);
  const withdrawal = signMaterial(publisher, "DeviceOps-Jarvis-Business-Withdrawal-v1", {
    track, sequence: 2, manifest_sha256: entries[1].manifest_sha256, reason: "Phase 1 离线验收撤回",
  });
  await materialFiles(withdraw, "撤回原件", withdrawal);
  await checkpoint("overlay:signed-withdrawal-preflight");
  await write(state, withdraw, "确认撤回条目", `${governance}/catalog/${track}/2/withdraw`, 200);
  await signingDetail.getByText(/撤回已确认，轨道高水位仍为 2/).waitFor();
  assert.equal((await localJSON(state, governance + "/catalog/tracks")).tracks.find(item => item.track === track)?.high_sequence, 2);
  await checkpoint("signing:withdrawal-high-water");
  return { frozenMemberAndSignedCanary: true, directoryHighWater: 2 };
}

async function scopedEnrollmentAndAttend(state) {
  const { page, origin, fixture, requests, checkpoint } = state;
  await login(state, href("enrollment", { tab: "register" }));
  const applicant = row(page, fixture.pendingDeviceID);
  await applicant.waitFor();
  assert.equal(await row(page, fixture.otherPendingDeviceID).count(), 0);
  const approval = await openDialog(state, "审批", "核对并审批注册", applicant);
  const organization = await openDialog(state, "修改组织归属", "修改组织归属", approval);
  assert.equal(await button(organization, "确定选择").isEnabled(), false);
  await organization.getByRole("treeitem", { name: /^备用区 · / }).getByRole("button", { name: "A", exact: true }).click();
  assert.equal(await button(organization, "西区").count(), 0);
  await button(organization, "确定选择").click();
  await organization.waitFor({ state: "hidden" });
  await approval.getByText(/^原预设 /).waitFor();
  await checkpoint("overlay:scoped-enrollment-org-correction");
  const reviewed = await write(state, approval, "批准入网", ops + "/enrollments/approve", 200);
  assert.deepEqual(reviewed.payload.device_ids, [fixture.pendingDeviceID]);
  assert.equal(reviewed.payload.override_project_id, fixture.projectID);
  assert.deepEqual(reviewed.payload.override_labels, [{ key: fixture.organizationKey, value: "备用区" }, { key: fixture.labelKey, value: "A" }]);
  assert.equal(reviewed.data.approved, 1);
  const enrollments = await localJSON(state, `${ops}/enrollments?status=active&device_id=${fixture.pendingDeviceID}`);
  const approved = enrollments.enrollments.find(item => item.DeviceID === fixture.pendingDeviceID);
  assert.equal(approved?.Status, "active");
  assert.equal(approved.target_org?.project_id, fixture.projectID);
  assert.deepEqual(approved.target_org.path, reviewed.payload.override_labels);

  const batch = `${ops}/releases/${fixture.attendTaskID}/batches/${fixture.attendBatchID}`;
  const attendancePath = `${batch}/devices/${fixture.deviceID}/attend-install`;
  await page.goto(origin + href("release", { tab: "software", task_id: fixture.attendTaskID, batch_id: fixture.attendBatchID, attendance: "needs_attended" }));
  const attended = await openDialog(state, "接管安装", "确认接管安装");
  assert.equal(await attended.getByRole("checkbox", { name: "接管后立即发起远程桌面连接", exact: true }).isChecked(), true);
  await checkpoint("overlay:b8-attending-intent");
  const remote = ops + "/remote-desktop/sessions";
  state.permit("POST", remote);
  const before = requests.length;
  const initiated = page.waitForResponse(item => new URL(item.url()).pathname === remote && item.request().method() === "POST");
  const install = await write(state, attended, "确认接管安装", attendancePath, 200);
  assert.equal(install.data.accepted, true);
  assert.equal(install.payload.attended_timeout_seconds, 3600);
  assert.ok(Number.isFinite(Date.parse(install.payload.revision)));
  const initiation = await initiated;
  assert.equal(initiation.status(), 200);
  assert.deepEqual(requests.slice(before).filter(item => item.method === "POST").map(item => item.path), [attendancePath, remote]);
  const session = await initiation.json();
  const desktop = dialog(page, "远程桌面");
  await desktop.waitFor();
  const confirmPath = `${remote}/${session.session_id}/confirm`;
  assert.equal(requests.some(item => item.path === confirmPath), false);
  await checkpoint("overlay:b8-remote-preflight-separate");
  state.permit("POST", confirmPath);
  const confirmedPath = request => new URL(request.url()).pathname === confirmPath && request.method() === "POST";
  const consoleURL = page.url();
  const [receipt, confirmation, remoteTab] = await Promise.all([
    page.waitForResponse(response => confirmedPath(response.request())),
    page.waitForRequest(confirmedPath),
    state.context.waitForEvent("page"),
    button(desktop, "确认连接").click(),
  ]);
  assert.equal(receipt.status(), 200);
  const payload = confirmation.postDataJSON();
  assert.deepEqual(Object.keys(payload), ["challenge_id"]);
  assert.ok(payload.challenge_id === session.challenge_id, "explicit confirmation must use the original one-time challenge");
  await remoteTab.waitForURL(url => url.origin === origin && /^\/remote-desktop\/sessions\/[0-9a-z-]+\/bridge$/.test(url.pathname));
  assert.equal(new URL(remoteTab.url()).search,"");
  await remoteTab.getByText(/会话已就绪/).waitFor();
  assert.equal(await link(remoteTab, "返回控制台").getAttribute("href"), "/dashboard/");
  assert.equal(await remoteTab.evaluate(() => window.opener === null), true);
  await remoteTab.close();
  await desktop.waitFor({ state: "hidden" });
  assert.equal(page.url(), consoleURL);
  await checkpoint("remote:confirmed-handoff");
  await page.goto(origin + href("release", { tab: "software", task_id: fixture.attendTaskID,
    batch_id: fixture.attendBatchID, attendance: "attending" }));
  await link(page.getByRole("navigation", { name: "安装值守筛选", exact: true }), "人工接管中 1").waitFor();
  const audit = await localJSON(state, batch + "/attendance?page=1&page_size=10");
  assert.equal(audit.attempts.find(item => item.device_id === fixture.deviceID)?.state, "attending");
  await checkpoint("release:attendance-stays-independent");
  return { scopedEnrollmentCorrected: true, attendedState: "attending", remoteTwoStep: true };
}



async function deviceLabelAndShadow(state) {
  const { page, origin, fixture, checkpoint } = state;
  await login(state, href("devices", { tab: "capabilities", device_id: fixture.deviceID }));
  const proposal = await openDialog(state, "发起故障恢复", "创建恢复提案");
  const selected = proposal.getByRole("region", { name: "已选设备", exact: true });
  await selected.getByText(fixture.deviceID, { exact: true }).waitFor();
  assert.equal(await button(proposal, "创建恢复提案").isDisabled(), true);
  await checkpoint("overlay:device-recovery-with-target");
  await escape(state, proposal);
  const editor = await openDialog(state, "编辑单设备受控标签", "编辑单设备受控标签");
  await chooseRoundOption(field(editor, "标签键"), fixture.labelKey);
  await chooseRoundOption(field(editor, "标签值"), "A");
  await checkpoint("overlay:b4-controlled-values");
  const grouping = `${ops}/grouping/devices/${fixture.deviceID}`;
  const label = await write(state, editor, "保存标签", grouping + "/labels", 200);
  assert.deepEqual(label.payload, { key: fixture.labelKey, value: "A", source: "manual" });
  assert.ok((await localJSON(state, grouping)).labels.some(item => item.key === fixture.labelKey && item.value === "A" && item.source === "manual"));

  await page.goto(origin + href("shadow", { tab: "rules" }));
  for (const [name, depth] of [["Phase 1 全域核对", 0], ["Phase 1 项目根核对", 1], ["Phase 1 同名分支核对", 2]]) {
    const rule = await openDialog(state, "创建观测规则", "创建观测规则");
    await field(rule, "规则名称").fill(name);
    await field(rule, "观测窗口（秒）").fill("60");
    if (depth > 0) await button(rule, "规则组织范围").click();
    if (depth === 1) await button(rule, fixture.projectName).click();
    if (depth === 2) {
      const tree = rule.getByRole("tree", { name: "设备组织", exact: true });
      const project = tree.getByRole("treeitem", { name: new RegExp(`^${fixture.projectName} ·`) });
      if (await project.getAttribute("aria-expanded") === "false") await project.press("ArrowRight");
      const east = project.getByRole("treeitem", { name: /^东区 ·/ });
      if (await east.getAttribute("aria-expanded") === "false") await east.press("ArrowRight");
      await button(east, "A").click();
      await rule.getByText(/实际匹配会覆盖以下同名分支/).waitFor();
      assert.equal(await button(rule, "创建规则").isDisabled(), true);
      await rule.getByRole("checkbox", { name: "我确认规则会匹配以上同名分支", exact: true }).check();
    }
    await checkpoint(`overlay:b7-shadow-scope-${depth}`);
    const saved = await write(state, rule, "创建规则", governance + "/shadow/rules", 201);
    assert.deepEqual([saved.payload.project_id, saved.payload.label_key, saved.payload.label_value],
      [depth ? fixture.projectID : "", depth === 2 ? fixture.labelKey : "", depth === 2 ? "A" : ""]);
    await rule.waitFor({ state: "hidden" });
  }
  return { controlledDeviceLabelRoundtrip: true, shadowScopeShapes: 3, sameLeafConfirmation: true };
}

async function releaseAndPolicy(state) {
  const { page, origin, fixture, checkpoint } = state;
  await login(state, href("overview"));

  const name = "Phase 1 合成升级草稿";
  const artifactName = "phase1-browser-upload.exe";
  const artifactBytes = Buffer.from("Synthetic Phase 1 E2E file bytes for the isolated release fixture");
  const version = "3.1.4-fixture";
  const wizard = await openDialog(state, "新建升级任务", "新建升级任务");
  await wizard.getByText("第 1 步 · 制品与参数", { exact: true }).waitFor();
  await field(wizard, "任务名称").fill(name);
  const picker = await openDialog(state, "从文件库选择", "从文件库选择", wizard);
  const upload = await openDialog(state, "上传制品", "上传制品", picker);
  await upload.locator('input[type="file"]').setInputFiles({ name: artifactName, mimeType: "application/octet-stream", buffer: artifactBytes });
  await field(upload, "制品版本").fill(version);
  await upload.getByText("SHA-256 已计算", { exact: true }).waitFor();
  await checkpoint("overlay:b6-nested-upload");
  const file = (await write(state, upload, "确认上传", ops + "/catalog/files", 201)).data;
  assert.equal(file.sha256, digest(artifactBytes));
  assert.equal(file.artifact_version, version);
  assert.equal(file.purpose, "business_app");
  await picker.waitFor({ state: "hidden" });
  assert.equal(await field(wizard, "任务名称").inputValue(), name);
  await wizard.getByText(file.sha256, { exact: true }).waitFor();
  await button(wizard, "下一步").click();
  await button(wizard, "具体设备").click();
  await pickDevice(wizard, fixture.deviceID);
  await button(wizard, "下一步").click();
  await wizard.getByText("第 3 步 · 批次节奏", { exact: true }).waitFor();
  await wizard.getByText("更多发布参数（选填）", { exact: true }).click();
  await wizard.getByRole("textbox", { name: "任务描述（选填）", exact: true }).fill("原地嵌套上传的发布草稿");
  await checkpoint("overlay:b3-release-wizard-summary");
  const release = await write(state, wizard, "创建草稿", ops + "/releases", 201);
  assert.equal(release.payload.file_id, file.file_id);
  assert.equal(release.payload.upgrade_kind, "business_app");
  assert.equal(release.payload.description, "原地嵌套上传的发布草稿");
  assert.equal(release.payload.install_args, "");
  assert.deepEqual(release.payload.target, { type: "ids", value: fixture.deviceID });
  await heading(page, name).waitFor();
  const task = ops + "/releases/" + release.data.task_id;
  for (const [action, title, result] of [["start", "启动", "running"], ["pause", "暂停", "paused"], ["resume", "恢复", "running"]]) {
    const confirm = await openDialog(state, title, "确认" + title);
    if (action === "start") {
      assert.equal(await button(confirm, "确认启动").isDisabled(), true);
      await field(confirm, "输入任务名称").fill(name);
    }
    await checkpoint(`overlay:b3-${action}`);
    const applied = await write(state, confirm, "确认" + title, task + "/" + action, 200);
    assert.equal(applied.data.status, result);
  }
  await link(page, "第 1 批").click();
  const push = await openDialog(state, "推进批次", "确认推进批次");
  await field(push, "输入任务名称").fill(name);
  await checkpoint("overlay:b3-push");
  const batchID = new URL(page.url()).searchParams.get("batch_id");
  const pushed = await write(state, push, "确认推进批次", `${task}/batches/${batchID}/push`, 200);
  assert.equal(pushed.data.batch_id, batchID);
  assert.deepEqual([pushed.data.total_devices, pushed.data.success_count, pushed.data.fail_count, pushed.data.skipped_count], [1, 1, 0, 0]);
  await page.goto(origin + href("release", { tab: "software", task_id: fixture.taskID, batch_id: fixture.batchID }));
  const seedStart = await openDialog(state, "启动", "确认启动");
  await field(seedStart, "输入任务名称").fill("Phase 1 合成升级");
  await write(state, seedStart, "确认启动", `${ops}/releases/${fixture.taskID}/start`, 200);
  const complete = await openDialog(state, "完成批次", "确认完成批次");
  await checkpoint("overlay:b3-complete-batch");
  assert.equal((await write(state, complete, "确认完成批次", `${ops}/releases/${fixture.taskID}/batches/${fixture.batchID}/complete-batch`, 200)).data.status, "completed");

  await page.goto(origin + href("p2p", { tab: "policy" }));
  const policy = { name: "Phase 1 合成导入策略", priority: 7, enabled: true, network: "wifi", config: { p2p_enabled: false }, selectors: [] };
  const payload = { replace: false, policies: [policy] };
  const importer = await openDialog(state, "导入策略", "导入 P2P 策略");
  await button(importer, "粘贴 JSON").click();
  await importer.getByRole("textbox", { name: "策略 JSON", exact: true }).fill(JSON.stringify(payload));
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await checkpoint("overlay:distribution-hidden-draft-preserved");
  await page.evaluate(() => {
    Reflect.deleteProperty(document, "visibilityState");
    document.dispatchEvent(new Event("visibilitychange"));
  });
  assert.equal(await importer.getByRole("textbox", { name: "策略 JSON", exact: true }).inputValue(), JSON.stringify(payload));
  await button(importer, "预检").click();
  await heading(importer, "预检完成").waitFor();
  await checkpoint("overlay:p2p-policy-preflight");
  assert.deepEqual((await write(state, importer, "确认导入", ops + "/catalog/policy-import", 200)).payload, payload);
  await row(page, policy.name).waitFor();
  await field(page, "搜索策略").fill(policy.name);
  assert.equal(await button(page, "导出全部策略").isDisabled(), true);
  await button(page, "清除筛选").click();
  const [download] = await Promise.all([page.waitForEvent("download"), button(page, "导出全部策略").click()]);
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  assert.deepEqual(Object.keys(exported).sort(), ["policies", "replace"]);
  assert.equal(exported.replace, false);
  assert.deepEqual(exported.policies.find(item => item.name === policy.name), policy);
  assert.ok(exported.policies.every(item => !Object.hasOwn(item, "id") && !Object.hasOwn(item, "updated_at")));
  await checkpoint("p2p:full-whitelist-export");
  return { uploadedArtifactDigest: true, draftPreserved: true, lifecycleActionsCovered: 5, policyImportExport: true, visibilityPreservedDraft: true };
}

export const runFunctionalProofs = [
  { name: "recovery-independent-evidence", role: "admin", run: recoveryProof },
  { name: "canary-and-signed-catalog", role: "admin", run: catalogAndCanary },
  { name: "device-label-and-shadow-scope", role: "admin", run: deviceLabelAndShadow },
  { name: "artifact-release-and-policy", role: "admin", run: releaseAndPolicy },
  { name: "scoped-enrollment-and-attend", role: "operator", run: scopedEnrollmentAndAttend },
  { name: "terminal-policy-admin-and-audit", role: "admin", run: async state => {
    await login(state);
    const writes = await checkTerminalPolicyWrites(state);
    await checkTerminalProjectionAPI({ ...state, deviceID: state.fixture.deviceID });
    await state.page.goto(state.origin + href("devices"));
    await heading(state.page, "设备管理").waitFor();
    await row(state.page, state.fixture.deviceID).waitFor();
    await state.checkpoint("terminal-policy:admin-device-projection");
    return { ...writes, terminalPolicyDeviceProjection: 1 };
  } },
];
