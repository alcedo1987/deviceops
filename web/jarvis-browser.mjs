import { chooseRoundOption } from "./round-select-browser.mjs";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";

const origin = process.env.UI_FIXTURE_ORIGIN;
const tlsOrigin = process.env.UI_FIXTURE_TLS_ORIGIN;
const formalWidth = Number(process.env.UI_FORMAL_WIDTH || "390");
assert.ok([1440, 390].includes(formalWidth));
for (const base of [origin, tlsOrigin]) assert.match(base, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--no-first-run", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const root = "/api/v1/ops/jarvis";
const recovery = "/dashboard/recovery-preview?view=recovery";
const track = "browser-track";
const device = "jarvis-fixture-a";
const other = "jarvis-fixture-b";
const task = "33333333-3333-4333-8333-333333333333";
const batch = "44444444-4444-4444-8444-444444444444";
const prior = "22222222-2222-4222-8222-222222222222";
const current = "11111111-1111-4111-8111-111111111111";
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const now = () => Math.floor(Date.now() / 1000);
const key = () => generateKeyPairSync("ed25519");
const publisher = key();
const observer = key();
const recoveryObserver = key();
const bundle = (keypair, domain, data) => {
  const raw = Buffer.from(JSON.stringify(data));
  const signature = sign(null, Buffer.concat([Buffer.from(domain + "\0"), raw]), keypair.privateKey);
  return { raw, signature };
};

const businessMenus = ["发布任务", "设备管理", "文件库", "注册审批", "装机密钥", "引导链接", "运维总览", "设备告警",
  "设备日志", "带宽状态", "P2P 监控", "项目分组", "标签字典", "P2P 策略", "用户与权限"];
const jarvisMenus = ["恢复事件中心", "影子值守", "Canary 评审", "签名目录", "多入口事件中心"];
const shellLinks = {
  "发布任务": ["升级与下发"], "注册审批": ["终端入网"], "装机密钥": ["终端入网", "自动化装机密钥"],
  "设备告警": ["告警与日志"], "设备日志": ["告警与日志", "设备日志"],
  "带宽状态": ["分发与 P2P", "带宽状态"], "P2P 监控": ["分发与 P2P"],
  "P2P 策略": ["分发与 P2P", "P2P 策略"], "项目分组": ["设备组织结构", "项目维度定义"],
  "标签字典": ["设备组织结构", "标签字典"], "用户与权限": ["人员组织与权限"],
  "恢复事件中心": ["恢复事件中心"], "影子值守": ["影子值守"], "Canary 评审": ["Canary 评审"],
  "签名目录": ["签名目录"], "多入口事件中心": ["多入口事件中心"],
};
const errors = [];
const contexts = [];
const external = [];
const deferred = [];
const viewerWrites = [];
const viewport = width => ({ width, height: width === 390 ? 844 : 900 });

async function session(base, role, width = 1440) {
  const context = await browser.newContext({ serviceWorkers: "block", viewport: viewport(width) });
  contexts.push(context);
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin === base) return route.continue();
    external.push(url.origin);
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(9000);
  page.on("pageerror", error => errors.push(role + " " + page.url() + " " + error.message));
  page.on("request", request => {
    const path = new URL(request.url()).pathname;
    if (/\/(?:bootstrap-links|runtime-config|worker|archive|unarchive)(?:\/|$)/.test(path)) deferred.push(path);
    if (role.includes("viewer") && path.startsWith(root + "/") && request.method() !== "GET") viewerWrites.push(path);
  });
  page.on("console", message => {
    if (message.type() === "error") errors.push(role + " " + page.url() + " " + message.text() + " " + message.location().url);
  });
  await page.goto(base + "/login");
  await page.locator("[name=username]").fill(role === "admin" ? "admin" : "jarvis-" + role);
  await page.locator("[name=password]").fill(process.env.UI_FIXTURE_PASSWORD);
  await button(page, "登录").click();
  await heading(page, "运维总览").waitFor();
  return page;
}

const nav = page => page.getByRole("navigation", { name: "控制台主导航" });
const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const heading = (page, title) => page.getByRole("heading", { name: title, level: 1, exact: true });
const row = (page, text) => page.getByRole("row").filter({ hasText: text });
const detail = (page, title) => page.getByRole("region", { name: title, exact: true });
const checkText = (scope, text) => scope.getByText(text, { exact: true }).first().waitFor();
const input = (scope, name) => scope.getByLabel(name, { exact: true });

async function pickDevice(dialog, id) {
  await input(dialog, "搜索设备").fill(id);
  await row(dialog, id).getByRole("button", { name: /^选择 / }).click();
}

async function select(page, name) {
  if (name === "引导链接") {
    await page.goto(new URL("/dashboard/recovery-preview?view=bootstrap-links", page.url()).href);
    await heading(page, "终端入网").waitFor();
    assert.equal(new URL(page.url()).search, "?view=enrollment&tab=credentials");
    assert.equal(await page.getByRole("link", { name, exact: true }).count(), 0);
    return;
  }
  const [label, tab] = shellLinks[name] ?? [name];
  const drawer = await openNavigation(page);
  const link = nav(page).getByRole("link", { name: label, exact: true });
  if (["设备组织结构", "人员组织与权限", "分发与 P2P"].includes(label) && !await link.isVisible()) {
    await button(nav(page), "组织与系统").click();
  }
  await link.click();
  if (tab) {
    const tabLink = page.getByRole("navigation", { name: label + "页签" }).getByRole("link", { name: tab, exact: true });
    await tabLink.click();
    assert.equal(await tabLink.getAttribute("aria-current"), "page");
  }
  await heading(page, label).waitFor();
  if (!drawer) assert.equal(await link.getAttribute("aria-current"), "page");
}

async function openNavigation(page) {
  const trigger = button(page, "打开导航");
  if (!await trigger.isVisible()) return false;
  await trigger.click();
  return true;
}

async function checkSigningDenied(page) {
  const drawer = await openNavigation(page);
  assert.equal(await nav(page).getByRole("link", { name: "签名目录", exact: true }).count(), 0);
  if (drawer) await page.keyboard.press("Escape");
  const url = new URL("/dashboard/recovery-preview?view=catalog", page.url());
  assert.equal((await page.request.get(url.href)).status(), 403);
}

async function checkViewport(page) {
  assert.deepEqual(await page.evaluate(() => ({
    horizontalOverflow: Math.max(0, document.documentElement.scrollWidth - window.innerWidth),
    wrappedAtomic: [...document.querySelectorAll(".shared-atomic-value")].filter(node => getComputedStyle(node).whiteSpace !== "nowrap").length,
    flatTargetOptions: [...document.querySelectorAll("select option")].filter(node => /^jarvis-fixture-[a-z]$|^[a-f0-9]{64}$/.test(node.value)).length,
  })), { horizontalOverflow: 0, wrappedAtomic: 0, flatTargetOptions: 0 }, page.url());
}

async function open(page, name, title = name, scope = page) {
  await button(scope, name).click();
  const dialog = page.getByRole("dialog", { name: title, exact: true });
  await dialog.waitFor();
  return dialog;
}

async function write(page, dialog, endpoint, status, method = "POST", action = "确认") {
  await checkViewport(page);
  const [response] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname === root + endpoint && res.request().method() === method),
    (typeof action === "string" ? button(dialog, action) : action).click(),
  ]);
  const payload = await response.json();
  assert.equal(response.status(), status, method + " " + endpoint + " " + JSON.stringify(payload));
  return payload;
}

async function signer(page, name, signerTrack, purpose, pair) {
  const dialog = await open(page, "登记签名公钥");
  await input(dialog, "轨道").fill(signerTrack);
  await input(dialog, "签名者 Key ID").fill(name);
  await chooseRoundOption(dialog.getByRole("combobox"), purpose);
  await input(dialog, "Ed25519 公钥 Base64").fill(pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64"));
  const date = change => {
    const date = new Date(Date.now() + change);
    date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
    return date.toISOString().slice(0, 16);
  };
  await input(dialog, "生效时间（本地）").fill(date(-3_600_000));
  await input(dialog, "失效时间（本地）").fill(date(7_200_000));
  await write(page, dialog, "/catalog/signers", 201, "POST", "登记公钥");
}

async function fillSigned(dialog, label, signed, files = false) {
  const original = dialog.getByRole("group", { name: label + "来源", exact: true });
  const proof = dialog.getByRole("group", { name: /^(?:Ed25519 )?签名来源$/ });
  const proofLabel = (await proof.getAttribute("aria-label")).replace(/来源$/, "");
  if (files) {
    await button(original, "上传文件（推荐）").click();
    await button(proof, "上传文件（推荐）").click();
    await input(dialog, label + "文件").setInputFiles({ name: "original.json", mimeType: "application/json", buffer: signed.raw });
    await input(dialog, proofLabel + "文件").setInputFiles({ name: "signature.ed25519", mimeType: "application/octet-stream", buffer: signed.signature });
  } else {
    await button(original, "粘贴 Base64").click();
    await button(proof, "粘贴 Base64").click();
    await input(dialog, label + " Base64").fill(signed.raw.toString("base64"));
    await input(dialog, proofLabel + " Base64").fill(signed.signature.toString("base64"));
  }
}

async function proposal(page, reason) {
  const dialog = await open(page, "创建恢复提案");
  await input(dialog, "搜索设备").fill(device);
  await dialog.getByRole("radio", { name: "选择 " + device, exact: true }).check();
  await input(dialog, "提案标题").fill("Chrome 合成恢复提案");
  await input(dialog, "处置依据").fill(reason);
  await checkViewport(page);
  return write(page, dialog, "/recovery", 201, "POST", "创建恢复提案");
}

try {
  const page = await session(origin, "admin");
  await nav(page).getByRole("link", { name: "签名目录", exact: true }).waitFor();
  for (const width of [1440, 390]) {
    await page.setViewportSize(viewport(width));
    for (const name of [...businessMenus, ...jarvisMenus]) {
      await select(page, name);
      await checkViewport(page);
    }
  }
  console.log("20 routes at 1440px and 390px");
  await page.setViewportSize(viewport(formalWidth));
  assert.equal(await nav(page).getByRole("link", { name: "Agent 控制台", exact: true }).count(), 0);
  const disabledAgent = await page.request.get(origin + "/dashboard/recovery-preview?view=agent", { maxRedirects: 0 });
  assert.equal(disabledAgent.status(), 403);
  await disabledAgent.dispose();
  await page.goto(origin + "/dashboard/recovery-preview");
  await heading(page, "运维总览").waitFor();
  await select(page, "恢复事件中心");
  await checkText(page, "未开启受控重启通道。网关尚未配置独立 mTLS 恢复通道。");
  const job = await proposal(page, "Chrome synthetic recovery");
  await detail(page, "恢复提案详情").waitFor();
  let dialog = await open(page, "查看提案原件", "恢复提案原件");
  await dialog.getByRole("tab", { name: "格式化 JSON", exact: true }).click();
  await dialog.getByRole("tab", { name: "精确原件", exact: true }).click();
  const json = await input(dialog, "原件内容").textContent();
  assert.equal(sha(Buffer.from(json)), job.proposal_sha256);
  await button(dialog, "关闭").click();
  await page.route(url => url.pathname === root + "/recovery/" + job.id + "/proposal", async route => {
    const response = await route.fetch({ maxRedirects: 0 });
    await route.fulfill({ response, body: Buffer.concat([await response.body(), Buffer.from("\n")]) });
  }, { times: 1 });
  dialog = await open(page, "校验摘要并审批", "校验摘要并审批");
  await dialog.getByText("原件 SHA-256 与登记摘要不一致。", { exact: true }).waitFor();
  assert.equal(await button(dialog, "确认审批").isEnabled(), false);
  await button(dialog, "取消").click();
  dialog = await open(page, "校验摘要并审批", "校验摘要并审批");
  const acknowledgment = dialog.getByRole("checkbox", { name: "我已核对原文、完整 SHA-256、目标与有效期", exact: true });
  await acknowledgment.waitFor();
  assert.equal(await button(dialog, "确认审批").isEnabled(), false);
  await acknowledgment.check();
  await write(page, dialog, "/recovery/" + job.id + "/approve", 200, "POST", "确认审批");
  await checkText(detail(page, "恢复提案详情"), "APPROVED");
  assert.equal(await button(page, "派发受控重启").count(), 0);
  await page.reload();
  await checkText(detail(page, "恢复提案详情"), "APPROVED");
  await checkViewport(page);

  await select(page, "签名目录");
  const signingTabs = page.getByRole("navigation", { name: "签名目录页签", exact: true });
  await signingTabs.getByRole("link", { name: "签名者公钥", exact: true }).click();
  await signer(page, "browser-publisher", track, "publisher", publisher);
  await signer(page, "browser-observer", track, "observer", observer);
  await signer(page, "browser-boot-observer", "jarvis-recovery", "observer", recoveryObserver);
  await checkText(page.getByRole("region", { name: "签名者", exact: true }), "browser-publisher");
  await signingTabs.getByRole("link", { name: "签名条目", exact: true }).click();
  const manifest = (sequence, fileID, hash) => bundle(publisher, "DeviceOps-Jarvis-Business-Manifest-v1",
    { track, sequence, key_id: "browser-publisher", file_id: fileID, artifact_sha256: hash, expires_at: now() + 1800 });
  const oldEntry = manifest(1, prior, "b".repeat(64));
  const newEntry = manifest(2, current, "a".repeat(64));
  for (const signed of [oldEntry, newEntry]) {
    dialog = await open(page, "登记签名条目");
    await fillSigned(dialog, "清单原件", signed, signed === newEntry);
    await write(page, dialog, "/catalog", 201, "POST", "确认登记");
    await detail(page, "签名条目详情").waitFor();
    if (signed !== newEntry) {
      await page.keyboard.press("Escape");
      await detail(page, "签名条目详情").waitFor({ state: "hidden" });
    }
  }
  dialog = await open(page, "查看清单原件", "签名条目原件");
  const [download] = await Promise.all([page.waitForEvent("download"), button(dialog, "下载原件").click()]);
  assert.deepEqual(await readFile(await download.path()), newEntry.raw);
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  await page.keyboard.press("Escape");

  await select(page, "Canary 评审");
  const createPlan = async () => {
    const dialog = await open(page, "创建评审计划");
    const title = "Chrome 合成灰度评审";
    await input(dialog, "评审标题").fill(title);
    await chooseRoundOption(input(dialog, "发布任务"), task);
    await chooseRoundOption(input(dialog, "正式批次"), batch);
    await input(dialog, "搜索设备").fill(device);
    await dialog.getByRole("radio", { name: "选择 " + device, exact: true }).check();
    await chooseRoundOption(input(dialog, "正向条目"), { label: track + " / 2" });
    await chooseRoundOption(input(dialog, "回退条目"), { label: track + " / 1" });
    const request = page.waitForRequest(req => new URL(req.url()).pathname === root + "/canary" && req.method() === "POST");
    const result = await write(page, dialog, "/canary", 201, "POST", "创建草稿");
    const body = (await request).postDataJSON();
    assert.ok(!Object.keys(body).some(key => /representative|target_ids|healthy_device/i.test(key)));
    assert.equal(result.title, title);
    assert.deepEqual(result.target_ids, [device]);
    return result;
  };
  const rejected = await createPlan();
  dialog = await open(page, "拒绝评审");
  await write(page, dialog, "/canary/" + rejected.id + "/advance", 200, "POST", "确认拒绝");
  await checkText(detail(page, "评审详情"), "已拒绝");
  await page.keyboard.press("Escape");
  await detail(page, "评审详情").waitFor({ state: "hidden" });
  const plan = await createPlan();
  dialog = await open(page, "开始观察");
  const observing = await write(page, dialog, "/canary/" + plan.id + "/advance", 200, "POST", "开始观察");
  await checkText(detail(page, "评审详情"), "观察中");
  dialog = await open(page, "提交证据并通过", "提交证据并通过评审");
  const evidence = bundle(observer, "DeviceOps-Jarvis-Business-Canary-Health-v1", {
    plan_id: plan.id, revision: observing.revision, manifest_sha256: sha(newEntry.raw), rollback_manifest_sha256: sha(oldEntry.raw),
    key_id: "browser-observer", observed_at: now() - 2, healthy_device_ids: [device],
  });
  await fillSigned(dialog, "健康证据原件", evidence);
  await write(page, dialog, "/canary/" + plan.id + "/advance", 200, "POST", "通过评审");
  await checkText(detail(page, "评审详情"), "通过");
  dialog = await open(page, "查看健康证据原件", "Canary 健康证据原件");
  await dialog.getByRole("tab", { name: "精确原件", exact: true }).click();
  assert.equal(sha(Buffer.from(await input(dialog, "原件内容").textContent())), sha(evidence.raw));
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  const canaryDetail = detail(page, "评审详情");
  await canaryDetail.getByRole("link", { name: batch, exact: true }).click();
  await page.getByRole("link", { name: "返回关联 Canary 评审", exact: true }).click();
  await checkText(canaryDetail, "通过");
  await canaryDetail.getByRole("link", { name: track + " / 2", exact: true }).click();
  await detail(page, "签名条目详情").getByRole("link", { name: "返回关联 Canary 评审", exact: true }).click();
  await checkText(canaryDetail, "通过");
  await page.keyboard.press("Escape");

  await select(page, "影子值守");
  await page.getByRole("navigation", { name: "影子值守页签", exact: true })
    .getByRole("link", { name: "观测规则", exact: true }).click();
  dialog = await open(page, "创建观测规则");
  const ruleName = "Chrome 项目观测";
  await input(dialog, "规则名称").fill(ruleName);
  const scopeExpression = (project_id, label_key = "", label_value = "") =>
    JSON.stringify({ project_id, label_key, label_value });
  await checkText(dialog, scopeExpression(""));
  const scopeTrigger = button(dialog, "规则组织范围");
  await scopeTrigger.click();
  const organizationTree = dialog.getByRole("tree", { name: "设备组织", exact: true });
  await button(organizationTree, "Fixture").click();
  await checkText(dialog, scopeExpression("jarvis-fixture"));
  if (!await organizationTree.isVisible()) await scopeTrigger.click();
  const project = organizationTree.getByRole("treeitem", { name: /^Fixture ·/ });
  if (await project.getAttribute("aria-expanded") === "false") await project.press("ArrowRight");
  await button(organizationTree, "A").click();
  await checkText(dialog, "Fixture / A");
  await checkText(dialog, scopeExpression("jarvis-fixture", "jarvis-fixture-site", "A"));
  assert.equal(await dialog.locator('select[name="project_id"], select[name="label_key"], select[name="label_value"]').count(), 0);
  await input(dialog, "观测窗口（秒）").fill("60");
  const ruleRequest = page.waitForRequest(request =>
    new URL(request.url()).pathname === root + "/shadow/rules" && request.method() === "POST");
  const rule = await write(page, dialog, "/shadow/rules", 201, "POST", "创建规则");
  assert.deepEqual((await ruleRequest).postDataJSON(), {
    project_id: "jarvis-fixture", label_key: "jarvis-fixture-site", label_value: "A",
    name: ruleName, predicate: "DEVICE_ACTIVITY_STALE", window_seconds: 60, enabled: true,
  });
  dialog = await open(page, "停用规则", "停用规则", row(page, ruleName));
  await write(page, dialog, "/shadow/rules/" + rule.id, 200, "PUT", "停用规则");
  dialog = await open(page, "启用规则", "启用规则", row(page, ruleName));
  await write(page, dialog, "/shadow/rules/" + rule.id, 200, "PUT", "启用规则");
  await page.getByRole("navigation", { name: "影子值守页签", exact: true })
    .getByRole("link", { name: "观测事件", exact: true }).click();
  dialog = await open(page, "触发规则评估");
  const otherRules = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.pathname === root + "/shadow/device-rules" && url.searchParams.get("device_id") === other && response.ok();
  });
  await input(dialog, "搜索设备").fill(other);
  await dialog.getByRole("radio", { name: "选择 " + other, exact: true }).check();
  assert.equal((await (await otherRules).json()).rules.some(candidate => candidate.id === rule.id), false);
  await input(dialog, "搜索设备").fill(device);
  await dialog.getByRole("radio", { name: "选择 " + device, exact: true }).check();
  await chooseRoundOption(input(dialog, "观测规则"), rule.id);
  const observation = (await write(page, dialog, "/shadow/evaluate", 200, "POST", "评估")).event;
  await checkText(detail(page, "观测事件详情"), "NEEDS_EVIDENCE");
  dialog = await open(page, "更新处置状态");
  await chooseRoundOption(input(dialog, "处置状态"), "ACTIONABLE");
  await write(page, dialog, "/shadow/events/" + observation.id + "/state", 200, "POST", "保存状态");
  await checkText(detail(page, "观测事件详情"), "ACTIONABLE");
  dialog = await open(page, "生成关联恢复提案");
  await input(dialog, "恢复理由").fill("Chrome synthetic shadow proposal");
  const shadowJob = await write(page, dialog, "/shadow/events/" + observation.id + "/recovery", 201, "POST", "创建恢复提案");
  await checkText(detail(page, "观测事件详情"), shadowJob.id);
  const recoveryLink = detail(page, "观测事件详情").getByRole("link", { name: /打开恢复提案/ });
  const recoveryQuery = new URL(await recoveryLink.getAttribute("href"), page.url()).searchParams;
  assert.equal(recoveryQuery.get("view"), "recovery");
  assert.equal(recoveryQuery.get("id"), shadowJob.id);
  dialog = await open(page, "更新处置状态");
  await chooseRoundOption(input(dialog, "处置状态"), "RESOLVED");
  await write(page, dialog, "/shadow/events/" + observation.id + "/state", 200, "POST", "保存状态");
  await checkText(detail(page, "观测事件详情"), "RESOLVED");
  await checkViewport(page);

  await select(page, "多入口事件中心");
  dialog = await open(page, "创建事件");
  await input(dialog, "搜索设备").fill(device);
  await dialog.getByRole("radio", { name: "选择 " + device, exact: true }).check();
  await input(dialog, "事件标题").fill("Chrome 端到端事件");
  await input(dialog, "事件摘要").fill("关联三种正式来源");
  const incident = await write(page, dialog, "/incidents", 201, "POST", "创建事件");
  await dialog.waitFor({ state: "hidden" });
  await detail(page, "事件详情").waitFor();
  const incidentPath = "/incidents/" + incident.id;
  for (const [name, title, id] of [
    ["关联恢复提案", "关联恢复提案", job.id],
    ["关联 Canary 评审", "关联 Canary 评审", plan.id],
    ["关联影子值守", "关联影子值守", observation.id],
  ]) {
    dialog = await open(page, name, title);
    await write(page, dialog, incidentPath + "/links", 200, "PUT", dialog.getByRole("button").filter({ hasText: id }));
    await dialog.waitFor({ state: "hidden" });
  }
  const linked = detail(page, "事件详情");
  await linked.getByRole("link", { name: "APPROVED · " + job.id }).waitFor();
  await linked.getByRole("link", { name: "PASSED · " + plan.id }).waitFor();
  await linked.getByRole("link", { name: "RESOLVED · " + observation.id }).waitFor();
  assert.equal(await linked.getByText("fixture B log", { exact: true }).count(), 0);
  await checkText(linked, "fixture A log");
  const incidentURL = page.url();
  await linked.getByRole("link", { name: "PASSED · " + plan.id }).click();
  await heading(page, "Canary 评审").waitFor();
  await page.goBack();
  await checkText(detail(page, "事件详情"), incident.title);
  await page.goForward();
  await checkText(detail(page, "评审详情"), "通过");
  await detail(page, "评审详情").getByRole("link", { name: "返回关联事件", exact: true }).click();
  await page.waitForURL(incidentURL);
  dialog = await open(page, "修改影子值守关联", "关联影子值守");
  const unlinked = await write(page, dialog, incidentPath + "/links", 200, "PUT", "解除关联");
  assert.equal(unlinked.shadow_id, undefined);
  assert.equal(unlinked.recovery_id, job.id);
  assert.equal(unlinked.canary_id, plan.id);
  await dialog.waitFor({ state: "hidden" });
  const backToQueue = button(page, "返回队列");
  if (await backToQueue.isVisible()) await backToQueue.click();
  await input(page, "搜索标题或摘要").fill("Chrome 端到端");
  await button(page, "查找").click();
  const queue = detail(page, "事件列表");
  await queue.getByRole("button", { name: new RegExp(incident.title) }).waitFor();
  assert.equal(await queue.getByRole("button", { name: /fixture check/ }).count(), 0);

  await select(page, "签名目录");
  await row(page, "browser-publisher").filter({ hasText: current }).getByRole("button", { name: "查看详情" }).click();
  dialog = await open(page, "撤回条目", "提交签名撤回");
  await fillSigned(dialog, "撤回原件", bundle(publisher, "DeviceOps-Jarvis-Business-Withdrawal-v1", {
    track, sequence: 2, manifest_sha256: sha(newEntry.raw), reason: "Chrome synthetic withdrawal",
  }));
  await write(page, dialog, "/catalog/" + track + "/2/withdraw", 200, "POST", "确认撤回条目");
  await checkText(detail(page, "签名条目详情"), "已撤回");
  await detail(page, "签名条目详情").getByText(/轨道高水位仍为 2/).waitFor();
  dialog = await open(page, "查看撤回原件", "撤回原件");
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "hidden" });
  await page.keyboard.press("Escape");
  console.log("Recovery, Catalog, Canary, Shadow and Incidents write/read loops completed on isolated PostgreSQL");

  const viewer = await session(origin, "viewer", 390);
  await select(viewer, "恢复事件中心");
  assert.equal(await button(viewer, "创建恢复提案").count(), 0);
  await checkSigningDenied(viewer);
  await select(viewer, "影子值守");
  assert.equal(await button(viewer, "触发规则评估").count(), 0);
  const scoped = await session(origin, "other");
  await select(scoped, "恢复事件中心");
  await checkText(scoped, "当前范围暂无恢复提案。");
  await checkSigningDenied(scoped);
  await select(scoped, "多入口事件中心");
  await checkText(scoped, "没有匹配的记录");
  const globalViewer = await session(origin, "global-viewer", formalWidth);
  await select(globalViewer, "签名目录");
  for (const label of ["登记签名条目", "登记签名公钥", "撤回条目"]) {
    assert.equal(await button(globalViewer, label).count(), 0);
  }
  await row(globalViewer, "browser-publisher").filter({ hasText: current }).getByRole("button", { name: "查看详情" }).click();
  await detail(globalViewer, "签名条目详情").waitFor();
  assert.equal(await button(globalViewer, "查看清单原件").count(), 0);
  assert.equal(await button(globalViewer, "撤回条目").count(), 0);
  await checkViewport(globalViewer);
  await globalViewer.keyboard.press("Escape");
  for (const [module, labels] of [
    ["恢复事件中心", ["创建恢复提案", "校验摘要并审批", "派发受控重启"]],
    ["影子值守", ["创建观测规则", "触发规则评估"]],
    ["Canary 评审", ["创建评审计划", "开始观察"]],
    ["多入口事件中心", ["创建事件", "关联恢复提案", "关联 Canary 评审", "关联影子值守", "修改恢复提案关联"]],
  ]) {
    await select(globalViewer, module);
    for (const label of labels) assert.equal(await button(globalViewer, label).count(), 0);
    await checkViewport(globalViewer);
  }
  console.log("scoped viewer, scoped operator and global viewer permissions verified");

  const enabled = await session(tlsOrigin, "admin", formalWidth);
  await enabled.goto(tlsOrigin + recovery + "&id=" + job.id);
  dialog = await open(enabled, "派发受控重启");
  await dialog.getByRole("checkbox", { name: "已确认目标设备和现场重启条件", exact: true }).check();
  const queued = await write(enabled, dialog, "/recovery/" + job.id + "/dispatch", 202, "POST", "确认派发");
  assert.equal(queued.state, "QUEUED");
  let execution;
  for (let i = 0; i < 30; i++) {
    const response = await enabled.request.get(tlsOrigin + root + "/recovery/" + job.id + "/execution");
    execution = await response.json();
    if (execution.state === "SCHEDULED" && now() >= Math.floor(Date.parse(execution.reserved_at) / 1000) + 3) break;
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  assert.equal(execution.state, "SCHEDULED");
  await button(enabled, "刷新").click();
  dialog = await open(enabled, "提交健康核验", "提交独立健康核验");
  const reserved = Math.floor(Date.parse(execution.reserved_at) / 1000);
  await fillSigned(dialog, "健康核验原件", bundle(recoveryObserver, "DeviceOps-Jarvis-Reboot-Health-v1", {
    job_id: job.id, device_id: device, command_id: execution.command_id, proposal_sha256: job.proposal_sha256,
    key_id: "browser-boot-observer", verdict: "HEALTHY", observed_at: now() - 1,
    boot_before: reserved - 100, boot_after: reserved + 1, evidence_sha256: "e".repeat(64),
  }));
  await write(enabled, dialog, "/recovery/" + job.id + "/health", 200, "POST", "提交健康核验");
  await checkText(detail(enabled, "恢复提案详情"), "VERIFIED");
  await checkViewport(enabled);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  assert.deepEqual(deferred, []);
  assert.deepEqual(viewerWrites, []);
  console.log(JSON.stringify({ viewport: viewport(formalWidth), formalModules: 5, localMtlsAndIndependentEvidence: true,
    consoleErrors: 0, externalRequests: 0, deferredRequests: 0, viewerWrites: 0 }));
} catch (error) {
  console.error("Browser diagnostics", errors);
  for (const context of contexts) {
    for (const page of context.pages()) {
      console.error(page.url(), (await page.locator("body").innerText()).slice(0, 1600));
    }
  }
  throw error;
} finally {
  for (const context of contexts) await context.close();
  await browser.close();
}
