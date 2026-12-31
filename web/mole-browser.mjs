import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { authorityFixture } from "./e2e/authority-fixture.mjs";
import { moleProcessFixture, moleTelemetryFixture, moleVectors } from "./e2e/mole-fixture.mjs";

const moduleRoot = process.env.DEVICEOPS_MOLE_NODE_MODULES;
const require = createRequire(moduleRoot ? resolve(moduleRoot, "../package.json") : import.meta.url);
const { chromium } = require("playwright-core");
const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const origin = "http://127.0.0.1:44861"; // Entirely intercepted. No listener or database.
const preview = "/dashboard/recovery-preview";
const deviceID = "MOLE-FIXTURE-01";
const surface = origin + preview + "?view=devices&tab=running&device_id=" + deviceID;
const devices = "/api/v1/ops/devices";
const devicePath = devices + "/" + deviceID;
const mole = devicePath + "/mole";
const processPath = mole + "/processes";
const profilePath = mole + "/process-profile";
const whoami = "/api/v1/ops/auth/whoami";
const actions = ["mole.process.manage", "mole.process.read", "mole.read"];
const device = { id: deviceID, name: "Mole 测试设备", status: "online", capabilities: { supported_features: ["mole_telemetry_v1"] } };
const artifacts = new URL("./dist/recovery_preview/", import.meta.url);
const [html, js, css] = await Promise.all(["index.html", "app.js", "app.css"].map(file => readFile(new URL(file, artifacts), "utf8")));
const boot = html.replace("</head>", '<meta name="deviceops-unified" content="1"><meta name="deviceops-global" content="1">' +
  '<meta name="deviceops-admin" content="1"><meta name="deviceops-management" content="1"></head>');
const browser = await chromium.launch({
  executablePath: chrome,
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

async function run(width) {
  const context = await browser.newContext({ viewport: { width, height: 900 }, serviceWorkers: "block" });
  const external = [], unexpected = [], errors = [], reads = [], writes = [];
  let enabled = false, version = "1", grants = actions, vector = 0, reserved = false;
  let profile = { revision: 0, mode: "off", alias_ids: [] }, conflict = false, expireProcess = false, holdRevoke = false, finishRevoke;
  const json = (route, value, status = 200) => route.fulfill({ status, json: value, headers: { "Cache-Control": "no-store" } });
  await context.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    if (url.origin !== origin) { external.push(url.origin); return route.abort(); }
    if (req.method() === "GET") {
      reads.push(path);
      if (["/favicon.ico", "/favicon.svg", "/apple-touch-icon.png"].includes(path)) {
        return route.fulfill({
          path: fileURLToPath(new URL("../portal" + path, artifacts)),
          contentType: path === "/favicon.ico" ? "image/x-icon" : undefined,
        });
      }
      if (path === preview) return route.fulfill({ contentType: "text/html; charset=utf-8", body: boot });
      if (path === preview + "/app.js") return route.fulfill({ contentType: "text/javascript; charset=utf-8", body: js });
      if (path === preview + "/app.css") return route.fulfill({ contentType: "text/css; charset=utf-8", body: css });
      const allowedActions = ["device.read", ...(enabled ? grants : [])];
      if (path === whoami) return json(route, authorityFixture(allowedActions, {
        user_id: "mole-fixture", username: "Mole 测试", rbac_management_enabled: false,
        authz_version: version, capabilities_sha256: (version === "1" ? "a" : "b").repeat(64),
      }));
      if (path === devicePath) return json(route, { ...device, allowed_actions: allowedActions });
      if (path === devices) return json(route, { page: 1, page_size: 50, total: 1, devices: [{ ...device, organization_path: [] }] });
      if ([devicePath + "/terminal", devicePath + "/terminal/network", devicePath + "/stats"].includes(path)) return json(route, {});
      if (path === mole && grants.includes("mole.read")) {
        const data = moleTelemetryFixture(deviceID, moleVectors[vector]);
        if (reserved) data.desktop.values.username = "private-fixture-name";
        return json(route, data);
      }
      if (path === processPath && grants.includes("mole.process.read")) {
        const data = moleProcessFixture(deviceID, profile.mode === "off" ? "unknown" : "available", profile.mode === "aliases");
        if (expireProcess) data.sampled_at = data.received_at = new Date(Date.now() - 178_500).toISOString();
        return json(route, data);
      }
      if (path === profilePath && grants.includes("mole.process.manage")) return json(route, profile);
    } else if (path === profilePath && req.method() === "PUT" && grants.includes("mole.process.manage")) {
      const body = req.postDataJSON();
      assert.equal((await req.allHeaders()).origin, origin);
      assert.deepEqual(Object.keys(body).sort(), ["alias_ids", "expected_revision", "mode"]);
      writes.push(body);
      if (conflict) {
        conflict = false;
        profile = { revision: profile.revision + 1, mode: "off", alias_ids: [] };
        return json(route, {}, 409);
      }
      assert.equal(body.expected_revision, profile.revision);
      if (holdRevoke) await new Promise(resume => { finishRevoke = resume; });
      profile = { revision: profile.revision + 1, mode: body.mode, alias_ids: body.alias_ids };
      return json(route, profile);
    }
    unexpected.push(req.method() + " " + path);
    return json(route, {}, 404);
  });

  const page = await context.newPage();
  page.setDefaultTimeout(7000);
  page.on("pageerror", error => errors.push(error.message));
  const exact = text => page.getByText(text, { exact: true });
  const button = (name, root = page) => root.getByRole("button", { name, exact: true });
  const dialog = () => page.getByRole("dialog", { name: "进程采集档案" });
  const health = page.getByRole("article").filter({ has: page.getByRole("heading", { name: "综合健康度", exact: true }) });
  const processes = page.getByRole("region", { name: "运行中进程与关键服务" });
  const lookup = (path, method = "GET") => page.waitForResponse(response =>
    new URL(response.url()).pathname === path && response.request().method() === method);
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth);
  const refresh = async () => {
    const requested = lookup(mole);
    await button("刷新运行状态").click();
    await requested;
  };
  try {
    await page.goto(surface);
    await exact("健康评分暂未采集 · Phase 2").waitFor();
    await exact("当前未采集终端进程数据。").waitFor();
    assert.equal(reads.filter(path => path.startsWith(mole)).length, 0);

    enabled = true;
    await page.goto(surface);
    await health.getByRole("img", { name: "综合健康度 100 分" }).waitFor();
    await page.getByText("可信观测", { exact: true }).first().waitFor();
    await exact("扫码器 · 通过 · 0 台").waitFor();
    await page.getByText(/^设备不支持/).waitFor();
    await exact("已锁定").waitFor();
    await exact("未知").first().waitFor();
    assert.equal(await exact("已验证接入").count(), 0);
    assert.equal(reads.filter(path => path === profilePath).length, 0);
    for (const [index, [score, grade, fresh, coverage]] of moleVectors.entries()) {
      if (index > 0) {
        vector = index;
        await refresh();
      }
      const gradeLabel = { healthy: "正常", watch: "需关注", degraded: "异常", insufficient_data: "数据不足", stale: "已过期" }[grade];
      const freshLabel = { fresh: "最新", partial: "部分覆盖", stale: "已过期", unknown: "未知" }[fresh];
      await health.getByText(`${gradeLabel} · ${freshLabel} · 覆盖率 ${coverage}%`, { exact: true }).waitFor();
      if (score === null) assert.equal(await health.getByRole("img", { name: /综合健康度/ }).count(), 0);
      else await health.getByRole("img", { name: `综合健康度 ${score} 分` }).waitFor();
    }
    reserved = true;
    await refresh();
    await exact("Mole 遥测暂不可读取。").waitFor();
    assert.equal(await exact("private-fixture-name").count(), 0);
    reserved = false;
    await refresh();

    await button("管理进程采集").click();
    const editor = dialog();
    const modes = editor.getByLabel("采集模式");
    const confirm = editor.getByRole("checkbox", { name: "我确认更新此设备的进程采集档案" });
    const save = button("保存采集档案", editor);
    await modes.selectOption("aliases");
    assert.ok(await save.isDisabled());
    await editor.getByRole("checkbox", { name: "Device Agent", exact: true }).check();
    assert.ok(await save.isDisabled());
    await confirm.check();

    conflict = true;
    await save.click();
    await editor.getByText("档案已变化，请根据最新配置重新确认。", { exact: true }).waitFor();
    await modes.selectOption("counts_only");
    assert.ok(await save.isDisabled());
    await confirm.check();
    await save.click();
    await editor.waitFor({ state: "hidden" });
    await exact("托管进程 0 个").waitFor();
    assert.equal(await processes.getByRole("table").count(), 0);

    await button("管理进程采集").click();
    await modes.selectOption("aliases");
    await editor.getByRole("checkbox", { name: "Device Agent", exact: true }).check();
    await confirm.check();
    await save.click();
    await editor.waitFor({ state: "hidden" });
    await processes.getByText("Device Agent", { exact: true }).waitFor();
    assert.equal(await processes.getByRole("columnheader", { name: /PID|日志|命令/ }).count(), 0);
    assert.equal(await overflow(), width);

    expireProcess = true;
    await refresh();
    await processes.getByText("Device Agent", { exact: true }).waitFor();
    await exact("进程快照已过期。").waitFor();
    assert.equal(await processes.getByRole("table").count(), 0);
    expireProcess = false;
    await button("刷新进程快照").click();
    await processes.getByText("Device Agent", { exact: true }).waitFor();

    await button("管理进程采集").click();
    await modes.selectOption("off");
    await confirm.check();
    holdRevoke = true;
    await save.click();
    await processes.getByText("Device Agent", { exact: true }).waitFor({ state: "hidden" });
    assert.equal(typeof finishRevoke, "function");
    finishRevoke();
    await editor.waitFor({ state: "hidden" });
    await exact("进程采集档案已更新。").waitFor();
    assert.equal(await processes.getByRole("table").count(), 0);
    assert.deepEqual(writes, [
      { expected_revision: 0, mode: "aliases", alias_ids: [1] },
      { expected_revision: 1, mode: "counts_only", alias_ids: [] },
      { expected_revision: 2, mode: "aliases", alias_ids: [1] },
      { expected_revision: 3, mode: "off", alias_ids: [] },
    ]);

    await button("管理进程采集").click();
    await modes.selectOption("counts_only");
    const grantChange = lookup(whoami);
    grants = ["mole.read"];
    version = "2";
    const processReads = reads.filter(path => path === processPath).length;
    await page.evaluate(() => dispatchEvent(new Event("focus")));
    await grantChange;
    await editor.waitFor({ state: "hidden" });
    await exact("当前未采集终端进程数据。").waitFor();
    assert.equal(await button("管理进程采集").count(), 0);
    assert.equal(reads.filter(path => path === processPath).length, processReads);
    assert.equal(await overflow(), width);
    assert.deepEqual(external, []);
    assert.deepEqual(unexpected, []);
    assert.deepEqual(errors, []);
    console.log(JSON.stringify({ result: "PASS", viewport: width, scoreVectors: moleVectors.length, writes: writes.length,
      roleRevocation: true, legacyDefaultOff: true, processExpiry: true, offDropsPendingRows: true, external: external.length }));
  } finally {
    await context.close();
  }
}

try {
  for (const width of [1440, 390]) await run(width);
} finally {
  await browser.close();
}
