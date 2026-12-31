import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  approval, artifact, attemptID, draft, file, firstDevice, initialVersion, job, jobID, legacyArtifact, manifestDigest,
  phaseID, preview, previewDigest, secondDevice, target,
} from "./e2e/ota-fixture.mjs";

const moduleRoot = process.env.DEVICEOPS_OTA_NODE_MODULES;
const require = createRequire(moduleRoot ? resolve(moduleRoot, "../package.json") : import.meta.url);
const { chromium } = require("playwright-core");
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const origin = "http://127.0.0.1:44781"; // All requests are intercepted. No listener or device.
const shell = "/dashboard/recovery-preview";
const release = origin + shell + "?view=release&tab=ota";
const root = "/api/v1/ops/ota";
const identity = "/api/v1/ops/auth/whoami";
const jobPath = root + "/jobs/" + jobID;
const fixtures = new URL("./dist/recovery_preview/", import.meta.url);
const [html, js, css] = await Promise.all(["index.html", "app.js", "app.css"].map(name => readFile(new URL(name, fixtures), "utf8")));
const tags = ["unified", "global", "admin", "management"];
const meta = (feature = []) => [...tags, ...feature].map(tag => '<meta name="deviceops-' + tag + '" content="1">').join("");

async function run(width) {
  const context = await browser.newContext({ viewport: { width, height: 950 }, serviceWorkers: "block" });
  const external = [], unexpected = [], errors = [], reads = [], writes = [];
  let rollout = false, actor = "requester", saved = false, phaseState = null, stopped = false;
  let rowVersion = initialVersion;
  let authorityVersion = 1, holdDetail = false, denyDetail = false, releaseOldRead;
  let oldReadReached;
  function advance() { rowVersion = String(BigInt(rowVersion) + 1n); }
  const readOnly = () => actor === "viewer";
  const json = (route, value, status = 200) => route.fulfill({ status, json: value, headers: { "Cache-Control": "no-store" } });
  const currentJob = () => ({ ...job, row_version: rowVersion, status: stopped ? "STOPPED" : "ACTIVE", can_stop: !readOnly() && !stopped });
  const currentTarget = () => ({ ...target, can_apply_request: actor === "requester" && !phaseState && !stopped });
  const currentApproval = () => ({ ...approval, status: phaseState, can_approve: actor === "reviewer" && phaseState === "PENDING" });

  await context.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    if (url.origin !== origin) { external.push(url.origin); return route.abort(); }
    if (req.method() === "GET") {
      reads.push(path);
      if (["/favicon.ico", "/favicon.svg", "/apple-touch-icon.png"].includes(path)) {
        return route.fulfill({
          path: fileURLToPath(new URL("../portal" + path, fixtures)),
          contentType: path === "/favicon.ico" ? "image/x-icon" : undefined,
        });
      }
      if (path === shell) return route.fulfill({
        contentType: "text/html; charset=utf-8",
        body: html.replace("</head>", meta(rollout ? ["ota"] : []) + "</head>"),
      });
      if (path === shell + "/app.js") return route.fulfill({ contentType: "text/javascript; charset=utf-8", body: js });
      if (path === shell + "/app.css") return route.fulfill({ contentType: "text/css; charset=utf-8", body: css });
      if (path === identity) return json(route, {
        user_id: "fixture-" + actor, username: "fixture-" + actor, label_grants: [], scope_mode: "global",
        role: readOnly() ? "viewer" : "admin",
        ...(rollout ? { authz_version: String(authorityVersion), capabilities_sha256: "e".repeat(64),
          capabilities: [], rbac_management_enabled: false } : {}),
      });
      if (rollout && path === root + "/artifacts") return json(route, {
        items: [{ ...artifact, can_revoke: !readOnly(), can_use: !readOnly() }, legacyArtifact], next_after: null, can_publish: !readOnly(),
      });
      if (rollout && path === root + "/artifacts/" + file) return json(route, { ...artifact, can_revoke: !readOnly(), can_use: !readOnly() });
      if (rollout && path === root + "/jobs") return json(route, {
        items: saved ? [currentJob()] : [], next_after: null, can_create: !readOnly(),
      });
      if (rollout && path === jobPath) {
        if (holdDetail) {
          holdDetail = false;
          await new Promise(resume => { releaseOldRead = resume; oldReadReached(); });
          return json(route, { ...currentJob(), targets: [currentTarget()], phase_requests: [] }).catch(() => {});
        }
        if (denyDetail) return json(route, {}, 404);
        return json(route, { ...currentJob(), targets: [currentTarget()], phase_requests: phaseState ? [currentApproval()] : [] });
      }
      if (rollout && path === jobPath + "/targets/" + firstDevice) return json(route, {
        ...currentTarget(), audit: { occurred_at: "2027-11-07T05:16:00Z", reason_code: "PRECHECK_OK" },
      });
      if (rollout && path === jobPath + "/targets/" + secondDevice) return json(route, {}, 404);
    } else if (rollout && req.method() === "POST" && !readOnly() && path.startsWith(root + "/")) {
      const headers = await req.allHeaders();
      assert.equal(headers.origin, origin);
      if (path !== root + "/jobs/preview") assert.match(headers["idempotency-key"] ?? "", /^[a-f0-9-]{36}$/);
      else assert.equal(headers["idempotency-key"], undefined);
      writes.push(path);
      if (path === root + "/artifacts") {
        assert.match(headers["content-type"], /^multipart\/form-data; boundary=/);
        const body = req.postDataBuffer().toString("latin1");
        assert.ok(body.indexOf('name="manifest"') < body.indexOf('name="signature"'));
        assert.ok(body.indexOf('name="signature"') < body.indexOf('name="blob"'));
        return json(route, { file_id: file, manifest_sha256: manifestDigest, trust_state: "verified" }, 201);
      }
      const body = req.postDataJSON();
      if (path === root + "/jobs/preview") {
        assert.deepEqual(body, draft);
        return json(route, preview);
      }
      if (path === root + "/jobs") {
        assert.deepEqual(body, { ...draft, preview_digest: previewDigest });
        saved = true;
        return json(route, currentJob(), 201);
      }
      if (path === jobPath + "/phase-requests") {
        assert.equal(actor, "requester");
        assert.deepEqual(body, { expected_job_version: rowVersion, attempt_id: attemptID, phase: "APPLY", reason_code: "MAINTENANCE_CHANGE" });
        phaseState = "PENDING"; advance();
        return json(route, currentApproval(), 201);
      }
      if (path === jobPath + "/phase-requests/" + phaseID + "/approve") {
        assert.equal(actor, "reviewer");
        assert.deepEqual(body, { expected_job_version: rowVersion, reason_code: "MAINTENANCE_CHANGE", attempt_id: attemptID });
        phaseState = "APPROVED"; advance();
        return json(route, currentApproval());
      }
      if (path === jobPath + "/stop") {
        assert.deepEqual(body, { expected_job_version: rowVersion, reason_code: "OPERATOR_STOP" });
        stopped = true; advance();
        return json(route, currentJob());
      }
    }
    unexpected.push(req.method() + " " + path);
    return json(route, {}, 404);
  });

  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  page.on("pageerror", error => errors.push(error.message));
  const exact = (text, holder = page) => holder.getByText(text, { exact: true });
  const button = (name, holder = page) => holder.getByRole("button", { name, exact: true });
  const dialog = name => page.getByRole("dialog", { name, exact: true });
  const check = (name, holder) => holder.getByRole("checkbox", { name, exact: true }).check();
  const confirm = async name => {
    const modal = dialog(name);
    assert.ok(await button("确认提交", modal).isDisabled());
    await check("我确认此 OTA 操作", modal);
    await button("确认提交", modal).click();
    await modal.waitFor({ state: "hidden" });
  };

  try {
    await page.goto(release);
    await exact("任务查询随 Phase 2 开放。").waitFor();
    assert.equal(reads.filter(path => path.startsWith(root)).length, 0);
    rollout = true;
    await page.goto(release);
    const previous = page.getByRole("row").filter({ hasText: "旧制品 · 未验证" });
    await previous.waitFor();
    assert.equal(await button("以此制品新建任务", previous).count(), 0);
    await button("上架 OTA 制品").click();
    const publish = dialog("上架 OTA 制品");
    await publish.getByLabel("规范清单").setInputFiles({ name: "fixture.json", mimeType: "application/json", buffer: Buffer.from("{}") });
    await publish.getByLabel("签名文件").setInputFiles({ name: "fixture.sig", mimeType: "application/octet-stream", buffer: Buffer.alloc(64) });
    await publish.getByLabel("合成制品文件").setInputFiles({ name: "fixture.pkg", mimeType: "application/octet-stream", buffer: Buffer.from("fixture") });
    await check("我确认提交这些对应文件供服务端核验", publish);
    await button("提交制品", publish).click();
    await exact("OTA 制品已上架。").waitFor();

    await button("以此制品新建任务").click();
    const wizard = dialog("新建 OTA 任务");
    await wizard.getByLabel("设备 ID（每行一台）").fill([firstDevice, secondDevice].join("\n"));
    await wizard.getByLabel("开始时间").fill("2027-11-07T01:15");
    await wizard.getByLabel("开始 UTC 偏移").fill("-04:00");
    await wizard.getByLabel("结束时间").fill("2027-11-07T01:15");
    await wizard.getByLabel("结束 UTC 偏移").fill("-05:00");
    await wizard.getByLabel("IANA 时区").fill("America/New_York");
    await wizard.getByLabel("每批设备数").fill("2");
    await button("预检范围", wizard).click();
    await exact("预检结果", wizard).waitFor();
    await exact(firstDevice + " · 金丝雀", wizard).waitFor();
    await exact(secondDevice + " · NOT_ELIGIBLE", wizard).waitFor();
    await exact("2027-11-07T05:15:00Z", wizard).waitFor();
    await wizard.getByText(/America\/New_York/).waitFor();
    assert.ok(await button("创建任务", wizard).isDisabled());
    await check("我已核对冻结设备集和维护窗", wizard);
    await button("创建任务", wizard).click();
    await page.waitForURL(release + "&ota_task_id=" + jobID);
    await exact("OTA 任务详情").waitFor();
    await button(firstDevice).click();
    const targetDialog = dialog("OTA 设备详情");
    await exact("不可原生恢复", targetDialog).waitFor();
    await targetDialog.getByText(/最近审计.*PRECHECK_OK/).waitFor();
    assert.equal(await button("申请恢复", targetDialog).count(), 0);
    await button("申请安装", targetDialog).click();
    await confirm("申请安装");
    await button("关闭", targetDialog).click();
    await exact("安装 · 待第二人审批").waitFor();
    assert.equal(await button("审批安装").count(), 0);

    actor = "reviewer";
    await page.reload();
    await button("审批安装").click();
    await confirm("审批安装");
    await exact("安装 · 已审批").waitFor();
    await button("停止后续动作").click();
    await confirm("停止 OTA 后续动作");
    await exact("已停止").waitFor();

    actor = "viewer";
    await page.reload();
    await exact("OTA 任务详情").waitFor();
    assert.equal(await button("停止后续动作").count(), 0);
    assert.equal(await button("审批安装").count(), 0);
    await page.goto(release);
    await previous.waitFor();
    for (const label of ["上架 OTA 制品", "撤销制品", "以此制品新建任务"]) assert.equal(await button(label).count(), 0);
    holdDetail = true;
    const reached = new Promise(resolveRead => { oldReadReached = resolveRead; });
    await page.getByRole("link", { name: jobID, exact: true }).click();
    await reached;
    const canceled = page.waitForEvent("requestfailed", {
      predicate: request => new URL(request.url()).pathname === jobPath,
    });
    authorityVersion++;
    denyDetail = true;
    await page.evaluate(() => dispatchEvent(new Event("focus")));
    await canceled;
    releaseOldRead();
    await page.getByRole("alert").filter({ hasText: "当前 OTA 对象不可见或不存在。" }).waitFor();
    assert.equal(await exact(firstDevice).count(), 0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    assert.deepEqual(external, []);
    assert.deepEqual(unexpected, []);
    assert.deepEqual(errors, []);
    assert.equal(writes.length, 6);
    console.log(JSON.stringify({ result: "PASS", width, managementWrites: writes.length, readOnlyControlsHidden: true,
      previewOnlyFreezesScope: true, secondReviewer: true, offNoCalls: true, oldScopeReadAborted: true, external: external.length }));
  } finally {
    releaseOldRead?.();
    await context.close();
  }
}

try {
  for (const width of [1440, 390]) await run(width);
} finally {
  await browser.close();
}
