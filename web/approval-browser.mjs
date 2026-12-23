import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const preview = "/dashboard/recovery-preview";
const api = "/api/v1/ops/recovery";
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-component-update", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

try {
  const share = await fetch(origin + "/api/v1/dashboard/share", {
    method: "POST", headers: { Authorization: "Bearer " + process.env.UI_SHARE_ISSUER, "Content-Type": "application/json" },
    body: JSON.stringify({ page: "recovery" }),
  });
  assert.equal(share.status, 401, "a legacy Bearer cannot mint a browser share");
  const shareContext = await browser.newContext();
  await shareContext.route("**/*", route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const shared = await shareContext.newPage();
  assert.equal((await shared.goto(origin + preview)).status(), 401);
  assert.equal(await shared.getByRole("button", { name: "批准恢复", exact: true }).count(), 0);
  await shareContext.close();

  for (const [width, height, id] of [[1440, 960, "approval-demo"], [390, 844, "approval-test-mobile"]]) {
    const context = await browser.newContext({ viewport: { width, height } });
    const external = [];
    const posts = [];
    await context.route("**/*", async route => {
      const req = route.request();
      const url = new URL(req.url());
      if (url.origin !== origin) {
        external.push(url.origin);
        return route.abort();
      }
      if (url.pathname === api + "/approve") posts.push({
        method: req.method(), body: req.postDataJSON(), headers: await req.allHeaders(),
      });
      return route.continue();
    });
    const page = await context.newPage();
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.addInitScript(() => {
      window.approvalRequests = [];
      window.approvalAborts = [];
      const original = window.fetch;
      window.fetch = (path, init) => {
        if (String(path).startsWith("/api/v1/ops/recovery/")) {
          init?.signal?.addEventListener("abort", () => window.approvalAborts.push(String(path)));
          if (init?.method === "POST") window.approvalRequests.push([init.mode, init.credentials, init.redirect, init.cache]);
        }
        return original(path, init);
      };
    });
    const button = name => page.getByRole("button", { name, exact: true });
    const start = button("批准恢复");
    const dialog = page.getByRole("dialog", { name: "确认批准恢复" });
    const confirm = dialog.getByRole("button", { name: "确认批准", exact: true });
    const checkbox = dialog.getByRole("checkbox", { name: "我已核对原文、完整 SHA-256、目标及有效期" });
    const alert = text => page.getByRole("alert").filter({ hasText: text }).first();
    const eventURL = event => origin + preview + "?event_id=" + event;
    const routeDetail = url => url.pathname === api + "/" + id;
    const routeOriginal = url => url.pathname === api + "/" + id + "/proposal";
    const routeApproval = url => url.pathname === api + "/approve";
    const showEvent = async (event = id) => {
      assert.equal((await page.goto(eventURL(event))).status(), 200);
      await page.getByRole("heading", { name: "恢复时间线" }).waitFor();
    };
    const login = async role => {
      await page.goto(origin + "/login?redirect=" + encodeURIComponent(preview + "?event_id=" + id));
      await page.locator("[name=username]").fill("review-" + role);
      await page.locator("[name=password]").fill(process.env.UI_FIXTURE_PASSWORD);
      await Promise.all([page.waitForURL(eventURL(id)), button("登录").click()]);
      await page.getByRole("heading", { name: "恢复时间线" }).waitFor();
    };
    const clean = async () => {
      await dialog.waitFor({ state: "detached" });
      assert.equal(await page.locator("#approval-title, .approval-dialog pre, .approval-dialog input").count(), 0);
    };
    const open = async (event = id) => {
      await start.click();
      await dialog.waitFor();
      assert.equal(await dialog.evaluate(node => node.matches(":modal")), true);
      assert.equal(await dialog.evaluate(node => node.querySelector("#approval-cancel") === document.activeElement), true);
      assert.equal(await confirm.isDisabled(), true);
      assert.equal(await checkbox.isChecked(), false);
      assert.match(await dialog.locator("pre").textContent(), new RegExp('"eventId":"' + event + '"'));
      assert.match(await dialog.locator("dd").nth(5).textContent(), /^[a-f0-9]{64}$/);
      assert.match(await dialog.innerText(), /目标代际\s+\d+/);
      assert.match(await dialog.innerText(), /剩余 \d+ 秒/);
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
      const bounds = await dialog.boundingBox();
      assert(bounds.x >= 0 && bounds.y >= 0 && bounds.x + bounds.width <= width && bounds.y + bounds.height <= height);
    };

    try {
      await login("viewer");
      assert.equal(await start.count(), 0);
      assert.equal(await button("核对提案原件").count(), 0);
      await context.clearCookies();
      await login("operator");

      await showEvent("approval-expired");
      assert.equal(await start.count(), 0);
      await showEvent();
      await page.route(routeOriginal, route => route.fulfill({
        status: 200, contentType: "text/plain; charset=utf-8", body: "unexpected bytes",
      }), { times: 1 });
      await start.click();
      await alert("原件 SHA-256 与事件版本不一致").waitFor();
      await clean();
      assert.equal(posts.length, 0);

      await page.route(routeOriginal, route => route.fulfill({ status: 404 }), { times: 1 });
      await start.click();
      await alert("当前事件不可见").waitFor();
      await clean();
      await showEvent();
      await open();
      await confirm.evaluate(element => element.click());
      assert.equal(posts.length, 0);
      await checkbox.check();
      await page.keyboard.press("Escape");
      await clean();
      assert.equal(await start.evaluate(element => document.activeElement === element), true);
      await open();
      await checkbox.check();
      await page.keyboard.press("Escape");

      await page.clock.install();
      await open();
      await checkbox.check();
      await page.clock.fastForward(8 * 60 * 60 * 1000 + 1000);
      await clean();
      assert.equal(await start.count(), 0);
      assert.equal(posts.length, 0);
      await page.clock.setSystemTime(new Date());
      await showEvent();

      await open();
      await checkbox.check();
      await page.route(routeDetail, async route => {
        const reply = await route.fetch();
        const payload = await reply.json();
        payload.proposal_sha = payload.timeline.version = "f".repeat(64);
        await route.fulfill({ response: reply, json: payload });
      }, { times: 1 });
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      await clean();
      await alert("已变更，请重新审阅").waitFor();
      await showEvent();

      await open();
      await page.evaluate(path => {
        history.pushState(null, "", path + "?view=canary");
        window.dispatchEvent(new PopStateEvent("popstate"));
      }, preview);
      await page.waitForURL(origin + preview + "?view=canary");
      await clean();
      await page.getByRole("link", { name: "Canary 评审", exact: true }).filter({ visible: true }).first().waitFor();
      assert.equal(await start.count(), 0);
      await showEvent();

      let arrived;
      const preparing = new Promise(resolve => { arrived = resolve; });
      let release;
      const hold = new Promise(resolve => { release = resolve; });
      await page.route(routeOriginal, async route => {
        arrived();
        await hold;
        await route.abort().catch(() => {});
      }, { times: 1 });
      await start.click();
      await preparing;
      await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
      await page.waitForFunction(path => window.approvalAborts.some(url => url.startsWith(path)), api + "/" + id + "/proposal");
      release();
      await clean();
      assert.equal(posts.length, 0);
      await showEvent();
      await open();
      await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
      await clean();

      const clickAndRead = async (status, message, event = id, intercept) => {
        await showEvent(event);
        await open(event);
        await checkbox.check();
        if (intercept) await page.route(routeApproval, intercept, { times: 1 });
        const reply = page.waitForResponse(response => routeApproval(new URL(response.url())));
        await confirm.click();
        assert.equal((await reply).status(), status);
        await clean();
        await alert(message).waitFor();
      };
      await clickAndRead(409, "目标已有未处理的恢复任务", "approval-busy");
      await clickAndRead(409, "提案摘要已变更", "approval-version-conflict");
      await clickAndRead(403, "没有批准权限", id, route => route.fulfill({ status: 403 }));
      assert.equal(await start.count(), 0);
      await login("operator");
      await open();
      await checkbox.check();
      await context.clearCookies();
      const unauthorized = page.waitForResponse(response => routeApproval(new URL(response.url())));
      await confirm.click();
      assert.equal((await unauthorized).status(), 401);
      await clean();
      await page.getByRole("link", { name: "重新登录", exact: true }).waitFor();
      assert.equal(await start.count(), 0);

      await login("operator");
      await open();
      const verifiedDigest = await dialog.locator("dd").nth(5).textContent();
      await checkbox.check();
      assert.equal(await confirm.isEnabled(), true);
      const before = posts.length;
      const refreshed = page.waitForResponse(response => new URL(response.url()).pathname === api);
      const approved = page.waitForResponse(response => routeApproval(new URL(response.url())));
      await confirm.evaluate(element => { element.click(); element.click(); });
      const serverResponse = await approved;
      assert.equal(serverResponse.status(), 200);
      assert.equal(serverResponse.headers()["cache-control"], "no-store");
      const ledger = await serverResponse.json();
      await page.getByText("审批已记录。当前阶段 APPROVED。", { exact: true }).waitFor();
      await page.locator(".message").getByText(ledger.timeline.message, { exact: true }).waitFor();
      await refreshed;
      await clean();
      assert.equal(await start.count(), 0);
      assert.deepEqual(await page.locator(".timeline li").evaluateAll(nodes =>
        nodes.map(node => [node.querySelector("strong").textContent,
          node.querySelector("span:not(.step)").textContent, node.querySelector("time")?.dateTime])),
      ledger.timeline.phases.map(phase => [phase.label, phase.status, phase.at]));
      assert.equal(posts.length - before, 1);
      const [sent] = posts.slice(before);
      assert.equal(sent.method, "POST");
      assert.deepEqual(sent.body, { event_id: id, proposal_sha: verifiedDigest });
      assert.equal(sent.headers.origin, origin);
      assert.equal(sent.headers.authorization, undefined);
      assert.match(sent.headers.cookie, /dashboard_auth_token_v1=/);
      assert.deepEqual(await page.evaluate(() => window.approvalRequests), [["same-origin", "same-origin", "error", "no-store"]]);
      assert.deepEqual(external, []);
      assert.deepEqual(errors, []);
      console.log(`Chrome ${width}×${height}: verified SHA, modal focus and Escape, expiry, pagehide abort, SPA and version cleanup, 409/403/401, one same-origin write and six authoritative phases`);
    } finally {
      await context.close();
    }
  }
} finally {
  await browser.close();
}
