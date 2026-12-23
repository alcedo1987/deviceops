import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const preview = "/dashboard/recovery-preview";
const incidents = "/dashboard/incidents";
const shadow = preview + "?view=shadow";
const canary = preview + "?view=canary";
const catalog = preview + "?view=catalog";
const recoveryAPI = "/api/v1/ops/recovery";
const releaseAPI = "/api/v1/ops/release-review/catalog";
const titles = {
  "恢复事件中心": "恢复事件中心", "影子值守": "影子值守", "Canary 评审": "Canary 批次评审",
  "签名目录": "签名目录", "多入口事件中心": "多入口值守协作",
};
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

async function checkSPA(width, height) {
  const context = await browser.newContext({ viewport: { width, height }, serviceWorkers: "block" });
  const external = [], unexpected = [], documents = [];
  let invalidURL = "";
  try {
    await context.route("**/*", route => {
      if (new URL(route.request().url()).origin === origin) return route.continue();
      external.push(route.request().url());
      return route.abort();
    });
    await context.addInitScript(() => {
      window.documentMarker = crypto.randomUUID();
      window.jarvisStopped = [];
      const read = fetch;
      window.fetch = (input, options) => {
        const path = new URL(input, location.href).pathname;
        options?.signal?.addEventListener("abort", () => window.jarvisStopped.push(path), { once: true });
        if (window.jarvisFault?.path === path) {
          return Promise.resolve(new Response(null, { status: window.jarvisFault.status, headers: { "Cache-Control": "no-store" } }));
        }
        return read(input, options);
      };
    });
    const page = await context.newPage();
    page.on("request", request => {
      if (request.isNavigationRequest() && request.resourceType() === "document" && request.frame() === page.mainFrame()) {
        documents.push(request.url());
      }
    });
    page.on("pageerror", error => unexpected.push(error.message));
    page.on("console", message => {
      if (message.type() === "error" && (message.location().url !== invalidURL ||
          !message.text().startsWith("Failed to load resource:") || !message.text().includes("404"))) {
        unexpected.push(message.text());
      }
    });

    const menu = page.getByRole("navigation", { name: "Jarvis 工作台导航" });
    const menuLink = name => menu.getByRole("link", { name, exact: true });
    const heading = name => page.getByRole("heading", { name, exact: true });
    const show = async (name, path) => {
      await page.waitForURL(origin + path);
      await heading(titles[name]).waitFor();
      assert.equal(await menuLink(name).getAttribute("aria-current"), "page");
      assert.equal(await menu.locator('[aria-current="page"]').count(), 1);
      assert.equal(await page.locator(".jarvis-breadcrumb strong").textContent(), name);
    };
    const focused = async id => {
      await page.waitForFunction(value => {
        const target = document.getElementById(value);
        if (target !== document.activeElement) return false;
        const { top } = target.getBoundingClientRect();
        return top < innerHeight && top >= -1;
      }, id);
    };
    const expandShadow = async () => {
      const arrow = menu.locator("button[aria-controls=jarvis-shadow-submenu]");
      if (await arrow.getAttribute("aria-expanded") === "false") await arrow.click();
    };
    const clean = async () => {
      assert.equal(await page.locator("dialog, pre").count(), 0);
    };
    const go = async (name, path) => {
      await menuLink(name).click();
      await show(name, path);
    };

    const start = preview + "?event_id=scoped-event";
    await page.goto(origin + "/login?redirect=" + encodeURIComponent(start));
    await page.locator('input[name="username"]').fill("demo-operator");
    await page.locator('input[name="password"]').fill("DeviceOps-Demo-1101");
    await page.getByRole("button", { name: "登录", exact: true }).click();
    await show("恢复事件中心", start);
    await heading("恢复时间线").waitFor();
    const marker = await page.evaluate(() => window.documentMarker);
    const baseline = documents.length;
    const shell = await page.locator(".jarvis-sidebar").elementHandle();
    assert.ok(shell);

    // A modified click remains native. Cancel the browser default after observing React's handler.
    const nativeGestures = await menuLink("Canary 评审").evaluate(anchor => {
      const options = [{ button: 1 }, { ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }];
      return options.map(option => {
        let prevented;
        document.addEventListener("click", event => {
          prevented = event.defaultPrevented;
          event.preventDefault();
        }, { once: true });
        anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, ...option }));
        return prevented;
      });
    });
    assert.deepEqual(nativeGestures, [false, false, false, false, false]);
    const opened = context.waitForEvent("page");
    await menuLink("Canary 评审").click({ button: "middle" });
    const newTab = await opened;
    await newTab.waitForURL(origin + canary);
    await newTab.close();

    await page.getByRole("button", { name: "核对提案原件", exact: true }).click();
    await page.getByRole("dialog").getByText("SHA-256 匹配").waitFor();
    await expandShadow();
    await menuLink("告警证据").click();
    await show("影子值守", shadow + "#evidence");
    await focused("evidence");
    await clean();
    await page.getByText("独立只读来源记录失败", { exact: true }).waitFor();
    await menuLink("告警队列").click();
    await show("影子值守", shadow + "#alerts");
    await focused("alerts");
    const historyLength = await page.evaluate(() => history.length);
    await menuLink("告警队列").click();
    await focused("alerts");
    assert.equal(await page.evaluate(() => history.length), historyLength);
    await page.goBack();
    await show("影子值守", shadow + "#evidence");
    await focused("evidence");
    await page.goForward();
    await show("影子值守", shadow + "#alerts");
    await focused("alerts");
    await page.evaluate(() => { location.hash = "evidence"; });
    await show("影子值守", shadow + "#evidence");
    assert.equal(await menuLink("告警证据").getAttribute("aria-current"), "location");
    await focused("evidence");

    await go("Canary 评审", canary);
    await heading("本计划保持 HOLD").waitFor();
    await page.getByRole("button", { name: "核对计划原件", exact: true }).click();
    await page.getByRole("dialog").waitFor();
    await go("签名目录", catalog);
    await heading("制品与证据摘要").waitFor();
    await clean();
    await page.goBack();
    await show("Canary 评审", canary);
    await heading("本计划保持 HOLD").waitFor();
    await clean();
    await page.goForward();
    await show("签名目录", catalog);
    await heading("制品与证据摘要").waitFor();
    await go("Canary 评审", canary);
    const pair = page.locator(".review-pair").getByRole("link", { name: "m3-rollback", exact: true });
    const namedCatalog = await pair.getAttribute("href");
    await pair.click();
    await show("签名目录", namedCatalog);
    await heading("m3-rollback").waitFor();

    await page.getByRole("link", { name: "DeviceOps Jarvis", exact: true }).click();
    await show("恢复事件中心", preview);
    await page.getByRole("button", { name: /合成事件 · 系统版本存在差异/ }).click();
    await page.getByRole("button", { name: "打开 inspect", exact: true }).click();
    await page.getByRole("dialog", { name: "Inspect · 当前证据" }).waitFor();
    await go("多入口事件中心", incidents);
    await page.getByRole("region", { name: "当前事件" }).waitFor();
    await clean();
    await page.getByRole("navigation", { name: "面包屑" }).getByRole("link", { name: "运维工作台" }).click();
    await show("恢复事件中心", preview);
    await heading("恢复时间线").waitFor();
    assert.equal(await page.locator(".detail-identity code").textContent(), "scoped-event");

    const originalPath = recoveryAPI + "/scoped-event/proposal";
    await page.evaluate(() => { window.jarvisStopped = []; });
    let releaseOriginal;
    const pendingOriginal = new Promise(resolve => { releaseOriginal = resolve; });
    await page.route(url => url.pathname === originalPath, async route => {
      await pendingOriginal;
      await route.continue().catch(() => {});
    }, { times: 1 });
    const fetching = page.waitForRequest(request => new URL(request.url()).pathname === originalPath);
    try {
      await page.getByRole("button", { name: "核对提案原件", exact: true }).click();
      await fetching;
      await go("多入口事件中心", incidents);
      await page.waitForFunction(path => window.jarvisStopped.includes(path), originalPath);
    } finally {
      releaseOriginal();
    }
    await clean();
    assert.equal(await shell.evaluate(node => node.isConnected), true);
    assert.equal(await page.evaluate(() => window.documentMarker), marker);
    assert.equal(documents.length - baseline, 0);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);

    await go("恢复事件中心", preview);
    const approval = page.getByRole("link", { name: "打开此版本的审批链接", exact: true });
    const approvalURL = await approval.getAttribute("href");
    await approval.click();
    await page.waitForURL(origin + preview + new URL(approvalURL, origin).search);
    assert(documents.length > baseline);
    const afterApproval = documents.length;
    await page.goto(origin + preview);
    const beforeReturn = documents.length;
    assert(beforeReturn > afterApproval);
    await page.getByRole("link", { name: "返回主控制台", exact: true }).click();
    await page.waitForURL(origin + "/dashboard/");
    assert(documents.length > beforeReturn);

    invalidURL = origin + incidents + "?entry=terminal&event_id=outside-event&view_revision=1";
    const failure = await page.goto(invalidURL);
    assert.equal(failure.status(), 404);
    await heading("事件引用无效").waitFor();
    const invalidBaseline = documents.length;
    await go("影子值守", shadow);
    await go("多入口事件中心", incidents);
    await page.getByRole("region", { name: "当前事件" }).waitFor();
    assert.equal(documents.length - invalidBaseline, 0);
    await page.goBack();
    await show("影子值守", shadow);
    await page.goBack();
    await heading("事件引用无效").waitFor();
    await page.getByRole("button", { name: "查看当前版本", exact: true }).click();
    await show("多入口事件中心", incidents);
    await page.getByRole("region", { name: "当前事件" }).waitFor();
    assert.equal(documents.length - invalidBaseline, 0);

    await go("影子值守", shadow);
    await expandShadow();
    await menuLink("告警证据").click();
    await show("影子值守", shadow + "#evidence");
    await page.getByText("独立只读来源记录失败", { exact: true }).waitFor();
    await page.evaluate(() => {
      window.jarvisFault = { path: "/api/v1/ops/shadow-oncall", status: 403 };
      dispatchEvent(new Event("focus"));
    });
    await page.getByText("当前会话无法读取观察", { exact: true }).waitFor();
    assert.deepEqual(await menu.getByRole("link").allTextContents(), ["恢复事件中心"]);
    assert.equal(await page.getByRole("link", { name: "重新登录", exact: true }).count(), 0);

    await page.goto(origin + preview);
    await go("Canary 评审", canary);
    await heading("本计划保持 HOLD").waitFor();
    const manifest = page.locator(".review-pair").getByRole("link", { name: "m3-forward", exact: true });
    const latest = await manifest.getAttribute("href");
    await manifest.click();
    await show("签名目录", latest);
    await heading("m3-forward").waitFor();
    await page.evaluate(path => {
      window.jarvisFault = { path, status: 401 };
      document.dispatchEvent(new Event("visibilitychange"));
    }, releaseAPI);
    const login = page.getByRole("link", { name: "重新登录", exact: true });
    await login.waitFor();
    assert.equal(new URL(await login.getAttribute("href"), origin).searchParams.get("redirect"), latest);
    assert.deepEqual(await menu.getByRole("link").allTextContents(), ["恢复事件中心"]);
    assert.equal(await page.locator(".catalog-entry").count(), 0);
    const beforeLogin = documents.length;
    await login.click();
    await page.waitForURL(url => url.pathname === "/login");
    assert(documents.length > beforeLogin);

    assert.deepEqual({ external, unexpected }, { external: [], unexpected: [] });
    console.log(JSON.stringify({ width, height, spaDocumentLoads: 0, oldRequestsAborted: true, nativeOutsideNavigation: true,
      historyAndAnchors: true, sensitivePanelsRemoved: true, currentLoginRedirect: true, invalidIncidents: true, deniedModulesHidden: true }));
  } finally {
    await context.close();
  }
}

try {
  for (const [width, height] of [[1440, 960], [390, 844]]) await checkSPA(width, height);
} finally {
  await browser.close();
}
