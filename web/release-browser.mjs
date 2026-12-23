import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright-core";

const base = new URL(process.env.DEVICEOPS_P103_URL);
assert.equal(base.hostname, "127.0.0.1");
const fullFixture = process.env.DEVICEOPS_P103_STAGE8 === "1";
const catalogFixture = process.env.DEVICEOPS_P103_STAGE9 === "1";
const endpoint = "/api/v1/ops/release-review";
const planID = "canary-" + "p".repeat(73);
const catalogID = "manifest-" + "c".repeat(71);
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  headless: true, args: ["--disable-gpu", "--disable-background-networking", "--disable-component-update", "--disable-sync",
    "--no-default-browser-check", "--no-first-run", "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});
const requests = [], errors = [], writes = [], expectedHTTP = [];
async function open(role, width, view) {
  const context = await browser.newContext({ viewport: { width, height: width === 390 ? 844 : 1000 }, serviceWorkers: "block" });
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin !== base.origin) {
      requests.push(url.origin);
      return route.abort();
    }
    if (route.request().method() !== "GET") writes.push(route.request().method());
    return route.continue();
  });
  await context.addCookies([{ name: process.env.DEVICEOPS_P103_COOKIE, value: "browser-fixture-" + role, url: base.origin }]);
  const page = await context.newPage();
  page.on("pageerror", e => errors.push(e.message));
  let allowIndex404 = false;
  page.on("console", message => {
    if (message.type() !== "error") return;
    const expected = allowIndex404 && message.location().url === base.origin + endpoint + "/catalog" &&
      message.text().startsWith("Failed to load resource:") && message.text().includes("404");
    (expected ? expectedHTTP : errors).push(message.text());
  });
  page.on("websocket", socket => requests.push(socket.url()));
  if (fullFixture || catalogFixture) {
    await page.addInitScript(prefix => {
      const request = fetch;
      window.fetch = async (input, options) => {
        const path = new URL(input, location.href).pathname;
        const fault = window.releaseReadFault;
        const isCatalog = fault?.view === "catalog";
        const resource = prefix + (isCatalog ? "/catalog/" : "/plans/");
        const indexKey = isCatalog ? "catalog" : "plans";
        if (fault?.kind === "withdraw" && path === prefix + "/catalog") {
          const response = await request(input, options);
          const index = await response.json();
          return new Response(JSON.stringify({
            ...index, [indexKey]: fault.id ? index[indexKey].filter(entry => entry.id !== fault.id) : [],
          }), { headers: { "Cache-Control": "no-store" } });
        }
        if (fault && (fault.kind === "index" && path === prefix + "/catalog" ||
            fault.kind === "detail" && path.startsWith(resource) && !path.endsWith("/original") ||
            fault.kind === "original" && path.startsWith(resource) && path.endsWith("/original"))) {
          return new Response(null, { status: fault.status, headers: { "Cache-Control": "no-store" } });
        }
        return request(input, options);
      };
    }, endpoint);
  }
  await page.goto(new URL("/dashboard/recovery-preview?view=" + view, base).href);
  return { page, context, expectIndex404: () => { allowIndex404 = true; } };
}
async function fit(page, width, shot) {
  await page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));
  assert.equal(await page.evaluate(() => window.innerWidth), width);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  assert(await page.evaluate(() => [...document.querySelectorAll(
    ".review-digest, .review-hero code, .review-original[open], .catalog-entry h2, .catalog-objects li, .catalog-objects strong",
  )].every(node => {
    if (!node.getClientRects().length) return true;
    const rect = node.getBoundingClientRect();
    return rect.left >= -1 && rect.right <= innerWidth + 1 && node.scrollWidth <= node.clientWidth + 1;
  })));
  assert(await page.evaluate(() => [...document.querySelectorAll(".xds-Button, .review-page [title]")].every(button =>
    [...button.querySelectorAll("span")].every(span => !span.clientWidth || span.scrollWidth <= span.clientWidth + 1))));
  if (process.env.DEVICEOPS_P103_CAPTURE) {
    await page.screenshot({ path: path.join(process.env.DEVICEOPS_P103_CAPTURE, shot), fullPage: width === 390 });
  }
}
async function checkCanaryLifecycle(page, width) {
  const review = page.getByRole("heading", { name: "本计划保持 HOLD", exact: true });
  const trigger = page.getByRole("button", { name: "核对计划原件", exact: true });
  const dialog = page.getByRole("dialog", { name: "核对计划原件", exact: true });
  const batchGroup = page.getByRole("group", { name: "切换冻结批次", exact: true });
  assert.equal(await page.locator(".review-hero code").textContent(), planID);
  await page.getByRole("heading", { name: "计划与目录绑定", exact: true }).waitFor();
  await page.getByText("未达门槛", { exact: true }).first().waitFor();
  assert.equal(await page.getByRole("progressbar", { name: "有效独立观察" }).getAttribute("max"), "3");
  await batchGroup.getByRole("button", { name: /batch-1/ }).click();
  assert.equal(await page.getByRole("progressbar", { name: "独立健康" }).getAttribute("max"), "1");
  await batchGroup.getByRole("button", { name: /batch-3/ }).click();
  assert.equal(await page.getByRole("progressbar", { name: "独立健康" }).getAttribute("max"), "10");
  await batchGroup.getByRole("button", { name: /batch-2/ }).click();
  const openOriginal = async () => {
    await trigger.click();
    await dialog.getByText("SHA-256 匹配", { exact: true }).waitFor();
  };
  const cleared = async () => {
    assert.equal(await page.locator(".review-original,.review-hero,.review-pair,.review-body pre").count(), 0);
    assert.equal(await trigger.count(), 0);
  };
  await openOriginal();
  await fit(page, width, "canary-original-" + width + ".png");
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await cleared();
  assert.equal(await page.locator(".review-page .queue li").count(), 0);
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await review.waitFor();

  for (const [fault, heading] of [
    [{ kind: "withdraw" }, "计划版本已失效"],
    [{ kind: "index", status: 401 }, "计划版本或评审权限已失效"],
    [{ kind: "index", status: 403 }, "计划版本或评审权限已失效"],
    [{ kind: "detail", status: 404 }, "计划版本或评审权限已失效"],
    [{ kind: "index", status: 503 }, "暂时无法读取计划"],
  ]) {
    await openOriginal();
    await page.evaluate(value => {
      window.releaseReadFault = value;
      document.dispatchEvent(new Event("visibilitychange"));
    }, fault);
    await page.getByRole("heading", { name: heading, exact: true }).waitFor();
    await cleared();
    await page.evaluate(() => { delete window.releaseReadFault; });
    await page.getByRole("button", { name: "重新读取计划", exact: true }).click();
    await review.waitFor();
  }

  await page.evaluate(() => { window.releaseReadFault = { kind: "original", status: 404 }; });
  await trigger.click();
  await page.getByRole("heading", { name: "计划版本或评审权限已失效", exact: true }).waitFor();
  await cleared();
  await page.evaluate(() => { delete window.releaseReadFault; });
  await page.getByRole("button", { name: "重新读取计划", exact: true }).click();
  await review.waitFor();
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
}

async function checkCatalogLifecycle(page, width) {
  const catalog = page.locator(".catalog-entry");
  const heading = name => page.getByRole("heading", { name, exact: true });
  const retry = page.getByRole("button", { name: "重新读取目录", exact: true });
  const trigger = page.getByRole("button", { name: "核对清单原件", exact: true });
  const dialog = page.getByRole("dialog", { name: "核对清单原件", exact: true });
  const candidate = page.locator(".review-page .queue").getByText(catalogID, { exact: true });
  for (const role of ["正向候选", "已审旧配对", "签名候选"]) {
    await page.locator(".review-page .queue").getByText(role, { exact: true }).waitFor();
  }
  async function selectCandidate() {
    await candidate.click();
    await heading(catalogID).waitFor();
    assert.equal(new URL(page.url()).searchParams.get("id"), catalogID);
  }
  async function openOriginal() {
    await trigger.click();
    await dialog.getByText("SHA-256 匹配", { exact: true }).waitFor();
  }
  async function cleared() {
    assert.equal(await catalog.count(), 0);
    assert.equal(await trigger.count(), 0);
    assert.equal(await page.locator(".review-original,.catalog-objects").count(), 0);
  }

  let releaseIndex;
  const holdIndex = new Promise(resolve => { releaseIndex = resolve; });
  await page.route(base.origin + endpoint + "/catalog", async route => {
    await holdIndex;
    await route.continue();
  }, { times: 1 });
  try {
    await candidate.click();
    await heading("正在读取签名目录").waitFor();
    await cleared();
  } finally {
    releaseIndex();
  }
  await heading(catalogID).waitFor();
  assert.ok(await page.locator(".catalog-objects li").count() >= 3);
  for (const label of ["序号 / floor", "修订", "签名者", "证据有效期", "清单 SHA-256", "配对绑定 SHA-256"]) {
    await catalog.getByText(label, { exact: true }).waitFor();
  }
  const bound = new URL(page.url());
  const incorrect = new URL(bound);
  incorrect.searchParams.set("sha256", "f".repeat(64));
  await page.goto(incorrect.href);
  await heading("目录引用已失效").waitFor();
  await cleared();
  await page.getByRole("link", { name: "返回可见目录", exact: true }).click();
  await heading("m3-forward").waitFor();
  await selectCandidate();
  await openOriginal();
  await fit(page, width, "catalog-original-" + width + ".png");
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
  await cleared();
  assert.equal(await page.locator(".review-page .queue li").count(), 0);
  await page.evaluate(() => dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await heading(catalogID).waitFor();

  for (const [fault, name] of [
    [{ kind: "withdraw", id: catalogID }, "目录引用已失效"],
    [{ kind: "index", status: 401 }, "目录版本或读取权限已失效"],
    [{ kind: "detail", status: 403 }, "目录版本或读取权限已失效"],
    [{ kind: "detail", status: 404 }, "目录版本或读取权限已失效"],
    [{ kind: "index", status: 503 }, "暂时无法读取目录"],
  ]) {
    await openOriginal();
    await page.evaluate(value => {
      window.releaseReadFault = { ...value, view: "catalog" };
      document.dispatchEvent(new Event("visibilitychange"));
    }, fault);
    await heading(name).waitFor();
    await cleared();
    if (fault.kind === "withdraw") {
      assert.equal(await candidate.count(), 0);
      await page.locator(".review-page .queue").getByText("m3-forward", { exact: true }).waitFor();
    }
    await page.evaluate(() => { delete window.releaseReadFault; });
    await retry.click();
    await heading(catalogID).waitFor();
  }

  await page.evaluate(() => { window.releaseReadFault = { view: "catalog", kind: "original", status: 404 }; });
  await trigger.click();
  await heading("目录版本或读取权限已失效").waitFor();
  await cleared();
  await page.evaluate(() => { delete window.releaseReadFault; });
  await retry.click();
  await heading(catalogID).waitFor();
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
}

try {
  for (const width of [1440, 390]) {
    const {page,context} = await open("operator", width, "canary");
    await page.getByRole("heading", { name: "Canary 批次评审" }).waitFor();
    await page.getByRole("heading", { name: "本计划保持 HOLD" }).waitFor();
    await page.getByText("缺测仍在分母").filter({ hasText: "2 台" }).waitFor();
    await fit(page, width, "canary-" + width + ".png");
    await page.getByRole("button", { name: "核对计划原件" }).click();
    await page.getByRole("dialog").getByText("SHA-256 匹配").waitFor();
    await page.getByRole("dialog").getByRole("button", {name:"关闭"}).click();
    if (fullFixture) {
      await checkCanaryLifecycle(page, width);
      const empty = await open("empty", width, "canary");
      await empty.page.getByRole("heading", { name: "暂无可见计划", exact: true }).waitFor();
      await empty.page.getByRole("button", { name: "重新读取计划", exact: true }).click();
      await empty.page.getByRole("heading", { name: "暂无可见计划", exact: true }).waitFor();
      assert.equal(await empty.page.locator(".review-hero,.review-original,.review-page .queue li").count(), 0);
      await fit(empty.page, width, "canary-empty-" + width + ".png");
      await empty.context.close();
    }
    if (catalogFixture) {
      const exactManifest = page.locator(".review-pair").getByRole("link", { name: "m3-forward", exact: true });
      const expected = new URL(await exactManifest.getAttribute("href"), base);
      assert.equal(expected.searchParams.get("view"), "catalog");
      assert.equal(expected.searchParams.get("revision"), "1");
      assert.match(expected.searchParams.get("sha256"), /^[a-f0-9]{64}$/);
      await exactManifest.click();
      await page.waitForURL(expected.href);
      await page.getByRole("heading", { name: "m3-forward", exact: true }).waitFor();
    } else {
      await page.getByRole("link", { name: "签名目录", exact: true }).click();
    }
    await page.getByText("制品与证据摘要").waitFor();
    await fit(page, width, "catalog-" + width + ".png");
    await page.getByRole("button", { name: "核对清单原件" }).click();
    await page.getByRole("dialog").getByText("SHA-256 匹配").waitFor();
    if (catalogFixture) {
      await page.getByRole("dialog").getByRole("button", { name: "关闭", exact: true }).click();
      await checkCatalogLifecycle(page, width);
      const empty = await open("catalog-empty", width, "catalog");
      await empty.page.getByRole("heading", { name: "暂无可见目录", exact: true }).waitFor();
      await empty.page.getByRole("button", { name: "重新读取目录", exact: true }).click();
      await empty.page.getByRole("heading", { name: "暂无可见目录", exact: true }).waitFor();
      await fit(empty.page, width, "catalog-empty-" + width + ".png");
      await empty.context.close();
    }
    await context.close();
    console.log("PASS", width, "Canary / catalog, original bytes, layout");
  }
  const {page,context,expectIndex404} = await open("viewer",390,"canary");
  await page.getByRole("heading", { name: "本计划保持 HOLD" }).waitFor();
  assert.equal(await page.getByRole("button", { name: /核对计划原件|批准|去派发|启动回退|Stop/i }).count(),0);
  await page.getByRole("link", {name:"签名目录"}).click();
  await page.getByText("制品与证据摘要").waitFor();
  assert.equal(await page.getByRole("button", {name:"核对清单原件"}).count(),0);
  expectIndex404();
  await context.route("**/api/v1/ops/release-review/catalog", route => route.fulfill({status:404}));
  await page.getByRole("button", {name:"刷新"}).click();
  await page.getByRole("heading", { name: "目录版本或读取权限已失效", exact: true }).waitFor();
  assert.equal(await page.getByText("制品与证据摘要").count(),0);
  assert.deepEqual(writes,[]);
  assert.deepEqual(requests,[]);
  assert.deepEqual(errors,[]);
  console.log("PASS viewer mask and stale state clearing; zero external requests, websockets, writes or unexpected console errors",
    { expectedHTTPDenials: expectedHTTP.length, fullFixture, catalogFixture });
} finally { await browser.close(); }
