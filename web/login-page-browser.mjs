import assert from "node:assert/strict";
import path from "node:path";
import { chromium } from "playwright-core";

const origin = process.env.UI_FIXTURE_ORIGIN;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const width = Number(process.env.UI_WIDTH);
assert([1440, 390].includes(width));
const height = width === 1440 ? 960 : 844;
const destination = "/dashboard/enrollments?status=pending";
const login = origin + "/login?redirect=" + encodeURIComponent(destination);
const captures = process.env.UI_LOGIN_CAPTURE_DIR;
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
    "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"],
});

try {
  const context = await browser.newContext({ viewport: { width, height }, serviceWorkers: "block" });
  context.setDefaultTimeout(7500);
  const external = [];
  await context.route("**/*", route => {
    const requested = new URL(route.request().url());
    if (requested.origin === origin) return route.continue();
    external.push(requested.origin);
    return route.abort();
  });
  const page = await context.newPage();
  const errors = [];
  let expectedRejection = false;
  let rejectionDiagnostics = 0;
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => {
    if (message.type() !== "error") return;
    if (expectedRejection && message.location().url === login &&
        /^Failed to load resource:.*\b401\b/.test(message.text())) {
      rejectionDiagnostics++;
      return;
    }
    errors.push(message.text());
  });

  const card = page.getByRole("main", { name: "DeviceOps" });
  const user = page.getByLabel("用户名", { exact: true });
  const password = page.getByLabel("口令", { exact: true });
  const submit = page.getByRole("button", { name: "登录", exact: true });
  const form = page.locator("form");
  const inputNames = () => form.locator("input[name]").evaluateAll(inputs => inputs.map(input => input.name));
  const save = async suffix => {
    if (captures) await page.screenshot({ path: path.join(captures, "login-" + width + suffix + ".png"), animations: "disabled" });
  };
  const icon = await context.request.get(origin + "/favicon.svg", { maxRedirects: 0 });
  assert.equal(icon.status(), 200);
  assert.equal(icon.headers()["content-type"], "image/svg+xml");
  const silhouette = await page.evaluate(source => {
    const svg = new DOMParser().parseFromString(source, "image/svg+xml");
    return svg.querySelector("path")?.getAttribute("d");
  }, await icon.text());
  assert.ok(silhouette);
  async function checkMark(selector) {
    const svg = page.locator(selector + " svg").first();
    assert.equal(await svg.getAttribute("viewBox"), "0 0 64 64");
    assert.equal(await svg.locator("> *").count(), 1);
    const path = svg.locator("path");
    assert.equal(await path.getAttribute("fill"), "currentColor");
    assert.equal(await path.getAttribute("fill-rule"), "evenodd");
    assert.equal(await path.getAttribute("d"), silhouette);
  }
  async function checkLayout() {
    await checkMark(".login-mark");
    const bounds = await card.boundingBox();
    assert.ok(bounds && bounds.x >= 16 && bounds.y >= 16 && bounds.width <= 432);
    assert.ok(Math.abs(bounds.x + bounds.width / 2 - width / 2) <= 1);
    assert.ok(Math.abs(bounds.y + bounds.height / 2 - height / 2) <= 1);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    assert.equal(await page.evaluate(() => document.documentElement.scrollHeight), height);
    for (const control of [user, password, submit]) {
      const rect = await control.boundingBox();
      assert.ok(rect && rect.height >= 44 && rect.x >= bounds.x && rect.x + rect.width <= bounds.x + bounds.width);
    }
  }

  const initial = await page.goto(login);
  assert.equal(initial.status(), 200);
  assert.equal(initial.headers()["cache-control"], "no-store");
  await page.getByRole("heading", { name: "DeviceOps", exact: true }).waitFor();
  assert.equal(await page.locator("html").getAttribute("lang"), "zh-CN");
  assert.equal(await page.locator("script, link[rel=stylesheet], img").count(), 0);
  assert.equal(await form.getAttribute("method"), "POST");
  assert.equal(await form.getAttribute("action"), null);
  assert.deepEqual(await inputNames(), ["username", "password"]);
  assert.equal(new URL(page.url()).searchParams.get("redirect"), destination);
  assert.equal(await user.getAttribute("autocomplete"), "username");
  assert.equal(await password.getAttribute("autocomplete"), "current-password");
  assert.equal(await password.getAttribute("type"), "password");
  await checkLayout();
  assert.equal(await user.evaluate(input => document.activeElement === input), true);
  await page.keyboard.press("Tab");
  assert.equal(await password.evaluate(input => input.matches(":focus-visible")), true);
  assert.equal(await password.evaluate(input => getComputedStyle(input).outlineStyle), "solid");
  await page.keyboard.press("Tab");
  assert.equal(await submit.evaluate(button => button.matches(":focus-visible")), true);
  assert.notEqual(await submit.evaluate(button => getComputedStyle(button).transitionDuration), "0s");
  await page.emulateMedia({ reducedMotion: "reduce" });
  assert.equal(await submit.evaluate(button => getComputedStyle(button).transitionDuration), "0s");
  await user.focus();
  await save("");

  const loginPost = status => page.waitForResponse(response =>
    response.url() === login && response.request().method() === "POST" && response.status() === status);
  await user.fill("stage3-operator");
  await password.fill("wrong-synthetic-password");
  expectedRejection = true;
  const [rejected] = await Promise.all([loginPost(401), submit.click()]);
  assert.equal(rejected.headers()["cache-control"], "no-store");
  assert.equal(rejected.headers()["www-authenticate"], undefined);
  assert.equal(rejected.request().resourceType(), "document");
  const alert = page.getByRole("alert");
  await alert.waitFor();
  assert.equal(await alert.textContent(), "用户名或口令错误");
  assert.equal(await user.getAttribute("aria-describedby"), await alert.getAttribute("id"));
  assert.equal(new URL(page.url()).searchParams.get("redirect"), destination);
  assert.equal(await password.inputValue(), "");
  assert.equal((await context.cookies()).some(cookie => cookie.name === "dashboard_auth_token_v1"), false);
  await checkLayout();
  await save("-error");
  expectedRejection = false;

  await user.fill("stage3-operator");
  await password.fill(process.env.UI_FIXTURE_PASSWORD);
  const [accepted] = await Promise.all([loginPost(302), password.press("Enter")]);
  assert.equal(accepted.headers()["cache-control"], "no-store");
  assert.equal(accepted.headers().location, destination);
  assert.equal(accepted.request().resourceType(), "document");
  await page.waitForURL(url => url.origin === origin && url.pathname === "/dashboard/recovery-preview" &&
    url.searchParams.get("view") === "enrollments" && url.searchParams.get("status") === "pending" && !url.searchParams.has("token"));
  await page.getByRole("region", { name: "注册记录", exact: true }).waitFor();
  if (width === 1440) await checkMark(".ops-brand-mark");
  const cookies = (await context.cookies()).filter(cookie => cookie.name === "dashboard_auth_token_v1");
  assert.deepEqual(cookies.map(cookie => [cookie.path, cookie.httpOnly, cookie.sameSite]).sort(),
    [["/api/v1/ops", true, "Lax"], ["/dashboard", true, "Lax"]]);
  assert.deepEqual(errors, []);
  assert.deepEqual(external, []);
  console.log(JSON.stringify({ viewport: [width, height], centeredCard: true, nativeLogin: true,
    cacheControl: "no-store", unexpectedConsoleErrors: errors.length, externalRequests: external.length, rejectionDiagnostics }));
} finally {
  await browser.close();
}
