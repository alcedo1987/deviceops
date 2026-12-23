import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { roles, viewports } from "./phase1-fixtures.mjs";
import { approveViaConsole, issueViaConsole, verifyForbiddenSetupCookie, verifyManagement, verifyPublic } from "./setup-flow.mjs";

const raw = process.env.DEVICEOPS_SETUP_BROWSER_FIXTURE;
const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const setupWrites = ["setup.issue", "setup.kit.upload", "setup.approve"];
const setupRoles = [
  { ...roles.admin, requiredActions: ["setup.read", ...setupWrites] },
  { ...roles.operator, requiredActions: ["setup.read", "setup.approve"], forbiddenActions: ["setup.issue", "setup.kit.upload"] },
  { ...roles.viewer, requiredActions: ["setup.read"], forbiddenActions: setupWrites },
];

async function run(fixture) {
  assert.match(fixture.origin ?? "", /^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/);
  assert.ok(fixture.password && fixture.labelKey && fixture.allowedOrgLabel);
  for (const key of ["admin", "operator", "viewer"]) assert.ok(fixture.users?.[key]);
  const browser = await chromium.launch({ executablePath: chrome,
    args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run",
      "--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"] });
  const { origin, password } = fixture;
  let matrix = 0;
  let anonymous = 0;
  let desktop = 0;
  let android = 0;
  let deniedCookies = 0;
  let issueCode;

  async function scenario(viewport, role, callback) {
    const context = await browser.newContext({ viewport, serviceWorkers: "block",
      ignoreHTTPSErrors: fixture.ignoreFixtureTLSErrors === true, acceptDownloads: true });
    const external = [], browserErrors = [], prompts = [], requested = [];
    let permittedError;
    const page = await context.newPage();
    page.on("pageerror", () => browserErrors.push("pageerror"));
    page.on("console", item => {
      if (item.type() !== "error") return;
      const source = item.location().url;
      if (permittedError && source.startsWith(origin + permittedError.path) &&
          item.text().includes("the server responded with a status of " + permittedError.status)) {
        permittedError = undefined;
        return;
      }
      browserErrors.push("console");
    });
    page.on("dialog", dialog => { prompts.push(dialog.type()); void dialog.dismiss(); });
    await context.route("**/*", async route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== origin) { external.push(url.origin); return route.abort(); }
      const headers = await request.allHeaders();
      requested.push({ path: url.pathname, method: request.method(), search: url.search, cookie: Boolean(headers.cookie) });
      return route.continue();
    });
    try {
      await callback({ context, page, fixture, password, origin, viewport, role, requested, prompts,
        permitConsoleHTTPError: (path, status) => { permittedError = { path, status }; } });
      assert.deepEqual(external, [], "non-fixture request");
      assert.deepEqual(browserErrors, [], "browser console or page exception");
    } catch (error) {
      let detail = String(error?.message ?? "");
      for (const value of [password, ...(fixture.forbiddenCookies ?? []).map(entry => entry.value)]) {
        if (value) detail = detail.replaceAll(value, "[redacted]");
      }
      const concise = detail.split("\n", 5).join(" ")
        .replace(/\b[A-Za-z0-9_-]{43,}\b/g, "[redacted]")
        .replace(/\b[23456789A-Z]{3}-?[23456789A-Z]{3}\b/g, "[redacted]");
      throw new Error("C-1 browser proof failed for " + (role ? role.label : "anonymous") + " " + viewport.width + "x" + viewport.height +
        " · " + concise);
    } finally {
      await context.close();
    }
  }

  try {
    for (const [index, viewport] of viewports.entries()) {
      for (const role of setupRoles) {
        await scenario(viewport, role, async state => {
          await verifyManagement(state);
          if (index === 0 && role.key === "admin") issueCode = await issueViaConsole(state, true);
          if (index === 0 && role.key === "operator") await approveViaConsole(state);
        });
        matrix += 1;
      }
    }
    for (const [index, viewport] of viewports.entries()) {
      const platform = index === 0 ? "windows" : index === viewports.length - 1 && fixture.android !== false ? "android" : undefined;
      await scenario(viewport, null, state => verifyPublic(state, platform, platform ? issueCode : undefined));
      if (platform === "windows") desktop += 1;
      if (platform === "android") android += 1;
      anonymous += 1;
    }
    for (const entry of fixture.forbiddenCookies ?? []) {
      await scenario(viewports.at(-1), { label: "denied cookie " + entry.kind }, state => verifyForbiddenSetupCookie(state, entry));
      deniedCookies += 1;
    }
    console.log(JSON.stringify({ suite: "phase2-wave2a1-setup", status: "passed", matrix, anonymous, desktop, android,
      upload: Number(Boolean(fixture.upload)), reassign: Number(Boolean(fixture.pending?.overrideOrgLabel ?? fixture.overrideOrgLabel)),
      batch: fixture.batch?.length ?? 0, deniedCookies, externalRequests: 0 }));
  } finally { await browser.close(); }
}

if (raw) await run(JSON.parse(raw));
