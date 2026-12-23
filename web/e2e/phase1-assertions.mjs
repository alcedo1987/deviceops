import assert from "node:assert/strict";
import { accountPasswordPath, accountSessionsPath, expectedPasswordConsoleError } from "./account-security-flow.mjs";

const deferredPath = /\/(?:bootstrap-links|runtime-config|workers?|archive|unarchive|soft[-_]delete)(?:\/|$)/i;
const safeMethod = new Set(["GET", "HEAD"]);
const redact = text => String(text).replace(/\b[a-f0-9]{64}\b/gi, "[redacted]");

export async function observeBrowser(context, { origin, fixture, role, viewport }, scenario) {
  const external = [], errors = [], consoleErrors = [], unhandled = [], requests = [], deferred = [], unexpectedWrites = [], unexpectedResponses = [];
  const permitted = new Map();
  let passwordRejectionExpected = false, passwordRejectionObserved = false, passwordRejectionLogged = false;
  let inspected = 0, atomicFields = 0;
  const names = [];
  await context.route("**/*", route => {
    const url = new URL(route.request().url());
    if (url.origin === origin) return route.continue();
    external.push(url.origin);
    return route.abort("blockedbyclient");
  });
  await context.routeWebSocket("**/*", socket => {
    const url = new URL(socket.url());
    if (url.protocol === "ws:" && url.host === new URL(origin).host) return socket.connectToServer();
    external.push(url.origin);
    return socket.close({ code: 1008, reason: "non-local WebSocket" });
  });
  await context.exposeBinding("__phase1Unhandled", (_source, reason) => unhandled.push(redact(reason)));
  await context.addInitScript(() => {
    window.addEventListener("unhandledrejection", event => {
      window.__phase1Unhandled(String(event.reason?.message ?? event.reason)).catch(() => {});
    });
  });
  context.on("request", request => {
    const url = new URL(request.url());
    if (url.origin !== origin) { external.push(url.origin); return; }
    const path = url.pathname, method = request.method();
    requests.push({ path, method, search: url.search });
    if (deferredPath.test(path)) deferred.push(path);
    if (!safeMethod.has(method)) {
      const key = `${method} ${path}`;
      const count = permitted.get(key) ?? 0;
      if (count <= 0) unexpectedWrites.push(key);
      else permitted.set(key, count - 1);
    }
  });
  context.on("response", response => {
    const url = new URL(response.url());
    if (url.origin !== origin || response.status() < 400) return;
    if (passwordRejectionExpected && !passwordRejectionObserved && response.status() === 422 &&
        response.request().method() === "POST" && url.pathname === accountPasswordPath) {
      passwordRejectionObserved = true;
      return;
    }
    unexpectedResponses.push(`${response.request().method()} ${url.pathname} ${response.status()}`);
  });
  function listen(page) {
    page.on("pageerror", error => errors.push(`pageerror ${redact(error.message)}`));
    page.on("console", message => {
      if (message.type() !== "error") return;
      const location = message.location().url;
      const path = location.startsWith(origin) ? new URL(location).pathname : "console";
      if (passwordRejectionExpected && !passwordRejectionLogged && expectedPasswordConsoleError(path, message.text())) {
        passwordRejectionLogged = true;
        return;
      }
      consoleErrors.push(`${path} ${redact(message.text())}`);
    });
  }
  context.on("page", listen);
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  permitted.set("POST /login", 1);

  function permit(method, path) {
    assert.equal(role.writes, true, `read-only ${role.label} attempted to approve a write in ${scenario}`);
    assert.match(path, /^\/api\/v1\/ops\//);
    const key = `${method} ${path}`;
    permitted.set(key, (permitted.get(key) ?? 0) + 1);
  }

  function permitAccount(method, path, expected) {
    const password = method === "POST" && path === accountPasswordPath;
    if (scenario === "matrix") {
      assert.ok(password && expected === undefined);
    } else {
      assert.equal(scenario, "account-security");
      assert.ok(password || method === "DELETE" && path.startsWith(accountSessionsPath + "/"));
    }
    if (expected === 422) {
      assert.ok(password && !passwordRejectionExpected);
      passwordRejectionExpected = true;
    }
    const key = `${method} ${path}`;
    permitted.set(key, (permitted.get(key) ?? 0) + 1);
  }

  async function checkpoint(name) {
    // Reading two animation frames checks the resulting DOM rather than just
    // the HTTP response callback, without a time-based network-idle heuristic.
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const result = await page.evaluate(deviceRefs => {
      const inLayout = element => {
        const css = getComputedStyle(element);
        return css.visibility !== "hidden" && css.display !== "none" && element.getClientRects().length > 0;
      };
      const range = document.createRange();
      const atomics = [...document.querySelectorAll("[data-atomic], .shared-atomic-value")].filter(inLayout);
      const wrapped = [];
      for (const element of atomics) {
        const positions = [];
        const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) {
          const node = walker.currentNode;
          if (!node.nodeValue.trim() || !inLayout(node.parentElement)) continue;
          range.selectNodeContents(node);
          for (const rect of range.getClientRects()) {
            if (rect.width > 0 && rect.height > 0 && !positions.some(top => Math.abs(top - rect.top) < 1)) positions.push(rect.top);
          }
        }
        if (positions.length > 1 || getComputedStyle(element).whiteSpace !== "nowrap") {
          wrapped.push({ tag: element.tagName, className: element.className, lines: positions.length, mode: getComputedStyle(element).whiteSpace });
        }
      }
      const flat = [...document.querySelectorAll("select option")].filter(option =>
        /^[0-9a-f]{64}$/i.test(option.value) || /^DEV-\d+$/i.test(option.value) || deviceRefs.includes(option.value) ||
        deviceRefs.some(id => option.textContent.trim() === id)).map(option => ({ select: option.closest("select").name, idLength: option.value.length }));
      const workspace = [...document.querySelectorAll("#console-content, dialog[open]")].filter(inLayout).flatMap(node => {
        const { left, right } = node.getBoundingClientRect();
        return left < -1 || right - innerWidth > 1 ? [{ node: node.id || node.tagName, left, right }] : [];
      });
      return { viewport: innerWidth, document: document.documentElement.scrollWidth, workspace, wrapped, flat, atomicFields: atomics.length };
    }, [fixture.deviceID, fixture.otherDeviceID, fixture.pendingDeviceID, fixture.otherPendingDeviceID]);
    const caseName = `${viewport.width}×${viewport.height} ${role.label} ${name}`;
    assert.ok(result.document <= result.viewport, `${caseName} document scroll width ${result.document} > ${result.viewport}`);
    assert.deepEqual(result.workspace, [], `${caseName} workspace bounds`);
    assert.deepEqual(result.wrapped, [], `${caseName} atomic CSS/Range lines`);
    assert.deepEqual(result.flat, [], `${caseName} native device or organization options`);
    await noOtherScope();
    inspected++;
    atomicFields += result.atomicFields;
    names.push(name);
  }

  async function noOtherScope() {
    if (role.global || role.key === "profileOnly") return;
    const surfaces = "#console-content, dialog[open]";
    const areas = await page.locator(surfaces).count() ? await page.locator(surfaces).allTextContents() : [await page.locator("body").textContent()];
    for (const missing of [fixture.otherDeviceID, fixture.otherFileID, fixture.otherPendingDeviceID,
      "phase1-private-b-file.exe", "phase1-private-b-log", "Phase 1 跨范围设备 B", "西区"].filter(Boolean)) {
      assert.equal(areas.some(text => text?.includes(missing)), false, `${role.label} scope isolation for rendered records`);
    }
    const leaks = await page.locator("#console-content a[href], dialog[open] a[href]").evaluateAll((nodes, denied) => nodes.filter(node =>
      denied.some(value => node.getAttribute("href").includes(value))).length,
    [fixture.otherDeviceID, fixture.otherFileID, fixture.otherPendingDeviceID]);
    assert.equal(leaks, 0, `${role.label} scope isolation for actionable links`);
  }

  function finish(extra = {}) {
    const description = `${viewport.width}×${viewport.height} ${role.label} ${scenario}`;
    assert.deepEqual(errors, [], `${description} page errors`);
    assert.deepEqual(consoleErrors, [], `${description} unexpected console errors`);
    assert.deepEqual(unhandled, [], `${description} unhandled promise rejections`);
    assert.deepEqual(external, [], `${description} external requests`);
    assert.deepEqual(deferred, [], `${description} deferred requests`);
    assert.deepEqual(unexpectedWrites, [], `${description} unauthorized writes`);
    assert.deepEqual(unexpectedResponses, [], `${description} unexpected HTTP responses`);
    assert.equal(passwordRejectionObserved, passwordRejectionExpected, `${description} expected form rejection`);
    assert.deepEqual([...permitted.entries()].filter(([, count]) => count !== 0), [], `${description} missing authorized writes`);
    assert.ok(inspected > 0 && atomicFields > 0, `${description} layout and Range checks must actually run`);
    return { suite: "phase1", scenario, viewport: `${viewport.width}×${viewport.height}`, role: role.label,
      status: "passed", checkpoints: inspected, inspectedAtomicFields: atomicFields, checks: names, pageErrors: 0, unexpectedConsoleErrors: 0, unhandledRejections: 0,
      horizontalOverflow: 0, atomicWrapping: 0, flatOrganizationDeviceSelect: 0, externalRequests: 0, deferredAPIRequests: 0,
      unauthorizedWrites: 0, crossScopeLeaks: 0, unexpectedHTTPResponses: 0, ...extra };
  }
  return { page, permit, permitAccount, checkpoint, noOtherScope, requests, finish };
}

export async function localStatus(context, origin, relative, expected, options = {}) {
  assert.match(relative, /^\/(?!\/)/);
  const response = await context.request.fetch(origin + relative, { ...options, maxRedirects: 0 });
  try { assert.equal(response.status(), expected, `${options.method || "GET"} ${relative}`); }
  finally { await response.dispose(); }
}
