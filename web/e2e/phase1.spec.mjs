import { chromium } from "playwright-core";
import { observeBrowser } from "./phase1-assertions.mjs";
import { browserFixture, roles, viewports } from "./phase1-fixtures.mjs";
import { runFunctionalProofs, runGlobalOperatorPolicies, runMatrixCase, runProfileOnly } from "./phase1-flows.mjs";
import { checkAccountSecurity, checkMatrixAccountRotation } from "./account-security-flow.mjs";

const chrome = process.env.CHROME_PATH || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

async function main() {
  const fixture = browserFixture();
  const browser = await chromium.launch({ executablePath: chrome,
    args: ["--disable-background-networking", "--disable-component-update", "--disable-sync", "--no-first-run", "--no-proxy-server",
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"] });
  const receipts = [];

  async function run(viewport, role, scenario, callback) {
    const context = await browser.newContext({ viewport, serviceWorkers: "block" });
    const peerExternalRequests = [];
    async function newPeerContext() {
      const peer = await browser.newContext({ viewport, serviceWorkers: "block" });
      await peer.route("**/*", route => {
        const url = new URL(route.request().url());
        if (url.origin === fixture.origin) return route.continue();
        peerExternalRequests.push(url.origin);
        return route.abort();
      });
      return peer;
    }
    let observation;
    try {
      observation = await observeBrowser(context, { ...fixture, viewport, role }, scenario);
      const outcomes = await callback({ ...observation, ...fixture, context, viewport, role, newPeerContext });
      if (peerExternalRequests.length) throw new Error("Account security peer attempted a non-local request");
      const receipt = observation.finish(outcomes);
      receipts.push(receipt);
      console.log(JSON.stringify(receipt));
    } catch (error) {
      console.error(JSON.stringify({ suite: "phase1", scenario, status: "failed", role: role.label,
        viewport: `${viewport.width}×${viewport.height}`, path: observation && new URL(observation.page.url()).pathname,
        failure: String(error?.message ?? error).replace(/\b[a-f0-9]{64}\b/gi, "[redacted]") }));
      throw error;
    } finally { await context.close(); }
  }

  try {
    // Four sequential viewports mean four attempts per account and restore its
    // original synthetic password before the existing functional proofs.
    const passwords = [fixture.password, "合成-DeviceOps-W1a-Matrix-24!"];
    for (const [index, viewport] of viewports.entries()) {
      const results = await Promise.allSettled([roles.admin, roles.operator, roles.viewer].map(role =>
        run(viewport, role, "matrix", async state => {
          const password = passwords[index % 2];
          const matrixState = { ...state, password };
          const coverage = await runMatrixCase(matrixState);
          const rotation = await checkMatrixAccountRotation({ ...matrixState, username: state.fixture.users[role.key],
            nextPassword: passwords[(index + 1) % 2], permit: state.permitAccount });
          return { ...coverage, ...rotation };
        })));
      const failures = results.filter(result => result.status === "rejected");
      if (failures.length) throw new AggregateError(failures.map(result => result.reason), "Phase 1 matrix cells failed");
    }
    await run(viewports.at(-1), roles.globalViewer, "global-viewer", runMatrixCase);
    await run(viewports.at(-1), roles.globalOperator, "global-operator", runGlobalOperatorPolicies);
    await run(viewports.at(-1), roles.profileOnly, "profile-only", runProfileOnly);
    for (const proof of runFunctionalProofs) await run(viewports[0], roles[proof.role], proof.name, proof.run);
    await run(viewports.at(-1), roles.accountSecurity, "account-security", state =>
      checkAccountSecurity({ ...state, username: state.fixture.users.accountSecurity, permit: state.permitAccount }));
    const count = scenario => receipts.filter(receipt => receipt.scenario === scenario).length;
    const matrix = count("matrix"), globalViewer = count("global-viewer"), globalOperator = count("global-operator");
    const profileOnly = count("profile-only");
    const accountSecurity = count("account-security");
    const matrixAccountSecurity = receipts.filter(receipt => receipt.scenario === "matrix" && receipt.rotatedCookiePaths === 2).length;
    console.log(JSON.stringify({ suite: "phase1", status: "passed", matrix, matrixAccountSecurity, globalViewer, globalOperator, profileOnly, accountSecurity,
      functional: receipts.length - matrix - globalViewer - globalOperator - profileOnly - accountSecurity,
      checkpoints: receipts.reduce((sum, receipt) => sum + receipt.checkpoints, 0) }));
  } finally { await browser.close(); }
}

if (process.env.PHASE1_BROWSER_ORIGIN) await main();
