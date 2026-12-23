import { test } from "node:test";
import assert from "node:assert/strict";
import { administrationLink, createReceiptVault, oneTimeReceipt, readAdministration,
  readAdministrationLink, readP2PWindow } from "./administration-client.mjs";

test("administration links preserve filters and reject foreign or duplicated fields", () => {
  const href = administrationLink("enrollments", [["status", "active"], ["batch_label", "合成批次"], ["grant", "discard"]]);
  assert.deepEqual([...readAdministrationLink("enrollments", new URL(href, "http://localhost").search)],
    [["status", "active"], ["batch_label", "合成批次"]]);
  for (const query of ["?view=enrollments&view=enrollments", "?view=bandwidth&label.site=A", "?view=bandwidth&grant=secret",
    "?view=p2p&label.site=A&label.site=B", "?view=p2p&from=&to="]) {
    const view = new URLSearchParams(query).get("view");
    assert.equal(readAdministrationLink(view, query), null);
  }
});

test("fixed P2P bounds stay identical across reads and rolling mode sends no bounds", async t => {
  const from = "2026-11-10T00:00:00+08:00", to = "2026-11-11T00:00:00+08:00";
  assert.deepEqual(readP2PWindow("", ""), { mode: "rolling" });
  assert.deepEqual(readP2PWindow(from, to), { mode: "fixed", from, to });
  for (const pair of [[from, ""], [to, from], [from, "yesterday"]]) assert.equal(readP2PWindow(...pair), null);
  const urls = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    urls.push(path);
    assert.equal(options.cache, "no-store");
    assert.equal(options.mode, "same-origin");
    return Response.json({}, { headers: { "Cache-Control": "no-store" } });
  });
  const fixed = new URLSearchParams({ from, to, "label.site": "A" });
  const signal = new AbortController().signal;
  await readAdministration("p2p", fixed, signal);
  await readAdministration("p2p", fixed, signal);
  await readAdministration("p2p", new URLSearchParams(), signal);
  assert.equal(urls[0], urls[1]);
  assert.equal(new URL(urls[0], "http://localhost").searchParams.get("from"), from);
  assert.equal(urls[2], "/api/v1/ops/reports/p2p");
});

test("closing, refreshing, leaving or losing access invalidates the pending one-time receipt", () => {
  const receipt = oneTimeReceipt({ one_time: true, installer_key: "synthetic-secret", key: { id: "test-id" } });
  const vault = createReceiptVault();
  for (const cause of ["close", "refresh", "navigation", "pagehide", "401", "403"]) {
    const ticket = vault.ticket();
    assert(vault.publish(ticket, receipt), cause);
    assert.equal(vault.read().value, "synthetic-secret");
    vault.clear();
    assert.equal(vault.read(), null);
    assert.equal(vault.publish(ticket, receipt), false);
  }
  assert.equal(oneTimeReceipt({ installer_key: "unmarked", key: { id: "test-id" } }), null);
});

test("credentials load only installer keys and discard old bootstrap receipts", async t => {
  const paths = [];
  t.mock.method(globalThis, "fetch", async path => {
    paths.push(path);
    return Response.json({ installer_keys: [] }, { headers: { "Cache-Control": "no-store" } });
  });
  const signal = new AbortController().signal;
  await readAdministration("enrollment-keys", new URLSearchParams({ include_revoked: "true" }), signal);
  assert.deepEqual(paths, ["/api/v1/ops/enrollment-keys?include_revoked=true"]);
  assert.equal(oneTimeReceipt({ one_time: true, bootstrap_url: "synthetic-link", link: { id: "fixture" } }), null);
});
