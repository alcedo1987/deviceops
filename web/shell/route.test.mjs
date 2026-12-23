import { consoleFixture } from "../e2e/authority-fixture.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import {
  canAccessConsoleRoute, consoleHref, consoleNavigate, consolePath, hasConsoleScope, parseConsoleRoute, resolveConsoleRoot,
} from "./route.mjs";

const access = (role = "admin", scope = "global", grants = [{ key: "city", value: "east" }]) => ({
  identity: consoleFixture(role, scope, grants),
  capabilities: { incidents: true, shadow_oncall: true, shadow_rules: true, recovery: true, canary: true, catalog: scope === "global" },
  modules: { unified: true, management: true, businessJarvis: true, multiEntry: true, recovery: true },
});

test("终端策略中心按能力标记和全局身份开放，保留显式原型注入", () => {
  const route = parseConsoleRoute(consoleHref("terminal-policy"));
  for (const role of ["admin", "operator", "viewer"]) {
    const global = access(role);
    assert.equal(canAccessConsoleRoute(route, global), false);
    assert.equal(canAccessConsoleRoute(route, { ...global, modules: { ...global.modules, terminalPolicy: true } }), true);
    const limited = access(role, "restricted");
    assert.equal(canAccessConsoleRoute(route, { ...limited, modules: { ...limited.modules, terminalPolicy: true } }), false);
  }
  const demo = access();
  assert.equal(canAccessConsoleRoute(route, { ...demo, modules: { ...demo.modules, terminalPolicyPreview: true } }), true);
});

test("all twenty legacy console families have a Phase 1 landing", () => {
  const cases = [
    ["tasks", "release&tab=software"],
    ["devices", "devices"],
    ["files", "files&tab=published"],
    ["enrollments", "enrollment&tab=register"],
    ["enrollment-keys", "enrollment&tab=credentials"],
    ["bootstrap-links", "enrollment&tab=credentials"],
    ["status", "overview"],
    ["alerts", "alerts&tab=alerts"],
    ["logs", "alerts&tab=logs"],
    ["bandwidth", "p2p&tab=bandwidth"],
    ["p2p", "p2p&tab=monitor"],
    ["projects", "organization&tab=dimensions"],
    ["label-keys", "organization&tab=labels"],
    ["p2p-policies", "p2p&tab=policy"],
    ["users", "people&tab=members"],
    ["recovery", "recovery"],
    ["shadow", "shadow&tab=events"],
    ["canary", "canary"],
    ["catalog", "signing&tab=entries"],
    ["incidents", "events"],
  ];
  assert.equal(cases.length, 20);
  for (const [source, target] of cases) {
    const result = parseConsoleRoute(consolePath + "?view=" + source);
    assert.equal(result.kind, "route", source);
    assert.equal(result.sourceView, source, source);
    assert.equal(result.canonicalHref, consolePath + "?view=" + target, source);
  }
  assert.equal(parseConsoleRoute("/dashboard/incidents").canonicalHref, consolePath + "?view=events");
  assert.equal(consoleHref("release"), consoleHref("tasks"));
  assert.equal(consoleHref("profile"), consolePath + "?view=profile");
  assert.equal(consoleHref("terminal-policy"), consolePath + "?view=terminal-policy&tab=pull");
  for (const tab of ["pull", "apps", "params"]) {
    const path = consoleHref("terminal-policy", tab);
    assert.equal(path, consolePath + "?view=terminal-policy&tab=" + tab);
    assert.equal(parseConsoleRoute(path).tab, tab);
  }
});

test("delivery format is a published file filter with a closed vocabulary", () => {
  for (const file_type of ["apk", "system", "windows_app"]) {
    const params = { file_type, q: "安装包", scope_mode: "global_shared" };
    const path = consoleHref("files", "published", params);
    assert.deepEqual(parseConsoleRoute(path).params, params);
  }
  for (const query of ["view=files&file_type=zip", "view=files&tab=pulls&file_type=apk",
    "view=files&file_type=apk&file_type=system", "view=release&file_type=apk"]) {
    assert.equal(parseConsoleRoute(consolePath + "?" + query).kind, "not-found");
  }
});

test("authorized route normalization retains existing references and filters", () => {
  const id = "a1a20000-2401-4700-9100-000000000001";
  const digest = "a".repeat(64);
  const release = parseConsoleRoute(consolePath + "?view=tasks&task_id=task-1&batch_id=batch-2&status=running#row");
  assert.deepEqual(release.params, { task_id: "task-1", batch_id: "batch-2", status: "running" });
  assert.equal(release.canonicalHref, consolePath + "?view=release&tab=software&task_id=task-1&batch_id=batch-2&status=running#row");
  const attendance = parseConsoleRoute(consolePath + "?view=tasks&task_id=task-1&batch_id=batch-2&attendance=attending");
  assert.equal(attendance.params.attendance, "attending");
  assert.equal(attendance.canonicalHref, consolePath + "?view=release&tab=software&task_id=task-1&batch_id=batch-2&attendance=attending");
  const dev = parseConsoleRoute(consoleHref("devices", "activity", { device_id: "终端:01", org_node_id: digest, q: "设备 A" }));
  assert.equal(dev.tab, "activity");
  assert.deepEqual(dev.params, { device_id: "终端:01", org_node_id: digest, q: "设备 A" });
  assert.equal(consoleHref("tasks", "config"), consolePath + "?view=release&tab=config");
  assert.equal(consoleHref("alerts", "logs", { severity: "high", days: 7 }), consolePath + "?view=alerts&tab=logs&severity=high&days=7");
  assert.equal(consoleHref("bootstrap-links", undefined, { include_revoked: false }),
    consolePath + "?view=enrollment&tab=credentials&include_revoked=false");
  assert.equal(consoleHref("enrollments", undefined, { installer_key_id: "key-1", status: "pending", batch_label: "班次 A" }),
    consolePath + "?view=enrollment&tab=register&installer_key_id=key-1&status=pending&batch_label=%E7%8F%AD%E6%AC%A1+A");
  assert.equal(consoleHref("catalog", "entries", { track: "stable", sequence: 2 }), consolePath + "?view=signing&tab=entries&track=stable&sequence=2");
  assert.equal(consoleHref("catalog", undefined, { track: "stable" }), consolePath + "?view=signing&tab=entries&track=stable");
  assert.equal(consoleHref("shadow", "events", { id, offset: 0 }, "#alerts")?.endsWith("&id=" + id + "&offset=0#alerts"), true);
  assert.equal(consoleHref("events", undefined, { id, q: "例行巡检" })?.includes("&id=" + id + "&q="), true);
  const incident = parseConsoleRoute("/dashboard/incidents?id=" + id + "&q=fixture&offset=5");
  assert.equal(incident.canonicalHref, consolePath + "?view=events&id=" + id + "&q=fixture&offset=5");

  const from = "2026-11-22T00:00:00.000000001+08:00";
  const to = "2026-11-21T16:00:00.000000002Z";
  const fixed = parseConsoleRoute(consoleHref("p2p", "monitor", { from, to, "label.station": "west" }));
  assert.deepEqual(fixed.params, { from, to, "label.station": "west" });
});

test("existing isolated links retain their exact context", () => {
  const digest = "b".repeat(64);
  const eventLink = consolePath + "?event_id=synthetic-event&version=" + digest + "&state=PROPOSED#section";
  const legacy = parseConsoleRoute(eventLink);
  assert.equal(legacy.kind, "legacy-recovery");
  assert.equal(legacy.canonicalHref, eventLink);
  assert.equal(legacy.params.version, digest);
  assert.equal(parseConsoleRoute(consolePath + "?view=recovery&event_id=synthetic-event").kind, "legacy-recovery");
  assert.equal(parseConsoleRoute(consolePath + "?view=recovery&state=APPROVED").kind, "route");

  const incidentURL = "/dashboard/incidents?entry=terminal&event_id=synthetic-event&view_revision=2";
  const incident = parseConsoleRoute(incidentURL);
  assert.equal(incident.kind, "legacy-incidents");
  assert.equal(incident.canonicalHref, incidentURL);
  for (const view of ["canary", "catalog"]) {
    const standalone = parseConsoleRoute(consolePath + "?view=" + view + "&id=review-1&revision=2&sha256=" + digest);
    assert.equal(standalone.kind, "route");
    assert.equal(standalone.legacyReviewRef, true);
    assert.deepEqual(standalone.params, { id: "review-1", revision: "2", sha256: digest });
  }
});

test("Agent details accept only a formal thread ID and require current Agent access", () => {
  const id = "a1a20000-2401-4700-9100-000000000001";
  const path = consolePath + "?view=agent&id=" + id;
  const route = parseConsoleRoute(path);
  assert.equal(consoleHref("agent", null, { id }), path);
  assert.deepEqual(route.params, { id });
  assert.equal(parseConsoleRoute("http://deviceops.invalid" + path).canonicalHref, path);

  const base = access("viewer", "restricted");
  const enabled = { ...base, modules: { ...base.modules, agentChat: true }, capabilities: { ...base.capabilities, agent_chat: true } };
  assert.equal(canAccessConsoleRoute(route, enabled), true);
  assert.equal(canAccessConsoleRoute(route, base), false);
  assert.equal(canAccessConsoleRoute(route, { ...enabled, capabilities: base.capabilities }), false);
  assert.equal(canAccessConsoleRoute(route, { ...enabled, modules: base.modules }), false);
  assert.equal(canAccessConsoleRoute(route, { ...enabled, identity: access("viewer", "restricted", []).identity }), false);
  assert.equal(canAccessConsoleRoute(parseConsoleRoute(consoleHref("agent")), base), false);

  for (const bad of [
    consolePath + "?view=agent&id=00000000-0000-0000-0000-000000000000",
    consolePath + "?view=agent&id=" + id.toUpperCase(), consolePath + "?view=agent&id=", path + "&id=" + id,
    path + "&href=%2F%2Fexample.invalid", path + "&action=incidents", path + "&selector=%23proof", path + "&tab=history", path + "#proof",
    "//deviceops.invalid" + path, "https://outside.invalid" + path,
    "http://deviceops.invalid/dashboard/some/../recovery-preview?view=agent&id=" + id,
  ]) assert.equal(parseConsoleRoute(bad).kind, "not-found", bad);
});

test("legacy profile section links remain valid for accounts with no business scope", () => {
  const session = access("viewer", "restricted", []);
  for (const tab of ["account", "permissions", "preferences", "sessions", "security"]) {
    const href = consolePath + "?view=profile&tab=" + tab;
    const route = parseConsoleRoute(href);
    assert.equal(route.canonicalHref, href);
    assert.equal(route.tab, tab);
    assert.equal(canAccessConsoleRoute(route, session), true);
  }
});

test("malformed and cross-origin inputs stay distinct from permission denials", () => {
  const digest = "c".repeat(64);
  for (const query of [
    "?view=missing", "?view=", "?view=profile&tab=other", "?view=profile&tab=", "?view=profile&view=overview",
    "?view=tasks&batch_id=b", "?view=release&tab=ota&task_id=t", "?view=release&task_id=t&attendance=attending",
    "?view=release&task_id=t&batch_id=b&attendance=running", "?view=release&tab=config&attendance=attending",
    "?view=bootstrap-links&tab=register", "?view=bootstrap-links&batch_label=dev", "?view=logs&tab=alerts",
    "?view=enrollments&installer_key_id=a%2Fb", "?view=devices&device_id=..", "?view=devices&platform=win",
    "?view=devices&org_node_id=not-valid", "?view=devices&org_node_id=" + digest.toUpperCase(), "?view=devices&status=down",
    "?view=devices&q=%E9%8A", "?view=devices&q=%25%;", "?view=devices&q=%00", "?view=devices&q=" + "测".repeat(86),
    "?view=p2p&from=2026-11-22T12%3A00%3A00Z", "?view=p2p&from=2026-02-30T12%3A00%3A00Z&to=2026-03-02T12%3A00%3A00Z",
    "?view=alerts&days=31", "?view=alerts&severity=warning", "?view=enrollment&tab=credentials&include_revoked=1",
    "?view=signing&sequence=2", "?view=shadow&tab=rules&id=a1a20000-2401-4700-9100-000000000001",
    "?view=recovery&offset=10001", "?view=canary&revision=7&sha256=" + digest,
    "?view=terminal-policy&tab=bad", "?version=" + digest, "?state=unknown",
  ]) {
    const route = parseConsoleRoute(consolePath + query);
    assert.equal(route.kind, "not-found", query);
    assert.equal(route.canonicalHref, null, query);
  }
  for (const url of [
    "//untrusted.invalid" + consolePath + "?view=profile", "/dashboard/some/../recovery-preview?view=profile",
    "/dashboard/shares/secret", "/dashboard/incidents?event_id=synthetic-event", "/dashboard/incidents?view=events",
  ]) assert.equal(parseConsoleRoute(url).kind, "not-found", url);

  const route = parseConsoleRoute(consoleHref("signing"));
  assert.equal(route.kind, "route");
  assert.equal(canAccessConsoleRoute(route, access("viewer", "global")), true);
  assert.equal(canAccessConsoleRoute(route, access("operator", "restricted")), false);
  assert.equal(canAccessConsoleRoute(route, access("operator", "global")), true);
  for (const [view, tab] of [["enrollment", "credentials"], ["organization", "dimensions"],
    ["organization", "labels"], ["p2p", "bandwidth"], ["p2p", "policy"]]) {
    const target = parseConsoleRoute(consoleHref(view, tab));
    assert.equal(canAccessConsoleRoute(target, access("viewer", "global")), true);
    assert.equal(canAccessConsoleRoute(target, access("operator", "restricted")), false);
  }
  assert.equal(canAccessConsoleRoute(parseConsoleRoute(consoleHref("people")), access("viewer", "global")), false);
  const limited = access("admin", "restricted", []);
  assert.equal(hasConsoleScope(limited.identity), false);
  assert.equal(canAccessConsoleRoute(parseConsoleRoute(consoleHref("profile", "permissions")), limited), true);
  assert.equal(canAccessConsoleRoute(parseConsoleRoute(consoleHref("overview")), limited), false);
});

test("defaults accept only authorized canonical views and do not replace explicit routes", () => {
  const restricted = access("operator", "restricted");
  assert.equal(parseConsoleRoute(consolePath).kind, "root");
  assert.equal(resolveConsoleRoot(restricted, "devices").view, "devices");
  assert.equal(resolveConsoleRoot(restricted, "signing").view, "overview");
  assert.equal(resolveConsoleRoot(restricted, consolePath + "?view=devices").view, "overview");
  assert.equal(resolveConsoleRoot(restricted, "tasks").view, "overview");
  assert.equal(resolveConsoleRoot(access("viewer", "restricted", []), "devices").view, "profile");
  const explicit = parseConsoleRoute(consoleHref("overview"));
  assert.equal(explicit.kind, "route");
  assert.equal(explicit.view, "overview");
});

test("history normalizes valid aliases without stripping anchors or following isolated paths", () => {
  const calls = [];
  const history = {
    replaceState: (...args) => calls.push(["replace", ...args]),
    pushState: (...args) => calls.push(["push", ...args]),
  };
  const oldLink = parseConsoleRoute(consolePath + "?view=shadow#evidence");
  assert.equal(consoleNavigate(history, oldLink, { replace: true }), true);
  assert.equal(consoleNavigate(history, parseConsoleRoute(consoleHref("logs"))), true);
  assert.equal(consoleNavigate(history, parseConsoleRoute(consolePath + "?bogus=1")), false);
  assert.equal(consoleNavigate(history, parseConsoleRoute(consolePath + "?event_id=legacy-event")), false);
  assert.deepEqual(calls, [
    ["replace", null, "", consolePath + "?view=shadow&tab=events#evidence"],
    ["push", null, "", consolePath + "?view=alerts&tab=logs"],
  ]);
});

test("configuration deployment references and filters are private to the config tab", () => {
  const id = "faac2828-b603-4cc5-9fc0-40e56f2f77da";
  const href = consoleHref("release", "config", { config_task_id: id, config_kind: "business_config" });
  assert.equal(parseConsoleRoute(href).params.config_task_id, id);
  assert.equal(parseConsoleRoute(consoleHref("release", "config", { config_page: 7 })).params.config_page, "7");
  assert.equal(consoleHref("release", "config", { config_task_id: "00000000-0000-0000-0000-000000000000" }), null);
  for (const search of [
    `?view=release&tab=config&task_id=${id}`, `?view=release&tab=software&config_task_id=${id}`,
    `?view=release&tab=ota&config_task_id=${id}`, `?view=release&tab=config&config_task_id=${id}&config_task_id=${id}`,
    "?view=release&tab=config&config_kind=ota", "?view=release&tab=config&config_page=0", "?view=release&tab=config&config_page=01",
  ]) assert.equal(parseConsoleRoute(consolePath + search).kind, "not-found", search);
});

test("operation pages are separate gates; work order links accept only valid ids", async () => {
  const { operationApprovalActions, operationPolicyManage } = await import("./capabilities.mjs");
  const { authorityFixture } = await import("../e2e/authority-fixture.mjs");
  const policy = parseConsoleRoute(consoleHref("operations", "policy"));
  const validID = "10000000-0000-4000-8000-000000000115";
  const approvals = parseConsoleRoute(consoleHref("operations", "approvals", { id: validID }));
  const env = actions => ({ modules: { unified: true }, identity: authorityFixture(actions) });
  assert.equal(approvals.params.id, validID);
  assert.equal(consoleHref("operations", "policy", { id: validID }), null);
  assert.equal(consoleHref("operations", "approvals", { id: "../../devices" }), null);
  assert.equal(canAccessConsoleRoute(policy, env([])), false);
  assert.equal(canAccessConsoleRoute(approvals, env([operationPolicyManage])), false);
  assert.equal(canAccessConsoleRoute(policy, env([operationPolicyManage])), true);
  assert.equal(canAccessConsoleRoute(policy, { modules: { unified: true },
    identity: authorityFixture([operationPolicyManage], { global: false }) }), false);
  for (const action of operationApprovalActions) {
    assert.equal(canAccessConsoleRoute(approvals, env([action])), true, action);
    assert.equal(canAccessConsoleRoute(policy, env([action])), false, action);
  }
});
