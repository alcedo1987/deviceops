import { authorityFixture, consoleFixture } from "../e2e/authority-fixture.mjs";
import assert from "node:assert/strict";
import test from "node:test";
import { consoleNavigation, consoleTabs, findConsoleNavigationItem } from "./navigation.mjs";

function access(role, scope = "global", grants = [{ key: "city", value: "east" }]) {
  return {
    identity: consoleFixture(role, scope, grants),
    modules: { unified: true, management: true, businessJarvis: true, terminalPolicy: true, agentChat: true, setup: true, terminalFilePull: true },
    capabilities: { agent_chat: true, recovery: true, incidents: true, shadow_oncall: true, shadow_rules: scope === "global", canary: true, catalog: scope === "global" },
  };
}

test("administrator navigation matches the reviewed sections and placeholder gates", () => {
  const groups = consoleNavigation(access("admin"));
  assert.deepEqual(groups.map(({ id, items, defaultExpanded }) => [id, items.length, defaultExpanded]), [
    ["home", 1, true], ["core", 5, true], ["jarvis", 6, true], ["system", 4, false], ["profile", 1, true],
  ]);
  assert.equal(groups.at(-1).items[0].label, "我的");
  assert.deepEqual(groups[1].items.map(item => item.label), ["设备管理", "升级与下发", "文件库", "终端入网", "告警与日志"]);
  assert.deepEqual(groups[2].items.map(item => item.label),
    ["Agent 控制台", "多入口事件中心", "影子值守", "恢复事件中心", "Canary 评审", "签名目录"]);
  assert.deepEqual(groups[3].items.map(item => item.label), ["设备组织结构", "人员组织与权限", "终端策略与白名单", "分发与 P2P"]);
  assert.deepEqual(groups.flatMap(group => group.items).filter(item => item.phase2).map(item => item.view),
    ["agent", "terminal-policy"]);
  assert.equal(findConsoleNavigationItem("students"), null);
  assert.ok(!groups.flatMap(group => group.items).some(item => item.href.includes("bootstrap-links")));
  assert.ok(!consoleTabs("release", access("admin")).some(tab => tab.tab === "config"));
});

test("actions, scope, and feature capabilities remove inaccessible module and tab links", () => {
  const limited = access("operator", "restricted");
  const views = consoleNavigation(limited).flatMap(group => group.items.map(item => item.view));
  assert.ok(views.includes("enrollment"));
  assert.ok(!views.includes("people") && !views.includes("signing") && !views.includes("terminal-policy"));
  assert.equal(consoleTabs("enrollment", limited).some(item => item.tab === "credentials"), false);
  assert.deepEqual(consoleTabs("organization", limited).map(item => item.tab), ["tree"]);
  assert.deepEqual(consoleTabs("p2p", limited).map(item => item.tab), ["monitor"]);
  assert.deepEqual(consoleTabs("shadow", limited).map(item => item.tab), ["events"]);

  const globalViewer = access("viewer");
  assert.deepEqual(consoleTabs("enrollment", globalViewer).map(item => item.tab), ["fast", "register", "credentials"]);
  assert.deepEqual(consoleTabs("shadow", globalViewer).map(item => item.tab), ["events", "rules"]);
  const globalViews = consoleNavigation(globalViewer).flatMap(group => group.items.map(item => item.view));
  assert.ok(globalViews.includes("signing") && globalViews.includes("terminal-policy") && !globalViews.includes("people"));
  assert.deepEqual(consoleTabs("organization", globalViewer).map(item => item.tab), ["tree", "dimensions", "labels"]);
  assert.deepEqual(consoleTabs("p2p", globalViewer).map(item => item.tab), ["monitor", "bandwidth", "policy"]);

  const capabilityReduced = access("admin");
  capabilityReduced.capabilities.recovery = false;
  capabilityReduced.capabilities.catalog = false;
  const reduced = consoleNavigation(capabilityReduced).flatMap(group => group.items.map(item => item.view));
  assert.ok(!reduced.includes("recovery") && !reduced.includes("signing"));
  assert.deepEqual(consoleNavigation(access("viewer", "restricted", [])).map(group => group.id), ["profile"]);
  const profileOnly = access("admin");
  profileOnly.modules.profileOnly = true;
  assert.deepEqual(consoleNavigation(profileOnly).map(group => group.id), ["profile"]);
});

test("device tabs apply only to a detail route and preserve its ID", () => {
  assert.deepEqual(consoleTabs("devices", access("admin")), []);
  const tabs = consoleTabs("devices", access("admin"), { device_id: "Synthetic:1", q: "old query" });
  assert.equal(tabs.length, 5);
  assert.ok(tabs.every(({ href }) => href.includes("device_id=Synthetic%3A1") && !href.includes("q=")));
  assert.deepEqual(tabs.filter(item => item.phase2).map(item => item.tab), ["terminal-files"]);
});

test("profile has a single navigation entry without tabs", () => {
  const session = access("viewer", "restricted", []);
  assert.equal(consoleNavigation(session)[0].items[0].href, "/dashboard/recovery-preview?view=profile");
  assert.deepEqual(consoleTabs("profile", session), []);
});

test("terminal config alone activates its tab, and leaves ungranted OTA hidden", () => {
  const session = access("operator", "restricted");
  const combined = { ...session, modules: { ...session.modules, terminalConfig: true } };
  const config = consoleTabs("release", combined).find(tab => tab.tab === "config");
  const ota = consoleTabs("release", combined).find(tab => tab.tab === "ota");
  assert.equal(config.phase2, false);
  assert.equal(ota, undefined);
});


test("release navigation lands on the first explicitly authorized tab", () => {
  const modules = { unified: true, terminalConfig: true, ota: true };
  for (const [actions, first, visible] of [
    [["config.read", "ota.read"], "config", ["config", "ota"]],
    [["ota.read"], "ota", ["ota"]],
  ]) {
    const access = { identity: authorityFixture(actions, { global: false }), modules };
    const item = consoleNavigation(access).flatMap(group => group.items).find(page => page.view === "release");
    assert.equal(item.href, "/dashboard/recovery-preview?view=release&tab=" + first);
    assert.deepEqual(consoleTabs("release", access).map(tab => tab.tab), visible);
  }
});

test("ai-settings navigation appears only for global administrators when module is enabled", () => {
  const adminWithAI = { ...access("admin"), modules: { ...access("admin").modules, aiSettings: true } };
  const adminJarvis = consoleNavigation(adminWithAI).find(group => group.id === "jarvis");
  assert.ok(adminJarvis.items.some(item => item.view === "ai-settings" && item.label === "AI 模型配置"));

  for (const role of ["operator", "viewer"]) {
    const nonAdmin = { ...access(role), modules: { ...access(role).modules, aiSettings: true } };
    const views = consoleNavigation(nonAdmin).flatMap(group => group.items.map(item => item.view));
    assert.ok(!views.includes("ai-settings"), `${role} must not see ai-settings`);
  }
});
