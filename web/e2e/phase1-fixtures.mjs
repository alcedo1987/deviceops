import assert from "node:assert/strict";
import { terminalPolicyPaths } from "./terminal-policy-flow.mjs";

export const preview = "/dashboard/recovery-preview";
export const ops = "/api/v1/ops";
export const governance = ops + "/jarvis";
export const whoami = ops + "/auth/whoami";

export const viewports = Object.freeze([
  { width: 1440, height: 900 }, { width: 1280, height: 800 }, { width: 1024, height: 768 }, { width: 390, height: 844 },
]);

export const roles = Object.freeze({
  admin: { key: "admin", role: "admin", global: true, writes: true, label: "global admin" },
  operator: { key: "operator", role: "operator", global: false, writes: true, label: "restricted operator" },
  viewer: { key: "viewer", role: "viewer", global: false, writes: false, label: "viewer" },
  globalViewer: { key: "globalViewer", role: "viewer", global: true, writes: false, label: "global viewer" },
  globalOperator: { key: "globalOperator", role: "operator", global: true, writes: true, label: "global operator" },
  profileOnly: { key: "profileOnly", global: false, writes: false, label: "profile-only" },
  accountSecurity: { key: "accountSecurity", global: false, writes: false, label: "profile-only account security" },
});

export function browserFixture(env = process.env) {
  const origin = env.PHASE1_BROWSER_ORIGIN;
  const password = env.PHASE1_BROWSER_PASSWORD;
  assert.match(origin || "", /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/);
  assert.ok(password, "fixture credentials are supplied by the Go host");
  const fixture = JSON.parse(env.PHASE1_BROWSER_FIXTURE ?? "null");
  assert.ok(fixture && typeof fixture === "object");
  for (const key of Object.keys(roles)) {
    assert.match(fixture.users?.[key] ?? "", key === "admin" ? /^user-admin$/ : /^phase1-[a-z-]+$/);
  }
  for (const key of ["deviceID", "otherDeviceID", "pendingDeviceID", "otherPendingDeviceID", "labelKey", "projectID"]) {
    assert.match(fixture[key] ?? "", /^phase1-[a-z0-9-]+$/);
  }
  for (const key of ["taskID", "batchID", "attendTaskID", "attendBatchID", "fileID", "priorFileID", "otherFileID"]) {
    assert.match(fixture[key] ?? "", /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  }
  assert.ok(fixture.projectName);
  return { origin, password, fixture };
}

function entry(input, view, tab, heading, options = {}) {
  return { input, view, tab, heading, ...options };
}

// 20 historical families are an independent oracle for the shell, including
// identity aliases, legacy paths, role gates, and carried query parameters.
export function legacyEntries(fixture) {
  return [
    entry("tasks", "release", "software", "升级与下发", { api: ops + "/releases" }),
    entry("devices", "devices", null, "设备管理", { api: ops + "/devices" }),
    entry("files&file_type=windows_app", "files", "published", "文件库", { api: ops + "/catalog/files", kept: { file_type: "windows_app" } }),
    entry("enrollments&status=pending", "enrollment", "register", "注册申请", { api: ops + "/enrollments", kept: { status: "pending" } }),
    entry("enrollment-keys", "enrollment", "credentials", "自动化装机密钥", { admin: true, api: ops + "/enrollment-keys" }),
    entry("bootstrap-links&include_revoked=true", "enrollment", "credentials", "自动化装机密钥", {
      admin: true, api: ops + "/enrollment-keys", kept: { include_revoked: "true" },
    }),
    entry("status", "overview", null, "运维总览", { api: ops + "/catalog/status" }),
    entry("alerts", "alerts", "alerts", "告警列表", { api: ops + "/catalog/alerts" }),
    entry("logs&device_id=" + fixture.deviceID + "&days=7", "alerts", "logs", "设备日志", {
      api: ops + "/catalog/logs", kept: { device_id: fixture.deviceID, days: "7" },
    }),
    entry("bandwidth", "p2p", "bandwidth", "分发与 P2P", { admin: true, api: ops + "/reports/bandwidth" }),
    entry("p2p&label." + fixture.labelKey + "=A", "p2p", "monitor", "分发与 P2P", {
      api: ops + "/reports/p2p", kept: { ["label." + fixture.labelKey]: "A" },
    }),
    entry("projects", "organization", "dimensions", "设备组织结构", { admin: true, api: ops + "/catalog/projects" }),
    entry("label-keys", "organization", "labels", "设备组织结构", { admin: true, api: ops + "/catalog/label-keys" }),
    entry("p2p-policies", "p2p", "policy", "分发与 P2P", { admin: true, api: ops + "/catalog/p2p-policies" }),
    entry("users", "people", "members", "人员组织与权限", { admin: true, api: ops + "/rbac/members" }),
    entry("recovery", "recovery", null, "恢复事件中心", { api: governance + "/recovery" }),
    entry("shadow", "shadow", "events", "影子值守", { api: governance + "/shadow/events" }),
    entry("canary", "canary", null, "Canary 评审", { api: governance + "/canary" }),
    entry("catalog", "signing", "entries", "签名目录", { global: true, api: governance + "/catalog" }),
    entry("incidents", "events", null, "多入口事件中心", { api: governance + "/incidents" }),
  ];
}

export function remainingEntries(fixture) {
  const device = `&device_id=${fixture.deviceID}`;
  const deviceAPI = `${ops}/devices/${fixture.deviceID}`;
  return [
    entry("/dashboard/incidents", "events", null, "多入口事件中心", { api: governance + "/incidents" }),
    entry("organization&tab=tree", "organization", "tree", "设备组织结构", { api: ops + "/catalog/organization-tree" }),
    entry("people&tab=roles", "people", "roles", "人员组织与权限", { admin: true }),
    entry("shadow&tab=rules", "shadow", "rules", "影子值守", { global: true, api: governance + "/shadow/rules" }),
    entry("signing&tab=signers", "signing", "signers", "签名目录", { global: true, api: governance + "/catalog/signers" }),
    entry("profile", "profile", null, "我的", { text: "所属人员组织未配置" }),
    entry("profile&tab=account", "profile", "account", "我的"),
    entry("profile&tab=permissions", "profile", "permissions", "我的"),
    entry("profile&tab=preferences", "profile", "preferences", "我的"),
    entry("profile&tab=sessions", "profile", "sessions", "我的"),
    entry("profile&tab=security", "profile", "security", "我的"),
    entry("devices&tab=running" + device, "devices", "running", fixture.deviceID, { api: deviceAPI + "/stats" }),
    entry("devices&tab=batches" + device, "devices", "batches", fixture.deviceID, { api: deviceAPI + "/release-batches" }),
    entry("devices&tab=activity" + device, "devices", "activity", fixture.deviceID, { api: deviceAPI + "/remote-desktop-audit" }),
    entry("devices&tab=capabilities" + device, "devices", "capabilities", fixture.deviceID, { api: ops + "/grouping/devices/" + fixture.deviceID }),
    entry(`tasks&task_id=${fixture.attendTaskID}&batch_id=${fixture.attendBatchID}&attendance=needs_attended`, "release", "software", null, {
      api: `${ops}/releases/${fixture.attendTaskID}/batches/${fixture.attendBatchID}`,
      kept: { task_id: fixture.attendTaskID, batch_id: fixture.attendBatchID, attendance: "needs_attended" },
    }),
    entry("enrollment&tab=fast", "enrollment", "fast", "装机安全码池", { disabled: true }),
    entry("release&tab=config", "release", "config", "配置下发任务", { disabled: true }),
    entry("release&tab=ota", "release", "ota", "OTA 升级任务", { disabled: true }),
    entry("files&tab=pulls", "files", "pulls", "终端拉取文件", { disabled: true }),
    entry("devices&tab=terminal-files" + device, "devices", "terminal-files", fixture.deviceID, { disabled: true }),
    entry("terminal-policy", "terminal-policy", "pull", "终端策略与白名单",
      { admin: true, c5: true, api: terminalPolicyPaths.pull, reads: [terminalPolicyPaths.pull, terminalPolicyPaths.audit] }),
    entry("terminal-policy&tab=apps", "terminal-policy", "apps", "终端策略与白名单",
      { admin: true, c5: true, api: terminalPolicyPaths.apps, reads: [terminalPolicyPaths.apps, terminalPolicyPaths.audit] }),
    entry("terminal-policy&tab=params", "terminal-policy", "params", "终端策略与白名单",
      { admin: true, c5: true, api: terminalPolicyPaths.params, reads: [terminalPolicyPaths.params, terminalPolicyPaths.templates, terminalPolicyPaths.audit] }),
    entry("people&tab=policies", "people", "policies", "人员组织与权限", { admin: true }),
    entry("agent", "agent", null, "Agent 控制台", { disabled: true }),
  ];
}
