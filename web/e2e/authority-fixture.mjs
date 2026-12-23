export function authorityFixture(actions, { global = true, grants = [], ...fields } = {}) {
  const keys = [...new Set(["account.session.read", ...actions])].sort();
  const node = { project_id: "fixture-project", node_id: "a".repeat(64), descendants: true };
  return {
    user_id: "fixture-user", username: "fixture", role: "viewer", authz_version: "1",
    capabilities_sha256: "a".repeat(64), emergency_read_only: false, actions: keys,
    scopes: Object.fromEntries(keys.map(action => [action, { global, nodes: global ? [] : [node], partitions: grants }])),
    ...fields,
  };
}

export function consoleFixture(kind, scope = "global", grants = [{ key: "city", value: "east" }]) {
  const global = scope === "global";
  const admin = global && kind === "admin";
  const scoped = global || grants.length > 0;
  const actions = scoped ? [
    "device.read", "device.monitor.read", "device.label.read", "remote_desktop.audit.read", "device.organization.read",
    "release.read", "file.read", "terminal_file.read", "enrollment.read", "governance.read", "agent.thread.read",
    "reports.p2p.read", "setup.read", "config.read",
  ] : [];
  if (global) actions.push("catalog.read", "enrollment.catalog.read", "reports.bandwidth.read", "terminal_policy.read");
  if (admin) actions.push("membership.read", "role.manage", "rbac.audit.read", "org.read");
  return authorityFixture(actions, { global, grants, rbac_management_enabled: admin, rbac_role_catalog_read: admin });
}
