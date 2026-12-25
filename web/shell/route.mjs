import { hasAction, hasGlobalAction, operationApprovalActions, operationPolicyManage } from "./capabilities.mjs";
import { previewPath } from "../client.mjs";
import { validDigest, validEvent } from "../catalog.mjs";
import { validReviewID } from "../release-catalog.mjs";
import { kinds as incidentEntries, multiEntryPath } from "../multi-entry-client.mjs";

import { extensionRoutes, installed } from "../extensions/registry.mjs";

export const consolePath = previewPath;

export const consoleRoutes = Object.freeze({
  overview: [],
  devices: ["running", "batches", "activity", "capabilities", "terminal-files"],
  release: ["software", "config", "ota"],
  files: ["published", "pulls"],
  enrollment: ["register", "fast", "credentials"],
  alerts: ["alerts", "logs"],
  ...extensionRoutes,
  "ai-settings": [],
  organization: ["tree", "dimensions", "labels"],
  people: ["members", "roles", "policies", "audit"],
  operations: ["approvals", "policy"],
  p2p: ["monitor", "bandwidth", "policy"],
  "terminal-policy": ["pull", "apps", "params"],
  profile: ["account", "permissions", "preferences", "sessions", "security"],
});
Object.values(consoleRoutes).forEach(Object.freeze);

const aliases = {
  tasks: { view: "release", tab: "software", flexible: true },
  enrollments: { view: "enrollment", tab: "register" },
  "enrollment-keys": { view: "enrollment", tab: "credentials" },
  "bootstrap-links": { view: "enrollment", tab: "credentials", keys: ["include_revoked"] },
  status: { view: "overview" },
  logs: { view: "alerts", tab: "logs" },
  bandwidth: { view: "p2p", tab: "bandwidth" },
  "p2p-policies": { view: "p2p", tab: "policy" },
  projects: { view: "organization", tab: "dimensions" },
  "label-keys": { view: "organization", tab: "labels" },
  users: { view: "people", tab: "members", flexible: true },
  catalog: { view: "signing", tab: "entries", flexible: true },
  incidents: { view: "events" },
};

const filters = {
  devices: ["device_id", "q", "org_node_id", "status", "platform", "device_id_eq", "name_eq", "name_contains", "project_id"],
  "release:software": ["task_id", "batch_id", "attendance", "q", "org_node_id", "status"],
  "release:config": ["config_task_id", "config_kind", "config_page"],
  "release:ota": ["ota_task_id"],
  "files:published": ["file_type", "purpose", "platform", "target_model", "scope_mode", "scope_key", "scope_value", "q", "org_node_id"],
  "files:pulls": ["device_id", "org_node_id", "q", "stage", "id"],
  "enrollment:register": ["status", "device_id", "installer_key_id", "batch_label", "label_key", "label_value", "q", "org_node_id"],
  "enrollment:credentials": ["batch_label", "label_key", "label_value", "include_revoked"],
  alerts: ["device_id", "q", "severity", "days", "org_node_id"],
  agent: ["id"],
  "operations:approvals": ["id"],
  events: ["id", "q", "offset"],
  "shadow:events": ["id", "offset"],
  recovery: ["id", "offset", "state"],
  canary: ["id", "offset", "revision", "sha256"],
  "signing:entries": ["track", "sequence", "offset", "id", "revision", "sha256"],
  "signing:signers": ["offset"],
  "organization:tree": ["q", "org_node_id"],
  "p2p:monitor": ["from", "to"],
};

const withoutDefaultTab = new Set(["devices", "profile"]);
const statuses = {
  devices: ["online", "offline", "error", "maintenance"],
  release: ["draft", "running", "paused", "completed", "cancelled"],
  enrollment: ["pending", "active", "rejected", "revoked"],
};
const platforms = new Set(["android", "windows", "linux", "macos"]);
const severities = new Set(["low", "medium", "high", "critical"]);
const legacyRecoveryKeys = ["event_id", "version", "state"];
const legacyRecoveryStates = new Set(["PROPOSED", "APPROVED", "DISPATCHED", "HEALTHY", "HOLD", "EXPIRED"]);
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const nilUUID = "00000000-0000-0000-0000-000000000000";
const fileID = /^[a-zA-Z0-9._-]+$/;
const deviceID = /^[\p{L}\p{M}\p{N}._:-]+$/u;
const origin = "http://deviceops.invalid";
const encoder = new TextEncoder();

function validText(value) {
  return encoder.encode(value).length <= 256 && !/\p{Cc}/u.test(value);
}

function parseAddress(input) {
  try {
    const localOrigin = globalThis.location?.origin || origin;
    const raw = typeof input === "string" ? input : input?.href;
    if (!raw || typeof raw !== "string" || /[\t\r\n]/.test(raw)) return null;
    const rawPath = raw.split(/[?#]/, 1)[0];
    if (raw.startsWith("/") && !raw.startsWith("//") && ![consolePath, multiEntryPath].includes(rawPath)) return null;
    const url = new URL(raw, localOrigin);
    if (url.origin !== localOrigin || url.username || url.password) return null;
    if (["agent", "agent-stats"].includes(url.searchParams.get("view")) &&
        ![consolePath, localOrigin + consolePath].includes(rawPath)) return null;
    return url;
  } catch {
    return null;
  }
}

function validSearch(url) {
  try {
    // URLSearchParams silently replaces broken UTF-8 and accepts bare percent
    // escapes. The Go page router rejects malformed RawQuery before dispatch.
    decodeURIComponent(url.search);
  } catch {
    return false;
  }
  if (url.search.includes(";") || url.searchParams.size !== new Set(url.searchParams.keys()).size) return false;
  return [...url.searchParams].every(([key, value]) => validText(key) && validText(value));
}

function routeShape(url, kind, view = null, tab = null) {
  const path = url.pathname + url.search;
  return { kind, view, tab, path, href: path + url.hash, canonicalHref: kind === "not-found" ? null : path + url.hash, search: url.search,
    hash: url.hash, sourceView: url.searchParams.get("view"), params: Object.fromEntries(
      [...url.searchParams].filter(([key]) => key !== "view" && key !== "tab"),
    ) };
}

function validLegacyRecovery(query) {
  const keys = [...query.keys()].filter(key => key !== "view");
  const event = query.get("event_id");
  const version = query.get("version");
  return keys.every(key => legacyRecoveryKeys.includes(key)) &&
    (!query.has("event_id") || validEvent(event)) &&
    (!query.has("version") || validEvent(event) && validDigest(version)) &&
    (!query.has("state") || legacyRecoveryStates.has(query.get("state")));
}

function ordinal(value, allowZero = false) {
  return /^(?:0|[1-9][0-9]{0,15})$/.test(value ?? "") && Number.isSafeInteger(Number(value)) &&
    (allowZero || value !== "0");
}

function validNamedID(pattern, value) {
  return value != null && pattern.test(value) && value !== "." && value !== "..";
}

function validFormalID(value) {
  return value != null && uuid.test(value) && value !== nilUUID;
}

function parseP2PStamp(raw) {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/.exec(raw ?? "");
  if (!match) return null;
  const [, y, m, d, h, min, s, fraction = "", zone] = match;
  const year = Number(y), month = Number(m), day = Number(d);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const monthDays = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (month < 1 || month > 12 || day < 1 || day > monthDays[month - 1] || Number(h) > 23 ||
      Number(min) > 59 || Number(s) > 59) return null;
  const seconds = Date.parse(y + "-" + m + "-" + d + "T" + h + ":" + min + ":" + s + zone);
  return Number.isFinite(seconds) ? BigInt(seconds) * 1000000n + BigInt(fraction.slice(0, 9).padEnd(9, "0")) : null;
}

function validP2PWindow(query) {
  if (!query.has("from") && !query.has("to")) return true;
  const from = parseP2PStamp(query.get("from"));
  const to = parseP2PStamp(query.get("to"));
  return from !== null && to !== null && from < to;
}

function validViewFilters(view, tab, query, alias) {
  const tabKey = tab ? view + ":" + tab : view;
  const allowed = alias?.keys || filters[tabKey] || filters[view] || [];
  for (const key of query.keys()) {
    if (key === "view" || key === "tab" || allowed.includes(key)) continue;
    if (tabKey === "p2p:monitor" && key.startsWith("label.") && key.length > 6) continue;
    return false;
  }
  if (query.has("device_id") && !validNamedID(deviceID, query.get("device_id"))) return false;
  if (view === "devices") {
    const listFilters = ["device_id_eq", "name_eq", "name_contains", "project_id"].filter(key => query.has(key));
    if (listFilters.length && query.has("device_id") || listFilters.some(key => !query.get(key).trim())) return false;
    if (query.has("device_id_eq") && !validNamedID(deviceID, query.get("device_id_eq"))) return false;
    if (query.has("project_id") && [...query.get("project_id")].length > 64) return false;
  }
  if (query.has("task_id") && !validNamedID(fileID, query.get("task_id"))) return false;
  if (query.has("config_task_id") && (!uuid.test(query.get("config_task_id")) || query.get("config_task_id") === nilUUID)) return false;
  if (query.has("ota_task_id") && !validFormalID(query.get("ota_task_id"))) return false;
  if (query.has("config_kind") && !["runtime_parameters", "business_config"].includes(query.get("config_kind"))) return false;
  if (query.has("config_page") && (!ordinal(query.get("config_page")) || Number(query.get("config_page")) > 10000)) return false;
  if (query.has("batch_id") && (!query.has("task_id") || !validNamedID(fileID, query.get("batch_id")))) return false;
  if (query.has("attendance") && (!query.has("batch_id") || !["needs_attended", "attending"].includes(query.get("attendance")))) return false;
  if (query.has("installer_key_id") && !validNamedID(fileID, query.get("installer_key_id"))) return false;
  if (query.has("org_node_id") && !/^[0-9a-f]{64}$/.test(query.get("org_node_id"))) return false;
  if (query.has("offset") && (!ordinal(query.get("offset"), true) || Number(query.get("offset")) > 10000)) return false;
  if (query.has("days") && (!ordinal(query.get("days")) || Number(query.get("days")) > 30)) return false;
  if (query.has("include_revoked") && !["true", "false"].includes(query.get("include_revoked"))) return false;
  if (query.has("platform") && !platforms.has(query.get("platform")) && !(view === "devices" && query.get("platform") === "unknown")) return false;
  if (query.has("file_type") && !["apk", "system", "windows_app"].includes(query.get("file_type"))) return false;
  if (query.has("severity") && !severities.has(query.get("severity"))) return false;
  if (query.has("status") && !statuses[view]?.includes(query.get("status"))) return false;
  if (tabKey === "files:pulls" && query.has("stage") &&
      !["sent", "packing", "uploading", "ready", "failed", "expired"].includes(query.get("stage"))) return false;
  if (tabKey === "p2p:monitor" && !validP2PWindow(query)) return false;

  const reviewRef = query.has("revision") || query.has("sha256") || view === "signing" && query.has("id");
  if (reviewRef) {
    return validReviewID(query.get("id")) && ordinal(query.get("revision")) && validDigest(query.get("sha256")) &&
      !query.has("track") && !query.has("sequence");
  }
  if (query.has("id") && !validFormalID(query.get("id"))) return false;
  if (query.has("track") && !validReviewID(query.get("track"))) return false;
  return !query.has("sequence") || query.has("track") && ordinal(query.get("sequence"));
}

function canonicalHref(view, tab, params, hash, explicitTab) {
  const query = new URLSearchParams({ view });
  if (tab && (explicitTab || !withoutDefaultTab.has(view))) query.set("tab", tab);
  for (const [key, value] of Object.entries(params)) query.set(key, value);
  return consolePath + "?" + query + hash;
}

export function parseConsoleRoute(input = globalThis.location?.href || consolePath) {
  const url = parseAddress(input);
  if (!url || ![consolePath, multiEntryPath].includes(url.pathname) || !validSearch(url)) {
    return url ? routeShape(url, "not-found") : { kind: "not-found", view: null, tab: null, canonicalHref: null };
  }

  const query = url.searchParams;
  if (url.pathname === multiEntryPath) {
    if (["entry", "event_id", "view_revision"].some(key => query.has(key))) {
      const linked = query.size === 3 && validEvent(query.get("event_id")) &&
        ordinal(query.get("view_revision")) && incidentEntries.includes(query.get("entry"));
      return routeShape(url, linked ? "legacy-incidents" : "not-found", linked ? "events" : null);
    }
    if (query.has("view") || query.has("tab") || !validViewFilters("events", null, query, null)) {
      return routeShape(url, "not-found");
    }
    const route = routeShape(url, "route", "events");
    route.canonicalHref = canonicalHref("events", null, route.params, route.hash, false);
    return route;
  }

  const viewParam = query.get("view");
  const legacyRecovery = viewParam === null && legacyRecoveryKeys.some(key => query.has(key)) ||
    viewParam === "recovery" && (query.has("event_id") || query.has("version"));
  if (legacyRecovery) {
    return validLegacyRecovery(query) ? routeShape(url, "legacy-recovery", "recovery") : routeShape(url, "not-found");
  }
  if (viewParam === null) return routeShape(url, query.size === 0 ? "root" : "not-found");

  const alias = Object.hasOwn(aliases, viewParam) ? aliases[viewParam] : null;
  const view = alias?.view || viewParam;
  if (!Object.hasOwn(consoleRoutes, view)) return routeShape(url, "not-found");
  const tabs = consoleRoutes[view];
  const tab = query.get("tab") ?? alias?.tab ?? (view === "devices" ? null : tabs[0] ?? null);
  if ((view === "agent" && query.has("id") && url.hash) || query.has("tab") && (!tabs.includes(tab) || alias?.tab && !alias.flexible && tab !== alias.tab) ||
      !validViewFilters(view, tab, query, alias)) return routeShape(url, "not-found");

  const route = routeShape(url, "route", view, tab);
  route.legacyReviewRef = query.has("revision") && query.has("sha256");
  route.canonicalHref = canonicalHref(view, tab, route.params, view === "agent-stats" ? "" : route.hash, query.has("tab"));
  return route;
}

export function consoleHref(view, tab, params = {}, hash = "") {
  if (typeof view !== "string" || (tab != null && typeof tab !== "string") ||
      params == null || typeof params !== "object" || Array.isArray(params) ||
      typeof hash !== "string" || hash && !hash.startsWith("#")) return null;
  const query = new URLSearchParams({ view });
  if (tab != null) query.set("tab", tab);
  for (const [key, value] of Object.entries(params)) {
    if (key === "view" || key === "tab" || !["string", "number", "boolean"].includes(typeof value)) return null;
    query.set(key, String(value));
  }
  const result = parseConsoleRoute(consolePath + "?" + query + hash);
  return result.kind === "route" ? result.canonicalHref : null;
}

export function hasConsoleScope(identity) {
  return identity?.actions?.some(action => !action.startsWith("account.")) === true;
}

const pageActions = {
  overview: ["device.read", "device.monitor.read", "release.read", "enrollment.read", "governance.read"],
  devices: ["device.read"],
  alerts: ["device.monitor.read"],
  agent: ["agent.thread.read"],
  events: ["governance.read"],
  recovery: ["governance.read"],
  canary: ["governance.read"],
  shadow: ["governance.read"],
  signing: ["governance.read"],
  "terminal-policy": ["terminal_policy.read"],
};
const tabActions = {
  "operations:approvals": operationApprovalActions,
  "operations:policy": [operationPolicyManage],
  "devices:running": ["device.read"],
  "devices:batches": ["release.read"],
  "devices:activity": ["remote_desktop.audit.read", "device.monitor.read"],
  "devices:capabilities": ["device.label.read"],
  "devices:terminal-files": ["terminal_file.read"],
  "release:software": ["release.read"],
  "release:config": ["config.read"],
  "release:ota": ["ota.read"],
  "files:published": ["file.read"],
  "files:pulls": ["terminal_file.read"],
  "enrollment:register": ["enrollment.read"],
  "enrollment:fast": ["setup.read"],
  "enrollment:credentials": ["enrollment.catalog.read"],
  "organization:tree": ["device.organization.read"],
  "organization:dimensions": ["catalog.read"],
  "organization:labels": ["catalog.read"],
  "people:members": ["membership.read"],
  "people:policies": ["org.read"],
  "people:audit": ["rbac.audit.read"],
  "p2p:monitor": ["reports.p2p.read"],
  "p2p:bandwidth": ["reports.bandwidth.read"],
  "p2p:policy": ["catalog.read"],
};
const featureTabs = {
  "devices:terminal-files": "terminalFilePull", "release:config": "terminalConfig", "release:ota": "ota",
  "files:pulls": "terminalFilePull", "enrollment:fast": "setup",
};
const governanceFeatures = {
  events: ["incidents", "multiEntry"], recovery: ["recovery", "recovery"],
  canary: ["canary", "releaseReview"], shadow: ["shadow_oncall", "shadowOncall"], signing: ["catalog", "releaseReview"],
};

export function canAccessConsoleRoute(route, { identity, capabilities, modules } = {}) {
  if (!identity?.user_id) return false;
  if (route?.kind === "legacy-recovery") return modules?.recovery === true && hasAction(identity, "governance.read");
  if (route?.kind === "legacy-incidents") return modules?.multiEntry === true && hasAction(identity, "governance.read");
  if (route?.kind !== "route" || !Object.hasOwn(consoleRoutes, route.view)) return false;
  const { view, tab } = route;
  if (view === "profile") return true;
  if (modules?.profileOnly || modules?.unified !== true) return false;
  const report = installed.find(item => item.id === view);
  if (report) return modules.reports?.includes(view) === true && hasAction(identity, "device.read");
  if (view === "agent-stats") return modules.agentChat === true && hasGlobalAction(identity, "agent.stats.read");
  if (view === "ai-settings") return modules.aiSettings === true && hasGlobalAction(identity, "role.manage");

  const key = view + ":" + tab;
  const feature = featureTabs[key];
  if (feature && modules[feature] !== true) return false;
  if (view === "people" && identity.rbac_management_enabled !== true) return false;
  if (view === "people" && tab === "roles") return identity.rbac_role_catalog_read === true;
  if (view === "terminal-policy" && !modules.terminalPolicy && !modules.terminalPolicyPreview) return false;
  if (view === "agent" && (!modules.agentChat || capabilities?.agent_chat !== true)) return false;
  if (Object.hasOwn(governanceFeatures, view)) {
    const [capability, marker] = governanceFeatures[view];
    if (modules.businessJarvis ? capabilities?.[capability] !== true : modules[marker] !== true) return false;
    if (view === "signing" && !hasGlobalAction(identity, "governance.read")) return false;
    if (view === "shadow" && tab === "rules" &&
        (!hasGlobalAction(identity, "governance.read") || capabilities?.shadow_rules !== true)) return false;
  }
  if (key === "operations:policy") return hasGlobalAction(identity, operationPolicyManage);
  const actions = tabActions[key] ?? pageActions[view] ?? [];
  if (view === "devices" && route.params?.device_id && !hasAction(identity, "device.read")) return false;
  return actions.some(action => hasAction(identity, action));
}

export function firstConsoleRoute(view, access) {
  const primary = parseConsoleRoute(consoleHref(view));
  if (canAccessConsoleRoute(primary, access)) return primary;
  if (view === "devices") return null;
  for (const tab of consoleRoutes[view] ?? []) {
    const candidate = parseConsoleRoute(consoleHref(view, tab));
    if (canAccessConsoleRoute(candidate, access)) return candidate;
  }
  return null;
}

export function resolveConsoleRoot(access, preferredView) {
  const preferred = typeof preferredView === "string" && Object.hasOwn(consoleRoutes, preferredView) ?
    firstConsoleRoute(preferredView, access) : null;
  return preferred ?? firstConsoleRoute("overview", access) ?? firstConsoleRoute("operations", access) ?? parseConsoleRoute(consoleHref("profile"));
}

export function consoleNavigate(history, route, { replace = false } = {}) {
  if (!["route", "root"].includes(route?.kind) || !route.canonicalHref) return false;
  const next = parseConsoleRoute(route.canonicalHref);
  if (next.kind !== route.kind) return false;
  history[replace ? "replaceState" : "pushState"](null, "", next.canonicalHref);
  return true;
}
