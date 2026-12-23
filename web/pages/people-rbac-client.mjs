const root = "/api/v1/ops/rbac";
const maxVersion = "9223372036854775807";
const uuid = id => typeof id === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id);
const node = id => typeof id === "string" && /^[0-9a-f]{64}$/.test(id);
const count = n => Number.isSafeInteger(n) && n >= 0;
const action = value => typeof value === "string" && /^[a-z][a-z0-9_.]{0,127}$/.test(value);
const scalarText = (value, limit) => typeof value === "string" && value.length > 0 &&
  [...value].length <= limit && !/[\p{Cc}\p{Cs}]/u.test(value);
const text = (value, limit) => scalarText(value, limit) && value.trim() === value;
const user = id => scalarText(id, 50);
const list = (value, validate) => Array.isArray(value) && value.every(validate);

export function rbacVersion(value) {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) &&
    (value.length < maxVersion.length || value <= maxVersion);
}

function require(condition, message = "人员权限响应无法核对。") {
  if (!condition) throw new Error(message);
}

function asPath(id, valid) {
  require(valid(id), "人员权限对象引用无效。");
  return encodeURIComponent(id);
}

function userPath(id) {
  require(user(id), "当前账号无法用于此人员权限入口。");
  if (id !== "." && id !== ".." && !/[^A-Za-z0-9._:-]/.test(id)) return id;
  const bytes = new TextEncoder().encode(id);
  return "~" + btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function scope(row) {
  return text(row?.project_id, 64) && node(row.node_id) && typeof row.descendants === "boolean";
}

const bindingScope = row => uuid(row?.role_id) && (row.selector === "device_node" && scope(row) ||
  row.selector === "global" && row.node_id === "" && row.project_id === "" && row.descendants === false);

const bindingItem = row => uuid(row?.id) && user(row.user_id) && bindingScope(row);

const definition = {
  organizations: {
    path: () => "/org-units",
    parse: row => uuid(row?.id) && (row.parent_id == null || row.parent_id === "" || uuid(row.parent_id)) &&
      text(row.name, 128) && rbacVersion(row.revision) && typeof row.has_children === "boolean" && count(row.member_count),
    key: row => row.id, q: true, parent: true,
  },
  members: {
    path: id => id ? "/org-units/" + asPath(id, uuid) + "/members" : "/members",
    parse: row => user(row?.user_id) && scalarText(row.username, 128) &&
      (row.org_unit_id == null || row.org_unit_id === "" || uuid(row.org_unit_id)) &&
      typeof row.org_name === "string" && rbacVersion(row.revision) && typeof row.disabled === "boolean" && typeof row.protected === "boolean",
    key: row => row.user_id, q: true,
  },
  audit: {
    path: () => "/audit",
    parse: row => rbacVersion(row?.id) && Number.isFinite(Date.parse(row.occurred_at)) &&
      user(row.actor_user_id) && text(row.operation, 128) && text(row.subject_ref, 256) &&
      rbacVersion(row.policy_version),
    key: row => row.id, q: true,
  },
  actions: {
    path: () => "/actions",
    parse: row => action(row?.action) && action(row.resource_kind) && typeof row.custom_assignable === "boolean" &&
      typeof row.reserved === "boolean" && typeof row.requires_global === "boolean" && typeof row.side_effect_kind === "string" &&
      (row.sod_stage === undefined && row.sod_position === undefined || action(row.sod_stage) && ["request", "approve"].includes(row.sod_position)),
    key: row => row.action,
  },
  roles: {
    path: () => "/roles",
    parse: row => uuid(row?.id) && text(row.name, 128) &&
      (row.builtin_key === "" || row.builtin_key === "superadmin") && typeof row.description === "string" &&
      rbacVersion(row.revision) && list(row.actions, action) && count(row.binding_count) && count(row.active_member_count),
    key: row => row.id, q: true,
  },
  defaults: {
    path: id => "/org-units/" + asPath(id, uuid) + "/defaults",
    parse: row => uuid(row?.role_id) && scope(row),
    key: row => JSON.stringify([row.role_id, row.project_id, row.node_id, row.descendants]),
  },
  bindings: {
    path: id => "/members/" + userPath(id) + "/bindings",
    parse: bindingItem,
    key: row => row.id,
  },
};

const notices = {
  400: "请求内容无效，请核对后重试。",
  401: "登录会话已失效，请重新登录。",
  403: "当前会话已无此操作权限。",
  404: "当前对象不可见或已不存在。",
  409: "版本或依赖关系已变化，请重新读取后核对。",
};

const errorNotices = {
  RBAC_CONFLICT: "权限版本或依赖关系已变化。请重新读取并核对待提交的授权。",
  RBAC_LAST_ADMIN: "最后一名超级管理员受系统保护，不能停用或撤销其授权。",
  RBAC_SOD_CONFLICT: "同一角色不能拥有同一 OTA 阶段的发起和审批权限。",
  RBAC_EMERGENCY_READ_ONLY: "系统处于紧急只读状态，暂时无法修改权限。",
  RBAC_SELF_LOCKOUT: "为避免自锁，请由其他有权限的管理员核对和调整。",
};

async function request(path, signal, reader, { method = "GET", body, key, status = 200, readOnly = false } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    if (!readOnly) {
      require(uuid(key), "写入缺少有效的幂等键。");
      headers["Idempotency-Key"] = key;
    }
  }
  const response = await reader(root + path, {
    method, credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store",
    headers, signal, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!response.ok) {
    const code = (await response.json().catch(() => null))?.error;
    signal?.throwIfAborted();
    const message = Object.hasOwn(errorNotices, code) ? errorNotices[code] : notices[response.status] || "人员权限服务暂不可用。";
    throw Object.assign(new Error(message), { status: response.status, code });
  }
  require(response.status === status && response.headers.get("Cache-Control") === "no-store");
  const data = await response.json();
  signal?.throwIfAborted();
  return data;
}

export async function listRBAC(kind, options = {}, signal, reader = fetch) {
  require(Object.hasOwn(definition, kind), "人员权限列表类型无效。");
  const { id, page = 1, pageSize = 20, q = "", parentId } = options;
  const type = definition[kind];
  require(Number.isSafeInteger(page) && page >= 1 && Number.isSafeInteger(pageSize) && pageSize >= 1 && pageSize <= 50);
  const query = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
  if (q) {
    require(type.q && text(q, 128) && new TextEncoder().encode(q).length <= 128, "人员权限搜索条件无效。");
    query.set("q", q);
  }
  if (parentId !== undefined) {
    require(type.parent && (parentId === "" || uuid(parentId)), "部门引用无效。");
    query.set("parent_id", parentId);
  }
  const result = await request(type.path(id) + "?" + query, signal, reader);
  require(result?.page === page && result.page_size === pageSize && count(result.total) &&
    list(result.items, type.parse) && result.items.length <= Math.min(pageSize, result.total) &&
    new Set(result.items.map(type.key)).size === result.items.length);
  if (kind === "bindings") require(result.items.every(item => item.user_id === id));
  return { items: result.items, total: result.total, page, pageSize };
}

export async function rbacRole(id, signal, reader = fetch) {
  const data = await request("/roles/" + asPath(id, uuid), signal, reader);
  require(definition.roles.parse(data) && data.id === id);
  return data;
}

export async function rbacEffectiveAccess(id, signal, reader = fetch) {
  const data = await request("/members/" + userPath(id) + "/effective-access", signal, reader);
  require(data?.user_id === id && rbacVersion(data.authz_version) && rbacVersion(data.revision) &&
    typeof data.disabled === "boolean" && list(data.actions, row => action(row?.action) &&
      list(row.bindings, binding => bindingItem(binding) && binding.user_id === id)));
  return data;
}

export async function previewRBACAssignment(fields, version, signal, reader = fetch) {
  const { path, body } = rbacMutation("bindingPreview", fields, version);
  const data = await request(path, signal, reader, { method: "POST", body, readOnly: true });
  require(data?.authz_version === version && data.revision === fields.revision && node(data.input_sha256) &&
    [data.current, data.candidate, data.added, data.removed].every(items => list(items, bindingScope)) &&
    [0, 1].includes(data.affected_member_count));
  return data;
}

export async function rbacOptions(kind, signal, id) {
  const items = [];
  let total;
  for (let page = 1; ; page++) {
    const result = await listRBAC(kind, { id, page, pageSize: 50 }, signal);
    total ??= result.total;
    require(total === result.total && total <= 5000 && result.items.length === Math.min(50, total - items.length),
      "权限选项已变化，请重新读取。");
    items.push(...result.items);
    if (items.length === total) {
      require(new Set(items.map(definition[kind].key)).size === total, "权限选项已变化，请重新读取。");
      return items;
    }
  }
}

export function rbacMutation(kind, fields, version) {
  require(rbacVersion(version), "权限版本已失效，请重新读取。");
  const org = id => "/org-units/" + asPath(id, uuid);
  const role = id => "/roles/" + asPath(id, uuid);
  const member = id => "/members/" + userPath(id);
  const checked = (value, test) => { require(test(value), "写入内容无效。"); return value; };
  const placement = () => ({
    name: checked(fields.name?.trim(), name => text(name, 128)),
    parent_id: checked(fields.parent_id ?? "", id => id === "" || uuid(id)),
  });
  const roleEdit = () => ({
    name: checked(fields.name?.trim(), name => text(name, 128)),
    ...(fields.description !== undefined && { description: checked(fields.description.trim(), value =>
      value === "" || text(value, 512) && new TextEncoder().encode(value).length <= 512) }),
    actions: [...new Set(checked(fields.actions, actions => list(actions, action)))].sort(),
  });
  const expectedRevision = () => ({ expected_revision: checked(fields.revision, rbacVersion) });
  const selector = value => ({
    role_id: checked(value.role_id, uuid),
    project_id: checked(value.project_id, id => text(id, 64)),
    node_id: checked(value.node_id, node),
    descendants: checked(value.descendants, flag => typeof flag === "boolean"),
  });
  const bindingPath = () => member(fields.user_id) + "/bindings";
  const binding = value => value.selector === "global" ? {
    role_id: checked(value.role_id, uuid), selector: "global", project_id: "", node_id: "", descendants: false,
  } : { ...selector(value), selector: checked(value.selector ?? "device_node", name => name === "device_node") };
  const expectedOrg = () => ({
    expected_org_unit_id: checked(fields.expected_org_unit_id ?? "", id => id === "" || uuid(id)),
  });
  let method, path, body;
  switch (kind) {
    case "orgCreate": [method, path, body] = ["POST", "/org-units", placement()]; break;
    case "orgUpdate": [method, path, body] = ["PATCH", org(fields.id), { ...placement(), ...expectedRevision() }]; break;
    case "orgDelete": [method, path, body] = ["DELETE", org(fields.id), expectedRevision()]; break;
    case "memberAssign": [method, path, body] = ["PUT", member(fields.id),
      { org_unit_id: checked(fields.org_unit_id, uuid), ...expectedOrg() }]; break;
    case "memberClear": [method, path, body] = ["DELETE", member(fields.id), expectedOrg()]; break;
    case "memberStatus": [method, path, body] = ["PATCH", member(fields.id) + "/status",
      { ...expectedRevision(), disabled: checked(fields.disabled, value => typeof value === "boolean") }]; break;
    case "roleCreate": [method, path, body] = ["POST", "/roles", roleEdit()]; break;
    case "roleUpdate": [method, path, body] = ["PATCH", role(fields.id), { ...roleEdit(), ...expectedRevision() }]; break;
    case "roleDelete": [method, path, body] = ["DELETE", role(fields.id), expectedRevision()]; break;
    case "defaultsSave": {
      const defaults = checked(fields.defaults, entries => list(entries, item => uuid(item?.role_id) && scope(item))).map(selector);
      [method, path, body] = ["PUT", org(fields.id) + "/defaults", { defaults, ...expectedRevision() }];
      break;
    }
    case "bindingCreate": [method, path, body] = ["POST", bindingPath(), binding(fields)]; break;
    case "bindingDelete": [method, path, body] = ["DELETE", bindingPath() + "/" + asPath(fields.id, uuid), {}]; break;
    case "bindingPreview":
    case "bindingReplace": {
      const bindings = checked(fields.bindings, value => Array.isArray(value) && value.length <= 64).map(binding);
      body = { ...expectedRevision(), bindings };
      if (kind === "bindingReplace") {
        method = "PUT";
        path = member(fields.id) + "/assignment";
        body.input_sha256 = checked(fields.input_sha256, node);
      } else {
        method = "POST";
        path = member(fields.id) + "/assignment/preview";
      }
      break;
    }
    case "emergencyReadOnly": [method, path, body] = ["PUT", "/emergency-read-only",
      { enabled: checked(fields.enabled, value => typeof value === "boolean") }]; break;
    default: throw new Error("人员权限写入类型无效。");
  }
  return { method, path, body: { ...body, expected_authz_version: version },
    status: ["orgCreate", "roleCreate", "bindingCreate"].includes(kind) ? 201 : 200 };
}

export async function submitRBAC(mutation, key, signal, reader = fetch) {
  const { path, method, body, status } = mutation;
  const result = await request(path, signal, reader, { method, body, key, status });
  require(result?.result === "ok" && rbacVersion(result.authz_version));
  const member = /^\/members\/([^/]+)(?:\/(?:status|assignment))?$/.exec(path);
  if (member) require(user(result.subject_ref) && userPath(result.subject_ref) === member[1]);
  else require(text(result.subject_ref, 256));
  return result;
}
