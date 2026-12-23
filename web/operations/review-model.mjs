export const KIND_LABELS = Object.freeze({
  reboot: "设备重启", software_release: "软件发布", ota_upgrade: "OTA 升级", config_file_deploy: "配置文件下发",
});

export const MODE_LABELS = Object.freeze({ direct: "直通", self_confirm: "本人确认", dual_review: "双人复核" });

export const VERB_LABELS = Object.freeze({
  "reboot.device": "单台重启", "reboot.batch": "批量重启", "reboot.recovery": "恢复流程重启",
  "reboot.controlled": "受控重启", "release.start": "启动完整发布计划", "release.resume": "暂停后全计划重审",
  "release.attend_install": "单台值守安装", "ota.stage": "创建 OTA / STAGE", "ota.apply": "OTA APPLY",
  "ota.reboot": "OTA REBOOT", "ota.recover": "OTA RECOVER", "config.confirm": "确认业务配置",
});

export const STATE_LABELS = Object.freeze({
  awaiting_confirmation: "待本人确认", awaiting_review: "待同事审批", authorized: "已授权",
  queued: "已排队", in_progress: "执行中", withdrawn: "已撤回", rejected: "已拒绝",
  expired: "已过期", invalidated: "已失效", completed: "已完成", failed: "执行失败",
  partially_completed: "部分完成", outcome_unknown: "结果待核销",
});

export const SCOPE_LABELS = Object.freeze({
  global: "全局", device_node: "设备组织节点", specific_protected_devices: "特定受保护设备",
});

const MODE_RANK = Object.keys(MODE_LABELS);

export function reviewWindow(kind, mode) {
  if (mode !== "dual_review") return "5 分钟";
  return kind === "reboot" || kind === "config_file_deploy" ? "30 分钟" : "2 小时";
}

export function mustClearApproval(previous, next, emergency = false) {
  return emergency || !next || next.redacted === true ||
    ["expired", "invalidated"].includes(next.state) ||
    Boolean(previous && previous.snapshot_sha256 !== next.snapshot_sha256);
}

export function approvalActions(session, detail) {
  if (!session?.operationsReady || session.operationSignal?.aborted || session.identity?.emergency_read_only ||
      !detail || detail.redacted || ["expired", "invalidated"].includes(detail.state)) return [];
  const required = detail.kind === "reboot" ? "reboot" : detail.kind;
  const actions = session.identity?.actions ?? [];
  return (Array.isArray(detail.allowed_actions) ? detail.allowed_actions : []).filter(action => {
    if (action === "approve" || action === "reject") {
      return actions.includes("operation." + required + ".review.decide");
    }
    return (action === "confirm" || action === "withdraw") &&
      actions.includes("operation." + required + ".draft.create");
  });
}

export function operationErrorText(error, fallback = "暂时无法读取，请重试。") {
  if (error?.code === "OPERATION_SELF_APPROVAL_FORBIDDEN") return "不能审批自己发起的申请。请由另一位有权限的同事审批。";
  if (error?.status === 409) return "版本冲突或冻结范围已变化，已重新读取。请对比最新版本后再操作。";
  if (error?.status === 403 || error?.status === 404) return "当前范围不可用或权限已变化。";
  if (error?.status === 401) return "登录会话已失效。";
  if (error?.status === 400) return "请核对输入内容。";
  return fallback;
}

// Only these fields cross the write boundary. In particular, a restricted
// selector is sent as an empty node or set name, never as a display label.
export function policyFields(projection = {}) {
  const hiddenRules = new Set(projection.restricted_rules ?? []);
  const hiddenSets = new Set(projection.restricted_protection_sets ?? []);
  return {
    defaults: (projection.defaults ?? []).map(({ kind, enabled, mode }) => ({ kind, enabled, mode })),
    rules: (projection.rules ?? []).map(({ id, kind, mode, threshold, scope, node_id, include_descendants, protection_set_id }) => ({
      id, kind, mode, threshold, scope, include_descendants: include_descendants === true,
      ...(scope === "device_node" ? { node_id: hiddenRules.has(id) ? "" : (node_id ?? "") } : {}),
      ...(scope === "specific_protected_devices" ? { protection_set_id: protection_set_id ?? "" } : {}),
    })),
    protection_sets: (projection.protection_sets ?? []).map(({ id, name, members }) => ({
      id, name: hiddenSets.has(id) ? "" : name,
      members: (members ?? []).map(({ device_id, instance_id }) => ({ device_id, instance_id })),
    })),
  };
}

export function makePolicyDraft(projection) {
  return {
    ...policyFields(projection),
    policy_version: projection.policy_version,
    authz_version: projection.authz_version,
    restricted_rules: projection.restricted_rules ?? [],
    restricted_protection_sets: projection.restricted_protection_sets ?? [],
  };
}

// A historical projection cannot restore a hidden destination the current
// policy no longer knows. Existing restricted selectors stay at their current
// placement while visible editable fields may be restored.
export function restorePolicyDraft(current, historical) {
  const draft = makePolicyDraft(current);
  const old = makePolicyDraft(historical);
  const currentlyRestrictedSets = new Set(draft.restricted_protection_sets);
  const oldRestrictedSets = new Set(old.restricted_protection_sets);
  const currentlyRestrictedRules = new Set([...draft.restricted_rules,
    ...draft.rules.filter(rule => currentlyRestrictedSets.has(rule.protection_set_id)).map(rule => rule.id)]);
  const oldRestrictedRules = new Set([...old.restricted_rules,
    ...old.rules.filter(rule => oldRestrictedSets.has(rule.protection_set_id)).map(rule => rule.id)]);
  const rules = old.rules.filter(rule => !currentlyRestrictedRules.has(rule.id) && !oldRestrictedRules.has(rule.id));
  for (const rule of draft.rules.filter(rule => currentlyRestrictedRules.has(rule.id) || oldRestrictedRules.has(rule.id))) {
    const historicalRule = old.rules.find(earlier => earlier.id === rule.id && earlier.kind === rule.kind);
    rules.push(historicalRule ? { ...rule, mode: historicalRule.mode, threshold: historicalRule.threshold } : rule);
  }
  const protection_sets = old.protection_sets.filter(set => !currentlyRestrictedSets.has(set.id) && !oldRestrictedSets.has(set.id));
  protection_sets.push(...draft.protection_sets.filter(set => currentlyRestrictedSets.has(set.id) || oldRestrictedSets.has(set.id)));
  const setIDs = new Set(protection_sets.map(set => set.id));
  const visibleRules = rules.filter(rule => rule.scope !== "specific_protected_devices" || setIDs.has(rule.protection_set_id));
  return { ...draft, defaults: old.defaults, rules: visibleRules, protection_sets };
}

export function operationReason(value) {
  const reason = value.trim();
  return reason && new TextEncoder().encode(reason).length <= 280 && !/[\p{Cc}\p{Cs}]/u.test(reason) ? reason : null;
}

export function policyChanges(current, candidate) {
  const before = policyFields(current);
  const after = policyFields(candidate);
  const sortRows = rows => JSON.stringify([...rows].sort((a, b) => a.id.localeCompare(b.id)));
  const setFingerprint = sets => new Map(sets.map(({ id, ...content }) => [id, JSON.stringify(content)]));
  const setsBefore = setFingerprint(before.protection_sets);
  const setsAfter = setFingerprint(after.protection_sets);
  return Object.keys(KIND_LABELS).flatMap(kind => {
    const prev = before.defaults.find(defaultRule => defaultRule.kind === kind);
    const next = after.defaults.find(defaultRule => defaultRule.kind === kind);
    const oldRules = before.rules.filter(rule => rule.kind === kind);
    const newRules = after.rules.filter(rule => rule.kind === kind);
    const oldMode = prev?.enabled ? prev.mode : "direct";
    const newMode = next?.enabled ? next.mode : "direct";
    const conditionChange = sortRows(oldRules) !== sortRows(newRules);
    const setChange = [...oldRules, ...newRules].some(rule => rule.protection_set_id &&
      setsBefore.get(rule.protection_set_id) !== setsAfter.get(rule.protection_set_id));
    if (!conditionChange && !setChange && prev?.enabled === next?.enabled && oldMode === newMode) return [];
    return [{ kind, oldMode, newMode, conditionChange, setChange,
      pendingMayChange: conditionChange || setChange || MODE_RANK.indexOf(newMode) > MODE_RANK.indexOf(oldMode) ||
        (!prev?.enabled && next?.enabled) }];
  });
}

export function operationViewUsable(snapshot, session, requestId) {
  return Boolean(!session.operationPending && snapshot && requestId && snapshot.requestId === requestId &&
    !snapshot.signal.aborted && snapshot.operationVersion === session.operationEventVersion &&
    snapshot.authzVersion === session.identity?.authz_version && !session.identity?.emergency_read_only);
}

export const CONFIG_CHANGE_STATES = Object.freeze({
  eligible: "可下发", skipped_scope: "范围跳过", skipped_unsupported: "能力跳过",
  inspection_unavailable: "预检不可用", unavailable: "不可下发",
});

export const CONFIG_CHANGE_REASONS = Object.freeze({
  capability_unavailable: "设备不支持", profile_not_applicable: "配置档案不适用",
  artifact_not_applicable: "制品不适用", inspect_unavailable: "无法取得预检",
  current_file_unavailable: "无法读取当前文件",
});

export function operationTargetChanges(page) {
  const pageIDs = new Set(page?.device_ids ?? []);
  const validDigest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
  const rows = new Map();
  for (const row of Array.isArray(page?.target_changes) ? page.target_changes : []) {
    if (!pageIDs.has(row?.device_id) || !Object.hasOwn(CONFIG_CHANGE_STATES, row?.state)) continue;
    const reason = CONFIG_CHANGE_REASONS[row.reason_code] || "";
    const hasDiff = row.state === "eligible" && validDigest(row.baseline_sha256) && validDigest(row.target_sha256);
    rows.set(row.device_id, { state: CONFIG_CHANGE_STATES[row.state], reason,
      baseline: hasDiff ? row.baseline_sha256 : "", target: hasDiff ? row.target_sha256 : "" });
  }
  return rows;
}
