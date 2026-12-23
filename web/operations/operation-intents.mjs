const kindByVerb = Object.freeze({
  "reboot.device": "reboot",
  "reboot.batch": "reboot",
  "reboot.recovery": "reboot",
  "release.start": "software_release",
  "release.resume": "software_release",
  "release.attend_install": "software_release",
  "ota.stage": "ota_upgrade",
  "ota.apply": "ota_upgrade",
  "ota.reboot": "ota_upgrade",
  "ota.recover": "ota_upgrade",
  "config.confirm": "config_file_deploy",
});

export const operationModeLabel = Object.freeze({
  direct: "执行",
  self_confirm: "确认",
  dual_review: "提交复核",
});

export const operationStateLabel = Object.freeze({
  awaiting_confirmation: "待本人确认",
  awaiting_review: "待复核",
  authorized: "已授权",
  queued: "已排队，等待领域回执",
  in_progress: "领域操作进行中",
  partially_dispatched: "部分派发",
  dispatched: "已派发",
  completed: "已完成",
  settled: "已结算",
  rejected: "已驳回",
  withdrawn: "已撤回",
  expired: "已过期",
  invalidated: "已失效",
  effect_unknown: "结果未知，待核对",
});

export const operationDraftAction = kind => "operation." + kind + ".draft.create";

export function operationDraftCandidate(verb, { objectID, devices, input } = {}) {
  if (!Object.hasOwn(kindByVerb, verb)) return null;
  return {
    kind: kindByVerb[verb], verb,
    ...(objectID ? { object_id: objectID } : {}),
    ...(devices?.length ? { device_ids: [...new Set(devices)] } : {}),
    ...(input ? { input } : {}),
  };
}

const agentKinds = new Set(["software_release", "ota_upgrade", "config_file_deploy"]);
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
// The chat projection exposes only the operation kind. The server resolves
// the exact candidate from the browser actor's completed turn on preview.
export function operationCandidateFromTurn(turn, threadID) {
  const kind = turn?.result_payload?.operation_candidate_kind;
  if (turn?.masked || turn?.turn_kind !== "ops_run" || turn?.status !== "completed" || !uuid.test(threadID ?? "") ||
      !Number.isSafeInteger(turn.ordinal) || turn.ordinal < 1 || !agentKinds.has(kind)) return null;
  return { kind, source: "agent_draft", thread_id: threadID, source_ordinal: turn.ordinal };
}

export function operationModeNotice(mode) {
  switch (mode) {
  case "direct": return "按当前策略执行。执行结果以领域回执为准。";
  case "self_confirm": return "由原发起人核对并确认。";
  case "dual_review": return "由另一位有权限的同事审批。";
  default: return "";
  }
}
