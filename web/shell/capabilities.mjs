export function hasAction(authority, action) {
  return authority?.actions?.includes(action) === true;
}

export function actionScope(authority, action) {
  return hasAction(authority, action) ? authority.scopes?.[action] : undefined;
}

export function hasGlobalAction(authority, action) {
  return actionScope(authority, action)?.global === true;
}

export function hasDeviceAction(authority, device, action) {
  return hasAction(authority, action) && device?.allowed_actions?.includes(action) === true;
}

export const operationPolicyManage = "operation.review_policy.manage";
export const operationKinds = Object.freeze(["reboot", "software_release", "ota_upgrade", "config_file_deploy"]);
export const operationStartAction = kind => operationKinds.includes(kind) ? `operation.${kind}.draft.create` : null;
export const operationDecideAction = kind => operationKinds.includes(kind) ? `operation.${kind}.review.decide` : null;
export const operationApprovalActions = Object.freeze([
  ...operationKinds.flatMap(kind => [operationStartAction(kind), operationDecideAction(kind)]),
  "agent.action_draft.approve",
]);
