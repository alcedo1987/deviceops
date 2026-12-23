import { jarvisRequest } from "../jarvis-business-client.mjs";
import { request } from "../management-client.mjs";
import { hasAction } from "./capabilities.mjs";

const actionKey = /^[a-z][a-z0-9_.]{0,127}$/;
const digest = /^[a-f0-9]{64}$/;
export const authorityVersion = value => typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) &&
  (value.length < 19 || value <= "9223372036854775807");

// These are independent clocks. Never advance one based on the other or
// coerce values to Number (PostgreSQL bigint can exceed Number.MAX_SAFE_INTEGER).
export const authorityVersionKeys = Object.freeze(["authz_version", "operation_event_version"]);

export function mergeAuthorityVersions(current, incoming) {
  let next = current;
  for (const key of authorityVersionKeys) {
    const value = incoming?.[key];
    if (authorityVersion(value) && (!current[key] || BigInt(value) > BigInt(current[key]))) {
      if (next === current) next = { ...current };
      next[key] = value;
    }
  }
  return next;
}

export function coversAuthorityVersions(projection, minimum) {
  return authorityVersionKeys.every(key => !minimum[key] ||
    authorityVersion(projection?.[key]) && BigInt(projection[key]) >= BigInt(minimum[key]));
}

function validateIdentity(identity) {
  if (typeof identity?.user_id !== "string" || !identity.user_id || typeof identity.username !== "string" ||
      !authorityVersion(identity.authz_version) ||
      (identity.operation_event_version != null && !authorityVersion(identity.operation_event_version)) || !digest.test(identity.capabilities_sha256 ?? "") ||
      typeof identity.emergency_read_only !== "boolean" || !Array.isArray(identity.actions) ||
      !identity.actions.every((key, index) => typeof key === "string" && actionKey.test(key) &&
        (index === 0 || identity.actions[index - 1] < key)) ||
      !identity.scopes || typeof identity.scopes !== "object" || Array.isArray(identity.scopes) ||
      Object.keys(identity.scopes).length !== identity.actions.length ||
      !identity.actions.every(key => {
        const scope = identity.scopes[key];
        return typeof scope?.global === "boolean" && Array.isArray(scope.nodes) && scope.nodes.every(node =>
          typeof node?.project_id === "string" && node.project_id !== "" && typeof node.node_id === "string" &&
          digest.test(node.node_id) && typeof node.descendants === "boolean");
      })) {
    throw new Error("身份与权限响应无法验证。");
  }
  return identity;
}

export function authoritySignature(identity, capabilities) {
  return JSON.stringify([identity.user_id, identity.authz_version, identity.capabilities_sha256,
    identity.emergency_read_only, identity.actions, identity.scopes, identity.rbac_management_enabled, capabilities]);
}

export async function readConsoleAuthority(modules, signal, readIdentity = request, readJarvis = jarvisRequest, onIdentity) {
  const { result } = await readIdentity("/api/v1/ops/auth/whoami", signal);
  const identity = validateIdentity(result);
  signal.throwIfAborted();
  onIdentity?.(identity);
  if (!modules.businessJarvis ||
      !["governance.read", "agent.thread.read"].some(action => hasAction(identity, action))) {
    return { identity, capabilities: null, message: "" };
  }

  try {
    const capabilities = await readJarvis("/capabilities", signal);
    signal.throwIfAborted();
    if (capabilities?.authz_version !== identity.authz_version) {
      return { identity, capabilities: null, message: "Jarvis 权限正在重新核验。" };
    }
    return { identity, capabilities, message: "" };
  } catch (error) {
    signal.throwIfAborted();
    if (error.status === 401) throw error;
    return { identity, capabilities: null, message: "Jarvis 权限暂不可核验。" };
  }
}

export function consoleAgentAccess(session) {
  const enabled = session.status === "ready" && session.modules.agentChat === true && !session.modules.profileOnly &&
    session.capabilities?.agent_chat === true && hasAction(session.identity, "agent.thread.read");
  return { enabled, canWrite: enabled && session.capabilities.agent_chat_write === true &&
    hasAction(session.identity, "agent.thread.write") };
}
