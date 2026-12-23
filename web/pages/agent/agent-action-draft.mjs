import { controlledDraftPolicy, controlledDraftSubmitFields } from "../../shell/operation-client.mjs";
import { decodeMaterialBase64, encodeMaterialBase64, isSHA256, MAX_ORIGINAL_BYTES } from "../../shared/signed-material.mjs";

const base = "/api/v1/ops/jarvis/agent/threads/";
const uuidPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const keyPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const proofPattern = /^[A-Za-z0-9_-]{54}$/;
const utcTime = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/;
const goWhitespace = /^\p{White_Space}+|\p{White_Space}+$/gu;
const control = /[\p{Cc}\p{Cs}]/u;
const unsafeInput = /[\p{Cc}\p{Cf}\p{Cs}]/u;
const states = new Set(["PLANNING", "DRAFTED", "REJECTED", "FAILED", "EXPIRED", "CANCELLED", "SUPERSEDED",
  "AWAITING_APPROVAL", "CONFIRMING", "DISPATCHED", "UNKNOWN_NEEDS_RECONCILE", "SETTLED"]);
const dispatchStates = new Set(["QUEUED", "EFFECT_UNKNOWN", "SCHEDULED", "VERIFIED", "UNHEALTHY", "FAILED", "EXPIRED"]);
const draftActions = new Set(["preview", "cancel", "confirm"]);
const capabilityFields = ["read", "create", "preview", "cancel", "confirm"];
const descriptions = /^(?:(?:请)?(?:起草|拟定|创建)?(?:受控|非强制)?(?:重启|重新启动)(?:草稿|请求)?|(?:please )?(?:(?:draft|prepare|propose) (?:an? )?)?(?:controlled |graceful |non-forced )?(?:reboot|restart)(?: (?:for |of )?(?:the )?(?:selected|chosen) (?:device|terminal))?)[。！!?？.]?$/iu;
const ambiguous = /^(?:all|any|it|them|that(?: device)?|those(?: devices)?|this(?: device)?|selected(?: device)?|devices?)$|所有|全部|每台|每个|多台|多个|批量|任意|那台|这台|刚才|上一台/iu;

export class DraftRequestError extends Error {
  constructor(kind, status = 0, code = "") {
    super("草稿请求无法完成。");
    this.kind = kind;
    this.status = status;
    this.code = code;
  }
}

const reject = () => { throw new DraftRequestError("protocol"); };
const record = value => value !== null && typeof value === "object" && !Array.isArray(value);
const exactKeys = (value, keys) => record(value) && Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));
const positiveInteger = value => Number.isSafeInteger(value) && value > 0;
const sized = (value, max) => typeof value === "string" && value.length > 0 && !unsafeInput.test(value) &&
  new TextEncoder().encode(value).byteLength <= max;
const deviceID = value => sized(value, 100) && value !== "." && value !== ".." && /^[\p{L}\p{M}\p{N}._:-]+$/u.test(value);

export function isDraftUUID(value) {
  return typeof value === "string" && uuidPattern.test(value) && value !== "00000000-0000-0000-0000-000000000000";
}

function timestamp(value) {
  const match = typeof value === "string" && value.match(utcTime);
  if (!match) reject();
  const millis = Date.parse(value);
  if (!Number.isFinite(millis) || new Date(millis).toISOString().slice(0, 19) !== match[1]) reject();
  return { millis, canonical: match[1] + "." + (match[2] ?? "").padEnd(9, "0") };
}

function sameTime(first, second) {
  return timestamp(first).canonical === timestamp(second).canonical;
}

export function inspectDraftReason(value) {
  const reason = typeof value === "string" ? value.replace(goWhitespace, "") : "";
  const count = Array.from(reason).length;
  return { reason, count, valid: count >= 1 && count <= 240 && !control.test(value ?? "") };
}

export function draftCreateFields(value, description, byName = false) {
  if (typeof value !== "string" || typeof description !== "string" || unsafeInput.test(value + description)) return null;
  const target = value.trim();
  const input = description.trim();
  if (!sized(input, 512) || !descriptions.test(input) || !sized(target, byName ? 200 : 100) || ambiguous.test(target)) return null;
  if (byName) {
    return /^[\p{L}\p{M}\p{N} ._-]+$/u.test(target) ? { input, target_name: target } : null;
  }
  // Fleet IDs can be opaque names too. A UUID-shaped locator must be canonical.
  const looksLikeUUID = /^[a-fA-F0-9-]{36}$/.test(target);
  return deviceID(target) && (!looksLikeUUID || isDraftUUID(target)) ? { input, target_id: target } : null;
}

function parseDraft(value, expectedID) {
  if (!record(value) || !isDraftUUID(value.draft_id) || expectedID && value.draft_id !== expectedID ||
      value.action !== "controlled_reboot" || !["R1", "R2"].includes(value.risk) || !states.has(value.state) ||
      !positiveInteger(value.revision) || !Array.isArray(value.allowed_actions) ||
      value.allowed_actions.some(action => !draftActions.has(action)) ||
      new Set(value.allowed_actions).size !== value.allowed_actions.length) reject();

  const {
    draft_id, action, risk, state, revision, target, expires_at, proposal_expires_at, snapshot_sha256, proposal_sha256,
    reason_code, recovery_job_id, command_id, queued_at, dispatch_state, dispatch_expires_at, allowed_actions, operation_request_id,
  } = value;
  if (target !== undefined && (!exactKeys(target, ["device_id", "name", "platform"]) ||
      !deviceID(target.device_id) || !sized(target.name, 800) || !sized(target.platform, 32))) reject();
  if (operation_request_id !== undefined && !isDraftUUID(operation_request_id)) reject();
  if (risk === "R2" && (!operation_request_id || allowed_actions.length > 0)) reject();
  if ((snapshot_sha256 === undefined) !== (proposal_sha256 === undefined)) reject();
  if (snapshot_sha256 !== undefined && (state !== "DRAFTED" || !isSHA256(snapshot_sha256) || !isSHA256(proposal_sha256))) reject();
  if ((allowed_actions.includes("preview") || allowed_actions.includes("confirm")) &&
      (state !== "DRAFTED" || !target || !snapshot_sha256 || !expires_at || !proposal_expires_at)) reject();
  if (allowed_actions.includes("cancel") && !["DRAFTED", "PLANNING"].includes(state)) reject();
  for (const time of [expires_at, proposal_expires_at, queued_at, dispatch_expires_at]) {
    if (time !== undefined) timestamp(time);
  }
  if (reason_code !== undefined && (typeof reason_code !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(reason_code))) reject();
  if ([recovery_job_id, command_id, queued_at, dispatch_state, dispatch_expires_at].some(field => field !== undefined)) {
    if (!isDraftUUID(recovery_job_id) || !isDraftUUID(command_id) || !dispatchStates.has(dispatch_state) ||
        !["DISPATCHED", "UNKNOWN_NEEDS_RECONCILE", "SETTLED"].includes(state) || !proposal_expires_at) reject();
    verifyDispatchWindow(queued_at, dispatch_expires_at, proposal_expires_at);
  }
  return {
    draft_id, action, risk, state, revision, target, expires_at, proposal_expires_at, snapshot_sha256, proposal_sha256,
    reason_code, recovery_job_id, command_id, queued_at, dispatch_state, dispatch_expires_at, allowed_actions, operation_request_id,
  };
}

function verifyDispatchWindow(queuedAt, dispatchExpiresAt, proposalExpiresAt) {
  const start = timestamp(queuedAt).millis;
  const end = timestamp(dispatchExpiresAt).millis;
  if (end <= start || end - start > 120_000 ||
      proposalExpiresAt && end > timestamp(proposalExpiresAt).millis) reject();
}

async function sha256(bytes, crypto, signal) {
  if (!crypto?.subtle) reject();
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  signal.throwIfAborted();
  return Array.from(hash, byte => byte.toString(16).padStart(2, "0")).join("");
}

function parseObject(bytes) {
  try {
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    if (record(data)) return data;
  } catch {
    // Omit response text from errors.
  }
  return reject();
}

function inspectSnapshot(snapshot, draft) {
  if (!exactKeys(snapshot, ["schema_version", "draft_id", "action", "risk", "target", "parameters", "frozen_at",
      "expires_at", "proposal_expires_at", "proposal_sha256", "proposal_base64", "impact", "stop_conditions", "reconciliation"]) ||
      snapshot.schema_version !== 1 || snapshot.draft_id !== draft.draft_id || snapshot.action !== "controlled_reboot" ||
      snapshot.risk !== "R1" || !exactKeys(snapshot.parameters, ["force"]) || snapshot.parameters.force !== false ||
      !exactKeys(snapshot.target, ["device_id", "display_name", "platform", "project_id", "org_node_id",
        "enrollment_id", "enrollment_generation"]) ||
      snapshot.target.device_id !== draft.target.device_id || snapshot.target.display_name !== draft.target.name ||
      snapshot.target.platform !== draft.target.platform || !sized(snapshot.target.project_id, 64) ||
      !isSHA256(snapshot.target.org_node_id) || typeof snapshot.target.enrollment_id !== "string" ||
      !/^[1-9][0-9]{0,18}$/.test(snapshot.target.enrollment_id) ||
      !sameTime(snapshot.expires_at, draft.expires_at) || !sameTime(snapshot.proposal_expires_at, draft.proposal_expires_at) ||
      !sized(snapshot.impact, 512) || !sized(snapshot.reconciliation, 512) || !Array.isArray(snapshot.stop_conditions) ||
      !snapshot.stop_conditions.length || snapshot.stop_conditions.length > 6 ||
      !snapshot.stop_conditions.every(condition => sized(condition, 256))) reject();
  timestamp(snapshot.target.enrollment_generation);
  const frozen = timestamp(snapshot.frozen_at);
  const expires = timestamp(snapshot.expires_at);
  const proposalExpires = timestamp(snapshot.proposal_expires_at);
  if (expires.millis - frozen.millis !== 300_000 || proposalExpires.millis - frozen.millis !== 420_000 ||
      frozen.canonical.slice(20) !== expires.canonical.slice(20) ||
      frozen.canonical.slice(20) !== proposalExpires.canonical.slice(20)) reject();
}

async function checkedPreview(bytes, headers, draft, crypto, signal) {
  const snapshotSHA = headers.get("X-Jarvis-Snapshot-SHA256");
  const proposalSHA = headers.get("X-Jarvis-Proposal-SHA256");
  const proof = headers.get("X-Jarvis-Preview-Proof");
  if (!draft.target || !proofPattern.test(proof ?? "") || !isSHA256(snapshotSHA) || !isSHA256(proposalSHA) ||
      draft.snapshot_sha256 !== snapshotSHA || draft.proposal_sha256 !== proposalSHA ||
      await sha256(bytes, crypto, signal) !== snapshotSHA) reject();
  const snapshot = parseObject(bytes);
  inspectSnapshot(snapshot, draft);
  if (snapshot.proposal_sha256 !== proposalSHA) reject();

  let proposalBytes;
  try {
    proposalBytes = decodeMaterialBase64(snapshot.proposal_base64);
    if (encodeMaterialBase64(proposalBytes) !== snapshot.proposal_base64 ||
        await sha256(proposalBytes, crypto, signal) !== proposalSHA) reject();
    const proposal = parseObject(proposalBytes);
    if (!exactKeys(proposal, ["id", "device_id", "action", "reason", "expires_at", "evidence_refs"]) ||
        !isDraftUUID(proposal.id) || proposal.device_id !== draft.target.device_id || proposal.action !== "reboot" ||
        !sameTime(proposal.expires_at, snapshot.proposal_expires_at) || !sized(proposal.reason, 512) ||
        !Array.isArray(proposal.evidence_refs) || proposal.evidence_refs.length !== 1 ||
        proposal.evidence_refs[0] !== "jarvis:action-draft:" + draft.draft_id) reject();
  } catch (error) {
    signal.throwIfAborted();
    if (error instanceof DraftRequestError) throw error;
    reject();
  } finally {
    proposalBytes?.fill(0);
  }

  // Keep the proof out of the view. Neither original survives this call.
  return {
    proof,
    policy: controlledDraftPolicy(headers),
    view: {
      snapshotSHA, proposalSHA, frozenAt: snapshot.frozen_at, proposalExpiresAt: snapshot.proposal_expires_at,
      impact: snapshot.impact, stopConditions: snapshot.stop_conditions, reconciliation: snapshot.reconciliation,
    },
  };
}

// Size-check one branch before materializing the exact original bytes. Fetch
// can stream a body without Content-Length, and that stream is still bounded.
async function boundedBytes(response, max) {
  const length = response.headers.get("Content-Length");
  if (!response.body || length !== null && (!/^[0-9]+$/.test(length) || Number(length) > max)) {
    response.body?.cancel().catch(() => {});
    reject();
  }
  const reader = response.clone().body.getReader();
  let received = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      if (received > max) reject();
    }
  } catch (error) {
    reader.cancel().catch(() => {});
    response.body.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
  if (!received || length !== null && received !== Number(length)) {
    response.body.cancel().catch(() => {});
    reject();
  }
  return new Uint8Array(await response.arrayBuffer());
}

export function createAgentActionDraftClient(threadID, {
  read = globalThis.fetch, origin = globalThis.location?.origin, crypto = globalThis.crypto,
  now = () => performance.now(), timeout = 15000,
} = {}) {
  if (!isDraftUUID(threadID) || typeof origin !== "string") reject();
  const collection = base + threadID + "/action-drafts";
  const draftPath = draftID => {
    if (!isDraftUUID(draftID)) reject();
    return collection + "/" + draftID;
  };

  async function request(path, {
    signal, expected, body, key, max = 8192, unpack = parseObject,
  }) {
    const started = now();
    const active = AbortSignal.any([signal, AbortSignal.timeout(timeout)]);
    active.throwIfAborted();
    const headers = { Accept: "application/json" };
    if (body !== undefined) {
      if (typeof key !== "string" || !keyPattern.test(key)) reject();
      headers["Content-Type"] = "application/json";
      headers["Idempotency-Key"] = key;
    }
    try {
      const response = await read(path, {
        method: body === undefined ? "GET" : "POST", headers, mode: "same-origin", credentials: "same-origin",
        cache: "no-store", redirect: "error", body: body === undefined ? undefined : JSON.stringify(body), signal: active,
      });
      active.throwIfAborted();
      if (response.redirected || response.url !== origin + path || response.headers.get("Cache-Control") !== "no-store" ||
          response.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
        response.body?.cancel().catch(() => {});
        throw new DraftRequestError("protocol", response.status);
      }
      const bytes = await boundedBytes(response, response.ok ? max : 4096);
      try {
        if (!response.ok) {
          const code = parseObject(bytes).error;
          throw new DraftRequestError("server", response.status,
            typeof code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : "");
        }
        if (!expected.includes(response.status)) reject();
        return { data: await unpack(bytes, response.headers, active), started };
      } finally {
        bytes.fill(0);
      }
    } catch (error) {
      signal.throwIfAborted();
      if (error instanceof DraftRequestError) throw error;
      throw new DraftRequestError("transport");
    }
  }

  return {
    async list(signal) {
      const { data, started } = await request(collection, { signal, expected: [200], max: 256 * 1024 });
      if (!Array.isArray(data.drafts) || data.drafts.length > 100 ||
          !exactKeys(data.capabilities, capabilityFields) ||
          capabilityFields.some(field => typeof data.capabilities[field] !== "boolean") || !data.capabilities.read) reject();
      const drafts = data.drafts.map(value => parseDraft(value));
      if (new Set(drafts.map(draft => draft.draft_id)).size !== drafts.length) reject();
      return { drafts, capabilities: data.capabilities, clock: { millis: timestamp(data.server_time).millis, started } };
    },
    async get(draftID, signal) {
      const { data, started } = await request(draftPath(draftID), { signal, expected: [200] });
      return { draft: parseDraft(data, draftID), clock: { millis: timestamp(data.server_time).millis, started } };
    },
    async create(fields, id, signal) {
      const byName = Object.hasOwn(fields ?? {}, "target_name");
      if (!isDraftUUID(id) || !exactKeys(fields, ["input", byName ? "target_name" : "target_id"])) reject();
      const validated = draftCreateFields(byName ? fields.target_name : fields.target_id, fields.input, byName);
      if (!validated) reject();
      const { data } = await request(collection, { signal, expected: [200, 201, 202], key: id,
        body: { request_id: id, ...validated } });
      return parseDraft(data);
    },
    async preview(draft, signal) {
      if (!draft.allowed_actions.includes("preview")) reject();
      const { data } = await request(draftPath(draft.draft_id) + "/preview", {
        signal, expected: [200], max: MAX_ORIGINAL_BYTES,
        unpack: (bytes, headers, active) => checkedPreview(bytes, headers, draft, crypto, active),
      });
      return data;
    },
    async cancel(draft, key, signal) {
      if (!draft.allowed_actions.includes("cancel") || !positiveInteger(draft.revision)) reject();
      const { data } = await request(draftPath(draft.draft_id) + "/cancel", {
        signal, expected: [200], key, body: { expected_revision: draft.revision },
      });
      const cancelled = parseDraft(data, draft.draft_id);
      if (cancelled.state !== "CANCELLED" || cancelled.revision <= draft.revision) reject();
      return cancelled;
    },
    async confirm(draft, proof, input, key, signal, policy) {
      const { valid, reason } = inspectDraftReason(input);
      if (!draft.allowed_actions.includes("confirm") || !proofPattern.test(proof ?? "") || !valid ||
          !isSHA256(draft.snapshot_sha256) || !isSHA256(draft.proposal_sha256)) reject();
      const { data } = await request(draftPath(draft.draft_id) + "/confirm", {
        signal, expected: [202], key,
        body: { draft_id: draft.draft_id, snapshot_sha256: draft.snapshot_sha256, proposal_sha256: draft.proposal_sha256,
          preview_proof: proof, reason, confirmed: true, ...controlledDraftSubmitFields(policy) },
      });
      if (["AWAITING_APPROVAL", "AWAITING_CONFIRMATION"].includes(data.state)) {
        if (data.draft_id !== draft.draft_id || !isDraftUUID(data.request_id) || !positiveInteger(data.revision)) reject();
        return data;
      }
      if (data.draft_id !== draft.draft_id || data.state !== "DISPATCHED" || !positiveInteger(data.revision) ||
          data.revision <= draft.revision || !positiveInteger(data.gate_generation) ||
          !isDraftUUID(data.recovery_job_id) || !isDraftUUID(data.command_id)) reject();
      verifyDispatchWindow(data.queued_at, data.dispatch_expires_at, draft.proposal_expires_at);
      return data;
    },
  };
}

export function draftWindows(draft, clock, now = performance.now()) {
  const estimated = clock ? clock.millis + Math.max(0, now - clock.started) : Infinity;
  const timeLeft = value => value ? Math.max(0, Math.floor(timestamp(value).millis - estimated)) : 0;
  const confirm = timeLeft(draft.expires_at);
  const claim = timeLeft(draft.dispatch_expires_at);
  return { confirm, claim, claimable: draft.dispatch_state === "QUEUED" && claim > 2000 };
}

export function createDraftRequestScope() {
  let ticket;
  let proof;
  return {
    begin() {
      if (ticket) return null;
      ticket = new AbortController();
      return ticket;
    },
    has: active => ticket === active && !active.signal.aborted,
    finish(active) {
      if (ticket === active) ticket = undefined;
    },
    setProof(value) { proof = value; },
    proof: () => proof,
    reset() {
      ticket?.abort();
      ticket = undefined;
      proof = undefined;
    },
  };
}

export function draftReadbackDisposition(attempt, draft, clock, retryAllowed, now = performance.now()) {
  if (!attempt || draft.draft_id !== attempt.draftID || draft.state !== "DRAFTED") return "closed";
  if (attempt.revision !== draft.revision || attempt.snapshotSHA !== draft.snapshot_sha256 ||
      attempt.proposalSHA !== draft.proposal_sha256 || !draftWindows(draft, clock, now).confirm) return "closed";
  return retryAllowed && draft.allowed_actions.includes("confirm") ? "retry" : "review";
}

export function confirmationReasonTag(reason, signal) {
  return sha256(new TextEncoder().encode(reason), globalThis.crypto, signal);
}
