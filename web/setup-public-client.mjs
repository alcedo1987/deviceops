const root = "/setup/api";
const validPlatform = value => ["windows", "macos", "linux", "android"].includes(value);
const uuid = value => typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value) &&
  value !== "00000000-0000-0000-0000-000000000000";
const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const token = value => typeof value === "string" && /^[A-Za-z0-9_-]{43,64}$/.test(value);
const text = (value, max) => typeof value === "string" && value.length > 0 && value.length <= max && !/\p{Cc}/u.test(value);
const date = value => typeof value === "string" && Number.isFinite(Date.parse(value));
const stage = value => ["pull", "verify", "install", "pending", "complete", "failed"].includes(value);
const priorStage = value => ["pull", "verify", "install", "pending"].includes(value);
const requestOptions = { mode: "same-origin", credentials: "omit", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer" };

export function normalizeSetupCode(value) {
  const shape = "[23456789ABCDEFGHJKMNPQRSTVWXYZ]{3}";
  if (typeof value !== "string" || !new RegExp("^" + shape + "-?" + shape + "$", "i").test(value)) return null;
  return value.toUpperCase().replace("-", "");
}

export function suggestedPlatform(value) {
  const platform = String(value ?? "").toLowerCase();
  if (platform.includes("android")) return "android";
  if (platform.includes("mac")) return "macos";
  if (platform.includes("linux") && !platform.includes("iphone") && !platform.includes("ipad")) return "linux";
  if (platform.includes("windows")) return "windows";
  return "";
}

export class SetupPublicError extends Error {
  constructor(status = 0, retryAfter = 0) {
    super("SETUP_PUBLIC_REQUEST_FAILED");
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

async function checkedFetch(path, options, perform) {
  let response;
  try {
    response = await perform(root + path, { ...requestOptions, ...options });
  } catch {
    throw new SetupPublicError();
  }
  if (!response.ok) {
    const retryHeader = response.headers.get("Retry-After");
    const seconds = /^[1-9][0-9]{0,3}$/.test(retryHeader ?? "") ? Math.min(120, Number(retryHeader)) : 30;
    throw new SetupPublicError(response.status, response.status === 429 ? seconds : 0);
  }
  if (!/(?:^|,\s*)no-store(?:,|$)/i.test(response.headers.get("Cache-Control") ?? "")) throw new SetupPublicError();
  return response;
}

async function getJSON(path, options, perform) {
  const response = await checkedFetch(path, options, perform);
  if (!/^application\/json(?:;|$)/i.test(response.headers.get("Content-Type") ?? "")) throw new SetupPublicError();
  try { return await response.json(); } catch { throw new SetupPublicError(); }
}

export async function redeemSetup({ requestID, code, platform }, signal, perform = fetch) {
  const normalized = normalizeSetupCode(code);
  if (!uuid(requestID) || !normalized || !validPlatform(platform)) throw new SetupPublicError(400);
  const reply = await getJSON("/redeem", { method: "POST", signal, headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ request_id: requestID, code: normalized, platform }) }, perform);
  if (reply?.processed === true) throw new SetupPublicError(409);
  const id = reply?.install_session_id;
  const kit = reply?.kit;
  if (!uuid(id) || reply.platform !== platform || !date(reply.expires_at) || !token(reply.read_token) ||
      !text(kit?.name, 255) || !text(kit.version, 128) || !digest(kit.sha256) ||
      !Number.isSafeInteger(kit.size) || kit.size < 1 || kit.size > 100 * 1024 * 1024) throw new SetupPublicError();
  const base = { id, platform, kit, expiresAt: Date.parse(reply.expires_at), readToken: reply.read_token };
  if (platform === "android") {
    if (!token(reply.artifact_token) || !token(reply.pairing_ticket) || reply.handoff_token) throw new SetupPublicError();
    return { ...base, artifactToken: reply.artifact_token, pairingTicket: reply.pairing_ticket };
  }
  if (!token(reply.handoff_token) || reply.pairing_ticket || reply.artifact_token) throw new SetupPublicError();
  return { ...base, handoffToken: reply.handoff_token };
}

export async function readSetupStatus(session, signal, perform = fetch) {
  if (!uuid(session?.id) || !token(session.readToken)) throw new SetupPublicError(400);
  const result = await getJSON("/status/" + session.id, { signal, headers: { Authorization: "Bearer " + session.readToken } }, perform);
  const row = result?.session;
  if (row?.install_session_id !== session.id || !stage(row.stage) ||
      row.stage === "complete" && (!date(row.approved_at) || !date(row.first_heartbeat_at) ||
        Date.parse(row.first_heartbeat_at) < Date.parse(row.approved_at)) ||
      row.stage === "failed" && row.last_stage != null && !priorStage(row.last_stage)) {
    throw new SetupPublicError();
  }
  const failure = row.stage === "failed" && Array.isArray(result.events) ?
    result.events.findLast(event => event?.stage_after === "failed" && priorStage(event.stage_before)) : undefined;
  return { stage: row.stage, approved: date(row.approved_at), lastStage: row.last_stage ?? failure?.stage_before };
}

export function pairingReceipt(session) {
  if (session?.platform !== "android" || !uuid(session.id) || !token(session.pairingTicket)) return null;
  return JSON.stringify({ install_session_id: session.id, pairing_ticket: session.pairingTicket });
}

function attachmentFilename(response, fallback) {
  const header = response.headers.get("Content-Disposition") ?? "";
  if (!/^attachment(?:;|$)/i.test(header)) throw new SetupPublicError();
  return /;\s*filename="?([A-Za-z0-9][A-Za-z0-9_.-]{0,99})"?(?:;|$)/i.exec(header)?.[1] ?? fallback;
}

async function boundedBlob(response, cap, expected) {
  const length = Number(response.headers.get("Content-Length"));
  if (length > cap || (length > 0 && expected != null && length !== expected) || !response.body) throw new SetupPublicError();
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > cap) throw new SetupPublicError();
      chunks.push(value);
    }
  } catch {
    try { await reader.cancel(); } catch { /* Connection already ended. */ }
    throw new SetupPublicError();
  } finally {
    reader.releaseLock();
  }
  if (!total || (expected != null && total !== expected)) throw new SetupPublicError();
  return new Blob(chunks, { type: "application/octet-stream" });
}

export async function downloadSetupMaterial(session, signal, perform = fetch, crypto = globalThis.crypto) {
  if (!uuid(session?.id) || !validPlatform(session.platform)) throw new SetupPublicError(400);
  const desktop = session.platform !== "android";
  if (!token(desktop ? session.handoffToken : session.artifactToken)) throw new SetupPublicError(400);
  const response = await checkedFetch(desktop ? "/handoff" : "/artifact", {
    method: "POST", signal,
    ...(desktop ? {
      headers: { Authorization: "Bearer " + session.handoffToken, "Content-Type": "application/json" },
      body: JSON.stringify({ install_session_id: session.id }),
    } : {
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ install_session_id: session.id, token: session.artifactToken }),
    }),
  }, perform);
  const filename = attachmentFilename(response, desktop ? "deviceops-setup.json" : "deviceops-install.apk");
  if (desktop ? filename !== "deviceops-setup.json" : !/\.apk$/i.test(filename)) throw new SetupPublicError();
  const bytes = await boundedBlob(response, desktop ? 256 * 1024 : session.kit.size, desktop ? undefined : session.kit.size);
  if (!desktop) {
    if (!crypto?.subtle) throw new SetupPublicError();
    const sum = await crypto.subtle.digest("SHA-256", await bytes.arrayBuffer());
    const hex = Array.from(new Uint8Array(sum), byte => byte.toString(16).padStart(2, "0")).join("");
    if (hex !== session.kit.sha256) throw new SetupPublicError();
  }
  return { filename, bytes };
}
