const layouts = {
  canary: { catalogId: "deviceops:jarvis.canary.readonly.v1", component: "CanaryReview", path: "/review" },
  catalog: { catalogId: "deviceops:jarvis.catalog.readonly.v1", component: "SignedCatalog", path: "/catalog" },
};

export const validReviewID = v => typeof v === "string" && /^[a-z0-9][a-z0-9_.-]{0,79}$/.test(v);
const sha = v => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const ordinal = n => integer(n, 1, Number.MAX_SAFE_INTEGER);
const exact = (value, fields) => value && typeof value === "object" && !Array.isArray(value) &&
  Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
const oneOf = (value, allowed) => allowed.includes(value);
const second = v => typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) && Number.isFinite(Date.parse(v));
const refs = ["id", "revision", "sha256"];
const scopeFields = ["environment", "tenant", "track", "profile"];
const isScope = s => exact(s, scopeFields) && oneOf(s.environment, ["lab", "offline"]) &&
  [s.tenant, s.track, s.profile].every(validReviewID);
const sameScope = (a, b) => scopeFields.every(k => a[k] === b[k]);
export const validReference = r => r && validReviewID(r.id) && ordinal(r.revision) && sha(r.sha256);
export const belongsTo = (value, reference) => refs.every(key => value?.[key] === reference?.[key]);

function isEntry(e) {
  return exact(e, [...refs, "sequence", "role", "scope", "signer", "schema", "notBefore", "expiresAt",
    "pairSha256", "floor", "state", "objects", "canReadOriginal"]) && validReference(e) &&
    ordinal(e.sequence) && integer(e.floor, 0, e.sequence) && validReviewID(e.signer) && isScope(e.scope) &&
    oneOf(e.role, ["candidate", "forward", "rollback"]) && oneOf(e.schema, [
      "deviceops.p5.wp1.release-manifest.v1", "deviceops.p5.m3.release.v1"]) &&
    (e.sequence === e.floor ? e.state === "AT_FLOOR" : e.state === "VERIFIED_CANDIDATE") &&
    second(e.notBefore) && second(e.expiresAt) && Date.parse(e.notBefore) < Date.parse(e.expiresAt) &&
    sha(e.pairSha256) && typeof e.canReadOriginal === "boolean" &&
    Array.isArray(e.objects) && e.objects.length > 0 && e.objects.length <= 99 && e.objects.every(o =>
      exact(o, ["kind", "sha256", "byteCount"]) && typeof o.kind === "string" &&
      /^[a-z0-9-]{1,80}(\/[a-z0-9_.-]{1,80}){0,2}$/.test(o.kind) && sha(o.sha256) &&
      integer(o.byteCount, 0, Number.MAX_SAFE_INTEGER));
}

const batchKeys = ["id", "frozen", "claimed", "effect", "receipts", "observed", "healthy", "unknown", "missing",
  "maxConcurrent", "budget", "minimumCoveragePercent", "minimumHealthyPercent", "observationWindowSeconds", "state"];
function isBatch(b) {
  return exact(b, batchKeys) && validReviewID(b.id) && integer(b.frozen, 1, 64) &&
    integer(b.claimed, 0, b.frozen) && integer(b.effect, 0, b.claimed) && integer(b.receipts, 0, b.effect) &&
    integer(b.observed, 0, b.receipts) && integer(b.healthy, 0, b.observed) && integer(b.unknown, 0, b.claimed) &&
    b.unknown === b.claimed - b.receipts && b.missing === b.frozen - b.observed &&
    integer(b.budget, 1, b.frozen) && integer(b.maxConcurrent, 1, b.budget) &&
    integer(b.minimumCoveragePercent, 1, 100) && integer(b.minimumHealthyPercent, 1, 100) &&
    integer(b.observationWindowSeconds, 1, 300) && oneOf(b.state, ["PENDING", "WAITING_PRIOR", "VERIFIED", "HOLD"]);
}

function isPlan(p) {
  if (!exact(p, [...refs, "scope", "catalog", "rollback", "batches", "state", "canReadOriginal"]) ||
    !validReference(p) || !isScope(p.scope) || !isEntry(p.catalog) || !isEntry(p.rollback) ||
    !sameScope(p.scope, p.catalog.scope) || !sameScope(p.scope, p.rollback.scope) ||
    p.catalog.role !== "forward" || p.rollback.role !== "rollback" ||
    p.catalog.sequence !== p.catalog.floor || p.rollback.sequence <= p.catalog.floor ||
    p.catalog.floor !== p.rollback.floor || typeof p.canReadOriginal !== "boolean" ||
    p.canReadOriginal !== p.catalog.canReadOriginal || p.canReadOriginal !== p.rollback.canReadOriginal ||
    !Array.isArray(p.batches) || p.batches.length < 1 || p.batches.length > 32 ||
    !p.batches.every(isBatch) || new Set(p.batches.map(b => b.id)).size !== p.batches.length) return false;
  let prior = true;
  for (const b of p.batches) {
    const complete = b.claimed <= b.budget && b.unknown === 0 && b.observed === b.healthy &&
      b.observed * 100 >= b.minimumCoveragePercent * b.frozen && b.healthy * 100 >= b.minimumHealthyPercent * b.frozen;
    const state = !prior && b.claimed === 0 ? "WAITING_PRIOR" : prior && complete ? "VERIFIED" :
      (!prior || b.claimed > 0) ? "HOLD" : "PENDING";
    if (b.state !== state) return false;
    prior = prior && state === "VERIFIED";
  }
  return p.state === (p.batches.some(b => b.state === "HOLD") ? "HOLD" : prior ? "VERIFIED" : "PENDING");
}

export function validateReviewIndex(value) {
  if (!exact(value, ["catalog", "plans"]) || !Array.isArray(value.catalog) || value.catalog.length > 256 ||
    !value.catalog.every(isEntry) || !Array.isArray(value.plans) || value.plans.length > 128 ||
    !value.plans.every(r => exact(r, refs) && validReference(r))) throw new Error("发布评审目录格式无效");
  return value;
}

function componentFor({ component, path }) {
  return { id: "root", component, data: { "@path": path } };
}

export function releaseSpecification(view) {
  const { catalogId, component, path } = layouts[view];
  return {
    $schema: "https://json-schema.org/draft/2020-12/schema", $id: catalogId, catalogId, protocolVersion: "1.0",
    title: "DeviceOps " + component, functions: {},
    components: { [component]: {
      type: "object", properties: { component: { const: component }, data: {
        type: "object", properties: { "@path": { const: path } }, required: ["@path"], additionalProperties: false,
      } }, required: ["component", "data"], allowedParents: ["Surface"],
    } }, $defs: { anyComponent: { $ref: "#/components/" + component }, anyFunction: false },
  };
}

export function releaseSurface(view, data) {
  const layout = layouts[view];
  return { version: "1.0", createSurface: { surfaceId: "release-" + view, catalogId: layout.catalogId,
    sendDataModel: false, components: [componentFor(layout)], dataModel: { [layout.path.slice(1)]: data } } };
}

export function bindReleaseSurface(view, message) {
  const layout = layouts[view];
  const surface = message?.createSurface;
  const model = surface?.dataModel;
  const key = layout.path.slice(1);
  if (!exact(message, ["version", "createSurface"]) || message.version !== "1.0" ||
    !exact(surface, ["surfaceId", "catalogId", "sendDataModel", "components", "dataModel"]) ||
    surface.surfaceId !== "release-" + view || surface.catalogId !== layout.catalogId ||
    surface.sendDataModel !== false || JSON.stringify(surface.components) !== JSON.stringify([componentFor(layout)]) ||
    !exact(model, [key]) || !(view === "canary" ? isPlan : isEntry)(model[key])) {
    throw new Error("发布评审 A2UI 数据契约不匹配");
  }
  return model[key];
}
