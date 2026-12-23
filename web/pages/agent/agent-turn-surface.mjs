import { reportingDataset } from "./reporting-query-card.mjs";

export const jarvisSurfaceVersion = "1.0";
export const jarvisSurfaceCatalog = "deviceops:jarvis.console.v1";

function exactRecord(value, keys) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype) return false;
  const actual = Reflect.ownKeys(value);
  return actual.length === keys.length && keys.every(key => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor && Object.hasOwn(descriptor, "value") && descriptor.enumerable;
  });
}

function boundedArray(value, max) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype ||
      value.length < 1 || value.length > max || Reflect.ownKeys(value).length !== value.length + 1) return null;
  const entries = [];
  for (let index = 0; index < value.length; index++) {
    const entry = Object.getOwnPropertyDescriptor(value, index);
    if (!entry?.enumerable || !Object.hasOwn(entry, "value")) return null;
    entries.push(entry.value);
  }
  return entries;
}

function expectedComponent(turn) {
  if (turn.masked || turn.status !== "completed") return null;
  if (turn.turn_kind === "remote_select" && turn.result_payload) return "DeviceCandidatePicker";
  if (turn.turn_kind === "clarify" && turn.display?.clarify_kind === "organization") return "OrganizationClarification";
  if (turn.turn_kind === "query" && turn.result_payload) {
    const reporting = reportingDataset(turn.dataset_id);
    if (reporting) return reporting.component;
    return turn.normalized_query.action === "aggregate" ? "DeviceSummaryCard" : "DeviceResultTable";
  }
  return null;
}

function turnReference(value, ordinal) {
  return exactRecord(value, ["ordinal"]) && value.ordinal === ordinal;
}

function validCreate(frame, component, surfaceId, ordinal) {
  if (!exactRecord(frame, ["version", "createSurface"]) || frame.version !== jarvisSurfaceVersion) return false;
  const creation = frame.createSurface;
  if (!exactRecord(creation, ["surfaceId", "catalogId", "sendDataModel", "components", "dataModel"]) ||
      creation.surfaceId !== surfaceId || creation.catalogId !== jarvisSurfaceCatalog ||
      creation.sendDataModel !== false) return false;
  const entry = boundedArray(creation.components, 1)?.[0];
  return exactRecord(entry, ["id", "component", "turn"]) && entry.id === "root" && entry.component === component &&
    exactRecord(entry.turn, ["@path"]) && entry.turn["@path"] === "/turn" &&
    exactRecord(creation.dataModel, ["turn"]) && turnReference(creation.dataModel.turn, ordinal);
}

// A response can select one registered renderer of the sibling DTO. Optional
// lifecycle frames are confined to this response and can only refer to the
// same immutable DTO. No arbitrary values, actions, URLs or trees cross.
export function verifyJarvisTurnSurface(value, turn) {
  const component = expectedComponent(turn);
  if (!component) return null;
  const frames = Array.isArray(value) ? boundedArray(value, 4) : [value];
  const surfaceId = "jarvis-turn-" + turn.id;
  if (!frames || !validCreate(frames[0], component, surfaceId, turn.ordinal)) return null;

  for (let index = 1; index < frames.length; index++) {
    const frame = frames[index];
    if (exactRecord(frame, ["version", "updateDataModel"]) && frame.version === jarvisSurfaceVersion) {
      const update = frame.updateDataModel;
      if (!exactRecord(update, ["surfaceId", "path", "value"]) || update.surfaceId !== surfaceId ||
          update.path !== "/turn" || !turnReference(update.value, turn.ordinal)) return null;
      continue;
    }
    if (exactRecord(frame, ["version", "deleteSurface"]) && frame.version === jarvisSurfaceVersion &&
        exactRecord(frame.deleteSurface, ["surfaceId"]) && frame.deleteSurface.surfaceId === surfaceId) {
      // Even a valid delete leaves only the plain read-only DTO fallback.
      return null;
    }
    return null;
  }
  return component;
}
