import assert from "node:assert/strict";
import { test } from "node:test";
import { verifyJarvisTurnSurface } from "./agent-turn-surface.mjs";

const turn = Object.freeze({id: "2a111111-1111-4111-8111-111111111111", ordinal: 1,
  status: "completed", turn_kind: "remote_select", result_payload: {}});
function surface(current = turn, component = "DeviceCandidatePicker") {
  return {version: "1.0", createSurface: {surfaceId: "jarvis-turn-" + current.id, catalogId: "deviceops:jarvis.console.v1",
    sendDataModel: false, components: [{id: "root", component, turn: {"@path": "/turn"}}],
    dataModel: {turn: {ordinal: current.ordinal}}}};
}

test("Jarvis surface adapters map the fixed catalog to the independently verified DTO", () => {
  assert.equal(verifyJarvisTurnSurface(surface(), turn), "DeviceCandidatePicker");
  const summary = {...turn, turn_kind: "query", normalized_query: {action: "aggregate"}};
  const detail = {...summary, normalized_query: {action: "list"}};
  const clarification = {...turn, turn_kind: "clarify", display: {clarify_kind: "organization", options: [{}]}};
  const intent = {...turn, turn_kind: "clarify", display: {clarify_kind: "intent", choices: [{}]}};
  assert.equal(verifyJarvisTurnSurface(surface(summary, "DeviceSummaryCard"), summary), "DeviceSummaryCard");
  assert.equal(verifyJarvisTurnSurface(surface(detail, "DeviceResultTable"), detail), "DeviceResultTable");
  assert.equal(verifyJarvisTurnSurface(surface(clarification, "OrganizationClarification"), clarification), "OrganizationClarification");
  assert.equal(verifyJarvisTurnSurface(surface(intent, "OrganizationClarification"), intent), null);
  assert.equal(verifyJarvisTurnSurface(surface(), {...turn, masked: true}), null);
});

test("invalid surface variants fall back without yielding untrusted components or actions", () => {
  for (const mutate of [
    value => { value.version = "0.9"; },
    value => { value.createSurface.catalogId = "external"; },
    value => { value.createSurface.surfaceId = "other"; },
    value => { value.createSurface.sendDataModel = true; },
    value => { value.createSurface.components.push(structuredClone(value.createSurface.components[0])); },
    value => { value.createSurface.components[0].component = "UnknownWidget"; },
    value => { value.createSurface.components[0].component = "DeviceSummaryCard"; },
    value => { value.createSurface.components[0].action = {url: "javascript:alert(1)"}; },
    value => { value.createSurface.components[0].turn["@path"] = "/turn/secret"; },
    value => { value.createSurface.dataModel.turn.ordinal = 2; },
    value => { Object.setPrototypeOf(value.createSurface.dataModel.turn, {ordinal: 1}); },
    value => { Object.defineProperty(value.createSurface, "__proto__", {value: {}, enumerable: true}); },
    value => { Object.defineProperty(value.createSurface.components, "0", {get() { throw new Error("untrusted"); }}); },
    value => { value.createSurface.dataModel.turn.html = "<img onerror='alert(1)'>"; },
    value => { value.updateDataModel = {path: "/secret"}; },
  ]) {
    const candidate = surface();
    mutate(candidate);
    assert.equal(verifyJarvisTurnSurface(candidate, turn), null);
  }
});

test("bounded lifecycle only rebinds the same approved DTO and deletes to read-only", () => {
  const initial = surface();
  const surfaceId = initial.createSurface.surfaceId;
  const update = {version: "1.0", updateDataModel: {surfaceId, path: "/turn", value: {ordinal: turn.ordinal}}};
  const remove = {version: "1.0", deleteSurface: {surfaceId}};
  assert.equal(verifyJarvisTurnSurface([initial, update], turn), "DeviceCandidatePicker");
  assert.equal(verifyJarvisTurnSurface([initial, update, remove], turn), null);
  assert.equal(verifyJarvisTurnSurface([initial, update, update, update, update], turn), null);
  assert.equal(verifyJarvisTurnSurface([update], turn), null);
  assert.equal(verifyJarvisTurnSurface([initial, initial], turn), null);
  assert.equal(verifyJarvisTurnSurface([initial, remove, update], turn), null);
  assert.equal(verifyJarvisTurnSurface([initial, {...update, version: "0.9"}], turn), null);
  for (const invalid of [
    {surfaceId: "other"},
    {path: "/turn/secret"},
    {value: {ordinal: 7}},
    {value: {ordinal: turn.ordinal, url: "javascript:alert(1)"}},
  ]) {
    const bad = {version: "1.0", updateDataModel: {...update.updateDataModel, ...invalid}};
    assert.equal(verifyJarvisTurnSurface([initial, bad], turn), null);
  }
});
