import assert from "node:assert/strict";
import test from "node:test";
import { projectReportingPlan, projectReportingResult, reportingField } from "./reporting-query-card.mjs";
import { deviceGroupHref, deviceGroupRows, deviceQueryConditions,
  deviceUnknownPlatformHref, deviceUnknownPlatformNote } from "./device-query-card.mjs";

const project = {field: "project_id", op: "eq", value: "project-id"};
const node = {field: "org_node_id", op: "eq", value: "a".repeat(64)};
const online = {field: "status", op: "eq", value: "online"};
const oldPlatform = {field: "platform", op: "eq", value: "windows"};

test("renders one clearable organization condition and localized provenance without showing internal IDs", () => {
  const filters = [project, node, online, oldPlatform];
  const display = {conditions: [{...project, origin: "inherited"}, {...online, origin: "inherited"}, {...oldPlatform, origin: "replaced"}],
    organization: {project_name: "合成项目", org_path: ["华东", "一组"]}};
  assert.deepEqual(deviceQueryConditions({filters}, display), [
    {field: "org_node_id", title: "组织", value: "合成项目 · 华东 / 一组", origin: "继承自上一轮"},
    {field: "status", title: "设备状态", value: "在线", origin: "继承自上一轮"},
    {field: "platform", title: "系统平台", value: "Windows", origin: "替换"},
  ]);
});

test("group distribution keeps unknown, sorts by count, adds only zero placeholders, and replaces row dimensions safely", () => {
  const result = {columns: [{field: "platform"}, {field: "device_count"}], filters: [online],
    rows: [{platform: "windows", device_count: 1}, {platform: "unknown", device_count: 3}]};
  const { fields, rows } = deviceGroupRows(result);
  assert.deepEqual(fields, ["platform"]);
  assert.deepEqual(rows.slice(0, 2).map(row => row.platform), ["unknown", "windows"]);
  assert.equal(rows.reduce((acc, row) => acc + row.device_count, 0), 4);
  const href = new URL(deviceGroupHref([online, oldPlatform], fields, rows[0]), "https://fixture.invalid");
  assert.deepEqual(Object.fromEntries(href.searchParams), {view: "devices", status: "online", platform: "unknown"});
  assert.equal(deviceGroupHref([online], ["platform"], {platform: "https://example.invalid/"}), null);
});

test("unknown note uses observed platform groups and distinguishes an explicit platform filter", () => {
  const result = {columns: [{field: "platform"}, {field: "device_count"}], filters: [], has_more: false,
    totals: {device_count: 39}, rows: [{platform: "unknown", device_count: 39}]};
  assert.match(deviceUnknownPlatformNote(result), /^本次范围内的设备均归入“未上报或其他”。/);
  const filtered = {...result, filters: [{field: "platform", op: "eq", value: "unknown"}]};
  assert.match(deviceUnknownPlatformNote(filtered), /^本次按“未上报或其他”筛选。/);
  assert.doesNotMatch(deviceUnknownPlatformNote(filtered), /均归入/u);
  const known = {...result, rows: [{platform: "windows", device_count: 39}]};
  assert.equal(deviceGroupRows(known).rows.find(row => row.platform === "unknown").device_count, 0);
  assert.equal(deviceUnknownPlatformNote(known), null);
  assert.equal(deviceUnknownPlatformNote({...result, columns: [{field: "device_count"}], rows: []}), null);
  assert.equal(deviceUnknownPlatformNote({...result, totals: {device_count: 0}, rows: []}), null);

  const mixed = {...result, columns: [...result.columns, {field: "status"}], rows: [
    {platform: "windows", status: "online", device_count: 36},
    {platform: "unknown", status: "online", device_count: 1},
    {platform: "unknown", status: "offline", device_count: 2},
  ]};
  assert.match(deviceUnknownPlatformNote(mixed), /^“未上报或其他”包含/u);
  assert.doesNotMatch(deviceUnknownPlatformNote(mixed), /均归入/u);
  assert.match(deviceUnknownPlatformNote({...mixed, rows: mixed.rows.slice(1), totals: {device_count: 3}}), /均归入/u);
});

test("unknown downlink carries every filter and adds a status only for the selected combined group", () => {
  const name = {field: "name", op: "contains", value: "甲 & 乙"};
  const id = {field: "device_id", op: "eq", value: "device-1"};
  const filters = [project, node, name, id];
  const result = {filters};
  const query = {filters: [id, name, project, node]};
  const params = href => Object.fromEntries(new URL(href, "https://fixture.invalid").searchParams);
  const expected = {view: "devices", project_id: project.value, org_node_id: node.value,
    name_contains: name.value, device_id_eq: id.value, platform: "unknown"};
  assert.deepEqual(params(deviceUnknownPlatformHref(result, query)), expected);
  assert.deepEqual(
    params(deviceUnknownPlatformHref(result, query, ["status", "platform"], {platform: "unknown", status: "offline"})),
    {...expected, status: "offline"}
  );
  const statusFiltered = {filters: [...filters, online]};
  assert.deepEqual(params(deviceUnknownPlatformHref(statusFiltered, statusFiltered)), {...expected, status: "online"});
  assert.equal(deviceUnknownPlatformHref(statusFiltered, statusFiltered, ["status", "platform"],
    {platform: "unknown", status: "offline"}), null);
});

test("unknown downlink is omitted when the effective filter is missing, incompatible, or unrepresentable", () => {
  for (const [filters, planned] of [
    [[online], []],
    [[], [online]],
    [[oldPlatform], [oldPlatform]],
    [[node], [node]],
    [[project, project], [project, project]],
    [[{...online, value: "other"}], [{...online, value: "other"}]],
    [[{field: "device_id", op: "eq", value: "../outside"}], [{field: "device_id", op: "eq", value: "../outside"}]],
    [[{field: "label", op: "eq", value: "lab"}], [{field: "label", op: "eq", value: "lab"}]],
  ]) {
    assert.equal(deviceUnknownPlatformHref({filters}, {filters: planned}), null);
  }
  assert.equal(deviceUnknownPlatformHref({filters: []}, {}), null);
});

test("delivery groups may overlap on device count and still require exact safe result columns", () => {
  const dataset = "delivery.device_outcomes";
  const id = "b8132e25-d40a-4f87-9ed4-f83f59daaa19";
  const plan = projectReportingPlan({dataset_id: dataset, dataset_version: 1, action: "aggregate", filters: [],
    group_by: ["outcome_status"], metrics: ["outcome_count", "device_count"], limit: 20});
  assert.ok(plan);
  const columns = ["outcome_status", "outcome_count", "device_count"].map(field => {
    const {label, unit} = reportingField(field);
    return {field, label, ...(unit ? {unit} : {})};
  });
  const result = {query_id: id, dataset_id: dataset, dataset_version: 1, metric_version: 1, result_status: "READY",
    observed_at: "2026-12-05T10:00:00Z", filters: [], totals: {outcome_count: 4, device_count: 2}, columns,
    rows: [{outcome_status: "installed", outcome_count: 2, device_count: 2},
      {outcome_status: "install_failed", outcome_count: 2, device_count: 2}], has_more: false};
  assert.equal(projectReportingResult(result, plan, id), result);
  assert.equal(projectReportingResult({...result, has_more: true}, plan, id), null);
  assert.equal(projectReportingResult({...result, query_id: "unexpected"}, plan, id), null);
  assert.equal(projectReportingResult({...result, totals: {...result.totals, outcome_count: 5}}, plan, id), null);
  assert.equal(projectReportingResult({...result, rows: [{...result.rows[0], file_url: "secret"}, result.rows[1]]}, plan, id), null);
  assert.equal(projectReportingResult({...result, rows: [result.rows[0], result.rows[0]]}, plan, id), null);
});
