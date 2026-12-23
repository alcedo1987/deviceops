import assert from "node:assert/strict";
import test from "node:test";
import {
  batchLabelDevices, buildBatchLabelPayload, buildLabelKeyPayload, buildOrganizationPath, buildProjectPayload,
  canReadOrganization, canWriteOrganization, deleteLabelValue, deleteProject, loadLabelKeys, loadProjects,
  organizationDimensionLabel, organizationNodeName, organizationQuery, registerOrganizationPath, saveLabelValue,
} from "./organization-data.mjs";

const keys = [
  { key: "region", kind: "dimension", controlled: true },
  { key: "zone", kind: "dimension", controlled: true },
  { key: "owner", kind: "free", controlled: true },
  { key: "department", kind: "dimension", controlled: false },
];
const project = { id: "region / Ops", display_name: "合成运维", dimensions: ["region", "zone", "department"] };
const labels = new Map([["region", ["华南", "华东"]], ["zone", ["A"]], ["department", ["部门一"]]]);
const path = [{ key: "region", value: "华南" }, { key: "zone", value: "A" }];
const signal = new AbortController().signal;

test("organization permissions distinguish tree, global catalog reads, and writes", () => {
  const tree = "device.organization.read";
  const node = { global: false, nodes: [{ project_id: "fixture", node_id: "a".repeat(64), descendants: true }] };
  const global = { global: true, nodes: [] };
  const restricted = { identity: { actions: [tree], scopes: { [tree]: node } } };
  const reader = { identity: { actions: [tree, "catalog.read"], scopes: { [tree]: node, "catalog.read": global } } };
  const manager = { identity: { actions: [tree, "catalog.read", "catalog.write"], scopes: {
    [tree]: node, "catalog.read": global, "catalog.write": global,
  } } };
  assert.equal(canReadOrganization(restricted), true);
  assert.equal(canReadOrganization(restricted, "labels"), false);
  assert.equal(canReadOrganization(reader, "dimensions"), true);
  assert.equal(canWriteOrganization(reader), false);
  assert.equal(canWriteOrganization(manager), true);
  assert.equal(canReadOrganization({ ...manager, modules: { profileOnly: true } }), false);
  assert.equal(canWriteOrganization({ identity: { role: "admin", scope_mode: "global" } }), false);
});

test("prebuilding enforces a nonempty consecutive controlled path without Cartesian products", async () => {
  const body = buildOrganizationPath(project, path, keys, labels);
  assert.deepEqual(body, { project_id: project.id, path });
  assert.deepEqual(buildOrganizationPath(project, path.slice(0, 1), keys, labels).path, path.slice(0, 1));
  for (const invalid of [[], [path[1]], [...path].reverse(), [{ ...path[0], value: "未经登记" }],
    [...path, { key: "department", value: "部门一" }]]) {
    assert.throws(() => buildOrganizationPath(project, invalid, keys, labels));
  }
  const node = { id: "a".repeat(64), kind: "organization", project_id: project.id, path,
    device_count: 0, selectable: true };
  assert.deepEqual(await registerOrganizationPath(body, signal, async (url, sent, payload) => {
    assert.equal(url, "/api/v1/ops/catalog/organization-tree");
    assert.equal(sent, signal);
    assert.deepEqual(payload, body);
    return { result: { created: true, node } };
  }), { created: true, node });
  await assert.rejects(registerOrganizationPath(body, signal, async () => ({
    result: { created: true, node: { ...node, path: [] } },
  })), { uncertain: true });
});

test("prebuilding accepts a typed new leaf while retaining exact registered ancestor values", () => {
  const newLeaf = [...path.slice(0, 1), { key: "zone", value: "  新园区  " }];
  const options = { createLeafValue: true };
  assert.deepEqual(buildOrganizationPath(project, newLeaf, keys, labels, options), {
    project_id: project.id,
    path: [path[0], { key: "zone", value: "新园区" }],
    create_leaf_value: true,
  });
  assert.throws(() => buildOrganizationPath(project, newLeaf, keys, labels), /已登记/);
  assert.throws(() => buildOrganizationPath(project, [{ ...path[0], value: "未知" }, newLeaf[1]], keys, labels, options), /已登记/);
  assert.throws(() => buildOrganizationPath(project, [...path, { key: "department", value: "新部门" }], keys, labels, options), /受控维度/);
  assert.equal(organizationNodeName("　新园区　"), "新园区");
  for (const invalid of ["　", "华".repeat(43), "\t名称", "A\0B"]) assert.equal(organizationNodeName(invalid), null);
  assert.equal(organizationDimensionLabel("region"), "区域");
  assert.equal(organizationDimensionLabel("customer", "客户维度说明"), "客户");
  assert.equal(organizationDimensionLabel("custom", "  自定义站区 "), "自定义站区");
  assert.equal(organizationDimensionLabel("custom", "Internal dimension"), "custom");
});

test("B4 writes one controlled manual mapping and a nonempty deduplicated explicit ID set", async () => {
  const selection = [{ id: "DEV-001" }, { id: "设备:2" }, "DEV-001"];
  const body = buildBatchLabelPayload(selection, "region", "华南", keys, labels.get("region"));
  assert.deepEqual(body, { device_ids: ["DEV-001", "设备:2"], key: "region", value: "华南", source: "manual" });
  assert.equal(Object.hasOwn(body, "filters"), false);
  assert.throws(() => buildBatchLabelPayload([], "region", "华南", keys, labels.get("region")), /逐台/);
  assert.throws(() => buildBatchLabelPayload(["bad/slash"], "region", "华南", keys, labels.get("region")), /无效/);
  assert.throws(() => buildBatchLabelPayload(selection, "department", "部门一", keys, labels.get("department")), /受控标签键/);
  assert.throws(() => buildBatchLabelPayload(selection, "region", "华北", keys, labels.get("region")), /受控标签值/);
  assert.deepEqual(await batchLabelDevices(body, signal, async (url, sent, params) => {
    assert.equal(url, "/api/v1/ops/grouping/batch-label");
    assert.equal(sent, signal);
    assert.deepEqual(params, body);
    return { result: { matched: 2, updated: 1 } };
  }), { matched: 2, updated: 1 });
  await assert.rejects(batchLabelDevices(body, signal, async () => ({ result: { matched: 3, updated: 1 } })), { uncertain: true });
});

test("project dimensions keep authored order and only accept registered dimension keys", () => {
  assert.deepEqual(buildProjectPayload({ ...project, dimensions: ["zone", "region"] }, keys),
    { ...project, dimensions: ["zone", "region"] });
  assert.throws(() => buildProjectPayload({ ...project, dimensions: ["region", "region"] }, keys), /不可重复/);
  assert.throws(() => buildProjectPayload({ ...project, dimensions: ["owner"] }, keys), /标签字典/);
  assert.equal(organizationQuery(" 华南 "), "华南");
  assert.equal(organizationQuery("华".repeat(87)), null);
  assert.equal(organizationQuery("A\0B"), null);
});

test("directory clients handle empty lists, truthful counts, and exact encoded query selectors", async () => {
  assert.deepEqual(await loadProjects(signal, async (url, sent) => {
    assert.equal(url, "/api/v1/ops/catalog/projects");
    assert.equal(signal, sent);
    return { result: { projects: null, total: 0 } };
  }), []);
  await assert.rejects(loadLabelKeys(signal, async () => ({ result: { keys, total: 1 } })), /无法核对/);
  assert.deepEqual(buildLabelKeyPayload({ key: "region", kind: "dimension", controlled: true }), {
    key: "region", kind: "dimension", controlled: true, description: "",
  });
  await deleteProject(project.id, signal, async (url, _, body, method) => {
    assert.equal(url, "/api/v1/ops/catalog/projects?project_id=region+%2F+Ops");
    assert.equal(method, "DELETE");
    assert.deepEqual(body, {});
    return { result: { deleted: true } };
  });
  await saveLabelValue("region / A", "范围 A", signal, async (url, _, body) => {
    assert.equal(url, "/api/v1/ops/catalog/label-values?key=region+%2F+A");
    assert.deepEqual(body, { value: "范围 A" });
    return { result: { saved: true, key: "region / A", value: body.value } };
  });
  await deleteLabelValue("region", "范围 A", signal, async (url, _, __, method) => {
    assert.equal(url, "/api/v1/ops/catalog/label-values?key=region&value=%E8%8C%83%E5%9B%B4+A");
    assert.equal(method, "DELETE");
    return { result: { deleted: true } };
  });
});
