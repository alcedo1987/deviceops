import assert from "node:assert/strict";
import test from "node:test";
import { filterAlertLogRows, logWindow, readAlertLogWindow } from "./alerts-logs-data.mjs";

const signal = new AbortController().signal;
const record = (id, hoursAgo, fields = {}) => ({
  id, device_id: "synthetic-device", timestamp: new Date(Date.now() - hoursAgo * 3_600_000).toISOString(),
  type: "software", message: "合成 Device 消息", resolved: false, ...fields,
});
const filters = { days: 1, severity: "", type: "software", deviceID: "synthetic-device", organizationID: "" };

test("alert windows query each high severity and apply day and type within scoped results", async () => {
  const paths = [];
  const read = async (path, bound) => {
    assert.equal(bound, signal);
    paths.push(path);
    const rows = path.endsWith("high") ? [record("high", 2), record("before-window", 48)] :
      [record("critical", 1), record("other-type", 2, { type: "network" })];
    return { result: { alerts: rows, total: rows.length } };
  };
  const { items, total, capped } = await readAlertLogWindow({ tab: "alerts", filters }, signal, read);
  assert.deepEqual(items.map(row => row.id), ["critical", "high"]);
  assert.equal(total, 2);
  assert.equal(capped, false);
  assert.deepEqual(paths, ["high", "critical"].map(level =>
    `/api/v1/ops/catalog/alerts?limit=${logWindow}&device_id=synthetic-device&severity=${level}`));
});

test("log query sends native filters and intersects the linked organization with scoped devices", async () => {
  const read = async path => {
    assert.equal(path, `/api/v1/ops/catalog/logs?limit=${logWindow}&device_id=synthetic-device&severity=high&days=1&type=software`);
    const rows = [record("included", 1), record("outside", 2, { device_id: "outside" })];
    return { result: { logs: rows, total: rows.length } };
  };
  const readDevices = async (query, bound) => {
    assert.deepEqual(query, { orgNodeId: "sample-node", page: 1, pageSize: 50 });
    assert.equal(bound, signal);
    return { items: [{ id: "synthetic-device" }], total: 1 };
  };
  const rows = await readAlertLogWindow({
    tab: "logs", filters: { ...filters, severity: "high", organizationID: "sample-node" },
  }, signal, read, readDevices);
  assert.deepEqual(rows.items.map(row => row.id), ["included"]);
  await assert.rejects(readAlertLogWindow({ tab: "logs", filters }, signal,
    async () => ({ result: { logs: [], total: 1 } })), /无法核对/);
});

test("bounded keyword and resolution filters can find a type label and require real status", () => {
  const rows = [record("pending", 1), record("resolved", 2, { resolved: true }),
    record("missing", 3, { resolved: undefined })];
  assert.deepEqual(filterAlertLogRows(rows, "pending", " DEVICE ").map(row => row.id), ["pending"]);
  assert.deepEqual(filterAlertLogRows(rows, "resolved", "软件故障").map(row => row.id), ["resolved"]);
  assert.deepEqual(filterAlertLogRows(rows, "", "硬件故障"), []);
});
