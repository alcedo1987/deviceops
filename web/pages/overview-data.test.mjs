import assert from "node:assert/strict";
import test from "node:test";
import { jarvisPageSize } from "../jarvis-business-client.mjs";
import {
  loadHighAlerts, loadOverviewAttendance, loadOverviewCanary, loadOverviewHealth, loadOverviewRecovery,
  loadOverviewShadow, loadPendingEnrollments, loadRunningReleases, releaseProgress,
} from "./overview-data.mjs";

const signal = new AbortController().signal;
const id = number => "11111111-1111-4111-8111-" + String(number).padStart(12, "0");
const base = "/api/v1/ops";

test("health and enrollment preserve real zero and reject missing counts", async () => {
  assert.deepEqual(await loadOverviewHealth(signal, async (url, requestSignal) => {
    assert.equal(url, base + "/catalog/status");
    assert.equal(requestSignal, signal);
    return { total: 0, online: 0, offline: 0, error: 0, maintenance: 0 };
  }), { total: 0, online: 0, offline: 0, error: 0, maintenance: 0, onlineRate: null });
  await assert.rejects(loadOverviewHealth(signal, async () => ({ total: 5, online: 1 })), /统计无法核对/);
  assert.deepEqual(await loadPendingEnrollments(signal, async url => {
    assert.equal(url, base + "/enrollments?status=pending&page=1&page_size=10");
    return { counts: { pending: 0 } };
  }), { pending: 0 });
  await assert.rejects(loadPendingEnrollments(signal, async () => ({ enrollments: [] })), /待审批数量无法核对/);
});

test("attendance counts scoped batch projections exactly once and reports capped samples", async () => {
  const batchQueries = [];
  const result = await loadOverviewAttendance(signal, async path => {
    const start = base + "/releases";
    if (path === start + "?page=1&page_size=10") return {
      tasks: [{ task_id: "task-a", needs_attended_devices: 999, status: "running" }], total: 12,
    };
    if (path === start + "/task-a") return { task: { task_id: "task-a" },
      batches: Array.from({ length: 16 }, (_, i) => ({ task_id: "task-a", batch_id: "batch-" + i })) };
    const key = /\/batches\/(batch-\d+)\?page=1&page_size=1$/.exec(path)?.[1];
    assert.ok(key);
    batchQueries.push(key);
    return { batch: { task_id: "task-a", batch_id: key },
      status_counts: { needs_attended: Number(key === "batch-0"), attending: Number(key === "batch-1") } };
  });
  assert.deepEqual(result, { waiting: 1, attending: 1, truncated: true, checkedBatches: 15,
    target: { task_id: "task-a", batch_id: "batch-0" } });
  assert.equal(batchQueries.length, 15);
  assert.equal(new Set(batchQueries).size, 15);
});

test("recovery uses scoped detail for independently reported execution, including expired approvals", async () => {
  const paths = [];
  const result = await loadOverviewRecovery(signal, async path => {
    paths.push(path);
    if (path === "/recovery") return {
      jobs: [{ id: id(1), state: "PROPOSED" }, { id: id(2), state: "EXPIRED", approved_at: "2026-10-01T10:00:00Z" },
        { id: id(3), state: "APPROVED" }, { id: id(4), state: "EXPIRED" }],
    };
    if (path.endsWith(id(2))) return { id: id(2), execution: { state: "EFFECT_UNKNOWN" } };
    if (path.endsWith(id(3))) return { id: id(3), execution: { state: "VERIFIED" } };
    assert.fail("unapproved job unexpectedly loaded");
  });
  assert.deepEqual(paths, ["/recovery", "/recovery/" + id(2), "/recovery/" + id(3)]);
  assert.deepEqual(result, { approval: 1, reconciliation: 1, truncated: false, checkedExecutions: 2,
    approvalId: id(1), reconciliationId: id(2) });
});

test("Jarvis work cards include real unresolved and observing records only", async () => {
  assert.deepEqual(await loadOverviewShadow(signal, async path => {
    assert.equal(path, "/shadow/events");
    return { events: [{ id: id(1), state: "RESOLVED" }, { id: id(2), state: "NEEDS_EVIDENCE" },
      { id: id(3), state: "ACTIONABLE" }] };
  }), { count: 2, id: id(2), truncated: false });
  assert.deepEqual(await loadOverviewCanary(signal, async path => {
    assert.equal(path, "/canary");
    return { plans: [{ id: id(4), state: "DRAFT" }, { id: id(5), state: "OBSERVING" }, { id: id(6), state: "PASSED" }] };
  }), { count: 1, id: id(5), truncated: false });
  assert.deepEqual(await loadOverviewCanary(signal, async () => ({
    plans: Array.from({ length: jarvisPageSize }, (_, index) => ({ id: id(index), state: "OBSERVING" })),
  })), { count: jarvisPageSize, id: id(0), truncated: true });
});

test("high and critical logs are each fetched before the final newest-five cutoff", async () => {
  const paths = [];
  const { rows } = await loadHighAlerts(signal, async path => {
    paths.push(path);
    const severity = new URL(path, "http://local.invalid").searchParams.get("severity");
    const offset = severity === "critical" ? 1 : 0;
    return { alerts: Array.from({ length: 5 }, (_, i) => {
      const n = i * 2 + offset;
      return { id: n, severity, timestamp: new Date(n * 1000).toISOString() };
    }) };
  });
  assert.deepEqual(paths, ["high", "critical"].map(severity => base + "/catalog/alerts?limit=5&severity=" + severity));
  assert.deepEqual(rows.map(row => row.id), [9, 8, 7, 6, 5]);
});

test("running release progress uses only trusted terminal counts and distinguishes missing data", async () => {
  const task = { task_id: "task-a", status: "running", total_devices: 10, succeeded_devices: 2, failed_devices: 1, cancelled_devices: 1 };
  assert.deepEqual(await loadRunningReleases(signal, async path => {
    assert.equal(path, base + "/releases?status=running&page=1&page_size=5");
    return { result: { tasks: [task], total: 7 }, canWrite: true };
  }), { rows: [task], total: 7, canWrite: true });
  assert.equal((await loadRunningReleases(signal, async () => ({
    result: { tasks: [], total: 0 },
  }))).canWrite, false);
  assert.deepEqual(releaseProgress(task), { total: 10, terminal: 4, percent: 40 });
  assert.equal(releaseProgress({ ...task, total_devices: 0 }), null);
  assert.deepEqual(releaseProgress({ total_devices: 0, succeeded_devices: 0, failed_devices: 0, cancelled_devices: 0 }),
    { total: 0, terminal: 0, percent: null });
  assert.equal(releaseProgress({ ...task, failed_devices: undefined }), null);
});
