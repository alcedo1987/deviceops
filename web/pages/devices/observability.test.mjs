import assert from "node:assert/strict";
import { test } from "node:test";
import { adjacentNetworkRate, bootRuntimeLabel, deviceObservability, formatBytes, formatObservationTime } from "./observability.mjs";

const first = {
  source: "agent_report", received_at: "2026-11-01T00:00:01Z", reported_at: "2026-11-01T00:00:00Z",
  uptime_seconds: 100, network_rx_bytes: 0, network_tx_bytes: 500,
};
const second = {
  source: "agent_report", received_at: "2026-11-01T00:00:11Z", reported_at: "2026-11-01T00:00:10Z",
  uptime_seconds: 110, network_rx_bytes: 1000, network_tx_bytes: 500,
};

test("相邻同源同次开机的区间速率保留零值", () => {
  assert.deepEqual(adjacentNetworkRate([first, second]), { rx: 100, tx: 0 });
  assert.deepEqual(adjacentNetworkRate([{ ...first, uptime_seconds: 0 }, { ...second, uptime_seconds: 2 }]), { rx: 100, tx: 0 });
  assert.deepEqual(adjacentNetworkRate([first, { ...second, uptime_seconds: 105 }]), { rx: 100, tx: 0 });
  const receiveOnly = value => ({ ...value, reported_at: null });
  assert.deepEqual(adjacentNetworkRate([receiveOnly(first), receiveOnly(second)]), { rx: 100, tx: 0 });
});

test("速率拒绝跨数据源、重置、重启、缺测、时间倒序与不精确计数", () => {
  assert.equal(adjacentNetworkRate([]), null);
  assert.equal(adjacentNetworkRate([first]), null);
  for (const update of [
    { source: null }, { source: "other" }, { network_rx_bytes: null }, { network_rx_bytes: -1 },
    { network_tx_bytes: 499 }, { network_rx_bytes: Number.MAX_SAFE_INTEGER + 1 },
    { uptime_seconds: 1 }, { uptime_seconds: null }, { uptime_seconds: -1 },
    { reported_at: null }, { reported_at: first.reported_at }, { received_at: first.received_at },
  ]) assert.equal(adjacentNetworkRate([first, { ...second, ...update }]), null, JSON.stringify(update));
  assert.equal(adjacentNetworkRate([first, second, { ...second, network_tx_bytes: null }]), null);
});

test("旧设备没有实际遥测，现时快照保持零、缺测和历史三种语义", () => {
  const legacy = deviceObservability({ status: "online", stats: { uptime: 999 } });
  assert.equal(legacy.availability, "unavailable");
  assert.equal(legacy.uptime, null);
  assert.equal(legacy.cpuPercent, null);
  const telemetry = { availability: "stale", received_at: second.received_at, reported_at: second.reported_at,
    metrics: { ...second, cpu_percent: 0, memory_percent: null, disk_percent: 101 } };
  const device = { status: "offline", os_arch: "amd64", observability: {
    inventory: { availability: "partial", cpu_model: "Synthetic CPU", system_disk_total_bytes: 1024 }, telemetry,
  } };
  const history = { samples: [first, second] };
  const view = deviceObservability(device, null, history, { network: { availability: "partial", is_metered: false } });
  assert.equal(view.availability, "stale");
  assert.equal(view.collectedAt, second.reported_at);
  assert.equal(view.cpuPercent, 0);
  assert.equal(view.memoryPercent, null);
  assert.equal(view.diskPercent, null);
  assert.equal(view.diskTotal, 1024);
  assert.equal(view.architecture, "amd64");
  assert.equal(view.metered, false);
  assert.equal(view.roaming, null);
  assert.deepEqual(view.rate, { rx: 100, tx: 0 });
  assert.equal(deviceObservability(device, null, { samples: [first] }).rate, null);
});

test("部分遥测保留内存、磁盘、时长和网络数据，未采集 CPU 与实测零分开", () => {
  const metrics = { ...second, cpu_percent: null, memory_percent: 31.5, disk_percent: 22, uptime_seconds: 0, network_rx_bytes: 0 };
  const terminal = { hardware: {
    inventory: { availability: "partial", memory_total_bytes: 8 * 1024 ** 3, system_disk_total_bytes: 64 * 1024 ** 3 },
    telemetry: { availability: "partial", received_at: second.received_at, metrics },
  } };
  const view = deviceObservability({}, terminal);
  assert.equal(view.telemetryAvailability, "partial");
  assert.equal(view.cpuPercent, null);
  assert.equal(view.memoryPercent, 31.5);
  assert.equal(view.memoryTotal, 8 * 1024 ** 3);
  assert.equal(view.diskPercent, 22);
  assert.equal(view.diskTotal, 64 * 1024 ** 3);
  assert.equal(view.uptime, 0);
  assert.equal(view.received, 0);
  assert.equal(view.sent, 500);
  assert.equal(formatBytes(view.received), "0 B");

  const measured = { ...terminal.hardware.telemetry, metrics: { ...metrics, cpu_percent: 0 } };
  assert.equal(deviceObservability({}, { hardware: { ...terminal.hardware, telemetry: measured } }).cpuPercent, 0);
});

test("格式化保留实测零值，缺失时间和 Go 零时间不显示", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(null), null);
  assert.equal(formatObservationTime(null), null);
  assert.equal(formatObservationTime("0001-01-01T00:00:00Z"), null);
});

test("开机运行时长区分实测零、未采集与离线快照", () => {
  assert.equal(bootRuntimeLabel(0, false), "本次开机已连续运行 0 秒");
  assert.equal(bootRuntimeLabel(3690, false), "本次开机已连续运行 1 小时 1 分钟");
  assert.equal(bootRuntimeLabel(null, true), "本次开机运行时长未采集");
  assert.equal(bootRuntimeLabel(0, true), "末次快照 · 本次开机已连续运行 0 秒");
});
