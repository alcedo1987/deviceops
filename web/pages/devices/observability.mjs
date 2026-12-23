const available = new Set(["available", "partial", "stale"]);
const nonnegative = value => Number.isFinite(value) && value >= 0 ? value : null;
const counter = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
const percentage = value => nonnegative(value) !== null && value <= 100 ? value : null;
const word = value => typeof value === "string" && value.trim() ? value : null;
const time = value => typeof value === "string" && /^\d{4}-\d\d-\d\dT/.test(value) && !value.startsWith("0001-")
  ? Date.parse(value) : NaN;

function envelope(value) {
  if (!available.has(value?.availability)) return { availability: "unavailable" };
  return value;
}

// History is in receive order. Do not sort it or bridge a partial/reset sample.
export function adjacentNetworkRate(samples) {
  const [before, after] = Array.isArray(samples) ? samples.slice(-2) : [];
  if (!before || !after || before.source !== "agent_report" || before.source !== after.source) return null;
  const receiveSeconds = (time(after.received_at) - time(before.received_at)) / 1000;
  if (!(receiveSeconds > 0)) return null;
  const hasReportTime = before.reported_at != null || after.reported_at != null;
  const seconds = hasReportTime ? (time(after.reported_at) - time(before.reported_at)) / 1000 : receiveSeconds;
  if (!(seconds > 0)) return null;
  const priorUptime = counter(before.uptime_seconds);
  const nextUptime = counter(after.uptime_seconds);
  if (priorUptime === null || nextUptime === null || nextUptime < priorUptime) return null;
  const rx = counter(after.network_rx_bytes), tx = counter(after.network_tx_bytes);
  const priorRX = counter(before.network_rx_bytes), priorTX = counter(before.network_tx_bytes);
  if ([rx, tx, priorRX, priorTX].some(value => value === null) || rx < priorRX || tx < priorTX) return null;
  return { rx: (rx - priorRX) / seconds, tx: (tx - priorTX) / seconds };
}

export function deviceObservability(device, terminal, history, networkReply) {
  const hardware = terminal?.hardware;
  const inventory = envelope(hardware?.inventory ?? device?.observability?.inventory);
  const telemetry = envelope(hardware?.telemetry ?? device?.observability?.telemetry);
  const network = envelope(networkReply?.network);
  const facts = telemetry.metrics ?? {};
  const sources = [telemetry, inventory, network].filter(value => Number.isFinite(time(value.received_at)));
  const newest = sources.reduce((winner, value) => !winner || time(value.received_at) > time(winner.received_at) ? value : winner, null);
  const last = Array.isArray(history?.samples) ? history.samples.at(-1) : null;
  const rate = last && last.received_at === telemetry.received_at && last.network_rx_bytes === facts.network_rx_bytes &&
    last.network_tx_bytes === facts.network_tx_bytes ? adjacentNetworkRate(history.samples) : null;
  return {
    collectedAt: newest ? Number.isFinite(time(newest.reported_at)) ? newest.reported_at : newest.received_at : null,
    availability: validOverallAvailability(inventory, telemetry, network),
    inventoryAvailability: inventory.availability,
    telemetryAvailability: telemetry.availability,
    networkAvailability: network.availability,
    cpuPercent: percentage(facts.cpu_percent), cpuModel: word(inventory.cpu_model), cpuCount: counter(inventory.cpu_logical_count),
    memoryPercent: percentage(facts.memory_percent), memoryTotal: counter(inventory.memory_total_bytes),
    diskPercent: percentage(facts.disk_percent), diskTotal: counter(inventory.system_disk_total_bytes),
    uptime: counter(facts.uptime_seconds), osName: word(inventory.os_name), osVersion: word(inventory.os_version),
    architecture: word(hardware?.os_arch) ?? word(device?.os_arch),
    received: counter(facts.network_rx_bytes), sent: counter(facts.network_tx_bytes), rate,
    connection: word(network.connection), lanIP: word(network.lan_ip), publicIP: word(network.public_ip),
    metered: typeof network.is_metered === "boolean" ? network.is_metered : null,
    roaming: typeof network.is_roaming === "boolean" ? network.is_roaming : null,
  };
}

function validOverallAvailability(...inputs) {
  if (inputs.every(value => value.availability === "unavailable")) return "unavailable";
  if (inputs.some(value => value.availability === "stale")) return "stale";
  return inputs.every(value => value.availability === "available") ? "available" : "partial";
}

export function formatBytes(value) {
  if (nonnegative(value) === null) return null;
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${new Intl.NumberFormat("zh-CN", { maximumFractionDigits: unit ? 1 : 2 }).format(value)} ${units[unit]}`;
}

export function formatObservationTime(value) {
  const timestamp = time(value);
  if (!Number.isFinite(timestamp)) return null;
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  }).format(timestamp);
}

export function formatUptime(seconds) {
  if (counter(seconds) === null) return null;
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor(seconds % 86_400 / 3600);
  if (days) return `${days} 天 ${hours} 小时`;
  if (hours) return `${hours} 小时 ${Math.floor(seconds % 3600 / 60)} 分钟`;
  return seconds >= 60 ? `${Math.floor(seconds / 60)} 分钟` : `${seconds} 秒`;
}

export function bootRuntimeLabel(seconds, historical) {
  const duration = formatUptime(seconds);
  if (duration === null) return "本次开机运行时长未采集";
  return (historical ? "末次快照 · " : "") + "本次开机已连续运行 " + duration;
}
