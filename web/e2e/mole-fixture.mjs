export const moleVectors = [
  [100, "healthy", "fresh", 100, []],
  [77, "watch", "fresh", 100, ["memory_pressure", "disk_pressure"]],
  [50, "degraded", "fresh", 100, ["cpu_pressure", "memory_pressure", "disk_pressure"]],
  [93, "healthy", "fresh", 100, ["disk_pressure"]],
  [89, "watch", "fresh", 100, ["cpu_pressure", "peripheral_degraded"]],
  [69, "degraded", "fresh", 100, ["peripheral_failed"]],
  [89, "watch", "partial", 66, ["coverage_partial"]],
  [null, "insufficient_data", "partial", 40, ["coverage_low"]],
  [100, "healthy", "fresh", 100, []],
  [null, "stale", "stale", 0, ["coverage_low", "sample_stale"]],
  [null, "insufficient_data", "unknown", 0, ["coverage_low"]],
  [89, "watch", "partial", 90, ["coverage_partial"]],
];

const sampleTime = new Date(Date.now() - 1000).toISOString();
export const sampleGroup = (availability, values = {}) => ({
  availability, sampled_at: availability === "unknown" ? null : sampleTime,
  received_at: availability === "unknown" ? null : sampleTime, values,
});

export function moleTelemetryFixture(device_id, [score, health_grade, freshness, coverage_percent, reason_codes] = moleVectors[0]) {
  return {
    device_id,
    resources: sampleGroup(freshness === "stale" ? "stale" : "available", freshness === "stale" ? {} : { cpu_bp: 0, memory_bp: 7500 }),
    power_peripherals: {
      power: sampleGroup("unsupported"),
      peripherals: sampleGroup("available", { checks: [{ class_code: "scanner", result: "pass", count: 0 }] }),
    },
    desktop: sampleGroup("available", { lock_state: "locked", assist_state: "unknown" }),
    health: { score_version: 1, score, health_grade, freshness, coverage_percent, reason_codes, observed_at: score === null ? null : sampleTime },
  };
}

export function moleProcessFixture(device_id, availability = "available", showAlias = true) {
  const { sampled_at, received_at } = sampleGroup(availability);
  return {
    device_id, availability, sampled_at, received_at, managed_count: availability === "available" ? Number(showAlias) : null,
    rows: availability === "available" && showAlias ?
      [{ app_alias_id: 1, alias: "Device Agent", state: "running", cpu: "0-24", rss: "0-63" }] : [],
  };
}
