const moleReasons = [
  "cpu_pressure", "memory_pressure", "disk_pressure", "peripheral_degraded", "peripheral_failed",
  "coverage_partial", "coverage_low", "sample_stale",
] as const;

const freshnessByGrade = {
  healthy: ["fresh"],
  watch: ["fresh", "partial"],
  degraded: ["fresh", "partial"],
  insufficient_data: ["partial", "unknown"],
  stale: ["stale"],
} as const;

type Grade = keyof typeof freshnessByGrade;
type Freshness = typeof freshnessByGrade[Grade][number];
type Reason = typeof moleReasons[number];

export type MoleSummary = {health_grade: Grade; freshness: Freshness; reason_codes: Reason[]};

export function parseMoleSummary(raw: unknown): MoleSummary | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const record = raw as Record<string, unknown>;
  const {health_grade, freshness, reason_codes} = record;
  if (Object.keys(record).length !== 3 ||
      !["health_grade", "freshness", "reason_codes"].every(key => Object.hasOwn(record, key)) ||
      typeof health_grade !== "string" || !Object.hasOwn(freshnessByGrade, health_grade) ||
      typeof freshness !== "string" ||
      !(freshnessByGrade[health_grade as Grade] as readonly string[]).includes(freshness) ||
      !Array.isArray(reason_codes) || reason_codes.length > moleReasons.length) return undefined;
  const reasons: Reason[] = [];
  let previous = -1;
  for (const value of reason_codes) {
    const order = moleReasons.findIndex(reason => value === reason);
    if (order <= previous) return undefined;
    reasons.push(moleReasons[order]);
    previous = order;
  }
  return {health_grade: health_grade as Grade, freshness: freshness as Freshness, reason_codes: reasons};
}
