// Synthetic wire inputs used for the Step 5B HTTP contract. No product UI is
// built from these fixtures; device and object references are offline only.
const id = n => `10000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
export const operationReviewCases = [
  {
    kind: "reboot", verb: "reboot.device", source: "native",
    device_ids: ["synthetic-reboot"], input: { force: false },
  },
  {
    kind: "software_release", verb: "release.start", source: "agent_draft",
    thread_id: id(1), source_ordinal: 2, object_id: id(2),
    input: { confirm_task_name: "Synthetic release", skip_canary: false },
  },
  {
    kind: "ota_upgrade", verb: "ota.stage", source: "agent_draft",
    thread_id: id(3), source_ordinal: 4, device_ids: ["synthetic-ota"],
    input: { file_id: id(4), window_start: "2030-01-02T02:00:00Z",
      window_end: "2030-01-02T04:00:00Z", iana_zone: "UTC", batch_size: 1 },
  },
  {
    kind: "config_file_deploy", verb: "config.confirm", source: "agent_draft",
    thread_id: id(5), source_ordinal: 6, object_id: id(6),
    input: { preview_sha256: "1".repeat(64), reason: "synthetic configuration review" },
  },
];

export const operationReviewReceipts = {
  direct: "queued",
  self_confirm: "awaiting_confirmation",
  dual_review: "awaiting_review",
};
