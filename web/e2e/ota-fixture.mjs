export const file = "10000000-0000-4000-8000-000000000001";
export const oldFile = "10000000-0000-4000-8000-000000000002";
export const jobID = "20000000-0000-4000-8000-000000000001";
export const attemptID = "30000000-0000-4000-8000-000000000001";
export const phaseID = "40000000-0000-4000-8000-000000000001";
export const idem = "50000000-0000-4000-8000-000000000001";
export const firstDevice = "FIXTURE:OTA-A";
export const secondDevice = "FIXTURE:OTA-B";
export const manifestDigest = "a".repeat(64);
export const packageDigest = "b".repeat(64);
export const previewDigest = "c".repeat(64);
export const targetSetDigest = "d".repeat(64);
export const initialVersion = "9007199254740993";
export const windowProjection = {
  window_start: "2027-11-07T05:15:00Z", window_end: "2027-11-07T06:15:00Z", iana_zone: "America/New_York",
};
export const draft = {
  file_id: file, device_ids: [firstDevice, secondDevice], batch_size: 2, iana_zone: windowProjection.iana_zone,
  window_start: "2027-11-07T01:15:00-04:00", window_end: "2027-11-07T01:15:00-05:00",
};
export const artifact = {
  file_id: file, manifest_sha256: manifestDigest, blob_sha256: packageDigest, trust_state: "verified", environment: "fixture",
  platform: "linux", model_code: "fixture-platform", target_version: "1.2.0", row_version: initialVersion,
  can_revoke: true, can_use: true,
};
export const legacyArtifact = {
  file_id: oldFile, manifest_sha256: null, blob_sha256: null, trust_state: "legacy_unverified", environment: null,
  platform: null, model_code: null, target_version: "0.9.0", row_version: null, can_revoke: false, can_use: false,
};
export const preview = {
  ...windowProjection, file_id: file, preview_digest: previewDigest, target_set_digest: targetSetDigest,
  targets: [{ device_id: firstDevice, canary: true }], excluded: [{ device_id: secondDevice, reason_code: "NOT_ELIGIBLE" }],
  can_create: true,
};
export const job = {
  ...windowProjection, file_id: file, job_id: jobID, status: "ACTIVE", row_version: initialVersion,
  window_revision: "1", batch_size: 2, can_stop: true,
};
export const target = {
  device_id: firstDevice, platform: "linux", canary: true, status: "READY", attempt_id: attemptID,
  observed_version: null, observed_at: null, reboot_verified: false, recovery_policy: "NONE", reason_code: "PRECHECK_OK",
  can_apply_request: true, can_reboot_request: false, can_recover_request: false,
};
export const approval = {
  phase_id: phaseID, phase: "APPLY", attempt_id: attemptID, status: "PENDING", revision: "1",
  approved_at: null, expires_at: windowProjection.window_end, can_approve: false,
};
