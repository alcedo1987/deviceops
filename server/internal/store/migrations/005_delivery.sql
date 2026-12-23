-- Establish the delivery baseline and its constraints in a new database.

CREATE TABLE delivery.files (
    id SERIAL PRIMARY KEY,
    file_id UUID NOT NULL UNIQUE,
    file_name VARCHAR(255) NOT NULL,
    file_size BIGINT NOT NULL,
    file_type VARCHAR(20) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    md5 VARCHAR(32),
    storage_path VARCHAR(500) NOT NULL,
    storage_mode VARCHAR(20) NOT NULL DEFAULT 'local',
    upload_mode VARCHAR(20) NOT NULL DEFAULT 'http',
    http_url VARCHAR(500),
    internal_url VARCHAR(500),
    torrent_path VARCHAR(500),
    info_hash VARCHAR(40),
    expires_at TIMESTAMPTZ,
    created_by VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE delivery.release_tasks (
    id SERIAL PRIMARY KEY,
    task_id UUID NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    file_id UUID,
    file_type VARCHAR(20) NOT NULL,
    strategy VARCHAR(20) NOT NULL DEFAULT 'manual',
    batch_interval_minutes INT DEFAULT 0,
    total_batches INT NOT NULL DEFAULT 1,
    batch_size INT NOT NULL DEFAULT 100,
    status VARCHAR(20) NOT NULL DEFAULT 'draft',
    created_by VARCHAR(100),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    paused_at TIMESTAMPTZ,
    total_devices INT DEFAULT 0,
    pending_devices INT DEFAULT 0,
    downloading_devices INT DEFAULT 0,
    installing_devices INT DEFAULT 0,
    succeeded_devices INT DEFAULT 0,
    failed_devices INT DEFAULT 0,
    cancelled_devices INT DEFAULT 0,
    needs_attended_devices INT NOT NULL DEFAULT 0,
    install_args TEXT NOT NULL DEFAULT '',
    install_success_codes TEXT NOT NULL DEFAULT '',
    pre_uninstall_command TEXT NOT NULL DEFAULT '',
    pre_uninstall_wait_registry_key_gone TEXT NOT NULL DEFAULT '',
    pre_uninstall_timeout_seconds INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE delivery.release_batches (
    id SERIAL PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES delivery.release_tasks(task_id) ON DELETE CASCADE,
    batch_id UUID NOT NULL UNIQUE,
    batch_number INT NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    strategy VARCHAR(20) NOT NULL DEFAULT 'manual',
    batch_interval_minutes INT DEFAULT 0,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    total_devices INT DEFAULT 0,
    pending_devices INT DEFAULT 0,
    downloading_devices INT DEFAULT 0,
    installing_devices INT DEFAULT 0,
    succeeded_devices INT DEFAULT 0,
    failed_devices INT DEFAULT 0,
    cancelled_devices INT DEFAULT 0,
    is_seed_batch BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(task_id, batch_number)
);

CREATE TABLE delivery.release_batch_devices (
    id SERIAL PRIMARY KEY,
    batch_id UUID NOT NULL REFERENCES delivery.release_batches(batch_id) ON DELETE CASCADE,
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id),
    file_id UUID NOT NULL REFERENCES delivery.files(file_id),
    status VARCHAR(30) NOT NULL DEFAULT 'pending',
    downloaded_bytes BIGINT DEFAULT 0,
    retry_count INT DEFAULT 0,
    max_retries INT DEFAULT 3,
    error_code VARCHAR(30),
    error_message TEXT,
    completion_path TEXT,
    peer_bytes BIGINT DEFAULT 0,
    web_seed_bytes BIGINT DEFAULT 0,
    ready_at TIMESTAMPTZ,
    downloading_at TIMESTAMPTZ,
    downloaded_at TIMESTAMPTZ,
    installing_at TIMESTAMPTZ,
    installed_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(batch_id, device_id)
);

CREATE TABLE delivery.release_attended_attempts (
    attempt_id UUID PRIMARY KEY,
    batch_id UUID NOT NULL,
    device_id VARCHAR(100) NOT NULL,
    command_id TEXT NOT NULL UNIQUE,
    revision TIMESTAMPTZ NOT NULL,
    actor_id TEXT NOT NULL,
    actor_name TEXT NOT NULL,
    state TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    dispatched_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ,
    result_code TEXT,
    CONSTRAINT release_attended_attempt_state CHECK (
        state IN ('dispatching', 'attending', 'succeeded', 'failed', 'dispatch_failed', 'delivery_unknown')
    ),
    FOREIGN KEY (batch_id, device_id) REFERENCES delivery.release_batch_devices(batch_id, device_id)
);

CREATE UNIQUE INDEX release_attended_one_inflight
    ON delivery.release_attended_attempts (batch_id, device_id)
    WHERE state IN ('dispatching', 'attending', 'delivery_unknown');

CREATE INDEX release_attended_batch_audit
    ON delivery.release_attended_attempts (batch_id, requested_at DESC, attempt_id DESC);

CREATE TABLE delivery.file_download_logs (
    id SERIAL PRIMARY KEY,
    file_id UUID NOT NULL REFERENCES delivery.files(file_id),
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id),
    batch_id UUID REFERENCES delivery.release_batches(batch_id),
    bytes_downloaded BIGINT NOT NULL,
    total_bytes BIGINT NOT NULL,
    duration_ms INT,
    source VARCHAR(20) NOT NULL DEFAULT 'center',
    error_code VARCHAR(30),
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE delivery.rate_limit_config (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    bps_limit BIGINT NOT NULL,
    max_concurrent_pushes INT NOT NULL,
    device_error_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    bandwidth_full_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.9,
    throttle_after_n_samples INT NOT NULL DEFAULT 3,
    throttle_ratio DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE delivery.p2p_config (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    seeding_ttl_seconds INTEGER NOT NULL DEFAULT 21600,
    max_share_ratio REAL NOT NULL DEFAULT 1.0,
    cellular_seeding_enabled BOOLEAN NOT NULL DEFAULT false,
    max_upload_kbps INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE delivery.p2p_policies (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(128) NOT NULL DEFAULT '',
    priority INT NOT NULL DEFAULT 0,
    network VARCHAR(16) NOT NULL DEFAULT 'any',
    enabled BOOLEAN NOT NULL DEFAULT true,
    seeding_ttl_seconds INTEGER,
    max_share_ratio REAL,
    cellular_seeding_enabled BOOLEAN,
    max_upload_kbps INTEGER,
    p2p_enabled BOOLEAN,
    seeding_enabled BOOLEAN,
    max_upload_peers INTEGER,
    lan_upload_enabled BOOLEAN,
    wan_upload_enabled BOOLEAN,
    cellular_download_enabled BOOLEAN,
    min_file_size_mb_for_p2p INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE delivery.p2p_policy_selectors (
    policy_id BIGINT NOT NULL REFERENCES delivery.p2p_policies(id) ON DELETE CASCADE,
    key VARCHAR(64) NOT NULL,
    value VARCHAR(128) NOT NULL,
    PRIMARY KEY (policy_id, key, value)
);

CREATE INDEX idx_p2p_policy_selectors_kv ON delivery.p2p_policy_selectors(key, value);

INSERT INTO delivery.p2p_policies (
    name, priority, network, enabled,
    seeding_ttl_seconds, max_share_ratio,
    cellular_seeding_enabled, max_upload_kbps, updated_at
)
SELECT 'global', 0, 'any', true,
       seeding_ttl_seconds, max_share_ratio,
       cellular_seeding_enabled, max_upload_kbps, NOW()
FROM delivery.p2p_config
WHERE id = 1
  AND NOT EXISTS (SELECT 1 FROM delivery.p2p_policies);

CREATE TABLE delivery.rate_limit_samples (
    id BIGSERIAL PRIMARY KEY,
    sample_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    bps_limit BIGINT NOT NULL,
    current_rate_bps DOUBLE PRECISION NOT NULL,
    active_connections INT NOT NULL,
    token_wait_count BIGINT NOT NULL,
    token_wait_total_ms BIGINT NOT NULL,
    tokens_available BIGINT NOT NULL
);

CREATE INDEX idx_files_file_type ON delivery.files(file_type);

CREATE INDEX idx_release_tasks_status ON delivery.release_tasks(status);

CREATE INDEX idx_release_batches_task_id ON delivery.release_batches(task_id);

CREATE INDEX idx_release_batches_status ON delivery.release_batches(status);

CREATE INDEX idx_release_batch_devices_batch_id ON delivery.release_batch_devices(batch_id);

CREATE INDEX idx_release_batch_devices_device_id ON delivery.release_batch_devices(device_id);

CREATE INDEX idx_release_batch_devices_status ON delivery.release_batch_devices(status);

CREATE INDEX idx_file_download_logs_file_id ON delivery.file_download_logs(file_id);

CREATE INDEX idx_file_download_logs_device_id ON delivery.file_download_logs(device_id);

CREATE INDEX idx_rate_limit_samples_time ON delivery.rate_limit_samples(sample_time);

ALTER TABLE delivery.files ADD COLUMN scope_mode TEXT NOT NULL DEFAULT 'legacy_global';

ALTER TABLE delivery.files ADD COLUMN scope_key VARCHAR(64) NOT NULL DEFAULT '';

ALTER TABLE delivery.files ADD COLUMN scope_value VARCHAR(128) NOT NULL DEFAULT '';

ALTER TABLE delivery.files ADD COLUMN owner_user_id VARCHAR(50);

ALTER TABLE delivery.files ADD CONSTRAINT files_scope_shape CHECK (
    (scope_mode = 'legacy_global' AND scope_key = '' AND scope_value = '')
    OR (scope_mode = 'global_shared' AND scope_key = '' AND scope_value = ''
        AND owner_user_id IS NOT NULL AND btrim(owner_user_id) <> '')
    OR (scope_mode = 'restricted' AND btrim(scope_key) <> '' AND btrim(scope_value) <> ''
        AND owner_user_id IS NOT NULL AND btrim(owner_user_id) <> '')
);

CREATE INDEX idx_files_scope_catalog
    ON delivery.files (scope_mode, scope_key, scope_value, created_at DESC, id DESC);

ALTER TABLE delivery.files ADD COLUMN purpose TEXT;

ALTER TABLE delivery.files ADD COLUMN platform TEXT;

ALTER TABLE delivery.files ADD COLUMN target_models TEXT[];

ALTER TABLE delivery.files ADD COLUMN artifact_version TEXT;

ALTER TABLE delivery.release_tasks ADD COLUMN upgrade_kind TEXT;

ALTER TABLE delivery.files ADD CONSTRAINT files_metadata_shape CHECK (
    (purpose IS NULL OR purpose IN ('installer_bundle', 'business_app', 'device_agent', 'business_config', 'ota_firmware'))
    AND (platform IS NULL OR platform IN ('windows', 'linux', 'android', 'macos'))
    AND (platform IS NULL OR file_type <> 'apk' OR platform = 'android')
    AND (platform IS NULL OR file_type <> 'windows_app' OR platform = 'windows')
    AND (purpose IS NULL OR purpose NOT IN ('business_config', 'ota_firmware') OR file_type = 'system')
    AND CASE WHEN purpose = 'ota_firmware' THEN
        platform IS NOT NULL AND COALESCE(cardinality(target_models), 0) BETWEEN 1 AND 64
        AND array_ndims(target_models) = 1 AND array_position(target_models, NULL) IS NULL
    ELSE
        COALESCE(cardinality(target_models), 0) = 0
    END
    AND (artifact_version IS NULL OR octet_length(btrim(artifact_version)) BETWEEN 1 AND 128)
);

ALTER TABLE delivery.release_tasks ADD CONSTRAINT release_task_upgrade_kind CHECK (
    upgrade_kind IS NULL OR upgrade_kind IN ('business_app', 'device_agent')
);

CREATE INDEX idx_release_tasks_file_binding ON delivery.release_tasks (file_id, upgrade_kind);

ALTER TABLE delivery.files ADD COLUMN setup_only boolean NOT NULL DEFAULT false;

ALTER TABLE delivery.files ADD CONSTRAINT files_setup_only_ck
    CHECK (NOT setup_only OR (
        purpose IS NOT NULL AND purpose='installer_bundle'
        AND platform IS NOT NULL AND platform IN ('windows','linux','macos','android')
        AND artifact_version IS NOT NULL AND btrim(artifact_version)<>''
        AND sha256 IS NOT NULL AND sha256~'^[0-9a-f]{64}$'
        AND scope_mode IN ('global_shared','restricted')
    ));

CREATE TABLE delivery.terminal_ota_signers (
  environment TEXT NOT NULL CONSTRAINT terminal_ota_signers_ck_1 CHECK (environment IN ('fixture','release')), key_id TEXT NOT NULL,
  public_key BYTEA NOT NULL CONSTRAINT terminal_ota_signers_ck_3 CHECK (octet_length(public_key)=32), valid_from TIMESTAMPTZ NOT NULL,
  valid_until TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ, CONSTRAINT terminal_ota_signers_ck_7 CHECK (valid_from < valid_until),
  PRIMARY KEY (environment,key_id)
);

CREATE TABLE delivery.terminal_ota_profiles (
  profile_id UUID NOT NULL, revision BIGINT NOT NULL CONSTRAINT terminal_ota_profiles_ck_2 CHECK (revision > 0),
  platform TEXT NOT NULL CONSTRAINT terminal_ota_profiles_ck_3 CHECK (platform IN ('windows','linux','android','macos')),
  arch TEXT NOT NULL, model_code TEXT NOT NULL, hw_revision TEXT NOT NULL, adapter_code TEXT NOT NULL,
  native_recovery TEXT NOT NULL CONSTRAINT terminal_ota_profiles_ck_8 CHECK (native_recovery IN ('NONE','A_B','VENDOR_NATIVE')),
  required_free_bytes BIGINT NOT NULL CONSTRAINT terminal_ota_profiles_ck_9 CHECK (required_free_bytes > 0), requires_external_power BOOLEAN NOT NULL, requires_reboot BOOLEAN NOT NULL DEFAULT false,
  min_release_seq BIGINT NOT NULL CONSTRAINT terminal_ota_profiles_ck_12 CHECK (min_release_seq > 0),
  policy_digest BYTEA NOT NULL CONSTRAINT terminal_ota_profiles_ck_13 CHECK (octet_length(policy_digest)=32), PRIMARY KEY (profile_id,revision)
);

CREATE TABLE delivery.terminal_ota_artifacts (
  file_id UUID PRIMARY KEY REFERENCES delivery.files(file_id) ON DELETE RESTRICT, environment TEXT NOT NULL, key_id TEXT NOT NULL,
  profile_id UUID NOT NULL, profile_revision BIGINT NOT NULL, manifest BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_6 CHECK (octet_length(manifest) BETWEEN 1 AND 65536),
  manifest_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_7 CHECK (octet_length(manifest_sha256)=32), signature BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_8 CHECK (octet_length(signature)=64),
  blob_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_9 CHECK (octet_length(blob_sha256)=32), size_bytes BIGINT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_10 CHECK (size_bytes > 0),
  object_id UUID NOT NULL UNIQUE, category TEXT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_12 CHECK (category IN ('os','firmware')),
  release_seq BIGINT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_13 CHECK (release_seq > 0), target_version TEXT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_14 CHECK (target_version <> ''),
  verifier_revision BIGINT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_15 CHECK (verifier_revision > 0), row_version BIGINT NOT NULL DEFAULT 1 CONSTRAINT terminal_ota_artifacts_ck_16 CHECK (row_version > 0),
  created_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ,
  UNIQUE (environment,manifest_sha256), FOREIGN KEY (environment,key_id) REFERENCES delivery.terminal_ota_signers,
  FOREIGN KEY (profile_id,profile_revision) REFERENCES delivery.terminal_ota_profiles
);

CREATE TABLE delivery.terminal_ota_jobs (
  job_id UUID PRIMARY KEY, file_id UUID NOT NULL REFERENCES delivery.terminal_ota_artifacts,
  created_by VARCHAR(50) NOT NULL CONSTRAINT terminal_ota_jobs_ck_3 CHECK (created_by <> ''), created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  row_version BIGINT NOT NULL CONSTRAINT terminal_ota_jobs_ck_5 CHECK (row_version > 0), window_rev BIGINT NOT NULL CONSTRAINT terminal_ota_jobs_ck_6 CHECK (window_rev > 0),
  window_start TIMESTAMPTZ NOT NULL, window_end TIMESTAMPTZ NOT NULL, iana_zone TEXT NOT NULL CONSTRAINT terminal_ota_jobs_ck_9 CHECK (iana_zone <> ''),
  target_set_digest BYTEA NOT NULL CONSTRAINT terminal_ota_jobs_ck_10 CHECK (octet_length(target_set_digest)=32),
  batch_size INTEGER NOT NULL CONSTRAINT terminal_ota_jobs_ck_11 CHECK (batch_size BETWEEN 1 AND 5), CONSTRAINT terminal_ota_jobs_ck_12 CHECK (window_start < window_end),
  status TEXT NOT NULL CONSTRAINT terminal_ota_jobs_ck_13 CHECK (status IN ('DRAFT','APPROVED_FOR_STAGE','ACTIVE','STOPPED','CANCELLED','EXPIRED','FINISHED'))
);

CREATE INDEX terminal_ota_jobs_created_idx ON delivery.terminal_ota_jobs(created_at DESC,job_id DESC);

CREATE TABLE delivery.terminal_ota_targets (
  job_id UUID NOT NULL REFERENCES delivery.terminal_ota_jobs, device_id VARCHAR(100) NOT NULL,
  enrollment_id BIGINT NOT NULL CONSTRAINT terminal_ota_targets_ck_3 CHECK (enrollment_id > 0), enrollment_approved_at TIMESTAMPTZ NOT NULL,
  enrollment_token_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_targets_ck_5 CHECK (octet_length(enrollment_token_sha256)=32),
  target_order INTEGER NOT NULL CONSTRAINT terminal_ota_targets_ck_6 CHECK (target_order > 0),
  target_binding_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_targets_ck_7 CHECK (octet_length(target_binding_sha256)=32), is_canary BOOLEAN NOT NULL,
  removed_at TIMESTAMPTZ, PRIMARY KEY (job_id,device_id), UNIQUE (job_id,target_order)
);

CREATE TABLE delivery.terminal_ota_approvals (
  approval_id UUID PRIMARY KEY, job_id UUID NOT NULL REFERENCES delivery.terminal_ota_jobs, target_selector TEXT NOT NULL,
  phase TEXT NOT NULL CONSTRAINT terminal_ota_approvals_ck_4 CHECK (phase IN ('APPLY','REBOOT','RECOVER')), revision BIGINT NOT NULL CONSTRAINT terminal_ota_approvals_ck_5 CHECK (revision > 0),
  requester_id VARCHAR(50) NOT NULL CONSTRAINT terminal_ota_approvals_ck_6 CHECK (requester_id <> ''), approver_id VARCHAR(50),
  requester_auth_rev BIGINT NOT NULL CONSTRAINT terminal_ota_approvals_ck_8 CHECK (requester_auth_rev > 0), approver_auth_rev BIGINT,
  binding_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_approvals_ck_10 CHECK (octet_length(binding_sha256)=32), approved_at TIMESTAMPTZ, valid_until TIMESTAMPTZ NOT NULL,
  CONSTRAINT terminal_ota_approvals_ck_13 CHECK ((approver_id IS NULL AND approver_auth_rev IS NULL AND approved_at IS NULL) OR
         (approver_id IS NOT NULL AND approver_id <> '' AND approver_id <> requester_id
          AND approver_auth_rev IS NOT NULL AND approver_auth_rev > 0 AND approved_at IS NOT NULL AND approved_at < valid_until)),
  UNIQUE (job_id,target_selector,phase,revision),
  UNIQUE (approval_id,phase,approver_id)
);

CREATE TABLE delivery.terminal_ota_idempotency (
  actor_id VARCHAR(50) NOT NULL, action TEXT NOT NULL, idem_key UUID NOT NULL,
  body_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_idempotency_ck_4 CHECK (octet_length(body_sha256)=32), resource_id UUID NOT NULL,
  response_status SMALLINT NOT NULL CONSTRAINT terminal_ota_idempotency_ck_6 CHECK (response_status BETWEEN 200 AND 299), response_body JSONB NOT NULL,
  PRIMARY KEY (actor_id,action,idem_key)
);

CREATE TABLE delivery.terminal_ota_attempts (
  attempt_id UUID PRIMARY KEY, job_id UUID NOT NULL, device_id VARCHAR(100) NOT NULL,
  parent_attempt_id UUID REFERENCES delivery.terminal_ota_attempts, row_version BIGINT NOT NULL CONSTRAINT terminal_ota_attempts_ck_5 CHECK (row_version > 0),
  claim_epoch BIGINT NOT NULL CONSTRAINT terminal_ota_attempts_ck_6 CHECK (claim_epoch > 0), pre_boot_id BYTEA CONSTRAINT terminal_ota_attempts_ck_7 CHECK (octet_length(pre_boot_id)=32),
  last_effect_at TIMESTAMPTZ, observed_at TIMESTAMPTZ, observed_version TEXT, restart_verified BOOLEAN NOT NULL DEFAULT false,
  verification_sha BYTEA CONSTRAINT terminal_ota_attempts_ck_12 CHECK (octet_length(verification_sha)=32), reason_code TEXT, status TEXT NOT NULL CONSTRAINT terminal_ota_attempts_ck_14 CHECK (status IN ('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT',
    'REBOOT_MAY_HAVE_STARTED','VERIFYING','UNKNOWN','RECOVERY_PENDING','RECOVERED','VERIFIED','CANCELLED','EXPIRED','FAILED')),
  FOREIGN KEY (job_id,device_id) REFERENCES delivery.terminal_ota_targets, CONSTRAINT terminal_ota_attempts_ck_16 CHECK (parent_attempt_id IS DISTINCT FROM attempt_id)
);

CREATE UNIQUE INDEX terminal_ota_one_live_device ON delivery.terminal_ota_attempts(device_id)
  WHERE status IN ('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT',
    'REBOOT_MAY_HAVE_STARTED','VERIFYING','UNKNOWN','RECOVERY_PENDING');

CREATE TABLE delivery.terminal_ota_outbox (
  command_id UUID PRIMARY KEY, attempt_id UUID NOT NULL REFERENCES delivery.terminal_ota_attempts,
  action TEXT NOT NULL CONSTRAINT terminal_ota_outbox_ck_3 CHECK (action IN ('STAGE','APPLY','REBOOT','RECONCILE','RECOVER')),
  claim_epoch BIGINT NOT NULL CONSTRAINT terminal_ota_outbox_ck_4 CHECK (claim_epoch > 0), binding_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_outbox_ck_5 CHECK (octet_length(binding_sha256)=32),
  next_dispatch_at TIMESTAMPTZ NOT NULL, receipt_due_at TIMESTAMPTZ, send_lease_until TIMESTAMPTZ, closed_at TIMESTAMPTZ,
  approval_id UUID REFERENCES delivery.terminal_ota_approvals(approval_id), previous_command_id UUID,
  peer_cert_sha256 BYTEA CONSTRAINT terminal_ota_outbox_ck_12 CHECK (octet_length(peer_cert_sha256)=32), stream_sha256 BYTEA CONSTRAINT terminal_ota_outbox_ck_13 CHECK (octet_length(stream_sha256)=32),
  challenge BYTEA CONSTRAINT terminal_ota_outbox_ck_14 CHECK (octet_length(challenge)=32), observation_nonce BYTEA CONSTRAINT terminal_ota_outbox_ck_15 CHECK (octet_length(observation_nonce)=32),
  CONSTRAINT terminal_ota_outbox_ck_16 CHECK ((peer_cert_sha256 IS NULL AND stream_sha256 IS NULL AND challenge IS NULL) OR
         (peer_cert_sha256 IS NOT NULL AND stream_sha256 IS NOT NULL AND challenge IS NOT NULL)),
  UNIQUE (attempt_id,action,claim_epoch), UNIQUE (command_id,action)
);

CREATE INDEX terminal_ota_outbox_ready ON delivery.terminal_ota_outbox(next_dispatch_at,command_id) WHERE closed_at IS NULL;

CREATE TABLE delivery.terminal_ota_step_grants (
  command_id UUID PRIMARY KEY, approval_id UUID NOT NULL,
  phase TEXT NOT NULL CONSTRAINT terminal_ota_step_grants_ck_3 CHECK (phase IN ('APPLY','REBOOT','RECOVER')), approver_id VARCHAR(50) NOT NULL,
  grant_serial UUID NOT NULL UNIQUE, claim_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_step_grants_ck_6 CHECK (octet_length(claim_sha256)=32),
  issued_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL, CONSTRAINT terminal_ota_step_grants_ck_9 CHECK (issued_at < expires_at),
  FOREIGN KEY (approval_id,phase,approver_id)
    REFERENCES delivery.terminal_ota_approvals(approval_id,phase,approver_id),
  FOREIGN KEY (command_id,phase) REFERENCES delivery.terminal_ota_outbox(command_id,action)
);

CREATE TABLE delivery.terminal_ota_receipts (
  command_id UUID NOT NULL REFERENCES delivery.terminal_ota_outbox, sequence BIGINT NOT NULL CONSTRAINT terminal_ota_receipts_ck_2 CHECK (sequence > 0),
  outcome TEXT NOT NULL, facts_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_receipts_ck_4 CHECK (octet_length(facts_sha256)=32),
  received_at TIMESTAMPTZ NOT NULL, observed_version TEXT, boot_ref BYTEA CONSTRAINT terminal_ota_receipts_ck_7 CHECK (octet_length(boot_ref)=32),
  PRIMARY KEY (command_id,sequence)
);

CREATE TABLE delivery.terminal_ota_audit (
  event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, event_at TIMESTAMPTZ NOT NULL, actor_id VARCHAR(50),
  job_id UUID, attempt_id UUID, action TEXT NOT NULL, old_state TEXT, new_state TEXT, reason_code TEXT NOT NULL
);

CREATE FUNCTION delivery.terminal_ota_append_only() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $ota_append$
BEGIN
  RAISE EXCEPTION 'OTA audit and receipt records are append-only' USING ERRCODE='55000';
END
$ota_append$;

CREATE TRIGGER terminal_ota_audit_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON delivery.terminal_ota_audit FOR EACH STATEMENT EXECUTE FUNCTION delivery.terminal_ota_append_only();

CREATE TRIGGER terminal_ota_receipt_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON delivery.terminal_ota_receipts FOR EACH STATEMENT EXECUTE FUNCTION delivery.terminal_ota_append_only();

CREATE FUNCTION delivery.terminal_ota_immutable_trust() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $ota_immutable$
BEGIN
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'terminal_ota_artifacts' THEN
        IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND NEW.row_version=OLD.row_version+1
            AND (to_jsonb(NEW)-'revoked_at'-'row_version')=(to_jsonb(OLD)-'revoked_at'-'row_version') THEN
            RETURN NEW;
        END IF;
    ELSIF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'terminal_ota_signers' THEN
        IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
            AND (to_jsonb(NEW)-'revoked_at')=(to_jsonb(OLD)-'revoked_at') THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'OTA trust material is immutable' USING ERRCODE='55000';
END
$ota_immutable$;

CREATE TRIGGER terminal_ota_immutable_profile
    BEFORE UPDATE OR DELETE ON delivery.terminal_ota_profiles FOR EACH ROW EXECUTE FUNCTION delivery.terminal_ota_immutable_trust();

CREATE TRIGGER terminal_ota_immutable_signer
    BEFORE UPDATE OR DELETE ON delivery.terminal_ota_signers FOR EACH ROW EXECUTE FUNCTION delivery.terminal_ota_immutable_trust();

CREATE TRIGGER terminal_ota_immutable_artifact
    BEFORE UPDATE OR DELETE ON delivery.terminal_ota_artifacts FOR EACH ROW EXECUTE FUNCTION delivery.terminal_ota_immutable_trust();

CREATE FUNCTION delivery.terminal_ota_device_retention() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $ota_retention$
BEGIN
    IF EXISTS (SELECT FROM delivery.terminal_ota_attempts WHERE device_id=OLD.id
        AND status IN ('APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT','REBOOT_MAY_HAVE_STARTED',
            'VERIFYING','UNKNOWN','RECOVERY_PENDING')) THEN
        RAISE EXCEPTION 'device has an unresolved OTA attempt' USING ERRCODE='55000';
    END IF;
    UPDATE delivery.terminal_ota_outbox o SET closed_at=clock_timestamp()
        FROM delivery.terminal_ota_attempts a WHERE a.device_id=OLD.id AND a.attempt_id=o.attempt_id
            AND a.status IN ('STAGING','STAGED','READY') AND o.closed_at IS NULL;
    UPDATE delivery.terminal_ota_attempts SET status='CANCELLED',row_version=row_version+1,reason_code='DEVICE_REMOVED'
        WHERE device_id=OLD.id AND status IN ('STAGING','STAGED','READY');
    UPDATE delivery.terminal_ota_targets SET removed_at=clock_timestamp() WHERE device_id=OLD.id AND removed_at IS NULL;
    RETURN OLD;
END
$ota_retention$;

CREATE TRIGGER terminal_ota_keep_unresolved_device
    BEFORE DELETE ON fleet.devices FOR EACH ROW EXECUTE FUNCTION delivery.terminal_ota_device_retention();

CREATE TABLE delivery.terminal_ota_fixture_devices (
  device_id VARCHAR(100) PRIMARY KEY REFERENCES fleet.devices(id) ON DELETE CASCADE,
  profile_id UUID NOT NULL, profile_revision BIGINT NOT NULL,
  enrollment_id BIGINT NOT NULL, enrollment_approved_at TIMESTAMPTZ NOT NULL,
  enrollment_token_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_6 CHECK (octet_length(enrollment_token_sha256)=32),
  installed_version TEXT NOT NULL, boot_ref BYTEA NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_8 CHECK (octet_length(boot_ref)=32),
  observed_at TIMESTAMPTZ NOT NULL, free_bytes BIGINT NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_10 CHECK (free_bytes >= 0),
  externally_powered BOOLEAN NOT NULL, is_idle BOOLEAN NOT NULL,
  certificate_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_fixture_devices_ck_13 CHECK (octet_length(certificate_sha256)=32),
  FOREIGN KEY (profile_id,profile_revision) REFERENCES delivery.terminal_ota_profiles
);

-- Fleet installation kits reference the delivery catalog created by this migration.
ALTER TABLE fleet.setup_code_kits ADD CONSTRAINT setup_code_kits_file_id_fkey
    FOREIGN KEY (file_id) REFERENCES delivery.files(file_id) ON DELETE RESTRICT;
