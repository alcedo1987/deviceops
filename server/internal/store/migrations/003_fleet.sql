-- Establish the fleet baseline and its constraints in a new database.

CREATE TABLE fleet.devices (
    id VARCHAR(100) PRIMARY KEY,       -- 设备唯一标识，兼容自助注册 <platform>-<64hex>
    name VARCHAR(200) NOT NULL,         -- 设备名称（含位置信息），如"上海浦东-张江药房-01"
    type VARCHAR(100) NOT NULL,         -- 设备类型，如"智能售药机A型"
    address VARCHAR(300) NOT NULL,      -- 详细地址
    status VARCHAR(50) NOT NULL,        -- 当前状态：online/offline/error/maintenance
    last_heartbeat TIMESTAMPTZ NOT NULL,  -- 最后心跳时间（设备定期上报），用于判断设备是否在线
    firmware VARCHAR(50) NOT NULL,      -- 固件版本号，如"2.1.5"
    config JSONB NOT NULL,              -- 设备配置（JSON 格式），包含超时、亮度、音量等设置
    installed_at TIMESTAMPTZ NOT NULL,    -- 安装部署日期
    stats JSONB NOT NULL,               -- 运行统计（JSON 格式），包含交易量、在线时长、故障次数
    token VARCHAR(64),                  -- 设备令牌（第一阶段认证），注册时服务端生成
    device_secret VARCHAR(128),         -- 设备密钥（预留给第二阶段 HMAC-SHA256 签名认证）
    capabilities JSONB                  -- 设备能力声明（对应 proto DeviceCapability）
);

ALTER TABLE fleet.devices ADD COLUMN platform VARCHAR(32);

ALTER TABLE fleet.devices ADD COLUMN os_arch VARCHAR(32);

ALTER TABLE fleet.devices ADD COLUMN agent_version VARCHAR(64);

ALTER TABLE fleet.devices ADD COLUMN capabilities_received_at TIMESTAMPTZ;

CREATE INDEX idx_devices_status ON fleet.devices(status);

CREATE TABLE fleet.label_keys (
    key VARCHAR(64) PRIMARY KEY,
    kind VARCHAR(16) NOT NULL DEFAULT 'free',
    controlled BOOLEAN NOT NULL DEFAULT false,
    description VARCHAR(200)
);

CREATE TABLE fleet.label_values (
    key VARCHAR(64) NOT NULL REFERENCES fleet.label_keys(key) ON DELETE CASCADE,
    value VARCHAR(128) NOT NULL,
    PRIMARY KEY (key, value)
);

INSERT INTO fleet.label_keys (key, kind, controlled, description)
VALUES ('region', 'dimension', false, 'Legacy devices.region mirror')
ON CONFLICT (key) DO UPDATE SET kind = 'dimension';

INSERT INTO fleet.label_keys (key, kind, controlled, description)
VALUES ('role', 'system', true, 'Device release/P2P role')
ON CONFLICT (key) DO UPDATE SET
    kind = 'system',
    controlled = true,
    description = EXCLUDED.description;

INSERT INTO fleet.label_values (key, value)
VALUES ('role', 'super_seed'), ('role', 'download_only')
ON CONFLICT (key, value) DO NOTHING;

CREATE TABLE fleet.device_labels (
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id) ON DELETE CASCADE,
    key VARCHAR(64) NOT NULL,
    value VARCHAR(128) NOT NULL,
    source VARCHAR(16) NOT NULL DEFAULT 'manual',
    locked BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, key)
);

CREATE INDEX idx_device_labels_kv ON fleet.device_labels(key, value);

CREATE TABLE fleet.device_tags (
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id) ON DELETE CASCADE,
    tag VARCHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, tag)
);

CREATE INDEX idx_device_tags_tag ON fleet.device_tags(tag);

CREATE TABLE fleet.projects (
    id VARCHAR(64) PRIMARY KEY,
    display_name VARCHAR(128) NOT NULL,
    dimensions TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE fleet.project_organization_paths (
    project_id VARCHAR(64) NOT NULL REFERENCES fleet.projects(id) ON DELETE CASCADE,
    node_id CHAR(64) NOT NULL,
    path JSONB NOT NULL CHECK (jsonb_typeof(path) = 'array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, node_id),
    UNIQUE (project_id, path)
);

CREATE TABLE fleet.device_network (
    device_id VARCHAR(100) PRIMARY KEY REFERENCES fleet.devices(id) ON DELETE CASCADE,
    gateway_mac VARCHAR(64),
    bssid VARCHAR(64),
    lan_ip VARCHAR(64),
    lan_cidr VARCHAR(64),
    public_ip VARCHAR(64),
    net_type VARCHAR(16) NOT NULL DEFAULT 'NET_UNKNOWN',
    is_metered BOOLEAN NOT NULL DEFAULT false,
    is_roaming BOOLEAN NOT NULL DEFAULT false,
    reported_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE fleet.device_inventory (
    device_id VARCHAR(100) PRIMARY KEY REFERENCES fleet.devices(id) ON DELETE CASCADE,
    hostname VARCHAR(255),
    os_name VARCHAR(255),
    os_version VARCHAR(128),
    cpu_model TEXT,
    cpu_logical_count INT,
    memory_total_bytes BIGINT,
    system_disk_total_bytes BIGINT,
    source VARCHAR(32) NOT NULL DEFAULT 'agent_report',
    reported_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE fleet.enrollment_installer_keys (
    id VARCHAR(80) PRIMARY KEY,
    secret_hash VARCHAR(64) NOT NULL,
    secret_cipher BYTEA,
    label_key VARCHAR(64) NOT NULL DEFAULT '',
    label_value VARCHAR(128) NOT NULL DEFAULT '',
    batch_label VARCHAR(128) NOT NULL DEFAULT '',
    require_approval BOOLEAN NOT NULL DEFAULT false,
    max_enrollments INT NOT NULL DEFAULT 0,
    enroll_count INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ,
    revoked BOOLEAN NOT NULL DEFAULT false,
    created_by VARCHAR(100) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE fleet.enrollment_installer_key_events (
    id BIGSERIAL PRIMARY KEY,
    key_id VARCHAR(80) NOT NULL,
    action VARCHAR(32) NOT NULL,
    actor VARCHAR(100) NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_enrollment_installer_key_events_key ON fleet.enrollment_installer_key_events(key_id);

CREATE TABLE fleet.device_enrollments (
    id BIGSERIAL PRIMARY KEY,
    device_id VARCHAR(80) NOT NULL UNIQUE,
    hardware_fingerprint_hash VARCHAR(128) NOT NULL,
    installer_key_id VARCHAR(80) NOT NULL REFERENCES fleet.enrollment_installer_keys(id),
    status VARCHAR(20) NOT NULL,
    short_code VARCHAR(32) NOT NULL,
    hostname VARCHAR(200) NOT NULL DEFAULT '',
    platform VARCHAR(32) NOT NULL DEFAULT '',
    os_arch VARCHAR(64) NOT NULL DEFAULT '',
    agent_version VARCHAR(64) NOT NULL DEFAULT '',
    client_ip VARCHAR(64) NOT NULL DEFAULT '',
    batch_label VARCHAR(128) NOT NULL DEFAULT '',
    label_key VARCHAR(64) NOT NULL DEFAULT '',
    label_value VARCHAR(128) NOT NULL DEFAULT '',
    device_token VARCHAR(64),
    decision_mode VARCHAR(20) NOT NULL DEFAULT 'auto',
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at TIMESTAMPTZ,
    approved_by VARCHAR(100) NOT NULL DEFAULT '',
    rejected_at TIMESTAMPTZ,
    rejected_by VARCHAR(100) NOT NULL DEFAULT '',
    revoked_at TIMESTAMPTZ,
    revoked_by VARCHAR(100) NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_device_enrollments_status ON fleet.device_enrollments(status);

CREATE INDEX idx_device_enrollments_device_id ON fleet.device_enrollments(device_id);

CREATE INDEX idx_device_enrollments_installer_key ON fleet.device_enrollments(installer_key_id);

CREATE INDEX idx_device_enrollments_batch_label ON fleet.device_enrollments(batch_label);

ALTER TABLE fleet.device_enrollments ADD COLUMN target_org_project_id VARCHAR(64);

ALTER TABLE fleet.device_enrollments ADD COLUMN target_org_labels JSONB;

CREATE TABLE fleet.device_enrollment_approval_audit (
    id BIGSERIAL PRIMARY KEY,
    enrollment_id BIGINT NOT NULL,
    device_id VARCHAR(80) NOT NULL,
    actor_user_id VARCHAR(50) NOT NULL,
    actor_username VARCHAR(100) NOT NULL,
    old_org JSONB NOT NULL,
    new_org JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_enrollment_approval_audit_enrollment
    ON fleet.device_enrollment_approval_audit(enrollment_id, created_at);

CREATE TABLE fleet.enrollment_nonces (
    installer_key_id VARCHAR(80) NOT NULL,
    nonce VARCHAR(128) NOT NULL,
    device_id VARCHAR(80) NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (installer_key_id, nonce)
);

CREATE INDEX idx_enrollment_nonces_seen_at ON fleet.enrollment_nonces(seen_at);

CREATE TABLE fleet.bootstrap_links (
    id VARCHAR(80) PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    installer_key_id VARCHAR(80) NOT NULL REFERENCES fleet.enrollment_installer_keys(id),
    server_host VARCHAR(255) NOT NULL DEFAULT '',
    server_port INT NOT NULL DEFAULT 0,
    use_tls BOOLEAN NOT NULL DEFAULT false,
    file_id VARCHAR(80) NOT NULL DEFAULT '',
    max_uses INT NOT NULL DEFAULT 0,
    use_count INT NOT NULL DEFAULT 0,
    revoked BOOLEAN NOT NULL DEFAULT false,
    created_by VARCHAR(100) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ
);

CREATE INDEX idx_bootstrap_links_installer_key ON fleet.bootstrap_links(installer_key_id);

CREATE TABLE fleet.bootstrap_link_events (
    id BIGSERIAL PRIMARY KEY,
    link_id VARCHAR(80) NOT NULL,
    action VARCHAR(32) NOT NULL,
    actor VARCHAR(100) NOT NULL DEFAULT '',
    client_ip VARCHAR(64) NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_bootstrap_link_events_link ON fleet.bootstrap_link_events(link_id);

ALTER TABLE fleet.device_network ADD COLUMN p2p_upload_bytes BIGINT NOT NULL DEFAULT 0;

ALTER TABLE fleet.device_network ADD COLUMN p2p_upload_bytes_cellular BIGINT NOT NULL DEFAULT 0;

ALTER TABLE fleet.device_network ADD COLUMN last_p2p_upload_bytes BIGINT NOT NULL DEFAULT 0;

ALTER TABLE fleet.device_network ADD COLUMN last_p2p_upload_bytes_cellular BIGINT NOT NULL DEFAULT 0;

ALTER TABLE fleet.enrollment_installer_keys
    ADD COLUMN key_origin text NOT NULL DEFAULT 'manual';

ALTER TABLE fleet.enrollment_installer_keys ADD CONSTRAINT enrollment_installer_keys_origin_ck
    CHECK (key_origin IN ('manual','setup_session'));

ALTER TABLE fleet.enrollment_installer_keys ADD CONSTRAINT enrollment_installer_keys_setup_isolation_ck
    CHECK (key_origin <> 'setup_session' OR (revoked = true AND secret_cipher IS NULL));

CREATE TABLE fleet.setup_codes (
    code_id uuid PRIMARY KEY,
    pepper_key_id text NOT NULL CHECK (octet_length(pepper_key_id) BETWEEN 1 AND 80),
    code_digest bytea NOT NULL UNIQUE CHECK (octet_length(code_digest)=32),
    issuer_id varchar(50) NOT NULL,
    project_id varchar(64) NOT NULL,
    org_node_id char(64) NOT NULL CHECK (org_node_id~'^[0-9a-f]{64}$'),
    org_path jsonb NOT NULL,
    kit_mode text NOT NULL CHECK (kit_mode IN ('auto','single')),
    approval_mode text NOT NULL CHECK (approval_mode IN ('manual','auto')),
    max_uses integer NOT NULL CHECK (max_uses BETWEEN 1 AND 100),
    used integer NOT NULL DEFAULT 0,
    issued_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at timestamptz NOT NULL DEFAULT (CURRENT_TIMESTAMP + interval '15 minutes'),
    revoked_at timestamptz,
    version bigint NOT NULL DEFAULT 1 CHECK (version>0),
    CONSTRAINT setup_codes_org_path_ck CHECK (
        CASE WHEN jsonb_typeof(org_path)='array' THEN jsonb_array_length(org_path) BETWEEN 1 AND 64 ELSE false END
    ),
    CONSTRAINT setup_codes_quota_ck CHECK (used BETWEEN 0 AND max_uses),
    CONSTRAINT setup_codes_ttl_ck CHECK (expires_at-issued_at BETWEEN interval '1 minute' AND interval '60 minutes')
);

CREATE INDEX ix_setup_codes_org_recent ON fleet.setup_codes(org_node_id,issued_at DESC,code_id);

CREATE INDEX ix_setup_codes_expiry ON fleet.setup_codes(expires_at);

CREATE TABLE fleet.setup_code_kits (
    code_id uuid NOT NULL REFERENCES fleet.setup_codes(code_id) ON DELETE RESTRICT,
    platform text NOT NULL CHECK (platform IN ('windows','linux','macos','android')),
    file_id uuid NOT NULL,
    file_sha256 char(64) NOT NULL CHECK (file_sha256~'^[0-9a-f]{64}$'),
    file_size bigint NOT NULL CHECK (file_size BETWEEN 1 AND 104857600),
    artifact_version text NOT NULL CHECK (octet_length(artifact_version) BETWEEN 1 AND 128),
    file_updated_at timestamptz NOT NULL,
    PRIMARY KEY (code_id,platform),
    UNIQUE (code_id,platform,file_id)
);

CREATE TABLE fleet.setup_install_sessions (
    install_session_id uuid PRIMARY KEY,
    redeem_request_id uuid NOT NULL UNIQUE,
    redeem_request_sha256 bytea NOT NULL CHECK (octet_length(redeem_request_sha256)=32),
    code_id uuid NOT NULL,
    platform text NOT NULL,
    file_id uuid NOT NULL,
    stage text NOT NULL CHECK (stage IN ('pull','verify','install','pending','complete','failed')),
    version bigint NOT NULL DEFAULT 1 CHECK (version>0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    credential_deadline timestamptz NOT NULL,
    failure_code text,
    device_id varchar(100),
    enrollment_id bigint UNIQUE REFERENCES fleet.device_enrollments(id) ON DELETE RESTRICT,
    installer_key_id varchar(80) UNIQUE REFERENCES fleet.enrollment_installer_keys(id) ON DELETE RESTRICT,
    approved_at timestamptz,
    first_heartbeat_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT setup_install_sessions_kit_fk FOREIGN KEY (code_id,platform,file_id)
        REFERENCES fleet.setup_code_kits(code_id,platform,file_id) ON DELETE RESTRICT,
    CONSTRAINT setup_install_sessions_failure_ck CHECK (
        (stage='failed')=(failure_code IS NOT NULL)
        AND (failure_code IS NULL OR failure_code~'^[a-zA-Z][a-zA-Z0-9_]{0,63}$')
    ),
    CONSTRAINT setup_install_sessions_complete_ck CHECK (
        (stage='complete')=(first_heartbeat_at IS NOT NULL)
        AND (stage<>'complete' OR
            (device_id IS NOT NULL AND enrollment_id IS NOT NULL AND installer_key_id IS NOT NULL
            AND approved_at IS NOT NULL AND first_heartbeat_at>approved_at))
    )
);

CREATE INDEX ix_setup_sessions_code_recent ON fleet.setup_install_sessions(code_id,created_at DESC,install_session_id);

CREATE INDEX ix_setup_sessions_stage_recent ON fleet.setup_install_sessions(stage,updated_at DESC,install_session_id);

CREATE UNIQUE INDEX uq_setup_sessions_live_device ON fleet.setup_install_sessions(device_id)
    WHERE device_id IS NOT NULL AND stage NOT IN ('complete','failed');

CREATE TABLE fleet.setup_session_tokens (
    token_id uuid PRIMARY KEY,
    install_session_id uuid NOT NULL REFERENCES fleet.setup_install_sessions(install_session_id) ON DELETE RESTRICT,
    purpose text NOT NULL CHECK (purpose IN ('handoff','artifact','android_pair','read','report_verify','report_install','report_failed')),
    expected_stage text,
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest)=32),
    expires_at timestamptz NOT NULL,
    receipt_event_id uuid,
    receipt_sha256 bytea,
    consumed_at timestamptz,
    revoked_at timestamptz,
    UNIQUE (install_session_id,purpose),
    CONSTRAINT setup_session_tokens_stage_ck CHECK (
        CASE purpose WHEN 'report_verify' THEN expected_stage IS NOT DISTINCT FROM 'verify'
            WHEN 'report_install' THEN expected_stage IS NOT DISTINCT FROM 'install'
            WHEN 'report_failed' THEN expected_stage IS NOT DISTINCT FROM 'failed'
            ELSE expected_stage IS NULL END
    ),
    CONSTRAINT setup_session_tokens_receipt_ck CHECK (
        (receipt_event_id IS NULL AND receipt_sha256 IS NULL) OR
        (receipt_event_id IS NOT NULL AND receipt_sha256 IS NOT NULL AND octet_length(receipt_sha256)=32 AND consumed_at IS NOT NULL)
    )
);

CREATE TABLE fleet.setup_attempt_buckets (
    dimension text NOT NULL CHECK (dimension IN ('ip','code')),
    bucket_digest bytea NOT NULL CHECK (octet_length(bucket_digest)=32),
    window_started_at timestamptz NOT NULL,
    request_count integer NOT NULL CHECK (request_count>=0),
    consecutive_failures integer NOT NULL CHECK (consecutive_failures>=0),
    locked_until timestamptz,
    touched_at timestamptz NOT NULL,
    PRIMARY KEY (dimension,bucket_digest)
);

CREATE INDEX ix_setup_attempt_buckets_touched ON fleet.setup_attempt_buckets(touched_at);

CREATE TABLE fleet.setup_audit (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code_id uuid,
    install_session_id uuid,
    seq bigint,
    actor_id text,
    stage_before text CHECK (stage_before IN ('pull','verify','install','pending','complete','failed')),
    stage_after text CHECK (stage_after IN ('pull','verify','install','pending','complete','failed')),
    event_type text NOT NULL CHECK (event_type IN (
        'issued','revoked','redeemed','handoff_claimed','artifact_claimed',
        'artifact_transferred','artifact_transfer_failed','android_paired','report',
        'enroll_pending','approved','auto_approved','first_heartbeat','expired'
    )),
    detail_code text NOT NULL CHECK (detail_code~'^[a-zA-Z][a-zA-Z0-9_]{0,63}$' OR detail_code=''),
    occurred_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (install_session_id,seq),
    CONSTRAINT setup_audit_subject_ck CHECK (
        (code_id IS NOT NULL OR install_session_id IS NOT NULL)
        AND ((seq IS NULL AND install_session_id IS NULL) OR (seq IS NOT NULL AND seq>0 AND install_session_id IS NOT NULL))
    )
);

CREATE INDEX ix_setup_audit_session_event ON fleet.setup_audit(install_session_id,event_id);

CREATE INDEX ix_setup_audit_code_event ON fleet.setup_audit(code_id,event_id);

CREATE FUNCTION fleet.prevent_setup_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'setup audit is append-only' USING ERRCODE='55000';
END;
$$;

CREATE TRIGGER setup_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON fleet.setup_audit
    FOR EACH STATEMENT EXECUTE FUNCTION fleet.prevent_setup_audit_mutation();

CREATE FUNCTION fleet.prevent_enrollment_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'enrollment audit is append-only' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER enrollment_installer_key_events_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON fleet.enrollment_installer_key_events
    FOR EACH STATEMENT EXECUTE FUNCTION fleet.prevent_enrollment_audit_mutation();

CREATE TRIGGER device_enrollment_approval_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON fleet.device_enrollment_approval_audit
    FOR EACH STATEMENT EXECUTE FUNCTION fleet.prevent_enrollment_audit_mutation();

CREATE TRIGGER bootstrap_link_events_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON fleet.bootstrap_link_events
    FOR EACH STATEMENT EXECUTE FUNCTION fleet.prevent_enrollment_audit_mutation();
