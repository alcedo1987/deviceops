-- Establish the ops baseline and its constraints in a new database.

CREATE TABLE ops.commands (
    id VARCHAR(50) PRIMARY KEY,              -- 内部编号 CMD-001
    command_id UUID NOT NULL UNIQUE,          -- proto 用的 UUID，设备回报带回来
    device_id VARCHAR(100) NOT NULL,          -- 目标设备
    command_type VARCHAR(50) NOT NULL,        -- reboot / update_config / upgrade_firmware / custom
    payload_json TEXT NOT NULL DEFAULT '{}',   -- 指令参数（JSON 字符串）
    status VARCHAR(20) NOT NULL DEFAULT 'pending',  -- pending/sent/executing/completed/failed/timeout/rejected
    timeout_seconds INT NOT NULL DEFAULT 30,  -- 执行超时（秒）
    issued_at TIMESTAMPTZ NOT NULL,             -- 服务端下发时间
    sent_at TIMESTAMPTZ,                        -- 实际推送给设备的时间
    executed_at TIMESTAMPTZ,                    -- 设备回报执行完成时间
    result_message TEXT,                       -- 设备回报的执行结果描述
    created_by VARCHAR(100),                  -- 谁发起的（操作员/API）
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_commands_device_id ON ops.commands(device_id);

CREATE INDEX idx_commands_status ON ops.commands(status);

CREATE INDEX idx_commands_device_status ON ops.commands(device_id, status);

CREATE TABLE ops.remote_desktop_sessions (
    id VARCHAR(64) PRIMARY KEY,                          -- 会话 id（UUID）
    initiator_user_id VARCHAR(50) NOT NULL,             -- 发起者 user_id（快照）
    initiator_username VARCHAR(100) NOT NULL,            -- 发起者 username（快照）
    device_id VARCHAR(100) NOT NULL,                    -- 目标设备
    label_scope JSONB NOT NULL DEFAULT '[]'::jsonb,     -- 目标设备标签 scope 快照（发起时刻）
    entry VARCHAR(16) NOT NULL,                          -- 入口：dashboard | chat
    client_ip VARCHAR(64) NOT NULL DEFAULT '',          -- 发起者 client_ip
    status VARCHAR(16) NOT NULL,                         -- pending|active|ended|expired|denied
    end_reason VARCHAR(64) NOT NULL DEFAULT '',          -- 结束/拒绝原因：confirm/manual/expire/takeover/denied:viewer/denied:scope/...
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),       -- 发起时刻
    confirmed_at TIMESTAMPTZ,                            -- confirm 时刻（active 起点）
    expires_at TIMESTAMPTZ,                              -- 会话到期时刻（D4 TTL）
    ended_at TIMESTAMPTZ,                                -- 结束/过期时刻
    duration_ms BIGINT,                                 -- 时长（confirmed→ended，毫秒）
    renew_count INT NOT NULL DEFAULT 0,                  -- 续期次数（D4 轻量再确认入审计）
    last_renewed_at TIMESTAMPTZ,                         -- 最近续期时刻
    takeover_by_session VARCHAR(64) NOT NULL DEFAULT '', -- 被接管时记录接管方会话 id（D9）
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_rd_sessions_device ON ops.remote_desktop_sessions(device_id);

CREATE INDEX idx_rd_sessions_status ON ops.remote_desktop_sessions(status);

CREATE UNIQUE INDEX uniq_rd_active_per_device ON ops.remote_desktop_sessions(device_id) WHERE status = 'active';

CREATE FUNCTION ops.prevent_remote_desktop_session_removal()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'remote desktop sessions cannot be removed' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER remote_desktop_sessions_no_removal
    BEFORE DELETE OR TRUNCATE ON ops.remote_desktop_sessions
    FOR EACH STATEMENT EXECUTE FUNCTION ops.prevent_remote_desktop_session_removal();

CREATE TABLE ops.terminal_file_pull_policies (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    platform text NOT NULL CHECK (platform IN ('windows','linux','android','macos')),
    org_node_id char(64),
    org_project_id varchar(64) REFERENCES fleet.projects(id) ON DELETE RESTRICT,
    org_path_node_id char(64),
    path text NOT NULL CHECK (char_length(path) BETWEEN 1 AND 1024),
    comparable_path text COLLATE "C" NOT NULL CHECK (char_length(comparable_path) BETWEEN 1 AND 1024),
    extensions text[] NOT NULL CHECK (cardinality(extensions) BETWEEN 1 AND 32 AND array_position(extensions,NULL) IS NULL),
    max_mb smallint NOT NULL CHECK (max_mb BETWEEN 1 AND 100),
    retention_hours smallint NOT NULL DEFAULT 24 CHECK (retention_hours BETWEEN 1 AND 168),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_file_pull_policies_org_fk FOREIGN KEY (org_project_id,org_path_node_id)
        REFERENCES fleet.project_organization_paths(project_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT terminal_file_pull_policies_org_shape_ck CHECK (
        (org_node_id IS NULL AND org_project_id IS NULL AND org_path_node_id IS NULL)
        OR (deleted_at IS NULL AND org_node_id IS NOT NULL AND org_node_id ~ '^[0-9a-f]{64}$'
            AND org_project_id IS NOT NULL AND (org_path_node_id IS NULL OR org_path_node_id = org_node_id))),
    CONSTRAINT terminal_file_pull_policies_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);

CREATE UNIQUE INDEX uq_terminal_file_pull_policy_live_path
    ON ops.terminal_file_pull_policies(platform,org_node_id,comparable_path) NULLS NOT DISTINCT WHERE deleted_at IS NULL;

CREATE INDEX ix_terminal_file_pull_policy_org
    ON ops.terminal_file_pull_policies(org_project_id,org_path_node_id) WHERE deleted_at IS NULL AND org_project_id IS NOT NULL;

CREATE TABLE ops.terminal_app_config_profiles (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    platform text NOT NULL CHECK (platform IN ('windows','linux','android','macos')),
    org_node_id char(64),
    org_project_id varchar(64) REFERENCES fleet.projects(id) ON DELETE RESTRICT,
    org_path_node_id char(64),
    root text NOT NULL CHECK (char_length(root) BETWEEN 1 AND 1024),
    paths text[] NOT NULL CHECK (cardinality(paths) BETWEEN 1 AND 64 AND array_position(paths,NULL) IS NULL),
    services text[] NOT NULL DEFAULT '{}' CHECK (cardinality(services) <= 32 AND array_position(services,NULL) IS NULL),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_app_config_profiles_org_fk FOREIGN KEY (org_project_id,org_path_node_id)
        REFERENCES fleet.project_organization_paths(project_id,node_id) ON DELETE RESTRICT,
    CONSTRAINT terminal_app_config_profiles_org_shape_ck CHECK (
        (deleted_at IS NOT NULL AND org_node_id IS NULL AND org_project_id IS NULL AND org_path_node_id IS NULL)
        OR (deleted_at IS NULL AND org_node_id IS NOT NULL AND org_node_id ~ '^[0-9a-f]{64}$'
            AND org_project_id IS NOT NULL AND (org_path_node_id IS NULL OR org_path_node_id = org_node_id))),
    CONSTRAINT terminal_app_config_profiles_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);

CREATE INDEX ix_terminal_app_config_profile_org
    ON ops.terminal_app_config_profiles(org_project_id,org_path_node_id) WHERE deleted_at IS NULL AND org_project_id IS NOT NULL;

CREATE TABLE ops.terminal_parameter_definitions (
    key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_]{1,63}$' AND key NOT IN ('constructor','prototype','__proto__')),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    control_type text NOT NULL CHECK (control_type IN ('range','number','boolean','time','select','text')),
    default_value jsonb NOT NULL CHECK (default_value <> 'null'::jsonb),
    min_value numeric,
    max_value numeric,
    options text[] NOT NULL DEFAULT '{}',
    platforms text[] NOT NULL CHECK (cardinality(platforms) BETWEEN 1 AND 4
        AND array_position(platforms,NULL) IS NULL AND platforms <@ ARRAY['windows','linux','android','macos']),
    min_agent_version text NOT NULL CHECK (min_agent_version ~ '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$'),
    builtin boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_parameter_definition_default_ck CHECK (
        (control_type IN ('range','number') AND jsonb_typeof(default_value)='number')
        OR (control_type='boolean' AND jsonb_typeof(default_value)='boolean')
        OR (control_type IN ('time','select','text') AND jsonb_typeof(default_value)='string')
    ),
    CONSTRAINT terminal_parameter_definition_bounds_ck CHECK (
        (control_type IN ('range','number') AND min_value IS NOT NULL AND max_value IS NOT NULL
            AND min_value NOT IN ('NaN'::numeric,'Infinity'::numeric,'-Infinity'::numeric)
            AND max_value NOT IN ('NaN'::numeric,'Infinity'::numeric,'-Infinity'::numeric) AND min_value < max_value)
        OR (control_type NOT IN ('range','number') AND min_value IS NULL AND max_value IS NULL)
    ),
    CONSTRAINT terminal_parameter_definition_options_ck CHECK (array_position(options,NULL) IS NULL AND (
        (control_type='select' AND cardinality(options) BETWEEN 1 AND 20) OR
        (control_type<>'select' AND cardinality(options)=0)
    )),
    CONSTRAINT terminal_parameter_definition_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);

CREATE TABLE ops.terminal_parameter_templates (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by varchar(50) NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by varchar(50) NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT terminal_parameter_template_deleted_ck CHECK (deleted_at IS NULL OR NOT enabled)
);

CREATE TABLE ops.terminal_parameter_template_values (
    template_id uuid NOT NULL REFERENCES ops.terminal_parameter_templates(id) ON DELETE RESTRICT,
    parameter_key text NOT NULL REFERENCES ops.terminal_parameter_definitions(key) ON DELETE RESTRICT,
    value jsonb NOT NULL CHECK (value <> 'null'::jsonb),
    PRIMARY KEY (template_id,parameter_key)
);

CREATE INDEX ix_terminal_parameter_template_values_parameter
    ON ops.terminal_parameter_template_values(parameter_key,template_id);

CREATE TABLE ops.terminal_policy_audit (
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_user_id varchar(50) NOT NULL,
    actor_display text NOT NULL CHECK (char_length(actor_display) BETWEEN 1 AND 100),
    actor_kind text NOT NULL CHECK (actor_kind IN ('human','system')),
    module text NOT NULL CHECK (module IN ('pull','apps','params','templates')),
    object_key text NOT NULL CHECK (char_length(object_key) BETWEEN 1 AND 64),
    action text NOT NULL CHECK (action IN ('create','update','enable','disable','delete','seed')),
    revision bigint NOT NULL CHECK (revision >= 1),
    reason text NOT NULL CHECK (reason=btrim(reason) AND char_length(reason) BETWEEN 1 AND 280),
    summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 240),
    before_state jsonb CHECK (jsonb_typeof(before_state)='object'),
    after_state jsonb CHECK (jsonb_typeof(after_state)='object'),
    CONSTRAINT uq_terminal_policy_audit_revision UNIQUE (module,object_key,revision)
);

CREATE INDEX ix_terminal_policy_audit_module
    ON ops.terminal_policy_audit(module,audit_id DESC);

CREATE FUNCTION ops.prevent_terminal_policy_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'terminal policy audit is append-only' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER terminal_policy_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ops.terminal_policy_audit
    FOR EACH STATEMENT EXECUTE FUNCTION ops.prevent_terminal_policy_audit_mutation();

WITH seeds(key,name,control_type,default_value,min_value,max_value,options,min_agent_version) AS (
    VALUES
      ('screen_brightness','屏幕亮度','range','70'::jsonb,0,100,ARRAY[]::text[],'1.16.0'),
      ('volume_level','系统音量','range','45'::jsonb,0,100,ARRAY[]::text[],'1.16.0'),
      ('auto_reboot_enabled','定时自动重启','boolean','false'::jsonb,NULL,NULL,ARRAY[]::text[],'1.16.0'),
      ('auto_reboot_time','重启时间点','time','"03:00"'::jsonb,NULL,NULL,ARRAY[]::text[],'1.16.0'),
      ('screen_timeout_sec','屏幕休眠时间','number','300'::jsonb,15,3600,ARRAY[]::text[],'1.20.0'),
      ('agent_log_level','Agent 日志级别','select','"info"'::jsonb,NULL,NULL,ARRAY['debug','info','warn','error'],'1.20.0'),
      ('heartbeat_interval_sec','心跳上报周期','number','60'::jsonb,10,600,ARRAY[]::text[],'1.21.0')
), inserted AS (
    INSERT INTO ops.terminal_parameter_definitions
        (key,name,control_type,default_value,min_value,max_value,options,platforms,min_agent_version,
         builtin,enabled,revision,created_by,updated_by)
    SELECT key,name,control_type,default_value,min_value,max_value,options,ARRAY['android','linux','macos','windows'],
           min_agent_version,true,true,1,'system','system'
    FROM seeds ORDER BY key ON CONFLICT (key) DO NOTHING
    RETURNING key,name,control_type,enabled,revision,platforms,min_agent_version
)
INSERT INTO ops.terminal_policy_audit
    (actor_user_id,actor_display,actor_kind,module,object_key,action,revision,reason,summary,after_state)
SELECT 'system','系统迁移','system','params',key,'seed',revision,'内置基础参数',
       '初始化参数 · ' || name,
       jsonb_build_object('key',key,'control_type',control_type,'enabled',enabled,'revision',revision,
                          'platforms',platforms,'min_agent_version',min_agent_version)
FROM inserted ORDER BY key;

CREATE TABLE ops.terminal_file_listings (
    listing_id uuid PRIMARY KEY,
    command_id uuid NOT NULL UNIQUE,
    actor_id text NOT NULL,
    device_id text NOT NULL,
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    scope_provenance jsonb NOT NULL CHECK (jsonb_typeof(scope_provenance) = 'object'),
    status text NOT NULL CHECK (status IN ('queued','reading','ready','failed','expired')),
    q text NOT NULL DEFAULT '' CHECK (char_length(q) <= 100),
    created_at timestamptz NOT NULL,
    dispatch_deadline_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    dispatched_at timestamptz,
    stream_generation uuid,
    truncated boolean NOT NULL DEFAULT false,
    error_code text CHECK (char_length(error_code) <= 64),
    CHECK (dispatch_deadline_at > created_at AND dispatch_deadline_at <= created_at+interval '20 seconds'),
    CHECK (expires_at >= dispatch_deadline_at),
    CHECK ((dispatched_at IS NULL) = (stream_generation IS NULL))
);

CREATE UNIQUE INDEX uq_terminal_file_active_listing_device ON ops.terminal_file_listings(device_id)
    WHERE status IN ('queued','reading');

CREATE INDEX ix_terminal_file_listings_expiry ON ops.terminal_file_listings(status,expires_at);

CREATE TABLE ops.terminal_file_listing_entries (
    listing_id uuid NOT NULL REFERENCES ops.terminal_file_listings(listing_id) ON DELETE CASCADE,
    entry_id text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255 AND strpos(name,'/')=0 AND strpos(name,chr(92))=0 AND name !~ '[[:cntrl:]]' AND name NOT IN ('.','..')),
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    modified_at timestamptz NOT NULL,
    PRIMARY KEY(listing_id,entry_id)
);

CREATE TABLE ops.terminal_file_pull_jobs (
    pull_id uuid PRIMARY KEY,
    command_id uuid NOT NULL UNIQUE,
    listing_id uuid NOT NULL UNIQUE,
    device_id text NOT NULL,
    actor_id text NOT NULL,
    actor_display text NOT NULL,
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK (policy_revision > 0),
    org_provenance jsonb NOT NULL CHECK (jsonb_typeof(org_provenance) = 'object'),
    policy_name_snapshot text NOT NULL CHECK (char_length(policy_name_snapshot) BETWEEN 1 AND 60),
    encoding text NOT NULL CHECK (encoding IN ('raw','zip')),
    reason text NOT NULL CHECK (reason=btrim(reason) AND char_length(reason) BETWEEN 1 AND 240),
    stage text NOT NULL CHECK (stage IN ('sent','packing','uploading','ready','failed','expired')),
    stage_version bigint NOT NULL CHECK (stage_version > 0),
    last_receipt_seq integer NOT NULL DEFAULT 0 CHECK(last_receipt_seq BETWEEN 0 AND 3),
    max_bytes bigint NOT NULL CHECK (max_bytes BETWEEN 1 AND 104857600),
    expected_size_bytes bigint CHECK (expected_size_bytes BETWEEN 0 AND max_bytes),
    expected_sha256 bytea CHECK (octet_length(expected_sha256)=32),
    artifact_size_bytes bigint CHECK (artifact_size_bytes BETWEEN 0 AND max_bytes),
    artifact_sha256 bytea CHECK (octet_length(artifact_sha256)=32),
    manifest jsonb CHECK (jsonb_typeof(manifest)='array' AND jsonb_array_length(manifest) BETWEEN 1 AND 50),
    object_key uuid UNIQUE,
    object_identity text CHECK (char_length(object_identity) BETWEEN 1 AND 256),
    error_code text CHECK (char_length(error_code) <= 64),
    created_at timestamptz NOT NULL,
    deadline_at timestamptz NOT NULL,
    retention_hours integer NOT NULL DEFAULT 24 CHECK (retention_hours BETWEEN 1 AND 168),
    dispatched_at timestamptz,
    packing_at timestamptz,
    uploading_at timestamptz,
    ready_at timestamptz,
    failed_at timestamptz,
    expired_at timestamptz,
    expires_at timestamptz,
    deleted_at timestamptz,
    CONSTRAINT terminal_file_pull_jobs_deadline_ck CHECK(deadline_at > created_at AND deadline_at <= created_at+interval '8 minutes'),
    CONSTRAINT terminal_file_pull_jobs_expected_ck CHECK ((expected_size_bytes IS NULL)=(expected_sha256 IS NULL)
        AND (expected_sha256 IS NULL)=(manifest IS NULL)),
    CONSTRAINT terminal_file_pull_jobs_ready_ck CHECK (
        stage<>'ready' OR (object_key IS NOT NULL AND object_identity IS NOT NULL AND artifact_size_bytes IS NOT NULL
            AND artifact_sha256 IS NOT NULL AND ready_at IS NOT NULL AND expires_at IS NOT NULL AND expires_at > ready_at
            AND expected_size_bytes IS NOT NULL AND artifact_size_bytes=expected_size_bytes AND artifact_sha256=expected_sha256)
    ),
    CONSTRAINT terminal_file_pull_jobs_deleted_ck CHECK (deleted_at IS NULL OR stage IN ('ready','failed','expired'))
);

CREATE UNIQUE INDEX uq_terminal_file_active_pull_device ON ops.terminal_file_pull_jobs(device_id)
    WHERE stage IN ('sent','packing','uploading') AND deleted_at IS NULL;

CREATE INDEX ix_terminal_file_active_pull_actor ON ops.terminal_file_pull_jobs(actor_id)
    WHERE stage IN ('sent','packing','uploading') AND deleted_at IS NULL;

CREATE INDEX ix_terminal_file_pull_visible ON ops.terminal_file_pull_jobs(created_at DESC,pull_id DESC)
    WHERE deleted_at IS NULL;

CREATE INDEX ix_terminal_file_pull_device ON ops.terminal_file_pull_jobs(device_id,created_at DESC,pull_id DESC);

CREATE INDEX ix_terminal_file_pull_expiry ON ops.terminal_file_pull_jobs(stage,expires_at,deadline_at)
    WHERE deleted_at IS NULL;

CREATE TABLE ops.terminal_file_pull_grants (
    grant_id uuid PRIMARY KEY,
    pull_id uuid NOT NULL UNIQUE REFERENCES ops.terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    attempt_id uuid NOT NULL UNIQUE,
    device_id text NOT NULL,
    max_bytes bigint NOT NULL CHECK (max_bytes BETWEEN 1 AND 104857600),
    credential_digest bytea NOT NULL UNIQUE CHECK (octet_length(credential_digest)=32),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    claimed_at timestamptz,
    settled_at timestamptz,
    state text NOT NULL CHECK (state IN ('issued','in_use','consumed','revoked','expired')),
    CONSTRAINT terminal_file_pull_grants_ttl_ck CHECK (expires_at>issued_at AND expires_at<=issued_at+interval '5 minutes'),
    CONSTRAINT terminal_file_pull_grants_state_ck CHECK (
        (state<>'in_use' OR (claimed_at IS NOT NULL AND settled_at IS NULL))
        AND (state<>'consumed' OR (claimed_at IS NOT NULL AND settled_at IS NOT NULL)))
);

CREATE INDEX ix_terminal_file_pull_grants_expiry ON ops.terminal_file_pull_grants(expires_at)
    WHERE state IN ('issued','in_use');

CREATE TABLE ops.terminal_file_pull_job_entries (
    pull_id uuid NOT NULL REFERENCES ops.terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    entry_id text NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255 AND strpos(name,'/')=0 AND strpos(name,chr(92))=0 AND name !~ '[[:cntrl:]]' AND name NOT IN ('.','..')),
    size_bytes bigint NOT NULL CHECK(size_bytes>=0),
    modified_at timestamptz NOT NULL,
    PRIMARY KEY(pull_id,entry_id)
);

CREATE TABLE ops.terminal_file_pull_idempotency (
    actor_id text NOT NULL,
    operation text NOT NULL CHECK(operation IN ('listing','pull')),
    idempotency_key_digest bytea NOT NULL CHECK(octet_length(idempotency_key_digest)=32),
    request_digest bytea NOT NULL CHECK(octet_length(request_digest)=32),
    object_id uuid NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
    PRIMARY KEY(actor_id,operation,idempotency_key_digest)
);

CREATE INDEX ix_terminal_file_pull_idempotency_expiry ON ops.terminal_file_pull_idempotency(expires_at);

CREATE TABLE ops.terminal_file_pull_dispatch (
    command_id uuid PRIMARY KEY,
    kind text NOT NULL CHECK(kind IN ('list','pull')),
    listing_id uuid,
    pull_id uuid,
    device_id text NOT NULL,
    queued_at timestamptz NOT NULL,
    reserved_at timestamptz,
    stream_generation uuid,
    state text NOT NULL CHECK(state IN ('queued','reserved','sent','delivery_uncertain','blocked')),
    CHECK ((kind='list' AND listing_id IS NOT NULL AND pull_id IS NULL)
        OR (kind='pull' AND listing_id IS NULL AND pull_id IS NOT NULL)),
    CHECK ((reserved_at IS NULL)=(stream_generation IS NULL))
);

CREATE INDEX ix_terminal_file_pull_dispatch_device ON ops.terminal_file_pull_dispatch(device_id,queued_at,command_id)
    WHERE state='queued';

CREATE TABLE ops.terminal_file_pull_receipts (
    command_id uuid NOT NULL REFERENCES ops.terminal_file_pull_dispatch(command_id) ON DELETE RESTRICT,
    seq integer NOT NULL CHECK(seq BETWEEN 1 AND 3),
    typed_digest bytea NOT NULL CHECK(octet_length(typed_digest)=32),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(command_id,seq)
);

CREATE TABLE ops.terminal_file_pull_audit (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    listing_id uuid,
    pull_id uuid,
    source_device_id text NOT NULL,
    actor_type text NOT NULL CHECK(actor_type IN ('human','device','system')),
    actor_id text NOT NULL,
    action text NOT NULL CHECK(action IN ('listing_requested','listing_ready','listing_failed','listing_expired',
        'pull_requested','dispatch_reserved','dispatched','dispatch_blocked','delivery_uncertain',
        'packing','upload_prepared','upload_claimed','upload_acknowledged','ready','failed','expired','deleted',
        'read_authorized','read_complete','read_cancelled','read_unavailable','cleanup_complete','cleanup_retry')),
    policy_id uuid NOT NULL,
    policy_revision bigint NOT NULL CHECK(policy_revision>0),
    stage_before text CHECK(char_length(stage_before)<=20),
    stage_after text CHECK(char_length(stage_after)<=20),
    reason_summary text CHECK(char_length(reason_summary)<=240),
    fact jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(fact)='object' AND octet_length(fact::text)<=2048),
    CHECK(listing_id IS NOT NULL OR pull_id IS NOT NULL)
);

CREATE INDEX ix_terminal_file_pull_audit_pull ON ops.terminal_file_pull_audit(pull_id,event_id);

CREATE INDEX ix_terminal_file_pull_audit_device ON ops.terminal_file_pull_audit(source_device_id,event_id);

CREATE FUNCTION ops.prevent_terminal_file_pull_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'terminal file pull audit is append-only' USING ERRCODE='55000';
END;
$$;

CREATE TRIGGER terminal_file_pull_audit_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON ops.terminal_file_pull_audit
    FOR EACH STATEMENT EXECUTE FUNCTION ops.prevent_terminal_file_pull_audit_mutation();

CREATE TABLE ops.terminal_file_pull_gc (
    object_key uuid PRIMARY KEY,
    pull_id uuid NOT NULL REFERENCES ops.terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    due_at timestamptz NOT NULL,
    state text NOT NULL CHECK(state IN ('queued','leased','complete')),
    lease_id uuid,
    leased_until timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
    last_error_code text CHECK(char_length(last_error_code)<=64),
    finished_at timestamptz,
    CHECK((state='leased')=(lease_id IS NOT NULL AND leased_until IS NOT NULL))
);

CREATE INDEX ix_terminal_file_pull_gc_due ON ops.terminal_file_pull_gc(state,due_at,leased_until);

CREATE TABLE ops.terminal_file_pull_read_leases (
    attempt_id uuid PRIMARY KEY,
    object_key uuid NOT NULL,
    pull_id uuid NOT NULL REFERENCES ops.terminal_file_pull_jobs(pull_id) ON DELETE RESTRICT,
    actor_id text NOT NULL,
    purpose text NOT NULL CHECK(purpose IN ('preview','download')),
    expires_at timestamptz NOT NULL,
    finished_at timestamptz
);

CREATE INDEX ix_terminal_file_pull_read_object ON ops.terminal_file_pull_read_leases(object_key,expires_at)
    WHERE finished_at IS NULL;

CREATE TABLE ops.terminal_config_previews (
    id uuid PRIMARY KEY,
    actor_id varchar(50) NOT NULL,
    session_digest bytea NOT NULL,
    request_sha256 bytea NOT NULL,
    snapshot jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    task_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_preview_digest_ck CHECK (octet_length(session_digest)=32 AND octet_length(request_sha256)=32),
    CONSTRAINT tc_preview_snapshot_ck CHECK (jsonb_typeof(snapshot)='object'),
    CONSTRAINT tc_preview_usage_ck CHECK (expires_at > created_at AND ((used_at IS NULL AND task_id IS NULL)
        OR (used_at IS NOT NULL AND task_id IS NOT NULL AND used_at >= created_at AND used_at < expires_at)))
);

CREATE TABLE ops.terminal_config_tasks (
    id uuid PRIMARY KEY,
    origin_preview_id uuid NOT NULL UNIQUE,
    actor_id varchar(50) NOT NULL,
    idempotency_key uuid NOT NULL,
    request_sha256 bytea NOT NULL,
    kind text NOT NULL,
    profile_id uuid REFERENCES ops.terminal_app_config_profiles(id) ON DELETE RESTRICT,
    profile_revision bigint,
    template_id uuid REFERENCES ops.terminal_parameter_templates(id) ON DELETE RESTRICT,
    template_revision bigint,
    spec jsonb NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_task_idempotency_uq UNIQUE(actor_id,idempotency_key),
    CONSTRAINT tc_task_digest_ck CHECK (octet_length(request_sha256)=32),
    CONSTRAINT tc_task_kind_ck CHECK (
        (kind='runtime_parameters' AND profile_id IS NULL AND profile_revision IS NULL
          AND ((template_id IS NULL AND template_revision IS NULL) OR
               (template_id IS NOT NULL AND template_revision IS NOT NULL AND template_revision>=1)))
        OR
        (kind='business_config' AND profile_id IS NOT NULL AND profile_revision IS NOT NULL AND profile_revision>=1
          AND template_id IS NULL AND template_revision IS NULL)),
    CONSTRAINT tc_task_spec_ck CHECK (jsonb_typeof(spec)='object' AND char_length(reason) BETWEEN 1 AND 280)
);

CREATE TABLE ops.terminal_config_targets (
    task_id uuid NOT NULL REFERENCES ops.terminal_config_tasks(id) ON DELETE RESTRICT,
    device_id varchar(100) NOT NULL,
    scope_snapshot jsonb NOT NULL,
    baseline_sha256 bytea,
    target_sha256 bytea,
    backup_sha256 bytea,
    state text NOT NULL,
    row_version bigint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    rollback_until timestamptz,
    PRIMARY KEY(task_id,device_id),
    CONSTRAINT tc_target_snapshot_ck CHECK (jsonb_typeof(scope_snapshot)='object' AND row_version>=1 AND length(device_id)>0),
    CONSTRAINT tc_target_digest_ck CHECK (octet_length(baseline_sha256)=32 AND octet_length(target_sha256)=32
        AND octet_length(backup_sha256)=32),
    CONSTRAINT tc_target_state_ck CHECK (state IN ('QUEUED','RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED',
        'RELOADED','APPLIED_PENDING_REBOOT','APPLIED','NO_CHANGE','FAILED_BEFORE_WRITE','RELOAD_FAILED','UNKNOWN',
        'ROLLBACK_QUEUED','ROLLBACK_VALIDATED','RESTORED','ROLLED_BACK','ROLLBACK_CONFLICT',
        'RESTORED_RELOAD_FAILED','ROLLBACK_UNKNOWN','SKIPPED_UNSUPPORTED','SKIPPED_SCOPE','EXPIRED','STALE_BASELINE'))
);

CREATE TABLE ops.terminal_config_attempts (
    id uuid PRIMARY KEY,
    task_id uuid NOT NULL,
    device_id varchar(100) NOT NULL,
    target_key bytea NOT NULL,
    op text NOT NULL,
    command_id uuid NOT NULL UNIQUE,
    original_command_id uuid,
    original_op text GENERATED ALWAYS AS (CASE WHEN original_command_id IS NOT NULL THEN 'apply'::text END) STORED,
    actor_id varchar(50) NOT NULL,
    session_digest bytea NOT NULL,
    idempotency_key uuid NOT NULL,
    request_sha256 bytea NOT NULL,
    state text NOT NULL,
    phase_seq integer NOT NULL DEFAULT 0,
    generation uuid,
    deadline_at timestamptz NOT NULL,
    reserve_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_attempt_target_fk FOREIGN KEY(task_id,device_id) REFERENCES ops.terminal_config_targets(task_id,device_id) ON DELETE RESTRICT,
    CONSTRAINT tc_attempt_command_uq UNIQUE(task_id,device_id,command_id,op),
    CONSTRAINT tc_attempt_original_fk FOREIGN KEY(task_id,device_id,original_command_id,original_op)
        REFERENCES ops.terminal_config_attempts(task_id,device_id,command_id,op) ON DELETE RESTRICT,
    CONSTRAINT tc_attempt_idempotency_uq UNIQUE(task_id,device_id,op,idempotency_key),
    CONSTRAINT tc_attempt_op_ck CHECK ((op='apply' AND original_command_id IS NULL)
        OR (op='rollback' AND original_command_id IS NOT NULL AND original_command_id<>command_id)),
    CONSTRAINT tc_attempt_digest_ck CHECK (octet_length(target_key)=32 AND octet_length(session_digest)=32 AND octet_length(request_sha256)=32),
    CONSTRAINT tc_attempt_shape_ck CHECK (phase_seq>=0 AND deadline_at>created_at AND
        (state NOT IN ('RESERVED','SENT') OR generation IS NOT NULL)
        AND ((state='RESERVED' AND reserve_until IS NOT NULL) OR (state<>'RESERVED' AND reserve_until IS NULL))),
    CONSTRAINT tc_attempt_state_ck CHECK (state IN ('QUEUED','RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED',
        'RELOADED','APPLIED_PENDING_REBOOT','APPLIED','NO_CHANGE','FAILED_BEFORE_WRITE','RELOAD_FAILED','UNKNOWN',
        'ROLLBACK_VALIDATED','RESTORED','ROLLED_BACK','ROLLBACK_CONFLICT','RESTORED_RELOAD_FAILED','ROLLBACK_UNKNOWN',
        'SKIPPED_UNSUPPORTED','SKIPPED_SCOPE','EXPIRED','STALE_BASELINE'))
);

CREATE TABLE ops.terminal_config_receipts (
    attempt_id uuid NOT NULL REFERENCES ops.terminal_config_attempts(id) ON DELETE RESTRICT,
    seq integer NOT NULL CHECK (seq>0),
    phase text NOT NULL,
    error_code text NOT NULL,
    body_sha256 bytea NOT NULL,
    backup_sha256 bytea,
    target_sha256 bytea,
    observed_sha256 bytea,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(attempt_id,seq),
    CONSTRAINT tc_receipt_digest_ck CHECK (octet_length(body_sha256)=32 AND octet_length(backup_sha256)=32
        AND octet_length(target_sha256)=32 AND octet_length(observed_sha256)=32),
    CONSTRAINT tc_receipt_state_ck CHECK (phase IN ('VALIDATED','BACKED_UP','REPLACED','RELOADED','APPLIED_PENDING_REBOOT',
        'APPLIED','NO_CHANGE','FAILED_BEFORE_WRITE','RELOAD_FAILED','UNKNOWN','ROLLBACK_VALIDATED','RESTORED','ROLLED_BACK',
        'ROLLBACK_CONFLICT','RESTORED_RELOAD_FAILED','ROLLBACK_UNKNOWN','STALE_BASELINE')),
    CONSTRAINT tc_receipt_error_ck CHECK (error_code IN ('UNSPECIFIED','INVALID_COMMAND','UNSUPPORTED','BINDING_DENIED',
        'INTEGRITY_MISMATCH','INVALID_FORMAT','CONTENT_TOO_LARGE','STALE_BASELINE','CONFLICT','EXPIRED','IO_FAILED',
        'RELOAD_FAILED','UNVERIFIABLE','BACKUP_FAILED'))
);

CREATE TABLE ops.terminal_config_audit (
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_id uuid NOT NULL REFERENCES ops.terminal_config_tasks(id) ON DELETE RESTRICT,
    device_id varchar(100),
    attempt_id uuid REFERENCES ops.terminal_config_attempts(id) ON DELETE RESTRICT,
    actor_kind text NOT NULL,
    actor_id varchar(100) NOT NULL,
    action text NOT NULL,
    reason text NOT NULL,
    before_state text NOT NULL DEFAULT '',
    after_state text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT tc_audit_target_fk FOREIGN KEY(task_id,device_id) REFERENCES ops.terminal_config_targets(task_id,device_id) ON DELETE RESTRICT,
    CONSTRAINT tc_audit_actor_ck CHECK (actor_kind IN ('human','device','system') AND length(actor_id)>0),
    CONSTRAINT tc_audit_action_ck CHECK (action IN ('confirmed','rollback_queued','reserved','sent','delivery_uncertain','blocked',
        'expired','receipt','reconcile') AND char_length(reason)<=280 AND length(after_state)>0)
);

CREATE INDEX ix_terminal_config_previews_expiry ON ops.terminal_config_previews(expires_at);

CREATE INDEX ix_terminal_config_targets_device ON ops.terminal_config_targets(device_id,updated_at DESC);

CREATE UNIQUE INDEX uq_terminal_config_attempts_active ON ops.terminal_config_attempts(device_id,target_key)
    WHERE state IN ('QUEUED','RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED','UNKNOWN','ROLLBACK_VALIDATED','RESTORED','ROLLBACK_UNKNOWN');

CREATE INDEX ix_terminal_config_attempts_dispatch ON ops.terminal_config_attempts(device_id,deadline_at,id) WHERE state='QUEUED';

CREATE INDEX ix_terminal_config_audit_task ON ops.terminal_config_audit(task_id,audit_id DESC);

CREATE TABLE ops.terminal_config_attempt_authority (
    attempt_id uuid PRIMARY KEY REFERENCES ops.terminal_config_attempts(id) ON DELETE CASCADE,
    authority_sha256 bytea NOT NULL CHECK (octet_length(authority_sha256)=32)
);

CREATE FUNCTION ops.terminal_config_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'terminal configuration ledger is append only' USING ERRCODE='42501';
END
$$;

CREATE TRIGGER tc_receipts_append_only BEFORE UPDATE OR DELETE ON ops.terminal_config_receipts
    FOR EACH ROW EXECUTE FUNCTION ops.terminal_config_append_only();

CREATE TRIGGER tc_receipts_no_truncate BEFORE TRUNCATE ON ops.terminal_config_receipts
    FOR EACH STATEMENT EXECUTE FUNCTION ops.terminal_config_append_only();

CREATE TRIGGER tc_audit_append_only BEFORE UPDATE OR DELETE ON ops.terminal_config_audit
    FOR EACH ROW EXECUTE FUNCTION ops.terminal_config_append_only();

CREATE TRIGGER tc_audit_no_truncate BEFORE TRUNCATE ON ops.terminal_config_audit
    FOR EACH STATEMENT EXECUTE FUNCTION ops.terminal_config_append_only();
