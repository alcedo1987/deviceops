-- Exact embedded DDL from a06f92d133559ceae80bf9108dc99f7842448f96
-- internal/store/schema.go (schemaSQL), followed by internal/store/jarvis_schema.sql.
-- Kept as a test fixture so migrations do not depend on Git history at runtime.

-- devices 表：存储自助购药机设备的基本信息
-- 每台设备一行记录，用 id 作为主键
CREATE TABLE IF NOT EXISTS devices (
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

ALTER TABLE devices ADD COLUMN IF NOT EXISTS platform VARCHAR(32);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS os_arch VARCHAR(32);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS agent_version VARCHAR(64);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS capabilities_received_at TIMESTAMPTZ;

-- fault_logs 表：存储设备的故障和事件日志
-- 一台设备可以有多条故障记录（一对多关系）
CREATE TABLE IF NOT EXISTS fault_logs (
    id VARCHAR(50) PRIMARY KEY,           -- 日志唯一标识，格式：LOG-001
    device_id VARCHAR(100) NOT NULL,       -- 关联的设备 ID（外键，指向 devices.id）
    timestamp TIMESTAMPTZ NOT NULL,          -- 故障发生时间
    type VARCHAR(50) NOT NULL,             -- 故障类型：hardware/software/network/medicine_stock
    severity VARCHAR(50) NOT NULL,         -- 严重程度：low/medium/high/critical
    message TEXT NOT NULL,                 -- 故障描述信息
    resolved BOOLEAN NOT NULL,             -- 是否已解决
    resolved_at TIMESTAMPTZ                -- 解决时间，允许为 NULL（未解决时）
);

-- commands 表：指令队列，存储服务端下发给设备的指令
-- 对应 proto 的 Command + CommandResult
CREATE TABLE IF NOT EXISTS commands (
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

-- 索引：加速常见查询
-- 没有索引时，查询需要扫描全表（慢）
-- 有了索引后，数据库可以直接定位到目标行（快）
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);       -- 按状态查设备
CREATE INDEX IF NOT EXISTS idx_fault_logs_device_id ON fault_logs(device_id);  -- 按设备查日志
CREATE INDEX IF NOT EXISTS idx_fault_logs_timestamp ON fault_logs(timestamp);  -- 按时间查日志
CREATE INDEX IF NOT EXISTS idx_commands_device_id ON commands(device_id);      -- 按设备查指令
CREATE INDEX IF NOT EXISTS idx_commands_status ON commands(status);            -- 按状态查指令
CREATE INDEX IF NOT EXISTS idx_commands_device_status ON commands(device_id, status);  -- 组合查询

-- files 表：文件统一管理
CREATE TABLE IF NOT EXISTS files (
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

-- release_tasks 表：升级任务
CREATE TABLE IF NOT EXISTS release_tasks (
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

-- release_batches 表：批次
CREATE TABLE IF NOT EXISTS release_batches (
    id SERIAL PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES release_tasks(task_id) ON DELETE CASCADE,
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

-- release_batch_devices 表：批次内设备状态
CREATE TABLE IF NOT EXISTS release_batch_devices (
    id SERIAL PRIMARY KEY,
    batch_id UUID NOT NULL REFERENCES release_batches(batch_id) ON DELETE CASCADE,
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    file_id UUID NOT NULL REFERENCES files(file_id),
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

-- file_download_logs 表：下载日志
CREATE TABLE IF NOT EXISTS file_download_logs (
    id SERIAL PRIMARY KEY,
    file_id UUID NOT NULL REFERENCES files(file_id),
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    batch_id UUID REFERENCES release_batches(batch_id),
    bytes_downloaded BIGINT NOT NULL,
    total_bytes BIGINT NOT NULL,
    duration_ms INT,
    source VARCHAR(20) NOT NULL DEFAULT 'center',
    error_code VARCHAR(30),
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- rate_limit_config 表：全局限流配置，单行生效
CREATE TABLE IF NOT EXISTS rate_limit_config (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    bps_limit BIGINT NOT NULL,
    max_concurrent_pushes INT NOT NULL,
    device_error_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    bandwidth_full_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.9,
    throttle_after_n_samples INT NOT NULL DEFAULT 3,
    throttle_ratio DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- p2p_config 表：P2P Alpha/Beta 全局配置，单行生效
CREATE TABLE IF NOT EXISTS p2p_config (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    seeding_ttl_seconds INTEGER NOT NULL DEFAULT 21600,
    max_share_ratio REAL NOT NULL DEFAULT 1.0,
    cellular_seeding_enabled BOOLEAN NOT NULL DEFAULT false,
    max_upload_kbps INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- p2p_policies 表：P2P 配置化策略层（标签选择器 + 网络 + 优先级）
CREATE TABLE IF NOT EXISTS p2p_policies (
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

CREATE TABLE IF NOT EXISTS p2p_policy_selectors (
    policy_id BIGINT NOT NULL REFERENCES p2p_policies(id) ON DELETE CASCADE,
    key VARCHAR(64) NOT NULL,
    value VARCHAR(128) NOT NULL,
    PRIMARY KEY (policy_id, key, value)
);
CREATE INDEX IF NOT EXISTS idx_p2p_policy_selectors_kv ON p2p_policy_selectors(key, value);

INSERT INTO p2p_policies (
    name, priority, network, enabled,
    seeding_ttl_seconds, max_share_ratio,
    cellular_seeding_enabled, max_upload_kbps, updated_at
)
SELECT 'global', 0, 'any', true,
       seeding_ttl_seconds, max_share_ratio,
       cellular_seeding_enabled, max_upload_kbps, NOW()
FROM p2p_config
WHERE id = 1
  AND NOT EXISTS (SELECT 1 FROM p2p_policies);

-- rate_limit_samples 表：全局限流时序采样
CREATE TABLE IF NOT EXISTS rate_limit_samples (
    id BIGSERIAL PRIMARY KEY,
    sample_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    bps_limit BIGINT NOT NULL,
    current_rate_bps DOUBLE PRECISION NOT NULL,
    active_connections INT NOT NULL,
    token_wait_count BIGINT NOT NULL,
    token_wait_total_ms BIGINT NOT NULL,
    tokens_available BIGINT NOT NULL
);

-- users 表：运维用户（真实鉴权 · ADR-20260604-01）
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(50) PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(200) NOT NULL,   -- bcrypt
    role VARCHAR(20) NOT NULL DEFAULT 'viewer',  -- viewer/operator/admin
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS scope_mode text NOT NULL DEFAULT 'restricted'
    CHECK (scope_mode IN ('restricted', 'global'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS principal_kind text NOT NULL DEFAULT 'human'
    CHECK (principal_kind IN ('human', 'service'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS service_target text NOT NULL DEFAULT '';

-- auth_tokens 表：登录签发的不透明 token（存 sha256 hash，不存明文）
CREATE TABLE IF NOT EXISTS auth_tokens (
    token_hash VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_user_id ON auth_tokens(user_id);

-- Legacy login and share rows used identical hashes. Retire them before
-- enforcing the version fence, including when an old binary shares this DB.
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS credential_version SMALLINT;
ALTER TABLE auth_tokens ADD COLUMN IF NOT EXISTS share_scope jsonb;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'auth_tokens'::regclass AND conname = 'auth_tokens_version_fence'
    ) THEN
        DELETE FROM auth_tokens WHERE credential_version IS DISTINCT FROM 1;
        ALTER TABLE auth_tokens ADD CONSTRAINT auth_tokens_version_fence
            CHECK (credential_version IS NOT NULL AND credential_version = 1);
    END IF;
END $$;

-- 标签字典 + 受控取值（ADR-20260608-01 S1）
CREATE TABLE IF NOT EXISTS label_keys (
    key VARCHAR(64) PRIMARY KEY,
    kind VARCHAR(16) NOT NULL DEFAULT 'free',
    controlled BOOLEAN NOT NULL DEFAULT false,
    description VARCHAR(200)
);
CREATE TABLE IF NOT EXISTS label_values (
    key VARCHAR(64) NOT NULL REFERENCES label_keys(key) ON DELETE CASCADE,
    value VARCHAR(128) NOT NULL,
    PRIMARY KEY (key, value)
);
INSERT INTO label_keys (key, kind, controlled, description)
VALUES ('region', 'dimension', false, 'Legacy devices.region mirror')
ON CONFLICT (key) DO UPDATE SET kind = 'dimension';
INSERT INTO label_keys (key, kind, controlled, description)
VALUES ('role', 'system', true, 'Device release/P2P role')
ON CONFLICT (key) DO UPDATE SET
    kind = 'system',
    controlled = true,
    description = EXCLUDED.description;
INSERT INTO label_values (key, value)
VALUES ('role', 'super_seed'), ('role', 'download_only')
ON CONFLICT (key, value) DO NOTHING;

-- 用户标签授权（ADR-20260608-01 S4）
CREATE TABLE IF NOT EXISTS user_label_grants (
    user_id VARCHAR(50) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key VARCHAR(64) NOT NULL,
    value VARCHAR(128) NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, key, value)
);
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'users' AND column_name = 'regions'
    ) THEN
        INSERT INTO user_label_grants (user_id, key, value)
        SELECT u.id, 'region', region_value
        FROM users u
        CROSS JOIN LATERAL unnest(u.regions) AS region_value
        WHERE region_value <> ''
        ON CONFLICT (user_id, key, value) DO NOTHING;
        ALTER TABLE users DROP COLUMN IF EXISTS regions;
    END IF;
END $$;

-- 单值标签：维度/系统
CREATE TABLE IF NOT EXISTS device_labels (
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key VARCHAR(64) NOT NULL,
    value VARCHAR(128) NOT NULL,
    source VARCHAR(16) NOT NULL DEFAULT 'manual',
    locked BOOLEAN NOT NULL DEFAULT false,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, key)
);
CREATE INDEX IF NOT EXISTS idx_device_labels_kv ON device_labels(key, value);
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'devices' AND column_name = 'region'
    ) THEN
        INSERT INTO device_labels (device_id, key, value, source, locked, updated_at)
        SELECT id, 'region', region, 'import', false, NOW()
        FROM devices
        WHERE region <> ''
        ON CONFLICT (device_id, key) DO UPDATE SET
            value = EXCLUDED.value,
            source = 'import',
            updated_at = NOW()
        WHERE device_labels.source = 'import' AND device_labels.locked = false
          AND device_labels.value IS DISTINCT FROM EXCLUDED.value;
        DROP INDEX IF EXISTS idx_devices_region;
        ALTER TABLE devices DROP COLUMN IF EXISTS region;
    END IF;
END $$;

-- 多值自由标签
CREATE TABLE IF NOT EXISTS device_tags (
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tag VARCHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (device_id, tag)
);
CREATE INDEX IF NOT EXISTS idx_device_tags_tag ON device_tags(tag);

-- 项目薄注册表：dimensions 是有序维度集
CREATE TABLE IF NOT EXISTS projects (
    id VARCHAR(64) PRIMARY KEY,
    display_name VARCHAR(128) NOT NULL,
    dimensions TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 设备最新网络指纹（ADR-20260608-01 S2）
CREATE TABLE IF NOT EXISTS device_network (
    device_id VARCHAR(100) PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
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
ALTER TABLE device_network ADD COLUMN IF NOT EXISTS reported_at TIMESTAMPTZ;
ALTER TABLE device_network ADD COLUMN IF NOT EXISTS received_at TIMESTAMPTZ;

-- 每设备最新硬件/OS 清单（ADR-20260829-01 S1）
CREATE TABLE IF NOT EXISTS device_inventory (
    device_id VARCHAR(100) PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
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

-- 五分钟周期的真实遥测样本；NULL 表示该字段 unavailable，真实 0 保留为 0。
CREATE TABLE IF NOT EXISTS device_telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    cpu_percent REAL,
    memory_percent REAL,
    disk_percent REAL,
    network_rx_bytes BIGINT,
    network_tx_bytes BIGINT,
    uptime_seconds INT,
    source VARCHAR(32) NOT NULL DEFAULT 'agent_report',
    reported_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_device_telemetry_device_received
    ON device_telemetry_samples(device_id, received_at DESC);

-- 索引
CREATE INDEX IF NOT EXISTS idx_files_file_type ON files(file_type);
CREATE INDEX IF NOT EXISTS idx_release_tasks_status ON release_tasks(status);
CREATE INDEX IF NOT EXISTS idx_release_batches_task_id ON release_batches(task_id);
CREATE INDEX IF NOT EXISTS idx_release_batches_status ON release_batches(status);
CREATE INDEX IF NOT EXISTS idx_release_batch_devices_batch_id ON release_batch_devices(batch_id);
CREATE INDEX IF NOT EXISTS idx_release_batch_devices_device_id ON release_batch_devices(device_id);
CREATE INDEX IF NOT EXISTS idx_release_batch_devices_status ON release_batch_devices(status);
CREATE INDEX IF NOT EXISTS idx_file_download_logs_file_id ON file_download_logs(file_id);
CREATE INDEX IF NOT EXISTS idx_file_download_logs_device_id ON file_download_logs(device_id);
CREATE INDEX IF NOT EXISTS idx_rate_limit_samples_time ON rate_limit_samples(sample_time);

-- 统一设备注册 / 身份签发（2026-06-19 S2）
CREATE TABLE IF NOT EXISTS enrollment_installer_keys (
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

CREATE TABLE IF NOT EXISTS enrollment_installer_key_events (
    id BIGSERIAL PRIMARY KEY,
    key_id VARCHAR(80) NOT NULL,
    action VARCHAR(32) NOT NULL,
    actor VARCHAR(100) NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_enrollment_installer_key_events_key ON enrollment_installer_key_events(key_id);

CREATE TABLE IF NOT EXISTS device_enrollments (
    id BIGSERIAL PRIMARY KEY,
    device_id VARCHAR(80) NOT NULL UNIQUE,
    hardware_fingerprint_hash VARCHAR(128) NOT NULL,
    installer_key_id VARCHAR(80) NOT NULL REFERENCES enrollment_installer_keys(id),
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
CREATE INDEX IF NOT EXISTS idx_device_enrollments_status ON device_enrollments(status);
CREATE INDEX IF NOT EXISTS idx_device_enrollments_device_id ON device_enrollments(device_id);
CREATE INDEX IF NOT EXISTS idx_device_enrollments_installer_key ON device_enrollments(installer_key_id);
CREATE INDEX IF NOT EXISTS idx_device_enrollments_batch_label ON device_enrollments(batch_label);

CREATE TABLE IF NOT EXISTS enrollment_nonces (
    installer_key_id VARCHAR(80) NOT NULL,
    nonce VARCHAR(128) NOT NULL,
    device_id VARCHAR(80) NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (installer_key_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_enrollment_nonces_seen_at ON enrollment_nonces(seen_at);

-- remote_desktop_sessions 表：远程桌面会话审计（ADR-20260614-03 D5，append-only 语义）
-- 高危能力（远控自助购药机）的会话级审计：发起/confirm/结束/过期/越权-denied 均落库。
-- 刻意【不设 FK】到 devices/users：审计须独立于业务表存活，禁止 device/user 删除级联抹掉留痕。
-- 行只由系统在生命周期推进时写入/更新（pending→active→ended/expired/denied），不暴露改/删 API。
CREATE TABLE IF NOT EXISTS remote_desktop_sessions (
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
CREATE INDEX IF NOT EXISTS idx_rd_sessions_device ON remote_desktop_sessions(device_id);
CREATE INDEX IF NOT EXISTS idx_rd_sessions_status ON remote_desktop_sessions(status);
-- 单设备单活跃会话（D9）：DB 级硬保证同一终端至多一条 active 行，confirm 竞态由唯一索引兜底。
CREATE UNIQUE INDEX IF NOT EXISTS uniq_rd_active_per_device ON remote_desktop_sessions(device_id) WHERE status = 'active';

-- device_rdp_credentials 表：每设备 RDP 账号凭证（ADR-20260614-04 D6，口令 at-rest 加密）
-- 每台终端独立 Windows RDP 账号;password_cipher 存 AES-256-GCM 密文(nonce||ct),明文绝不落库/回显。
-- 装机 provision 写入,会话时服务端解密注入 guacd 连接。username 敏感度较低,明文存便于审计排障。
CREATE TABLE IF NOT EXISTS device_rdp_credentials (
    device_id VARCHAR(100) PRIMARY KEY,
    username VARCHAR(128) NOT NULL,
    password_cipher BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- bootstrap_links 表：运维签发的短时引导链接（D2 装机 · 自助注册分发）。
-- 一个 URL 内嵌 server_host + installer_key 派生 stager 配置;token 明文只在创建时返回一次,
-- 库里只存 sha256(对齐 auth_tokens / installer key 做法)。短 TTL + 限量 + 可吊销 + 审计,泄露窗口小。
-- 拉取端点免鉴权(token 即凭据),故安全全靠本表约束 + 限流 + HTTPS。
CREATE TABLE IF NOT EXISTS bootstrap_links (
    id VARCHAR(80) PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    installer_key_id VARCHAR(80) NOT NULL REFERENCES enrollment_installer_keys(id),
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
CREATE INDEX IF NOT EXISTS idx_bootstrap_links_installer_key ON bootstrap_links(installer_key_id);

-- bootstrap_link_events 表：引导链接审计(append-only)。create/consume/revoke 均留痕。
-- consume 行 actor 为空、client_ip 记拉取方;绝不记 token 明文/installer_key 明文。
CREATE TABLE IF NOT EXISTS bootstrap_link_events (
    id BIGSERIAL PRIMARY KEY,
    link_id VARCHAR(80) NOT NULL,
    action VARCHAR(32) NOT NULL,
    actor VARCHAR(100) NOT NULL DEFAULT '',
    client_ip VARCHAR(64) NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_bootstrap_link_events_link ON bootstrap_link_events(link_id);

ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS cancelled_devices INT DEFAULT 0;
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS install_args TEXT NOT NULL DEFAULT '';
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS install_success_codes TEXT NOT NULL DEFAULT '';
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS needs_attended_devices INT NOT NULL DEFAULT 0;
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS pre_uninstall_command TEXT NOT NULL DEFAULT '';
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS pre_uninstall_wait_registry_key_gone TEXT NOT NULL DEFAULT '';
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS pre_uninstall_timeout_seconds INT NOT NULL DEFAULT 0;
ALTER TABLE release_batches ADD COLUMN IF NOT EXISTS cancelled_devices INT DEFAULT 0;
ALTER TABLE release_batches ADD COLUMN IF NOT EXISTS is_seed_batch BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE release_batch_devices ADD COLUMN IF NOT EXISTS completion_path TEXT;
ALTER TABLE devices ALTER COLUMN id TYPE VARCHAR(100);
ALTER TABLE fault_logs ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE commands ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE release_batch_devices ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE file_download_logs ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE device_labels ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE device_tags ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE device_network ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE remote_desktop_sessions ALTER COLUMN device_id TYPE VARCHAR(100);
ALTER TABLE device_rdp_credentials ALTER COLUMN device_id TYPE VARCHAR(100);
-- 蜂窝上传守门(ADR-20260612-01):累计分桶 + 上次上报样本(增量法,重启回卷安全)
ALTER TABLE device_network ADD COLUMN IF NOT EXISTS p2p_upload_bytes BIGINT NOT NULL DEFAULT 0;
ALTER TABLE device_network ADD COLUMN IF NOT EXISTS p2p_upload_bytes_cellular BIGINT NOT NULL DEFAULT 0;
ALTER TABLE device_network ADD COLUMN IF NOT EXISTS last_p2p_upload_bytes BIGINT NOT NULL DEFAULT 0;
ALTER TABLE device_network ADD COLUMN IF NOT EXISTS last_p2p_upload_bytes_cellular BIGINT NOT NULL DEFAULT 0;
ALTER TABLE release_batch_devices ADD COLUMN IF NOT EXISTS peer_bytes BIGINT DEFAULT 0;
ALTER TABLE release_batch_devices ADD COLUMN IF NOT EXISTS web_seed_bytes BIGINT DEFAULT 0;
ALTER TABLE files ADD COLUMN IF NOT EXISTS torrent_path VARCHAR(500);
ALTER TABLE files ADD COLUMN IF NOT EXISTS info_hash VARCHAR(40);
-- Files written by older gateways and all pre-migration rows remain global-only.
ALTER TABLE files ADD COLUMN IF NOT EXISTS scope_mode TEXT NOT NULL DEFAULT 'legacy_global';
ALTER TABLE files ADD COLUMN IF NOT EXISTS scope_key VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE files ADD COLUMN IF NOT EXISTS scope_value VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE files ADD COLUMN IF NOT EXISTS owner_user_id VARCHAR(50);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'files'::regclass AND conname = 'files_scope_shape'
    ) THEN
        ALTER TABLE files ADD CONSTRAINT files_scope_shape CHECK (
            (scope_mode = 'legacy_global' AND scope_key = '' AND scope_value = '')
            OR (scope_mode = 'global_shared' AND scope_key = '' AND scope_value = ''
                AND owner_user_id IS NOT NULL AND btrim(owner_user_id) <> '')
            OR (scope_mode = 'restricted' AND btrim(scope_key) <> '' AND btrim(scope_value) <> ''
                AND owner_user_id IS NOT NULL AND btrim(owner_user_id) <> '')
        );
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_files_scope_catalog
    ON files (scope_mode, scope_key, scope_value, created_at DESC, id DESC);

ALTER TABLE rate_limit_config ADD COLUMN IF NOT EXISTS device_error_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.5;
ALTER TABLE rate_limit_config ADD COLUMN IF NOT EXISTS bandwidth_full_threshold DOUBLE PRECISION NOT NULL DEFAULT 0.9;
ALTER TABLE rate_limit_config ADD COLUMN IF NOT EXISTS throttle_after_n_samples INT NOT NULL DEFAULT 3;
ALTER TABLE rate_limit_config ADD COLUMN IF NOT EXISTS throttle_ratio DOUBLE PRECISION NOT NULL DEFAULT 0.5;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS p2p_enabled BOOLEAN;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS seeding_enabled BOOLEAN;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS max_upload_peers INTEGER;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS lan_upload_enabled BOOLEAN;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS wan_upload_enabled BOOLEAN;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS cellular_download_enabled BOOLEAN;
ALTER TABLE p2p_policies ADD COLUMN IF NOT EXISTS min_file_size_mb_for_p2p INTEGER;
ALTER TABLE enrollment_installer_keys ADD COLUMN IF NOT EXISTS secret_cipher BYTEA;

-- RV-20260602-22：把所有 naive TIMESTAMP（TIMESTAMP WITHOUT TIME ZONE）列迁到 TIMESTAMPTZ。
-- 背景：lib/pq 读 naive timestamp 时把 wall-clock 分量贴 UTC label，与 time.Now() 比较会按时区差出错
-- （RV-20260602-21 live verify 暴露 last_heartbeat 判活缺口）。TIMESTAMPTZ 让驱动返回正确绝对 instant。
-- 幂等：只转仍是 'timestamp without time zone' 的列；已是 timestamptz 的列（含 rate_limit_*/p2p_config）不动，重复执行安全。
-- 既有 naive 值按当前会话时区 current_setting('TimeZone') 解释为 wall-clock（与 NOW() 写入时的会话时区对称）。
DO $$
DECLARE
    r RECORD;
BEGIN
    FOR r IN
        SELECT table_name, column_name
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND data_type = 'timestamp without time zone'
          AND table_name IN (
              'devices', 'fault_logs', 'commands', 'files',
              'release_tasks', 'release_batches', 'release_batch_devices',
              'file_download_logs'
          )
    LOOP
        EXECUTE format(
            'ALTER TABLE %I ALTER COLUMN %I TYPE TIMESTAMPTZ USING %I AT TIME ZONE current_setting(''TimeZone'')',
            r.table_name, r.column_name, r.column_name
        );
    END LOOP;
END $$;
CREATE TABLE IF NOT EXISTS jarvis_recovery_jobs (
    id UUID PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    proposal BYTEA NOT NULL,
    proposal_sha CHAR(64) NOT NULL CHECK (proposal_sha ~ '^[0-9a-f]{64}$'),
    action TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);
CREATE INDEX IF NOT EXISTS jarvis_recovery_device ON jarvis_recovery_jobs(device_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS jarvis_catalog_tracks (
    track TEXT PRIMARY KEY,
    high_sequence BIGINT NOT NULL DEFAULT 0 CHECK (high_sequence >= 0)
);
CREATE TABLE IF NOT EXISTS jarvis_catalog_signers (
    track TEXT NOT NULL REFERENCES jarvis_catalog_tracks(track),
    key_id TEXT NOT NULL,
    public_key BYTEA NOT NULL CHECK (octet_length(public_key)=32),
    purpose TEXT NOT NULL CHECK (purpose IN ('publisher','observer')),
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (track, key_id),
    CHECK (valid_until > valid_from)
);
CREATE TABLE IF NOT EXISTS jarvis_catalog_entries (
    track TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    key_id TEXT NOT NULL,
    file_id UUID NOT NULL REFERENCES files(file_id),
    artifact_sha CHAR(64) NOT NULL CHECK (artifact_sha ~ '^[0-9a-f]{64}$'),
    manifest BYTEA NOT NULL,
    manifest_sha CHAR(64) NOT NULL CHECK (manifest_sha ~ '^[0-9a-f]{64}$'),
    signature BYTEA NOT NULL CHECK (octet_length(signature)=64),
    valid_until TIMESTAMPTZ NOT NULL,
    registered_by TEXT NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    withdrawal BYTEA,
    withdrawal_signature BYTEA CHECK (octet_length(withdrawal_signature)=64),
    withdrawn_at TIMESTAMPTZ,
    withdrawn_by TEXT,
    PRIMARY KEY (track, sequence),
    FOREIGN KEY (track, key_id) REFERENCES jarvis_catalog_signers(track, key_id)
);

CREATE TABLE IF NOT EXISTS jarvis_canary_plans (
    id UUID PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES release_tasks(task_id),
    batch_id UUID NOT NULL REFERENCES release_batches(batch_id),
    track TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    rollback_sequence BIGINT NOT NULL,
    manifest_sha CHAR(64) NOT NULL,
    rollback_manifest_sha CHAR(64) NOT NULL,
    target_ids TEXT[] NOT NULL CHECK (cardinality(target_ids) > 0),
    min_success_percent INTEGER NOT NULL CHECK (min_success_percent BETWEEN 1 AND 100),
    observation_seconds INTEGER NOT NULL CHECK (observation_seconds BETWEEN 60 AND 604800),
    state TEXT NOT NULL DEFAULT 'DRAFT' CHECK (state IN ('DRAFT','OBSERVING','PASSED','REJECTED')),
    revision INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    observing_at TIMESTAMPTZ,
    reviewed_by TEXT,
    reviewed_at TIMESTAMPTZ,
    evidence JSONB,
    health_original BYTEA,
    health_signature BYTEA CHECK (octet_length(health_signature)=64),
    CHECK ((state='PASSED') = (evidence IS NOT NULL AND health_original IS NOT NULL AND health_signature IS NOT NULL)),
    FOREIGN KEY (track, sequence) REFERENCES jarvis_catalog_entries(track, sequence),
    FOREIGN KEY (track, rollback_sequence) REFERENCES jarvis_catalog_entries(track, sequence),
    CHECK (sequence > rollback_sequence)
);
CREATE INDEX IF NOT EXISTS jarvis_canary_task ON jarvis_canary_plans(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_shadow_rules (
    id UUID PRIMARY KEY,
    project_id VARCHAR(64) REFERENCES projects(id),
    label_key TEXT,
    label_value TEXT,
    name TEXT NOT NULL,
    predicate TEXT NOT NULL CHECK (predicate IN ('DEVICE_ACTIVITY_STALE','DEVICE_ERROR','UNRESOLVED_ALERT')),
    window_seconds INTEGER NOT NULL CHECK (window_seconds BETWEEN 60 AND 604800),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((project_id IS NULL) = (label_key IS NULL) AND (label_key IS NULL) = (label_value IS NULL))
);
CREATE TABLE IF NOT EXISTS jarvis_shadow_events (
    id UUID PRIMARY KEY,
    rule_id UUID NOT NULL REFERENCES jarvis_shadow_rules(id),
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    state TEXT NOT NULL CHECK (state IN ('NEEDS_EVIDENCE','ACTIONABLE','RESOLVED')),
    evidence JSONB NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT NOT NULL,
    recovery_id UUID UNIQUE REFERENCES jarvis_recovery_jobs(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS jarvis_shadow_active ON jarvis_shadow_events(rule_id,device_id) WHERE state <> 'RESOLVED';
CREATE INDEX IF NOT EXISTS jarvis_shadow_device ON jarvis_shadow_events(device_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_incidents (
    id UUID PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    recovery_id UUID REFERENCES jarvis_recovery_jobs(id),
    canary_id UUID REFERENCES jarvis_canary_plans(id),
    shadow_id UUID REFERENCES jarvis_shadow_events(id),
    revision INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS jarvis_incidents_device ON jarvis_incidents(device_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS jarvis_recovery_dispatches (
    job_id UUID PRIMARY KEY REFERENCES jarvis_recovery_jobs(id),
    device_id VARCHAR(100) NOT NULL REFERENCES devices(id),
    command_id UUID NOT NULL UNIQUE,
    proposal_sha CHAR(64) NOT NULL,
    enrollment_token_sha CHAR(64) NOT NULL,
    dispatcher_id TEXT NOT NULL,
    dispatcher_credential_sha CHAR(64) NOT NULL,
    state TEXT NOT NULL DEFAULT 'QUEUED' CHECK (state IN (
        'QUEUED','EXPIRED','EFFECT_UNKNOWN','SCHEDULED','FAILED','VERIFIED','UNHEALTHY')),
    queued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    reserved_at TIMESTAMPTZ,
    receipt_at TIMESTAMPTZ,
    receipt_status TEXT,
    health_at TIMESTAMPTZ,
    health_actor TEXT,
    health_key_id TEXT,
    health_original BYTEA,
    health_signature BYTEA,
    CHECK ((receipt_at IS NULL)=(receipt_status IS NULL)),
    CHECK ((health_at IS NULL)=(health_original IS NULL)),
    CHECK ((health_at IS NULL)=(health_signature IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS jarvis_reboot_single_unresolved ON jarvis_recovery_dispatches(device_id)
    WHERE state IN ('QUEUED','EFFECT_UNKNOWN','SCHEDULED');
