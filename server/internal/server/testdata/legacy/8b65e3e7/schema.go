// ============================================================
// schema.go - 数据库 Schema 管理
// ============================================================
// 提供建表（DDL）和数据初始化（Seed）功能。
// Go 语言基础概念速查（续）：
//   - const：常量，编译时确定值，不能修改
//   - 切片（slice）：类似动态数组，用 []T 表示，可以 append 扩容
//   - map：键值对集合，类似其他语言的 dict/hashmap/字典
//   - range：用于遍历切片、map、字符串等
//   - tx（事务）：要么全部成功，要么全部回滚，保证数据一致性
//   - Prepare：预编译 SQL 语句，提高批量插入性能
// ============================================================

package store

import (
	cryptorand "crypto/rand" // 密码学安全的随机数生成
	"database/sql"           // 数据库接口
	_ "embed"
	"encoding/hex"  // 十六进制编码
	"encoding/json" // JSON 序列化
	"fmt"           // 格式化输出
	"io"
	"log"
	"math/rand" // 随机数生成（非安全场景）
	"os"
	"path/filepath"
	"strconv"
	"time" // 时间处理

	"golang.org/x/crypto/bcrypt"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
	"github.com/QF1987/terminal-agent-go/internal/device" // 设备数据模型
)

// generateBootstrapPassword：生成随机初始口令(24 hex),取自 crypto/rand。
func generateBootstrapPassword() (string, error) {
	return generateBootstrapPasswordFrom(cryptorand.Reader)
}

// generateBootstrapPasswordFrom：从给定随机源生成(便于测试注入失败源)。
// RV-20260605-29:必须检查随机源错误,失败时不能继续用未充分随机的 buffer。
func generateBootstrapPasswordFrom(r io.Reader) (string, error) {
	b := make([]byte, 12)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("生成随机口令失败(crypto/rand): %w", err)
	}
	return hex.EncodeToString(b), nil
}

// writeInitialAdminPassword：把一次性随机口令写到 ~/.deviceops/initial-admin-password(0600),
// 返回路径。RV-20260605-29:避免把 bootstrap 明文 secret 写进集中日志/journal/stdout。
func writeInitialAdminPassword(pw string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".deviceops")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, "initial-admin-password")
	if err := os.WriteFile(p, []byte(pw+"\n"), 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// deliverInitialAdminPassword：把随机初始口令安全交付(写 0600 文件)。
//   - 成功:返回**只含路径**的安全日志行(绝不含明文口令)。
//   - 失败:返回 error,调用方应中止 seed;**任何分支都不把明文 secret 放进返回值**
//     (RV-20260605-33:原 fallback 在文件写失败时 log 了明文口令,等于把 RV-29 的洞又开了)。
func deliverInitialAdminPassword(pw string) (logLine string, err error) {
	p, werr := writeInitialAdminPassword(pw)
	if werr != nil {
		return "", fmt.Errorf("无法安全保存初始随机口令(%w);请设置 ADMIN_BOOTSTRAP_PASSWORD 后重启再 seed", werr)
	}
	return fmt.Sprintf("[AUTH] 已创建初始 admin;随机口令已写入 %s (权限 0600) —— 登录后请更换;生产请设 ADMIN_BOOTSTRAP_PASSWORD", p), nil
}

// seedAdminUser：库内无用户时创建初始 admin（真实鉴权 · ADR-20260604-01）。
// 口令取 env ADMIN_BOOTSTRAP_PASSWORD;缺省随机生成,**写 0600 文件而非明文日志**(RV-20260605-29)。幂等。
func seedAdminUser(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return fmt.Errorf("检查用户失败: %w", err)
	}
	if n > 0 {
		return nil
	}
	pw := os.Getenv("ADMIN_BOOTSTRAP_PASSWORD")
	generated := false
	if pw == "" {
		var err error
		if pw, err = generateBootstrapPassword(); err != nil {
			return err // RV-20260605-29:随机源失败则中止 seed,不使用弱口令
		}
		generated = true
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash 口令失败: %w", err)
	}

	// RV-20260605-33:随机口令必须先安全交付(写 0600 文件)再建 admin。
	// 交付失败 → 在 INSERT **之前**返回 error(不 log 明文、也不创建无人知口令的 admin)。
	var generatedLogLine string
	if generated {
		if generatedLogLine, err = deliverInitialAdminPassword(pw); err != nil {
			return err
		}
	}

	if _, err = db.Exec(
		`INSERT INTO users (id, username, password_hash, role, scope_mode, created_at)
		 VALUES ('user-admin', 'admin', $1, 'admin', 'global', NOW())
		 ON CONFLICT (username) DO NOTHING`,
		string(hash),
	); err != nil {
		return fmt.Errorf("插入 admin 失败: %w", err)
	}

	if generated {
		log.Printf("%s", generatedLogLine) // 只含文件路径,无明文 secret
	} else {
		log.Printf("[AUTH] 已创建初始 admin 账号(口令来自 ADMIN_BOOTSTRAP_PASSWORD)")
	}
	return nil
}

const (
	defaultRateLimitBPS               int64 = 1966080
	defaultMaxConcurrentPushes              = 50
	defaultDeviceErrorThreshold             = 0.5
	defaultBandwidthFullThreshold           = 0.9
	defaultThrottleAfterNSamples            = 3
	defaultThrottleRatio                    = 0.5
	defaultP2PSeedingTTLSeconds             = 21600
	defaultP2PMaxShareRatio                 = 1.0
	defaultP2PCellularSeedingEnabled        = false
	defaultP2PMaxUploadKbps                 = 0
	defaultP2PEnabled                       = true
	defaultP2PSeedingEnabled                = true
	defaultP2PMaxUploadPeers                = 4
	defaultP2PLANUploadEnabled              = true
	defaultP2PWANUploadEnabled              = false
	defaultP2PCellularDownloadEnabled       = true
	defaultP2PMinFileSizeMBForP2P           = 10
)

// schemaSQL：建表 DDL（数据定义语言），用 Go 的多行字符串（反引号 “）定义
// CREATE TABLE IF NOT EXISTS：如果表不存在才创建，幂等操作，可以安全重复执行
// CREATE INDEX IF NOT EXISTS：同理，创建索引加速查询
const schemaSQL = `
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

CREATE TABLE IF NOT EXISTS release_attended_attempts (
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
    FOREIGN KEY (batch_id, device_id) REFERENCES release_batch_devices(batch_id, device_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS release_attended_one_inflight
    ON release_attended_attempts (batch_id, device_id)
    WHERE state IN ('dispatching', 'attending', 'delivery_unknown');
CREATE INDEX IF NOT EXISTS release_attended_batch_audit
    ON release_attended_attempts (batch_id, requested_at DESC, attempt_id DESC);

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

CREATE TABLE IF NOT EXISTS project_organization_paths (
    project_id VARCHAR(64) NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    node_id CHAR(64) NOT NULL,
    path JSONB NOT NULL CHECK (jsonb_typeof(path) = 'array'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_id, node_id),
    UNIQUE (project_id, path)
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

ALTER TABLE device_enrollments ADD COLUMN IF NOT EXISTS target_org_project_id VARCHAR(64);
ALTER TABLE device_enrollments ADD COLUMN IF NOT EXISTS target_org_labels JSONB;

CREATE TABLE IF NOT EXISTS device_enrollment_approval_audit (
    id BIGSERIAL PRIMARY KEY,
    enrollment_id BIGINT NOT NULL,
    device_id VARCHAR(80) NOT NULL,
    actor_user_id VARCHAR(50) NOT NULL,
    actor_username VARCHAR(100) NOT NULL,
    old_org JSONB NOT NULL,
    new_org JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_enrollment_approval_audit_enrollment
    ON device_enrollment_approval_audit(enrollment_id, created_at);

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

ALTER TABLE files ADD COLUMN IF NOT EXISTS purpose TEXT;
ALTER TABLE files ADD COLUMN IF NOT EXISTS platform TEXT;
ALTER TABLE files ADD COLUMN IF NOT EXISTS target_models TEXT[];
ALTER TABLE files ADD COLUMN IF NOT EXISTS artifact_version TEXT;
ALTER TABLE release_tasks ADD COLUMN IF NOT EXISTS upgrade_kind TEXT;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'files'::regclass AND conname = 'files_metadata_shape'
    ) THEN
        ALTER TABLE files ADD CONSTRAINT files_metadata_shape CHECK (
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
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'release_tasks'::regclass AND conname = 'release_task_upgrade_kind'
    ) THEN
        ALTER TABLE release_tasks ADD CONSTRAINT release_task_upgrade_kind CHECK (
            upgrade_kind IS NULL OR upgrade_kind IN ('business_app', 'device_agent')
        );
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_release_tasks_file_binding ON release_tasks (file_id, upgrade_kind);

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
`

//go:embed jarvis_schema.sql
var jarvisSchemaSQL string

//go:embed account_security_schema.sql
var accountSecuritySchemaSQL string

// InitSchema：执行建表 SQL，在数据库中创建所有需要的表和索引。
func InitSchema(db *sql.DB) error {
	defer authbarrier.BeginMutation()()

	// Send the SQL scripts in one PostgreSQL query. Its transaction keeps
	// scope-constraint replacement atomic if the migration rejects an old schema.
	_, err := db.Exec(schemaSQL + jarvisSchemaSQL + accountSecuritySchemaSQL)
	return err // err == nil 表示成功
}

// SeedData：将模拟数据写入数据库（仅当表为空时才插入）
// 参数 db：数据库连接
// 设计意图：开发/演示时自动生成测试数据，生产环境已有数据时自动跳过
func SeedData(db *sql.DB) error {
	defer authbarrier.BeginMutation()()

	if err := seedRateLimitConfig(db); err != nil {
		return err
	}
	if err := seedP2PConfig(db); err != nil {
		return err
	}
	if err := seedP2PPolicy(db); err != nil {
		return err
	}
	if err := seedAdminUser(db); err != nil {
		return err
	}
	// 第一步：检查表中是否已有数据
	// SELECT COUNT(*) 返回满足条件的行数，即使没有数据也会返回 0
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM devices").Scan(&count)
	if err != nil {
		return fmt.Errorf("检查数据失败: %w", err)
	}
	if count > 0 {
		return nil // 已有数据，不需要重复插入，直接返回 nil（成功）
	}

	now := time.Now() // 获取当前时间，用于生成相对时间

	// 设备模板数据：每台设备的基础信息（名称、区域、地址）
	// 使用结构体切片存储，便于遍历
	// 分为 5 个区域，模拟真实的分布式部署场景
	deviceTemplates := []struct {
		name    string // 设备名称（含位置）
		region  string // 所属区域
		address string // 详细地址
	}{
		// ─── 华东（10 台）─────────────────────
		{"上海浦东-张江药房-01", "华东", "上海市浦东新区张江路100号"},
		{"上海浦东-张江药房-02", "华东", "上海市浦东新区张江路100号"},
		{"上海浦东-陆家嘴药房-01", "华东", "上海市浦东新区陆家嘴环路500号"},
		{"杭州西湖-文三路药房-01", "华东", "杭州市西湖区文三路200号"},
		{"杭州西湖-文三路药房-02", "华东", "杭州市西湖区文三路200号"},
		{"杭州西湖-文三路药房-03", "华东", "杭州市西湖区文三路200号"},
		{"南京鼓楼-中央路药房-01", "华东", "南京市鼓楼区中央路300号"},
		{"南京鼓楼-中央路药房-02", "华东", "南京市鼓楼区中央路300号"},
		{"苏州园区-星海街药房-01", "华东", "苏州市工业园区星海街50号"},
		{"合肥蜀山-长江西路药房-01", "华东", "合肥市蜀山区长江西路100号"},
		// ─── 华南（8 台）─────────────────────
		{"广州天河-体育西路药房-01", "华南", "广州市天河区体育西路100号"},
		{"广州天河-体育西路药房-02", "华南", "广州市天河区体育西路100号"},
		{"深圳南山-科技园药房-01", "华南", "深圳市南山区科技园南路50号"},
		{"深圳南山-科技园药房-02", "华南", "深圳市南山区科技园南路50号"},
		{"深圳福田-华强北路药房-01", "华南", "深圳市福田区华强北路200号"},
		{"珠海香洲-凤凰路药房-01", "华南", "珠海市香洲区凤凰路100号"},
		{"东莞南城-鸿福路药房-01", "华南", "东莞市南城区鸿福路50号"},
		{"佛山禅城-汾江路药房-01", "华南", "佛山市禅城区汾江路100号"},
		// ─── 华北（8 台）─────────────────────
		{"北京朝阳-望京药房-01", "华北", "北京市朝阳区望京西路100号"},
		{"北京朝阳-望京药房-02", "华北", "北京市朝阳区望京西路100号"},
		{"北京海淀-中关村药房-01", "华北", "北京市海淀区中关村大街50号"},
		{"北京海淀-中关村药房-02", "华北", "北京市海淀区中关村大街50号"},
		{"天津河西-友谊路药房-01", "华北", "天津市河西区友谊路100号"},
		{"石家庄长安-中山东路药房-01", "华北", "石家庄市长安区中山东路200号"},
		{"济南历下-泉城路药房-01", "华北", "济南市历下区泉城路100号"},
		{"青岛崂山-海尔路药房-01", "华北", "青岛市崂山区海尔路50号"},
		// ─── 西南（6 台）─────────────────────
		{"成都锦江-春熙路药房-01", "西南", "成都市锦江区春熙路100号"},
		{"成都锦江-春熙路药房-02", "西南", "成都市锦江区春熙路100号"},
		{"重庆渝中-解放碑药房-01", "西南", "重庆市渝中区解放碑步行街50号"},
		{"重庆渝中-解放碑药房-02", "西南", "重庆市渝中区解放碑步行街50号"},
		{"昆明五华-东风西路药房-01", "西南", "昆明市五华区东风西路100号"},
		{"贵阳云岩-中华北路药房-01", "西南", "贵阳市云岩区中华北路50号"},
		// ─── 华中（7 台）─────────────────────
		{"武汉武昌-光谷药房-01", "华中", "武汉市武昌区光谷大道100号"},
		{"武汉武昌-光谷药房-02", "华中", "武汉市武昌区光谷大道100号"},
		{"武汉洪山-街道口药房-01", "华中", "武汉市洪山区街道口50号"},
		{"长沙岳麓-麓山路药房-01", "华中", "长沙市岳麓区麓山路100号"},
		{"长沙岳麓-麓山路药房-02", "华中", "长沙市岳麓区麓山路100号"},
		{"郑州金水-花园路药房-01", "华中", "郑州市金水区花园路200号"},
		{"南昌红谷滩-红谷中大道药房-01", "华中", "南昌市红谷滩区红谷中大道50号"},
	}

	// 可选值列表，用于随机生成数据
	statuses := []string{device.StatusOnline, device.StatusOffline, device.StatusError, device.StatusMaintenance}
	types := device.DeviceTypes // 设备类型列表（从 device 包导入）

	// ─── 使用事务批量插入设备数据 ──────────────────────
	// 事务（Transaction）：保证"要么全部成功，要么全部回滚"
	// 比如插入到第 30 台设备时失败了，前面 29 台也会全部回滚，不会留下脏数据
	tx, err := db.Begin() // 开始事务
	if err != nil {
		return fmt.Errorf("开始事务失败: %w", err)
	}
	defer tx.Rollback() // defer：如果函数提前 return（比如出错），自动回滚事务
	// 注意：如果最后执行了 tx.Commit()，Rollback 就不会执行（因为事务已提交）

	// Prepare：预编译 SQL 语句
	// 批量插入时，Prepare 比每次拼 SQL 快很多（数据库只需解析一次）
	// $1-$13 是参数占位符，执行时传入实际值
	stmt, err := tx.Prepare(`
		INSERT INTO devices (id, name, type, address, status, last_heartbeat, firmware, config, installed_at, stats, token, device_secret, capabilities)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`)
	if err != nil {
		return fmt.Errorf("预处理设备语句失败: %w", err)
	}
	defer stmt.Close() // 函数结束时关闭预编译语句，释放数据库资源

	regionLabelStmt, err := tx.Prepare(`
		INSERT INTO device_labels (device_id, key, value, source, locked, updated_at)
		VALUES ($1, 'region', $2, 'import', false, NOW())
		ON CONFLICT (device_id, key) DO NOTHING
	`)
	if err != nil {
		return fmt.Errorf("预处理 region 标签语句失败: %w", err)
	}
	defer regionLabelStmt.Close()

	// 遍历设备模板，逐个生成并插入设备数据
	for i, tmpl := range deviceTemplates {
		// 随机选择状态
		status := statuses[rand.Intn(len(statuses))] // rand.Intn(n) 返回 [0, n) 的随机整数
		if i < 35 {
			status = device.StatusOnline // 前 35 台设备强制设为在线，模拟大部分设备正常运行
		}

		// 构建设备配置（随机生成参数）
		config := device.DeviceConfig{
			ScreenBrightness:  60 + rand.Intn(40),                   // 屏幕亮度 60-99
			VolumeLevel:       50 + rand.Intn(50),                   // 音量 50-99
			AutoRebootEnabled: rand.Intn(2) == 1,                    // 是否开启自动重启（50% 概率）
			AutoRebootTime:    fmt.Sprintf("%02d:00", rand.Intn(6)), // 自动重启时间，如 "03:00"
			CustomConfigJSON:  fmt.Sprintf(`{"transaction_timeout":30,"medicine_category":["处方药","OTC","保健品"]}`),
		}
		configJSON, _ := json.Marshal(config) // 序列化成 JSON，_ 忽略错误（config 结构简单不会失败）

		// 构建设备统计（随机生成）
		stats := device.DeviceStats{
			Uptime:          100 + rand.Intn(8000), // 在线时长（小时）100-8099
			FaultCount:      rand.Intn(20),         // 故障次数 0-19
			CustomStatsJSON: fmt.Sprintf(`{"total_transactions":%d,"today_transactions":%d}`, 1000+rand.Intn(9000), rand.Intn(200)),
		}
		statsJSON, _ := json.Marshal(stats)

		deviceID := fmt.Sprintf("DEV-%03d", i+1)
		// 执行预编译的 INSERT 语句，传入 13 个参数
		_, err = stmt.Exec(
			deviceID,                     // 设备 ID：DEV-001, DEV-002, ...
			tmpl.name,                    // 从模板读取名称
			types[rand.Intn(len(types))], // 随机设备类型
			tmpl.address,                 // 从模板读取地址
			status,                       // 随机/固定状态
			// 心跳时间：过去 0-3600 秒内随机（模拟设备最后活跃时间）
			now.Add(-time.Duration(rand.Intn(3600))*time.Second),
			// 固件版本：2.x.y 格式
			fmt.Sprintf("2.%d.%d", rand.Intn(3), rand.Intn(10)),
			configJSON, // JSON 格式的配置
			// 安装时间：过去 1-12 个月内随机
			now.AddDate(-1, -rand.Intn(12), 0),
			statsJSON,       // JSON 格式的统计
			generateToken(), // 设备令牌
			nil,             // device_secret（第一阶段不填）
			generateCapabilities(fmt.Sprintf("2.%d.%d", rand.Intn(3), rand.Intn(10))), // 设备能力声明
		)
		if err != nil {
			return fmt.Errorf("插入设备失败: %w", err)
		}
		if _, err := regionLabelStmt.Exec(deviceID, tmpl.region); err != nil {
			return fmt.Errorf("插入 region 标签失败: %w", err)
		}
	}

	// ─── 插入故障日志 ──────────────────────────────
	// 同样使用 Prepare + 批量插入的方式
	logStmt, err := tx.Prepare(`
		INSERT INTO fault_logs (id, device_id, timestamp, type, severity, message, resolved, resolved_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`)
	if err != nil {
		return fmt.Errorf("预处理日志语句失败: %w", err)
	}
	defer logStmt.Close()

	// 按故障类型组织的模拟消息
	// map[key_type][]value_type：Go 的字典/哈希表
	// 键是故障类型，值是该类型下的消息列表
	messages := map[string][]string{
		device.LogHardware: { // 硬件故障
			"打印机卡纸，已自动恢复",
			"扫码器响应超时",
			"触摸屏校准偏移",
			"出药机构卡顿",
		},
		device.LogSoftware: { // 软件故障
			"应用崩溃，已自动重启",
			"数据库连接超时",
			"内存使用率过高(85%)",
			"系统更新失败",
		},
		device.LogNetwork: { // 网络故障
			"网络模块故障",
			"4G信号弱，切换至备用网络",
			"VPN连接中断",
			"心跳包丢失超过阈值",
		},
		device.LogMedicineStock: { // 药品库存告警
			"布洛芬库存低于警戒线",
			"板蓝根即将过期",
			"感冒灵库存为0",
			"药品补货延迟",
		},
	}

	severities := []string{device.SeverityLow, device.SeverityMedium, device.SeverityHigh, device.SeverityCritical}
	logTypes := []string{device.LogHardware, device.LogSoftware, device.LogNetwork, device.LogMedicineStock}

	// 生成 100 条随机故障日志
	for i := 0; i < 100; i++ {
		// 随机选择一个设备
		devID := fmt.Sprintf("DEV-%03d", rand.Intn(len(deviceTemplates))+1)
		// 随机选择故障类型
		logType := logTypes[rand.Intn(len(logTypes))]
		// 随机选择严重程度
		severity := severities[rand.Intn(len(severities))]
		// 从对应类型的模板中随机选一条消息
		msg := messages[logType][rand.Intn(len(messages[logType]))]

		// 2/3 的概率为已解决
		resolved := rand.Intn(3) > 0
		// interface{}：Go 的"任意类型"，类似 TypeScript 的 any
		// 用于 Exec 参数时可以传入任何值（包括 nil）
		var resolvedAt interface{}
		if resolved {
			t := now.Add(-time.Duration(rand.Intn(24)) * time.Hour) // 解决时间为过去 0-24 小时内
			resolvedAt = t
		}
		// 如果未解决，resolvedAt 保持为 nil，数据库中会存为 NULL

		_, err = logStmt.Exec(
			fmt.Sprintf("LOG-%03d", i+1), // 日志 ID：LOG-001, LOG-002, ...
			devID,                        // 关联的设备 ID
			// 故障时间：过去 0-720 小时内（30 天）
			now.Add(-time.Duration(rand.Intn(720))*time.Hour),
			logType,    // 故障类型
			severity,   // 严重程度
			msg,        // 故障描述
			resolved,   // 是否已解决
			resolvedAt, // 解决时间（未解决时为 nil → 数据库存 NULL）
		)
		if err != nil {
			return fmt.Errorf("插入日志失败: %w", err)
		}
	}

	// Commit：提交事务，所有 INSERT 操作真正生效
	// 如果这里之前有 stmt.Exec 失败，函数会提前 return，defer tx.Rollback() 会自动回滚
	if err := tx.Commit(); err != nil {
		return err
	}
	return nil
}

func seedRateLimitConfig(db *sql.DB) error {
	bpsLimit := defaultRateLimitBPS
	if raw := os.Getenv("RATE_LIMIT_BPS"); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return fmt.Errorf("解析 RATE_LIMIT_BPS 失败: %w", err)
		}
		bpsLimit = parsed
	}

	maxConcurrentPushes := defaultMaxConcurrentPushes
	if raw := os.Getenv("MAX_CONCURRENT_PUSHES"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("解析 MAX_CONCURRENT_PUSHES 失败: %w", err)
		}
		maxConcurrentPushes = parsed
	}

	deviceErrorThreshold := defaultDeviceErrorThreshold
	if raw := os.Getenv("DEVICE_ERROR_THRESHOLD"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return fmt.Errorf("解析 DEVICE_ERROR_THRESHOLD 失败: %w", err)
		}
		deviceErrorThreshold = parsed
	}

	bandwidthFullThreshold := defaultBandwidthFullThreshold
	if raw := os.Getenv("BANDWIDTH_FULL_THRESHOLD"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return fmt.Errorf("解析 BANDWIDTH_FULL_THRESHOLD 失败: %w", err)
		}
		bandwidthFullThreshold = parsed
	}

	throttleAfterNSamples := defaultThrottleAfterNSamples
	if raw := os.Getenv("THROTTLE_AFTER_N_SAMPLES"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("解析 THROTTLE_AFTER_N_SAMPLES 失败: %w", err)
		}
		throttleAfterNSamples = parsed
	}

	throttleRatio := defaultThrottleRatio
	if raw := os.Getenv("THROTTLE_RATIO"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return fmt.Errorf("解析 THROTTLE_RATIO 失败: %w", err)
		}
		throttleRatio = parsed
	}

	_, err := db.Exec(`
		INSERT INTO rate_limit_config (
			id, bps_limit, max_concurrent_pushes, device_error_threshold,
			bandwidth_full_threshold, throttle_after_n_samples, throttle_ratio, updated_at
		)
		VALUES (1, $1, $2, $3, $4, $5, $6, NOW())
		ON CONFLICT (id) DO NOTHING
	`, bpsLimit, maxConcurrentPushes, deviceErrorThreshold, bandwidthFullThreshold, throttleAfterNSamples, throttleRatio)
	if err != nil {
		return fmt.Errorf("初始化限流配置失败: %w", err)
	}
	return nil
}

func seedP2PConfig(db *sql.DB) error {
	ttlSeconds := defaultP2PSeedingTTLSeconds
	if raw := os.Getenv("P2P_SEEDING_TTL_SECONDS"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("解析 P2P_SEEDING_TTL_SECONDS 失败: %w", err)
		}
		ttlSeconds = parsed
	}

	maxShareRatio := defaultP2PMaxShareRatio
	if raw := os.Getenv("P2P_MAX_SHARE_RATIO"); raw != "" {
		parsed, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return fmt.Errorf("解析 P2P_MAX_SHARE_RATIO 失败: %w", err)
		}
		maxShareRatio = parsed
	}

	cellularEnabled := defaultP2PCellularSeedingEnabled
	if raw := os.Getenv("P2P_CELLULAR_SEEDING_ENABLED"); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("解析 P2P_CELLULAR_SEEDING_ENABLED 失败: %w", err)
		}
		cellularEnabled = parsed
	}

	maxUploadKbps := defaultP2PMaxUploadKbps
	if raw := os.Getenv("P2P_MAX_UPLOAD_KBPS"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("解析 P2P_MAX_UPLOAD_KBPS 失败: %w", err)
		}
		maxUploadKbps = parsed
	}

	_, err := db.Exec(`
		INSERT INTO p2p_config (
			id, seeding_ttl_seconds, max_share_ratio,
			cellular_seeding_enabled, max_upload_kbps, updated_at
		)
		VALUES (1, $1, $2, $3, $4, NOW())
		ON CONFLICT (id) DO NOTHING
	`, ttlSeconds, maxShareRatio, cellularEnabled, maxUploadKbps)
	if err != nil {
		return fmt.Errorf("初始化 P2P 配置失败: %w", err)
	}
	return nil
}

func seedP2PPolicy(db *sql.DB) error {
	_, err := db.Exec(`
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
		  AND NOT EXISTS (SELECT 1 FROM p2p_policies)
	`)
	if err != nil {
		return fmt.Errorf("初始化 P2P global 策略失败: %w", err)
	}
	return nil
}

// ─── 辅助函数 ─────────────────────────────────────────────

// generateToken：生成 64 字符的随机设备令牌（密码学安全）
func generateToken() string {
	b := make([]byte, 32)        // 32 字节 = 256 位熵
	cryptorand.Read(b)           // crypto/rand.Read 填充随机字节
	return hex.EncodeToString(b) // 转成 64 字符的十六进制字符串
}

// generateCapabilities：根据固件版本生成设备能力声明
func generateCapabilities(firmwareVersion string) []byte {
	allFeatures := []string{
		"heartbeat_basic",
		"heartbeat_metrics",
		"event_report",
		"status_report",
		"config_push",
		"command_reboot",
		"command_firmware",
	}
	// 随机选 3-6 个功能
	n := 3 + rand.Intn(4)
	features := make([]string, 0, n)
	used := make(map[int]bool)
	for len(features) < n {
		idx := rand.Intn(len(allFeatures))
		if !used[idx] {
			used[idx] = true
			features = append(features, allFeatures[idx])
		}
	}

	cap := device.DeviceCapability{
		FirmwareVersion:   firmwareVersion,
		ProtoVersion:      1,
		SupportedFeatures: features,
	}
	b, _ := json.Marshal(cap)
	return b
}
