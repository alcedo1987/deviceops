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
	"context"
	cryptorand "crypto/rand" // 密码学安全的随机数生成
	"database/sql"           // 数据库接口
	"encoding/hex"           // 十六进制编码
	"encoding/json"          // JSON 序列化
	"fmt"                    // 格式化输出
	"io"
	"log"
	"math/rand" // 随机数生成（非安全场景）
	"os"
	"path/filepath"
	"strconv"
	"time" // 时间处理

	"golang.org/x/crypto/bcrypt"

	"github.com/QF1987/terminal-agent-go/internal/device" // 设备数据模型
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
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
func seedAdminUser(ctx context.Context, tx *sql.Tx) (string, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM iam.users)`).Scan(&exists); err != nil {
		return "", fmt.Errorf("检查用户失败: %w", err)
	}
	if exists {
		return "", nil
	}
	pw := os.Getenv("ADMIN_BOOTSTRAP_PASSWORD")
	generated := false
	if pw == "" {
		var err error
		if pw, err = generateBootstrapPassword(); err != nil {
			return "", err // RV-20260605-29:随机源失败则中止 seed,不使用弱口令
		}
		generated = true
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash 口令失败: %w", err)
	}

	// RV-20260605-33:随机口令必须先安全交付(写 0600 文件)再建 admin。
	// 交付失败 → 在 INSERT **之前**返回 error(不 log 明文、也不创建无人知口令的 admin)。
	logLine := "[AUTH] 已创建初始 admin 账号(口令来自 ADMIN_BOOTSTRAP_PASSWORD)"
	if generated {
		if logLine, err = deliverInitialAdminPassword(pw); err != nil {
			return "", err
		}
	}

	if _, err = tx.ExecContext(ctx,
		`INSERT INTO iam.users (id, username, password_hash, role, scope_mode, principal_kind, created_at)
		 VALUES ('user-admin', 'admin', $1, 'admin', 'global', 'human', NOW())`,
		string(hash),
	); err != nil {
		return "", fmt.Errorf("插入 admin 失败: %w", err)
	}
	return logLine, nil // 仅在外层数据库事务提交后记录，不含口令。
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

// InitSchema applies the versioned schema to an explicit migration connection.
func InitSchema(db *sql.DB) error {
	return migrations.Apply(context.Background(), db)
}

// SeedData：将模拟数据写入数据库（仅当表为空时才插入）
// 参数 db：数据库连接
// 设计意图：开发/演示时自动生成测试数据，生产环境已有数据时自动跳过
func SeedData(db *sql.DB) error {
	ctx := context.Background()
	var adminLog string
	err := withRBACMutation(ctx, db, func(tx *sql.Tx) error {
		if err := seedOperationalDefaults(ctx, tx); err != nil {
			return err
		}
		var err error
		adminLog, err = bootstrapRBAC(ctx, tx)
		if err != nil {
			return err
		}
		return seedDeviceSamples(ctx, tx)
	})
	if err != nil {
		return err
	}
	if adminLog != "" {
		log.Print(adminLog)
	}
	return nil
}

type seedExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func seedOperationalDefaults(ctx context.Context, db seedExecutor) error {
	if err := seedRateLimitConfig(ctx, db); err != nil {
		return err
	}
	if err := seedP2PConfig(ctx, db); err != nil {
		return err
	}
	return seedP2PPolicy(ctx, db)
}

func seedDeviceSamples(ctx context.Context, tx *sql.Tx) error {
	// 第一步：检查表中是否已有数据
	// SELECT COUNT(*) 返回满足条件的行数，即使没有数据也会返回 0
	var count int
	err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM fleet.devices").Scan(&count)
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
	platforms := [...]string{"windows", "android", "linux", "macos"}

	// ─── 使用事务批量插入设备数据 ──────────────────────
	// 事务（Transaction）：保证"要么全部成功，要么全部回滚"
	// 外层种子事务覆盖所有写入。失败时不会留下部分示例或账号绑定。

	// Prepare：预编译 SQL 语句
	// 批量插入时，Prepare 比每次拼 SQL 快很多（数据库只需解析一次）
	// $1-$14 是参数占位符，执行时传入实际值
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat, firmware, config, installed_at, stats, token, device_secret, capabilities, platform)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
	`)
	if err != nil {
		return fmt.Errorf("预处理设备语句失败: %w", err)
	}
	defer stmt.Close() // 函数结束时关闭预编译语句，释放数据库资源

	regionLabelStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO fleet.device_labels (device_id, key, value, source, locked, updated_at)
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

		sampleNumber := i + 1
		deviceID := fmt.Sprintf("DEV-%03d", sampleNumber)
		platform := platforms[i%len(platforms)]
		switch sampleNumber {
		case 9, 18, 39:
			platform = "" // 留作平台未上报样例，入库为 SQL NULL。
		}
		_, err = stmt.ExecContext(ctx,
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
			nullString(platform),
		)
		if err != nil {
			return fmt.Errorf("插入设备失败: %w", err)
		}
		if _, err := regionLabelStmt.ExecContext(ctx, deviceID, tmpl.region); err != nil {
			return fmt.Errorf("插入 region 标签失败: %w", err)
		}
	}

	// ─── 插入故障日志 ──────────────────────────────
	// 同样使用 Prepare + 批量插入的方式
	logStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO telemetry.fault_logs (id, device_id, timestamp, type, severity, message, resolved, resolved_at)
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

		_, err = logStmt.ExecContext(ctx,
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

	return nil
}

func seedRateLimitConfig(ctx context.Context, db seedExecutor) error {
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

	_, err := db.ExecContext(ctx, `
		INSERT INTO delivery.rate_limit_config (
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

func seedP2PConfig(ctx context.Context, db seedExecutor) error {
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

	_, err := db.ExecContext(ctx, `
		INSERT INTO delivery.p2p_config (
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

func seedP2PPolicy(ctx context.Context, db seedExecutor) error {
	_, err := db.ExecContext(ctx, `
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
		  AND NOT EXISTS (SELECT 1 FROM delivery.p2p_policies)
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
