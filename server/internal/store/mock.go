// ============================================================
// mock.go - 模拟数据存储
// ============================================================
// 实现了 Store 接口，提供模拟数据
// 用于开发和测试，不需要真实 API
// ============================================================

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
)

// ─── 接口定义 ─────────────────────────────────────────────
// Go 用 interface 定义接口（类似 TypeScript 的 interface）
// 任何实现了这些方法的 struct 都算"实现了"这个接口（鸭子类型）
type Store interface {
	ListDevices(f device.DeviceFilters) ([]device.Device, error)     // 列出设备
	GetDevice(id string) (*device.Device, error)                     // 获取单个设备
	GetDeviceStats(id string, days int) (*device.DeviceStats, error) // 获取设备统计
	PersistDeviceObservability(ctx context.Context, report DeviceObservabilityReport) (int64, error)
	GetDeviceInventory(ctx context.Context, deviceID string) (*DeviceInventory, error)
	GetLatestDeviceTelemetry(ctx context.Context, deviceID string) (*DeviceTelemetrySample, error)
	ListDeviceTelemetrySince(ctx context.Context, deviceID string, since time.Time) ([]DeviceTelemetrySample, error)
	GetFaultLogs(f device.LogFilters) ([]device.FaultLog, error)           // 获取故障日志
	UpdateDeviceConfig(id string, config device.DeviceConfig) error        // 更新配置
	UpdateDeviceStatus(id string, status string) error                     // 更新设备状态
	TouchLastHeartbeat(id string) error                                    // 刷新心跳，offline 恢复 online
	UpdateDeviceCapabilities(id string, cap device.DeviceCapability) error // 更新设备能力
	RebootDevice(id string, force bool) error                              // 重启设备
	// 指令相关
	CreateCommand(cmd device.Command) error                                          // 创建指令
	GetCommand(id string) (*device.Command, error)                                   // 获取指令（按内部编号）
	GetCommandByUUID(commandID string) (*device.Command, error)                      // 获取指令（按 proto UUID）
	ListCommands(f device.CommandFilters) ([]device.Command, error)                  // 列出指令
	GetPendingCommands(deviceID string) ([]device.Command, error)                    // 获取待下发指令
	UpdateCommandStatus(id string, status string, resultMessage string) error        // 更新指令状态
	UpdateCommandResultByUUID(commandID string, status string, message string) error // 设备回报结果
	RecordStrictCommandReceipt(ctx context.Context, deviceID, token, commandID, status, message string) error
	ReserveStrictCommandDelivery(ctx context.Context, deviceID, token, commandID, payload string) (*device.Command, error)
	RejectCommandIfDeliverable(id string, commandID string, reason string) (bool, error) // pending/sent 条件原子拒绝
	ExpireTimedOutCommands() (int64, error)                                              // 超时指令标记
	// 日志相关
	CreateFaultLog(log device.FaultLog) error // 创建故障日志
	// 文件相关
	CreateFile(f *File) error
	GetFileByID(fileID string) (*File, error)
	TorrentInfoHashExists(ctx context.Context, infoHash string) (bool, error) // tracker 白名单
	ListFiles(fileType string, page, pageSize int) ([]*File, int, error)
	UpdateFileTorrent(fileID, torrentPath, infoHash string) error
	// 升级任务相关
	CreateReleaseTask(t *ReleaseTask) error
	GetReleaseTask(taskID string) (*ReleaseTask, error)
	UpdateReleaseTask(t *ReleaseTask) error
	ListReleaseTasks(status string, page, pageSize int) ([]*ReleaseTask, int, error)
	CreateReleaseBatches(taskID string, batches []*ReleaseBatch) error
	CreateSeedReleaseBatch(taskID string, batch *ReleaseBatch, devices []string, fileID string) error
	FindSuperSeeds(target ReleaseTarget) ([]string, error)
	GetReleaseBatches(taskID string) ([]*ReleaseBatch, error)
	UpdateReleaseBatch(b *ReleaseBatch) error
	GetPendingBatches(taskID string) ([]*ReleaseBatch, error)
	CreateReleaseBatchDevices(batchID string, devices []string, fileID string) error
	GetDeviceBatches(deviceID string) ([]*ReleaseBatchDevice, error)
	GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*ReleaseBatchDevice, int, error)
	ReleaseAttendanceWriter
	ReleaseStatusReportWriter
	UpdateReleaseBatchDevice(d *ReleaseBatchDevice) error
	UpdateReleaseBatchDeviceStatus(deviceID, batchID string, status v1.ReleaseDeviceStatus) error
	FailReleaseBatchDeviceIfDeliverable(deviceID, batchID, status, errorCode, errorMessage string) (bool, error)
	ApplyReleaseCapabilityDeny(req ReleaseCapabilityDenyRequest) (ReleaseCapabilityDenyResult, error)
	MarkReleaseBatchDeviceReadyIfDeliverable(deviceID, batchID string) (bool, error)
	CountReleaseBatchDevicesByStatus(batchID string) (pending, downloading, installing, succeeded, failed int, err error)
	GetErrorCodeStats(batchID string) (map[string]int, error)
	GetDeviceErrorRate(deviceID string, window time.Duration) (float64, error)
	GetP2PStats(ctx context.Context, q P2PStatsQuery) (P2PStats, error)
	RecalcReleaseTaskStats(taskID string) error
	RecalcReleaseBatchStats(batchID string) error
	CheckBatchComplete(batchID string) (bool, error)
	CreateFileDownloadLog(l *FileDownloadLog) error
	GetReleaseBatchDevice(batchID, deviceID string) (*ReleaseBatchDevice, error)
	GetReleaseBatchByID(batchID string) (*ReleaseBatch, error)
	// 设备查询
	GetDevicesByRegion(region string) ([]string, error)
	GetOnlineDeviceIDs() ([]string, error)
	// 限流配置与采样
	GetRateLimitConfig(ctx context.Context) (RateLimitConfig, error)
	SetRateLimitConfig(ctx context.Context, cfg RateLimitConfig) error
	GetP2PConfig(ctx context.Context) (P2PConfig, error)
	SetP2PConfig(ctx context.Context, cfg P2PConfig) error
	CreateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error)
	UpdateP2PPolicy(ctx context.Context, policy P2PPolicy) (P2PPolicy, error)
	DeleteP2PPolicy(ctx context.Context, id int64) error
	GetP2PPolicy(ctx context.Context, id int64) (*P2PPolicy, error)
	ListP2PPolicies(ctx context.Context) ([]P2PPolicy, error)
	ResolveP2PPolicy(ctx context.Context, deviceID string) (P2PConfig, error)
	PreviewP2PPolicy(ctx context.Context, deviceID string) (P2PPolicyResolvePreview, error)
	ListP2PPolicySelectorOptions(ctx context.Context) ([]P2PPolicySelectorOption, error)
	InsertRateLimitSample(ctx context.Context, sample RateLimitSample) error
	PruneRateLimitSamples(ctx context.Context, before time.Time) (int64, error)
	GetLatestRateLimitSample(ctx context.Context) (*RateLimitSample, error)
	GetRateLimitSamples(ctx context.Context, since time.Time, limit int) ([]*RateLimitSample, error)
	// 真实鉴权（ADR-20260604-01）
	AccountSecurityStore
	CreateUser(u User) error
	GetUserByUsername(username string) (*User, error)
	GetUserByToken(tokenHash string) (*User, error)
	CreateToken(t AuthToken) error
	DeleteToken(tokenHash string) error
	CountUsers() (int, error)
	UpdateUser(u User) error
	ChangePrincipalAccess(id string, change PrincipalAccessChange) (*User, error)
	ListUsers() ([]User, error)
	UpsertUserLabelGrant(g UserLabelGrant) error
	DeleteUserLabelGrant(userID, key, value string) error
	ListUserLabelGrants(userID string) ([]UserLabelGrant, error)
	SyncRegionLabelGrants(userID string, regions []string) error
	// 设备分组标签（ADR-20260608-01 S1）
	UpsertLabelKey(ctx context.Context, k LabelKey) error
	GetLabelKey(ctx context.Context, key string) (*LabelKey, error)
	ListLabelKeys(ctx context.Context) ([]LabelKey, error)
	DeleteLabelKey(ctx context.Context, key string) error
	UpsertLabelValue(ctx context.Context, v LabelValue) error
	ListLabelValues(ctx context.Context, key string) ([]string, error)
	DeleteLabelValue(ctx context.Context, key, value string) error
	UpsertDeviceLabel(ctx context.Context, l DeviceLabel) error
	ListDeviceLabels(ctx context.Context, deviceID string) ([]DeviceLabel, error)
	DeleteDeviceLabel(ctx context.Context, deviceID, key string) error
	AddDeviceTag(ctx context.Context, t DeviceTag) error
	ListDeviceTags(ctx context.Context, deviceID string) ([]DeviceTag, error)
	DeleteDeviceTag(ctx context.Context, deviceID, tag string) error
	UpsertProject(ctx context.Context, p Project) error
	GetProject(ctx context.Context, id string) (*Project, error)
	ListProjects(ctx context.Context) ([]Project, error)
	DeleteProject(ctx context.Context, id string) error
	ListOrganizationTree(ctx context.Context, scope OrganizationScope, query OrganizationTreeQuery) (OrganizationTreePage, error)
	RegisterOrganizationPath(ctx context.Context, projectID string, path []LabelValue) (OrganizationNode, bool, error)
	ListOrganizationDevices(ctx context.Context, scope OrganizationScope, query OrganizationDeviceQuery) (OrganizationDevicePage, error)
	BatchUpsertDeviceLabel(ctx context.Context, ids []string, filters device.DeviceFilters, label DeviceLabel) (BatchLabelResult, error)
	ImportRegionLabels(ctx context.Context) (int64, error)
	ClusterLANLabels(ctx context.Context) (LANClusterResult, error)
	UpsertDeviceNetworkInfo(ctx context.Context, info DeviceNetworkInfo) error
	GetDeviceNetworkInfo(ctx context.Context, deviceID string) (*DeviceNetworkInfo, error)
	AccumulateDeviceP2PUpload(ctx context.Context, deviceID string, total, cellular int64) (int64, error) // 蜂窝守门:返回蜂窝桶增量
	FilterSuperSeedsByLanAffinity(ctx context.Context, taskID string, seedIDs []string) ([]string, error) // lan 亲和:同 lan 优先,空回退
	GetCellularUploadOffenders(ctx context.Context, labels map[string]string, grants ...UserLabelGrant) ([]CellularUploadOffender, error)
	// 远程桌面会话审计（ADR-20260614-03 D5/D9 · append-only 留痕 + 单设备单活跃）
	CreateRemoteDesktopSession(ctx context.Context, sess RemoteDesktopSession) error
	GetRemoteDesktopSession(ctx context.Context, id string) (*RemoteDesktopSession, error)
	ListRemoteDesktopAudit(ctx context.Context, deviceID string, page, pageSize int) ([]RemoteDesktopSession, int, error)
	GetActiveRemoteDesktopSessionForDevice(ctx context.Context, deviceID string) (*RemoteDesktopSession, error)
	ActivateRemoteDesktopSession(ctx context.Context, id string, confirmedAt, expiresAt time.Time) error
	EndRemoteDesktopSession(ctx context.Context, id, status, reason, takeoverBy string, endedAt time.Time, durationMs int64) error
	ExtendRemoteDesktopSession(ctx context.Context, id string, expiresAt, renewedAt time.Time) (bool, error)
	// 统一注册 / 身份签发（2026-06-19 S2）
	CreateInstallerKey(ctx context.Context, key EnrollmentInstallerKey) error
	ListInstallerKeys(ctx context.Context, filter EnrollmentInstallerKeyFilter) ([]EnrollmentInstallerKey, error)
	RotateInstallerKey(ctx context.Context, oldID string, key EnrollmentInstallerKey, actor, reason string) error
	RevokeInstallerKey(ctx context.Context, id, actor, reason string) error
	ListInstallerKeyEvents(ctx context.Context, keyID string, limit int) ([]EnrollmentInstallerKeyEvent, error)
	EnrollDevice(ctx context.Context, req EnrollmentRequest) (EnrollmentResult, error)
	ListEnrollments(ctx context.Context, filter EnrollmentFilter) ([]EnrollmentRecord, error)
	ListScopedEnrollments(ctx context.Context, actorID string, filter ScopedEnrollmentFilter) (ScopedEnrollmentPage, error)
	ApproveEnrollments(ctx context.Context, selector EnrollmentSelector, actor string) (int, error)
	ApproveEnrollmentsScoped(ctx context.Context, actorID string, selector EnrollmentSelector, override *EnrollmentOrganization) (int, error)
	RejectEnrollments(ctx context.Context, selector EnrollmentSelector, actor, reason string) (int, error)
	RevokeEnrollment(ctx context.Context, deviceID, actor, reason string) error

	// 引导链接（D2 装机分发 · 运维签发短时链接）
	CreateBootstrapLink(ctx context.Context, link BootstrapLink) error
	ConsumeBootstrapLink(ctx context.Context, tokenHash, clientIP string) (BootstrapLinkRender, error)
	ListBootstrapLinks(ctx context.Context, filter BootstrapLinkFilter) ([]BootstrapLink, error)
	RevokeBootstrapLink(ctx context.Context, id, actor, reason string) error
	ListBootstrapLinkEvents(ctx context.Context, linkID string, limit int) ([]BootstrapLinkEvent, error)
}

// ─── MockStore 结构体 ─────────────────────────────────────
// 模拟数据存储，内部用切片（slice）存储数据
// 小写字母开头的字段是"私有"的（类似 TypeScript 的 private）
type MockStore struct {
	// mu also protects the device slice and its elements after initialization.
	mu               sync.Mutex
	devices          []device.Device   // 设备列表
	faultLogs        []device.FaultLog // 故障日志列表
	rateLimitConfig  RateLimitConfig
	p2pConfig        P2PConfig
	files            map[string]File
	p2pPolicies      map[int64]P2PPolicy
	nextP2PPolicyID  int64
	rateLimitSamples []RateLimitSample
	releaseBatches   []ReleaseBatch
	releaseTasks     []ReleaseTask
	batchDevices     []ReleaseBatchDevice
	nextSampleID     int64
	users            []User
	tokens           []AuthToken
	passwordAttempts map[string]passwordAttemptWindow
	securityAudit    []accountSecurityAudit
	userLabelGrants  []UserLabelGrant
	labelKeys        map[string]LabelKey
	labelValues      map[string]map[string]bool
	deviceLabels     map[string]map[string]DeviceLabel
	deviceTags       map[string]map[string]DeviceTag
	projects         map[string]Project
	networkInfo      map[string]DeviceNetworkInfo
	inventory        map[string]DeviceInventory
	telemetry        map[string][]DeviceTelemetrySample
	p2pUpload        map[string]*mockP2PUpload // 蜂窝守门累计(device_id → 分桶)
	knownInfoHashes  map[string]bool           // tracker 白名单(测试 SetKnownInfoHashForTest 填)
	rdSessions       []RemoteDesktopSession    // 远程桌面会话审计(ADR-20260614-03 D5,append-only)
	installerKeys    map[string]EnrollmentInstallerKey
	installerEvents  []EnrollmentInstallerKeyEvent
	enrollments      map[string]EnrollmentRecord
	enrollmentNonces map[string]bool
	bootstrapLinks   map[string]*BootstrapLink // token_hash → link
	bootstrapEvents  []BootstrapLinkEvent
	commands         []device.Command

	releaseAttendedAttempts []ReleaseAttendedAttempt

	organizationPaths       map[string]map[string][]LabelValue
	enrollmentApprovalAudit []enrollmentApprovalAudit
	terminalPolicies        map[TerminalPolicyModule]map[string]mockTerminalPolicy
	terminalPolicyAudit     []TerminalPolicyAuditEntry
	terminalFiles           *mockTerminalFiles
}

// NewMockStore()：工厂函数，创建并初始化 MockStore
// Go 没有构造函数，通常用 NewXxx() 函数代替
func NewMockStore() *MockStore {
	s := &MockStore{
		rateLimitConfig: RateLimitConfig{
			BPSLimit:               defaultRateLimitBPS,
			MaxConcurrentPushes:    defaultMaxConcurrentPushes,
			DeviceErrorThreshold:   defaultDeviceErrorThreshold,
			BandwidthFullThreshold: defaultBandwidthFullThreshold,
			ThrottleAfterNSamples:  defaultThrottleAfterNSamples,
			ThrottleRatio:          defaultThrottleRatio,
			UpdatedAt:              time.Now(),
		},
		p2pConfig: P2PConfig{
			SeedingTTLSeconds:       defaultP2PSeedingTTLSeconds,
			MaxShareRatio:           defaultP2PMaxShareRatio,
			CellularSeedingEnabled:  defaultP2PCellularSeedingEnabled,
			MaxUploadKbps:           defaultP2PMaxUploadKbps,
			P2PEnabled:              defaultP2PEnabled,
			SeedingEnabled:          defaultP2PSeedingEnabled,
			MaxUploadPeers:          defaultP2PMaxUploadPeers,
			LANUploadEnabled:        defaultP2PLANUploadEnabled,
			WANUploadEnabled:        defaultP2PWANUploadEnabled,
			CellularDownloadEnabled: defaultP2PCellularDownloadEnabled,
			MinFileSizeMBForP2P:     defaultP2PMinFileSizeMBForP2P,
			UpdatedAt:               time.Now(),
		},
		nextSampleID:     1,
		nextP2PPolicyID:  1,
		p2pPolicies:      map[int64]P2PPolicy{},
		labelKeys:        map[string]LabelKey{},
		labelValues:      map[string]map[string]bool{},
		deviceLabels:     map[string]map[string]DeviceLabel{},
		deviceTags:       map[string]map[string]DeviceTag{},
		projects:         map[string]Project{},
		networkInfo:      map[string]DeviceNetworkInfo{},
		inventory:        map[string]DeviceInventory{},
		telemetry:        map[string][]DeviceTelemetrySample{},
		p2pUpload:        map[string]*mockP2PUpload{},
		knownInfoHashes:  map[string]bool{},
		installerKeys:    map[string]EnrollmentInstallerKey{},
		enrollments:      map[string]EnrollmentRecord{},
		enrollmentNonces: map[string]bool{},
		bootstrapLinks:   map[string]*BootstrapLink{},
	} // & 取地址，返回指针
	s.generateData() // 生成模拟数据
	return s
}

// generateData()：生成模拟数据
// 小写开头的方法是"私有"的，只能在包内部调用
func (s *MockStore) generateData() {
	now := time.Now()

	// 设备模板：名称、区域、地址
	// []struct{...}：匿名结构体切片
	deviceTemplates := []struct {
		name    string
		region  string
		address string
	}{
		// 华东（10 台）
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
		// 华南（8 台）
		{"广州天河-体育西路药房-01", "华南", "广州市天河区体育西路100号"},
		{"广州天河-体育西路药房-02", "华南", "广州市天河区体育西路100号"},
		{"深圳南山-科技园药房-01", "华南", "深圳市南山区科技园南路50号"},
		{"深圳南山-科技园药房-02", "华南", "深圳市南山区科技园南路50号"},
		{"深圳福田-华强北路药房-01", "华南", "深圳市福田区华强北路200号"},
		{"珠海香洲-凤凰路药房-01", "华南", "珠海市香洲区凤凰路100号"},
		{"东莞南城-鸿福路药房-01", "华南", "东莞市南城区鸿福路50号"},
		{"佛山禅城-汾江路药房-01", "华南", "佛山市禅城区汾江路100号"},
		// 华北（8 台）
		{"北京朝阳-望京药房-01", "华北", "北京市朝阳区望京西路100号"},
		{"北京朝阳-望京药房-02", "华北", "北京市朝阳区望京西路100号"},
		{"北京海淀-中关村药房-01", "华北", "北京市海淀区中关村大街50号"},
		{"北京海淀-中关村药房-02", "华北", "北京市海淀区中关村大街50号"},
		{"天津河西-友谊路药房-01", "华北", "天津市河西区友谊路100号"},
		{"石家庄长安-中山东路药房-01", "华北", "石家庄市长安区中山东路200号"},
		{"济南历下-泉城路药房-01", "华北", "济南市历下区泉城路100号"},
		{"青岛崂山-海尔路药房-01", "华北", "青岛市崂山区海尔路50号"},
		// 西南（5 台）
		{"成都锦江-春熙路药房-01", "西南", "成都市锦江区春熙路100号"},
		{"成都锦江-春熙路药房-02", "西南", "成都市锦江区春熙路100号"},
		{"重庆渝中-解放碑药房-01", "西南", "重庆市渝中区解放碑步行街50号"},
		{"重庆渝中-解放碑药房-02", "西南", "重庆市渝中区解放碑步行街50号"},
		{"昆明五华-东风西路药房-01", "西南", "昆明市五华区东风西路100号"},
		{"贵阳云岩-中华北路药房-01", "西南", "贵阳市云岩区中华北路50号"},
		// 华中（7 台）
		{"武汉武昌-光谷药房-01", "华中", "武汉市武昌区光谷大道100号"},
		{"武汉武昌-光谷药房-02", "华中", "武汉市武昌区光谷大道100号"},
		{"武汉洪山-街道口药房-01", "华中", "武汉市洪山区街道口50号"},
		{"长沙岳麓-麓山路药房-01", "华中", "长沙市岳麓区麓山路100号"},
		{"长沙岳麓-麓山路药房-02", "华中", "长沙市岳麓区麓山路100号"},
		{"郑州金水-花园路药房-01", "华中", "郑州市金水区花园路200号"},
		{"南昌红谷滩-红谷中大道药房-01", "华中", "南昌市红谷滩区红谷中大道50号"},
	}

	// 状态和类型选项
	statuses := []string{device.StatusOnline, device.StatusOffline, device.StatusError, device.StatusMaintenance}
	types := device.DeviceTypes

	// ─── 生成设备数据 ─────────────────────────────────────
	// for i, tmpl := range：Go 的 for-range 循环（类似 TypeScript 的 entries()）
	for i, tmpl := range deviceTemplates {
		// 随机状态，但大部分是在线的
		status := statuses[rand.Intn(len(statuses))]
		if i < 35 {
			status = device.StatusOnline
		}

		// append()：向切片添加元素（类似 Array.push()）
		s.devices = append(s.devices, device.Device{
			ID:            fmt.Sprintf("DEV-%03d", i+1), // 格式化字符串，类似模板字符串
			Name:          tmpl.name,
			Type:          types[rand.Intn(len(types))],
			Region:        tmpl.region,
			Address:       tmpl.address,
			Status:        status,
			LastHeartbeat: now.Add(-time.Duration(rand.Intn(3600)) * time.Second), // 随机过去1小时内
			Firmware:      fmt.Sprintf("2.%d.%d", rand.Intn(3), rand.Intn(10)),
			Config: device.DeviceConfig{
				ScreenBrightness:  60 + rand.Intn(40), // 60-99
				VolumeLevel:       50 + rand.Intn(50), // 50-99
				AutoRebootEnabled: rand.Intn(2) == 1,  // 随机 true/false
				AutoRebootTime:    fmt.Sprintf("%02d:00", rand.Intn(6)),
				CustomConfigJSON:  fmt.Sprintf(`{"transaction_timeout":30,"medicine_category":["处方药","OTC","保健品"]}`),
			},
			InstalledAt: now.AddDate(-1, -rand.Intn(12), 0), // 随机过去1年内安装
			Stats: device.DeviceStats{
				Uptime:          100 + rand.Intn(8000),
				FaultCount:      rand.Intn(20),
				CustomStatsJSON: fmt.Sprintf(`{"total_transactions":%d,"today_transactions":%d}`, 1000+rand.Intn(9000), rand.Intn(200)),
			},
		})
	}

	// ─── 生成故障日志数据 ─────────────────────────────────
	for i := 0; i < 100; i++ {
		dev := s.devices[rand.Intn(len(s.devices))]
		severities := []string{device.SeverityLow, device.SeverityMedium, device.SeverityHigh, device.SeverityCritical}
		logTypes := []string{device.LogHardware, device.LogSoftware, device.LogNetwork, device.LogMedicineStock}

		// 故障消息模板（按类型分类）
		messages := map[string][]string{ // map：字典（类似 TypeScript 的 Record<string, string[]>）
			device.LogHardware: {
				"打印机卡纸，已自动恢复",
				"扫码器响应超时",
				"触摸屏校准偏移",
				"出药机构卡顿",
			},
			device.LogSoftware: {
				"应用崩溃，已自动重启",
				"数据库连接超时",
				"内存使用率过高(85%)",
				"系统更新失败",
			},
			device.LogNetwork: {
				"网络模块故障",
				"4G信号弱，切换至备用网络",
				"VPN连接中断",
				"心跳包丢失超过阈值",
			},
			device.LogMedicineStock: {
				"布洛芬库存低于警戒线",
				"板蓝根即将过期",
				"感冒灵库存为0",
				"药品补货延迟",
			},
		}

		logType := logTypes[rand.Intn(len(logTypes))]
		msgs := messages[logType]
		msg := msgs[rand.Intn(len(msgs))]

		// 随机是否已解决
		resolved := rand.Intn(3) > 0 // 2/3 概率已解决
		var resolvedAt *time.Time    // 指针类型，可以是 nil
		if resolved {
			t := now.Add(-time.Duration(rand.Intn(24)) * time.Hour)
			resolvedAt = &t // & 取地址
		}

		s.faultLogs = append(s.faultLogs, device.FaultLog{
			ID:         fmt.Sprintf("LOG-%03d", i+1),
			DeviceID:   dev.ID,
			Timestamp:  now.Add(-time.Duration(rand.Intn(720)) * time.Hour), // 过去30天内
			Type:       logType,
			Severity:   severities[rand.Intn(len(severities))],
			Message:    msg,
			Resolved:   resolved,
			ResolvedAt: resolvedAt,
		})
	}
}

// ─── 接口方法实现 ─────────────────────────────────────────
// 大写开头的方法是"公开"的（类似 TypeScript 的 public）

// ListDevices：列出设备（支持筛选）
// IsMockStore also identifies in-memory stores wrapped by a test fixture.
func (*MockStore) IsMockStore() bool { return true }

func (s *MockStore) ListDevices(f device.DeviceFilters) ([]device.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []device.Device // var 声明零值切片
	now := time.Now()
	for _, d := range s.devices { // _ 忽略索引
		applyEffectiveDeviceStatus(&d, now)
		// 筛选逻辑：如果指定了条件且不匹配，跳过
		if !s.deviceMatchesLabelsLocked(d, f) {
			continue
		}
		if !s.deviceMatchesTagsLocked(d.ID, f.Tags) {
			continue
		}
		if f.Status != "" && d.Status != f.Status {
			continue
		}
		if f.Type != "" && d.Type != f.Type {
			continue
		}
		if f.Keyword != "" {
			// 关键字搜索：在名称、地址、ID 中查找
			found := false
			for _, field := range []string{d.Name, d.Address, d.ID} {
				if contains(field, f.Keyword) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		result = append(result, cloneMockDevice(d))
	}
	return result, nil // Go 用返回值代替异常（类似 Go 的 error 模式）
}

// GetDevice：获取单个设备
func (s *MockStore) GetDevice(id string) (*device.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.getDeviceLocked(id)
	if err != nil {
		return nil, err
	}
	snapshot := cloneMockDevice(*d)
	applyEffectiveDeviceStatus(&snapshot, time.Now())
	return &snapshot, nil
}

// cloneMockDevice detaches a snapshot from these two mutable device fields.
func cloneMockDevice(d device.Device) device.Device {
	d.Capabilities.SupportedFeatures = slices.Clone(d.Capabilities.SupportedFeatures)
	if d.CapabilitiesReceivedAt != nil {
		receivedAt := *d.CapabilitiesReceivedAt
		d.CapabilitiesReceivedAt = &receivedAt
	}
	return d
}

// GetDeviceStats：获取设备统计
func (s *MockStore) GetDeviceStats(id string, days int) (*device.DeviceStats, error) {
	dev, err := s.GetDevice(id) // 调用其他方法
	if err != nil {
		return nil, err // 错误传播
	}
	return &dev.Stats, nil
}

// GetFaultLogs：获取故障日志（支持筛选）
func (s *MockStore) GetFaultLogs(f device.LogFilters) ([]device.FaultLog, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	allowed := make(map[string]bool, len(f.AllowedDeviceIDs))
	for _, id := range f.AllowedDeviceIDs {
		allowed[id] = true
	}
	var result []device.FaultLog
	limit := f.Limit
	if limit <= 0 {
		limit = 20 // 默认返回 20 条
	}

	for _, log := range s.faultLogs {
		if f.AllowedDeviceIDs != nil && !allowed[log.DeviceID] {
			continue
		}
		if f.DeviceID != "" && log.DeviceID != f.DeviceID {
			continue
		}
		if f.Severity != "" && log.Severity != f.Severity {
			continue
		}
		if f.Type != "" && log.Type != f.Type {
			continue
		}
		if f.Days > 0 && time.Since(log.Timestamp).Hours() > float64(f.Days*24) {
			continue
		}
		result = append(result, log)

	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Timestamp.After(result[j].Timestamp) })
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

// UpdateDeviceConfig：更新设备配置（模拟）
func (s *MockStore) UpdateDeviceConfig(id string, config device.DeviceConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.getDeviceLocked(id)
	if err != nil {
		return err
	}
	d.Config = config
	return nil
}

// RebootDevice：重启设备（模拟）
func (s *MockStore) RebootDevice(id string, force bool) error {
	_, err := s.GetDevice(id)
	if err != nil {
		return err
	}
	// 模拟重启，实际什么都不做
	return nil
}

// ─── 辅助函数 ─────────────────────────────────────────────

// contains：字符串包含检查（Go 标准库没有 strings.Contains 的时候用）
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsHelper(s, substr))
}

func containsHelper(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// ─── 指令相关方法（MockStore 实现） ─────────────────────────

func (s *MockStore) CreateCommand(cmd device.Command) error {
	if device.IsTaskLabDevice(cmd.DeviceID) {
		return fmt.Errorf("synthetic task device requires task orchestration")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = append(s.commands, cmd)
	return nil
}

func (s *MockStore) GetCommand(id string) (*device.Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cmd := range s.commands {
		if cmd.ID == id {
			copy := cmd
			return &copy, nil
		}
	}
	return nil, fmt.Errorf("指令不存在: %s: %w", id, sql.ErrNoRows)
}

func (s *MockStore) GetCommandByUUID(commandID string) (*device.Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cmd := range s.commands {
		if cmd.CommandID == commandID {
			copy := cmd
			return &copy, nil
		}
	}
	return nil, fmt.Errorf("指令不存在: %s: %w", commandID, sql.ErrNoRows)
}

func (s *MockStore) ListCommands(f device.CommandFilters) ([]device.Command, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []device.Command
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	for _, cmd := range s.commands {
		if f.DeviceID != "" && cmd.DeviceID != f.DeviceID {
			continue
		}
		if f.Status != "" && cmd.Status != f.Status {
			continue
		}
		if f.Type != "" && cmd.CommandType != f.Type {
			continue
		}
		result = append(result, cmd)
		if len(result) >= limit {
			break
		}
	}
	return result, nil
}

func (s *MockStore) GetPendingCommands(deviceID string) ([]device.Command, error) {
	return s.ListCommands(device.CommandFilters{
		DeviceID: deviceID,
		Status:   device.CommandStatusPending,
	})
}

func (s *MockStore) UpdateCommandStatus(id string, status string, resultMessage string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cmd := range s.commands {
		if cmd.ID == id {
			if cmd.Status == device.CommandStatusEffectUnknown {
				return ErrStrictCommandSettled
			}
			s.commands[i].Status = status
			s.commands[i].ResultMessage = resultMessage
			now := time.Now()
			if status == device.CommandStatusSent {
				s.commands[i].SentAt = &now
			} else {
				s.commands[i].ExecutedAt = &now
			}
			s.commands[i].UpdatedAt = now
			return nil
		}
	}
	return fmt.Errorf("指令不存在: %s", id)
}

func (s *MockStore) UpdateCommandResultByUUID(commandID string, status string, message string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cmd := range s.commands {
		if cmd.CommandID == commandID {
			if cmd.Status == device.CommandStatusEffectUnknown {
				return ErrStrictCommandSettled
			}
			s.commands[i].Status = status
			s.commands[i].ResultMessage = message
			now := time.Now()
			s.commands[i].ExecutedAt = &now
			s.commands[i].UpdatedAt = now
			return nil
		}
	}
	return fmt.Errorf("指令不存在: %s", commandID)
}

func (s *MockStore) RejectCommandIfDeliverable(id string, commandID string, reason string) (bool, error) {
	if id == "" && commandID == "" {
		return false, errors.New("指令 id 和 command_id 不能同时为空")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, cmd := range s.commands {
		matches := id != "" && cmd.ID == id
		if id == "" {
			matches = cmd.CommandID == commandID
		}
		if !matches {
			continue
		}
		if cmd.Status != device.CommandStatusPending && cmd.Status != device.CommandStatusSent {
			return false, nil
		}
		now := time.Now()
		s.commands[i].Status = device.CommandStatusRejected
		s.commands[i].ResultMessage = reason
		s.commands[i].ExecutedAt = &now
		s.commands[i].UpdatedAt = now
		return true, nil
	}
	return false, nil
}

func (s *MockStore) ExpireTimedOutCommands() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	now := time.Now()
	for i, cmd := range s.commands {
		if cmd.Status == device.CommandStatusSent && cmd.SentAt != nil {
			deadline := cmd.SentAt.Add(time.Duration(cmd.TimeoutSeconds) * time.Second)
			if now.After(deadline) {
				s.commands[i].Status = device.CommandStatusTimeout
				s.commands[i].ResultMessage = "服务端检测超时"
				s.commands[i].UpdatedAt = now
				count++
			}
		}
	}
	return count, nil
}

func (s *MockStore) CreateFile(f *File) error {
	if f.Purpose == FilePurposeOTAFirmware {
		return ErrFileMetadataForbidden
	}
	if err := f.validateCatalogFields(); err != nil {
		return err
	}
	metadata, err := NormalizeFileMetadataForType(f.FileMetadata, f.FileType)
	if err != nil {
		return err
	}
	if err := validateSetupFile(f, metadata); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = make(map[string]File)
	}
	if _, exists := s.files[f.FileID]; exists {
		return fmt.Errorf("file already exists")
	}
	value := copyMockFile(*f)
	value.FileMetadata = metadata
	value.ScopeMode = f.CatalogMode()
	value.ID = int64(len(s.files) + 1)
	value.CreatedAt = time.Now()
	value.UpdatedAt = value.CreatedAt
	s.files[f.FileID] = value
	return nil
}

func copyMockFile(f File) File {
	f.TargetModels = slices.Clone(f.TargetModels)
	if f.ExpiresAt != nil {
		expires := *f.ExpiresAt
		f.ExpiresAt = &expires
	}
	return f
}

func (s *MockStore) GetFileByID(fileID string) (*File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[fileID]
	if !ok {
		return nil, sql.ErrNoRows
	}
	f = copyMockFile(f)
	return &f, nil
}

func (s *MockStore) ListFiles(fileType string, page, pageSize int) ([]*File, int, error) {
	return s.ListFilesForScope(context.Background(), FileCatalogScope{Global: true}, fileType, page, pageSize)
}

func (s *MockStore) ListFilesForScope(ctx context.Context, scope FileCatalogScope, fileType string, page, size int) ([]*File, int, error) {
	return s.ListFilteredFilesForScope(ctx, scope, FileCatalogQuery{FileType: fileType}, page, size)
}

func (s *MockStore) validCatalogPartitionLocked(file File) bool {
	key := s.labelKeys[file.ScopeKey]
	return key.Kind == LabelKindDimension && (!key.Controlled || s.labelValues[file.ScopeKey][file.ScopeValue])
}

func (s *MockStore) ListFilteredFilesForScope(_ context.Context, scope FileCatalogScope, filter FileCatalogQuery, page, size int) ([]*File, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var files []*File
	query := strings.ToLower(filter.Query)
	for _, value := range s.files {
		if !scope.Allows(value) || (!scope.Global && value.CatalogMode() == FileRestricted && !s.validCatalogPartitionLocked(value)) {
			continue
		}
		effective, _ := value.EffectiveMetadata()
		if (filter.FileType != "" && value.FileType != filter.FileType) ||
			(filter.Purpose != "" && effective.Purpose != filter.Purpose) ||
			(filter.Platform != "" && effective.Platform != filter.Platform) ||
			(filter.TargetModel != "" && !slices.Contains(value.TargetModels, filter.TargetModel)) ||
			(filter.ScopeMode != "" && value.CatalogMode() != filter.ScopeMode) ||
			(filter.ScopeKey != "" && value.ScopeKey != filter.ScopeKey) ||
			(filter.ScopeValue != "" && value.ScopeValue != filter.ScopeValue) ||
			(!strings.Contains(strings.ToLower(value.FileName), query) && !strings.Contains(strings.ToLower(value.FileID), query)) {
			continue
		}
		f := copyMockFile(value)
		files = append(files, &f)
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].CreatedAt.Equal(files[j].CreatedAt) {
			return files[i].ID > files[j].ID
		}
		return files[i].CreatedAt.After(files[j].CreatedAt)
	})
	total := len(files)
	limit, offset := filePage(page, size)
	if offset >= int64(total) {
		return nil, total, nil
	}
	start := int(offset)
	return files[start : start+min(limit, total-start)], total, nil
}

func (s *MockStore) UpdateFileMetadata(_ context.Context, scope FileCatalogScope, fileID string, patch FileMetadataPatch) (*File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, ok := s.files[fileID]
	if !ok || !scope.Allows(file) {
		return nil, sql.ErrNoRows
	}
	if file.SetupOnly {
		return nil, ErrFileMetadataForbidden
	}
	switch file.CatalogMode() {
	case FileRestricted:
		if !s.validCatalogPartitionLocked(file) {
			if scope.Global {
				return nil, ErrFileMetadataForbidden
			}
			return nil, sql.ErrNoRows
		}
	case FileGlobalShared:
		if !scope.Global {
			return nil, ErrFileMetadataForbidden
		}
	}
	metadata, err := patch.apply(file.FileMetadata, file.FileType)
	if err != nil {
		return nil, err
	}
	file.FileMetadata = metadata
	for _, task := range s.releaseTasks {
		if task.FileID == fileID && ValidateReleaseFileBinding(&file, task.UpgradeKind) != nil {
			return nil, ErrFileMetadataInUse
		}
	}
	file.UpdatedAt = time.Now()
	s.files[fileID] = copyMockFile(file)
	return &file, nil
}

func (s *MockStore) UpdateFileTorrent(fileID, torrentPath, infoHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[fileID]
	if !ok || f.SetupOnly || f.Purpose == FilePurposeOTAFirmware {
		return sql.ErrNoRows
	}
	f.TorrentPath, f.InfoHash, f.UpdatedAt = torrentPath, infoHash, time.Now()
	s.files[fileID] = f
	return nil
}

// ─── 设备分组标签（MockStore 实现）─────────────────────────

func (s *MockStore) UpsertLabelKey(ctx context.Context, k LabelKey) error {
	if err := validateLabelKey(k); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k.Kind = normalizeLabelKind(k.Kind)
	current, exists := s.labelKeys[k.Key]
	if (!exists || current.Kind != k.Kind || current.Controlled != k.Controlled) &&
		s.mockTerminalPolicyUsesOrgLocked("", k.Key, "") {
		return ErrOrgPolicyInUse
	}
	s.labelKeys[k.Key] = k
	return nil
}

func (s *MockStore) GetLabelKey(ctx context.Context, key string) (*LabelKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.labelKeys[key]
	if !ok {
		return nil, sql.ErrNoRows
	}
	for value := range s.labelValues[key] {
		k.Values = append(k.Values, value)
	}
	sort.Strings(k.Values)
	return &k, nil
}

func (s *MockStore) ListLabelKeys(ctx context.Context) ([]LabelKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LabelKey, 0, len(s.labelKeys))
	for _, k := range s.labelKeys {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *MockStore) DeleteLabelKey(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.labelKeys[key]; exists && s.mockTerminalPolicyUsesOrgLocked("", key, "") {
		return ErrOrgPolicyInUse
	}
	delete(s.labelKeys, key)
	delete(s.labelValues, key)
	return nil
}

func (s *MockStore) UpsertLabelValue(ctx context.Context, v LabelValue) error {
	if err := validateLabelValue(v.Key, v.Value); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.labelKeys[v.Key]; !ok {
		return sql.ErrNoRows
	}
	if s.labelValues[v.Key] == nil {
		s.labelValues[v.Key] = map[string]bool{}
	}
	s.labelValues[v.Key][v.Value] = true
	return nil
}

func (s *MockStore) ListLabelValues(ctx context.Context, key string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.labelValues[key]))
	for value := range s.labelValues[key] {
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func (s *MockStore) DeleteLabelValue(ctx context.Context, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.labelValues[key][value] && s.mockTerminalPolicyUsesOrgLocked("", key, value) {
		return ErrOrgPolicyInUse
	}
	delete(s.labelValues[key], value)
	return nil
}

func (s *MockStore) validateControlledLabelValue(key, value string) error {
	k, ok := s.labelKeys[key]
	if !ok {
		return sql.ErrNoRows
	}
	if !k.Controlled {
		return nil
	}
	if !s.labelValues[key][value] {
		return fmt.Errorf("%w: %s=%s", ErrControlledLabelValue, key, value)
	}
	return nil
}

func (s *MockStore) UpsertDeviceLabel(ctx context.Context, l DeviceLabel) error {
	if err := validateLabelValue(l.Key, l.Value); err != nil {
		return err
	}
	source := normalizeLabelSource(l.Source)
	if !validLabelSource(source) {
		return fmt.Errorf("invalid label source: %s", l.Source)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateControlledLabelValue(l.Key, l.Value); err != nil {
		return err
	}
	if _, err := s.getDeviceLocked(l.DeviceID); err != nil {
		return err
	}
	if s.deviceLabels[l.DeviceID] == nil {
		s.deviceLabels[l.DeviceID] = map[string]DeviceLabel{}
	}
	l.Source = source
	l.UpdatedAt = time.Now()
	s.deviceLabels[l.DeviceID][l.Key] = l
	return nil
}

func (s *MockStore) ListDeviceLabels(ctx context.Context, deviceID string) ([]DeviceLabel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DeviceLabel, 0, len(s.deviceLabels[deviceID]))
	for _, l := range s.deviceLabels[deviceID] {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *MockStore) DeleteDeviceLabel(ctx context.Context, deviceID, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.deviceLabels[deviceID], key)
	return nil
}

func (s *MockStore) AddDeviceTag(ctx context.Context, t DeviceTag) error {
	if err := validateTag(t.Tag); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.getDeviceLocked(t.DeviceID); err != nil {
		return err
	}
	if s.deviceTags[t.DeviceID] == nil {
		s.deviceTags[t.DeviceID] = map[string]DeviceTag{}
	}
	t.UpdatedAt = time.Now()
	s.deviceTags[t.DeviceID][t.Tag] = t
	return nil
}

func (s *MockStore) ListDeviceTags(ctx context.Context, deviceID string) ([]DeviceTag, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DeviceTag, 0, len(s.deviceTags[deviceID]))
	for _, t := range s.deviceTags[deviceID] {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out, nil
}

func (s *MockStore) DeleteDeviceTag(ctx context.Context, deviceID, tag string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.deviceTags[deviceID], tag)
	return nil
}

func (s *MockStore) UpsertProject(ctx context.Context, p Project) error {
	if p.ID == "" || p.DisplayName == "" {
		return fmt.Errorf("project id and display_name are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.projects[p.ID]; ok {
		if !slices.Equal(old.Dimensions, p.Dimensions) {
			refs := s.mockTerminalPolicyOrgReferencesLocked(p.ID)
			if len(refs) != 0 {
				if err := validateTerminalPolicyProjectChange(p, s.organizationDimensionsLocked(), refs); err != nil {
					return err
				}
			}
		}
		p.CreatedAt = old.CreatedAt
	} else {
		p.CreatedAt = time.Now()
	}
	s.projects[p.ID] = p
	return nil
}

func (s *MockStore) GetProject(ctx context.Context, id string) (*Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.projects[id]
	if !ok {
		return nil, sql.ErrNoRows
	}
	return &p, nil
}

func (s *MockStore) ListProjects(ctx context.Context) ([]Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Project, 0, len(s.projects))
	for _, p := range s.projects {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *MockStore) DeleteProject(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mockTerminalPolicyUsesOrgLocked(id, "", "") {
		return ErrOrgPolicyInUse
	}
	delete(s.projects, id)
	delete(s.organizationPaths, id)
	return nil
}

func (s *MockStore) BatchUpsertDeviceLabel(ctx context.Context, ids []string, filters device.DeviceFilters, label DeviceLabel) (BatchLabelResult, error) {
	if err := validateLabelValue(label.Key, label.Value); err != nil {
		return BatchLabelResult{}, err
	}
	source := normalizeLabelSource(label.Source)
	if !validLabelSource(source) {
		return BatchLabelResult{}, fmt.Errorf("invalid label source: %s", label.Source)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateControlledLabelValue(label.Key, label.Value); err != nil {
		return BatchLabelResult{}, err
	}
	selected := s.selectDeviceIDsLocked(ids, filters)
	if len(ids) == 0 && deviceFiltersEmpty(filters) {
		return BatchLabelResult{}, fmt.Errorf("device ids or filters are required")
	}
	for _, id := range selected {
		if s.deviceLabels[id] == nil {
			s.deviceLabels[id] = map[string]DeviceLabel{}
		}
		l := label
		l.DeviceID = id
		l.Source = source
		l.UpdatedAt = time.Now()
		s.deviceLabels[id][l.Key] = l
	}
	return BatchLabelResult{Matched: len(selected), Updated: len(selected)}, nil
}

func (s *MockStore) ImportRegionLabels(ctx context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.labelKeys["region"]
	k.Key = "region"
	k.Kind = LabelKindDimension
	k.Description = "Legacy devices.region mirror"
	s.labelKeys["region"] = k
	var updated int64
	for _, d := range s.devices {
		if d.Region == "" {
			continue
		}
		if s.deviceLabels[d.ID] == nil {
			s.deviceLabels[d.ID] = map[string]DeviceLabel{}
		}
		old, ok := s.deviceLabels[d.ID]["region"]
		if ok && (old.Locked || old.Source != LabelSourceImport) {
			continue
		}
		next := DeviceLabel{DeviceID: d.ID, Key: "region", Value: d.Region, Source: LabelSourceImport, UpdatedAt: time.Now()}
		if !ok || old.Value != next.Value || old.Source != next.Source {
			updated++
		}
		s.deviceLabels[d.ID]["region"] = next
	}
	return updated, nil
}

func (s *MockStore) getDeviceLocked(id string) (*device.Device, error) {
	for i := range s.devices {
		if s.devices[i].ID == id {
			return &s.devices[i], nil
		}
	}
	return nil, errors.New("设备不存在: " + id)
}

func (s *MockStore) selectDeviceIDsLocked(ids []string, filters device.DeviceFilters) []string {
	wanted := map[string]bool{}
	for _, id := range ids {
		wanted[id] = true
	}
	var out []string
	for _, d := range s.devices {
		if len(wanted) > 0 {
			if wanted[d.ID] {
				out = append(out, d.ID)
			}
			continue
		}
		effective := d
		applyEffectiveDeviceStatus(&effective, time.Now())
		if !s.deviceMatchesLabelsLocked(d, filters) {
			continue
		}
		if !s.deviceMatchesTagsLocked(d.ID, filters.Tags) {
			continue
		}
		if filters.Status != "" && effective.Status != filters.Status {
			continue
		}
		if filters.Type != "" && d.Type != filters.Type {
			continue
		}
		if filters.Keyword != "" && !contains(d.Name, filters.Keyword) && !contains(d.Address, filters.Keyword) && !contains(d.ID, filters.Keyword) {
			continue
		}
		out = append(out, d.ID)
	}
	return out
}

func (s *MockStore) deviceMatchesLabelsLocked(d device.Device, filters device.DeviceFilters) bool {
	for key, value := range normalizedLabelFilters(filters) {
		labels := s.deviceLabels[d.ID]
		if labels == nil {
			if key == "region" && d.Region == value {
				continue
			}
			return false
		}
		label, ok := labels[key]
		if !ok || label.Value != value {
			if key == "region" && d.Region == value {
				continue
			}
			return false
		}
	}
	return true
}

func (s *MockStore) deviceMatchesTagsLocked(deviceID string, tags []string) bool {
	if len(tags) == 0 {
		return true
	}
	existing := s.deviceTags[deviceID]
	for _, tag := range normalizedTags(tags) {
		if _, ok := existing[tag]; !ok {
			return false
		}
	}
	return true
}

// Release task methods (MockStore - not implemented for mock)
func (s *MockStore) CreateReleaseTask(t *ReleaseTask) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) GetReleaseTask(taskID string) (*ReleaseTask, error) {
	return nil, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) UpdateReleaseTask(t *ReleaseTask) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) ListReleaseTasks(status string, page, pageSize int) ([]*ReleaseTask, int, error) {
	return nil, 0, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) CreateReleaseBatches(taskID string, batches []*ReleaseBatch) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) CreateSeedReleaseBatch(taskID string, batch *ReleaseBatch, devices []string, fileID string) error {
	return fmt.Errorf("release operations not supported in mock store")
}

func (s *MockStore) FindSuperSeeds(target ReleaseTarget) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	labels := map[string]string{}
	switch target.Type {
	case "label":
		parsed, err := parseLabelSelectorValue(target.Value)
		if err != nil {
			return nil, err
		}
		labels = parsed
	case "region":
		if strings.TrimSpace(target.Value) != "" {
			labels["region"] = strings.TrimSpace(target.Value)
		}
	case "ids", "all", "":
		// ids/all both intentionally fan out to every super seed.
	default:
		return nil, nil
	}

	ids := make([]string, 0)
	for _, d := range s.devices {
		role, ok := s.deviceLabels[d.ID][SuperSeedRoleKey]
		if !ok || role.Value != SuperSeedRoleValue {
			continue
		}
		matched := true
		for key, value := range labels {
			label, ok := s.deviceLabels[d.ID][key]
			if !ok || label.Value != value {
				matched = false
				break
			}
		}
		if matched {
			ids = append(ids, d.ID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func parseLabelSelectorValue(value string) (map[string]string, error) {
	labels := map[string]string{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" || strings.TrimSpace(kv[1]) == "" {
			return nil, fmt.Errorf("invalid label target: %s", part)
		}
		labels[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	return labels, nil
}

func (s *MockStore) GetReleaseBatches(taskID string) ([]*ReleaseBatch, error) {
	return nil, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) UpdateReleaseBatch(b *ReleaseBatch) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) GetPendingBatches(taskID string) ([]*ReleaseBatch, error) {
	return nil, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) CreateReleaseBatchDevices(batchID string, devices []string, fileID string) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) GetDeviceBatches(deviceID string) ([]*ReleaseBatchDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var batches []*ReleaseBatchDevice
	for _, d := range s.batchDevices {
		if d.DeviceID != deviceID {
			continue
		}
		copy := d
		batches = append(batches, &copy)
	}
	sort.Slice(batches, func(i, j int) bool {
		return batches[i].UpdatedAt.After(batches[j].UpdatedAt)
	})
	return batches, nil
}
func (s *MockStore) GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*ReleaseBatchDevice, int, error) {
	return nil, 0, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) UpdateReleaseBatchDevice(d *ReleaseBatchDevice) error {
	_, err := s.ApplyReleaseStatusReport(context.Background(), d, ReleaseAttendanceEvidence{})
	return err
}
func (s *MockStore) UpdateReleaseBatchDeviceStatus(deviceID, batchID string, status v1.ReleaseDeviceStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeReleaseAttendanceLocked(batchID, deviceID) != nil {
		return ErrReleaseAttendanceEvidence
	}
	next := ReleaseDeviceStatusString(status)
	if next == "" {
		return fmt.Errorf("unknown release device status: %s", status.String())
	}
	for i := range s.batchDevices {
		d := &s.batchDevices[i]
		if d.BatchID != batchID || d.DeviceID != deviceID {
			continue
		}
		now := time.Now()
		d.Status, d.UpdatedAt = next, now
		switch next {
		case "ready":
			if d.ReadyAt == nil {
				d.ReadyAt = &now
			}
		case "downloading":
			if d.DownloadingAt == nil {
				d.DownloadingAt = &now
			}
		case "downloaded":
			if d.DownloadedAt == nil {
				d.DownloadedAt = &now
			}
		case "installing":
			if d.InstallingAt == nil {
				d.InstallingAt = &now
			}
		case "installed":
			if d.InstalledAt == nil {
				d.InstalledAt = &now
			}
		case "download_failed", "install_failed", "cancelled", "retrying":
			d.FailedAt = &now
		}
		return nil
	}
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) FailReleaseBatchDeviceIfDeliverable(deviceID, batchID, status, errorCode, errorMessage string) (bool, error) {
	if status != "download_failed" && status != "install_failed" {
		return false, fmt.Errorf("invalid release capability failure status: %s", status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeReleaseAttendanceLocked(batchID, deviceID) != nil {
		return false, nil
	}
	for i := range s.batchDevices {
		d := &s.batchDevices[i]
		if d.DeviceID != deviceID || d.BatchID != batchID || !releaseDeviceDeliverable(d.Status) {
			continue
		}
		now := time.Now()
		d.Status = status
		d.ErrorCode = errorCode
		d.ErrorMessage = errorMessage
		d.FailedAt = &now
		d.UpdatedAt = now
		return true, nil
	}
	return false, nil
}
func (s *MockStore) CountReleaseBatchDevicesByStatus(batchID string) (int, int, int, int, int, error) {
	return 0, 0, 0, 0, 0, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) GetErrorCodeStats(batchID string) (map[string]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := make(map[string]int)
	for _, d := range s.batchDevices {
		if d.BatchID == batchID {
			stats[d.ErrorCode]++
		}
	}
	return stats, nil
}
func (s *MockStore) GetDeviceErrorRate(deviceID string, window time.Duration) (float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if window <= 0 {
		window = 5 * time.Minute
	}
	cutoff := time.Now().Add(-window)
	var failed, total int
	for _, d := range s.batchDevices {
		if d.DeviceID != deviceID {
			continue
		}
		if !d.UpdatedAt.After(cutoff) {
			continue
		}
		total++
		if d.FailedAt != nil && d.FailedAt.After(cutoff) {
			failed++
		}
	}
	if total == 0 {
		return 0, nil
	}
	return float64(failed) / float64(total), nil
}
func (s *MockStore) GetP2PStats(ctx context.Context, q P2PStatsQuery) (P2PStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return aggregateP2PStats(q, s.batchDevices, func(batchID string) (ReleaseBatch, bool) {
		for _, b := range s.releaseBatches {
			if b.BatchID == batchID {
				return b, true
			}
		}
		return ReleaseBatch{}, false
	}, s.deviceInP2PReportScopeLocked), nil
}
func (s *MockStore) RecalcReleaseTaskStats(taskID string) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) RecalcReleaseBatchStats(batchID string) error {
	return fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) CheckBatchComplete(batchID string) (bool, error) {
	return false, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) CreateFileDownloadLog(l *FileDownloadLog) error {
	return nil
}
func (s *MockStore) GetReleaseBatchDevice(batchID, deviceID string) (*ReleaseBatchDevice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.batchDevices {
		if d.BatchID == batchID && d.DeviceID == deviceID {
			return &d, nil
		}
	}
	return nil, sql.ErrNoRows
}
func (s *MockStore) GetReleaseBatchByID(batchID string) (*ReleaseBatch, error) {
	return nil, fmt.Errorf("release operations not supported in mock store")
}
func (s *MockStore) GetDevicesByRegion(region string) ([]string, error) {
	devices, err := s.ListDevices(device.DeviceFilters{Region: region, Status: device.StatusOnline})
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(devices))
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	return ids, nil
}
func (s *MockStore) GetOnlineDeviceIDs() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for _, d := range s.devices {
		if d.Status == device.StatusOnline {
			ids = append(ids, d.ID)
		}
	}
	return ids, nil
}

func (s *MockStore) UpdateDeviceStatus(id string, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.getDeviceLocked(id)
	if err != nil {
		return err
	}
	d.Status = status
	d.LastHeartbeat = time.Now()
	return nil
}

func (s *MockStore) TouchLastHeartbeat(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.getDeviceLocked(id)
	if err != nil {
		return err
	}
	d.LastHeartbeat = time.Now()
	if d.Status == device.StatusOffline {
		d.Status = device.StatusOnline
	}
	return nil
}

func (s *MockStore) UpdateDeviceCapabilities(id string, cap device.DeviceCapability) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.getDeviceLocked(id)
	if err != nil {
		return err
	}
	cap.SupportedFeatures = slices.Clone(cap.SupportedFeatures)
	d.Capabilities = cap
	receivedAt := time.Now()
	d.CapabilitiesReceivedAt = &receivedAt
	return nil
}

func (s *MockStore) CreateFaultLog(log device.FaultLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faultLogs = append(s.faultLogs, log)
	return nil
}

func (s *MockStore) GetRateLimitConfig(ctx context.Context) (RateLimitConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rateLimitConfig, nil
}

func (s *MockStore) SetRateLimitConfig(ctx context.Context, cfg RateLimitConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg = withRateLimitConfigDefaults(cfg)
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now()
	}
	s.rateLimitConfig = cfg
	return nil
}

func (s *MockStore) GetP2PConfig(ctx context.Context) (P2PConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.p2pConfig, nil
}

func (s *MockStore) SetP2PConfig(ctx context.Context, cfg P2PConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg = withP2PConfigDefaults(cfg)
	if cfg.UpdatedAt.IsZero() {
		cfg.UpdatedAt = time.Now()
	}
	s.p2pConfig = cfg
	s.syncGlobalP2PPolicyLocked(cfg)
	return nil
}

func (s *MockStore) syncGlobalP2PPolicyLocked(cfg P2PConfig) {
	for id, policy := range s.p2pPolicies {
		if policy.Name == "global" && policy.Priority == 0 && policy.Network == P2PPolicyNetworkAny && len(policy.Selectors) == 0 {
			policy.Enabled = true
			policy.Config.SeedingTTLSeconds = &cfg.SeedingTTLSeconds
			policy.Config.MaxShareRatio = &cfg.MaxShareRatio
			policy.Config.CellularSeedingEnabled = &cfg.CellularSeedingEnabled
			policy.Config.MaxUploadKbps = &cfg.MaxUploadKbps
			policy.UpdatedAt = time.Now()
			s.p2pPolicies[id] = policy
			return
		}
	}
	if len(s.p2pPolicies) > 0 {
		return
	}
	id := s.nextP2PPolicyID
	s.nextP2PPolicyID++
	s.p2pPolicies[id] = P2PPolicy{
		ID:       id,
		Name:     "global",
		Priority: 0,
		Network:  P2PPolicyNetworkAny,
		Enabled:  true,
		Config: NullableP2PConfig{
			SeedingTTLSeconds:      &cfg.SeedingTTLSeconds,
			MaxShareRatio:          &cfg.MaxShareRatio,
			CellularSeedingEnabled: &cfg.CellularSeedingEnabled,
			MaxUploadKbps:          &cfg.MaxUploadKbps,
		},
		UpdatedAt: time.Now(),
	}
}

func (s *MockStore) InsertRateLimitSample(ctx context.Context, sample RateLimitSample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sample.SampleTime.IsZero() {
		sample.SampleTime = time.Now()
	}
	sample.ID = s.nextSampleID
	s.nextSampleID++
	s.rateLimitSamples = append(s.rateLimitSamples, sample)
	return nil
}

func (s *MockStore) PruneRateLimitSamples(ctx context.Context, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.rateLimitSamples[:0]
	var deleted int64
	for _, sample := range s.rateLimitSamples {
		if sample.SampleTime.Before(before) {
			deleted++
			continue
		}
		kept = append(kept, sample)
	}
	s.rateLimitSamples = kept
	return deleted, nil
}

func (s *MockStore) GetLatestRateLimitSample(ctx context.Context) (*RateLimitSample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rateLimitSamples) == 0 {
		return nil, sql.ErrNoRows
	}
	latest := s.rateLimitSamples[0]
	for _, sample := range s.rateLimitSamples[1:] {
		if sample.SampleTime.After(latest.SampleTime) {
			latest = sample
		}
	}
	return &latest, nil
}

func (s *MockStore) GetRateLimitSamples(ctx context.Context, since time.Time, limit int) ([]*RateLimitSample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		return []*RateLimitSample{}, nil
	}
	var samples []*RateLimitSample
	for _, sample := range s.rateLimitSamples {
		if !sample.SampleTime.After(since) {
			continue
		}
		copy := sample
		samples = append(samples, &copy)
	}
	sort.Slice(samples, func(i, j int) bool {
		return samples[i].SampleTime.After(samples[j].SampleTime)
	})
	if len(samples) > limit {
		samples = samples[:limit]
	}
	return samples, nil
}

// mockP2PUpload:蜂窝守门的 Mock 存储(与 PG 列语义一致)。
type mockP2PUpload struct {
	accTotal  int64
	accCell   int64
	lastTotal int64
	lastCell  int64
	updatedAt time.Time
}

func (s *MockStore) AccumulateDeviceP2PUpload(_ context.Context, deviceID string, total, cellular int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.p2pUpload == nil { // 零值内嵌(测试 fake)防 nil map 写入
		s.p2pUpload = map[string]*mockP2PUpload{}
	}
	rec, ok := s.p2pUpload[deviceID]
	if !ok {
		rec = &mockP2PUpload{}
		s.p2pUpload[deviceID] = rec
	}
	deltaTotal := p2pUploadDelta(total, rec.lastTotal)
	deltaCell := p2pUploadDelta(cellular, rec.lastCell)
	rec.accTotal += deltaTotal
	rec.accCell += deltaCell
	rec.lastTotal = total
	rec.lastCell = cellular
	rec.updatedAt = time.Now()
	return deltaCell, nil
}

func (s *MockStore) GetCellularUploadOffenders(_ context.Context, labels map[string]string, grants ...UserLabelGrant) ([]CellularUploadOffender, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []CellularUploadOffender
	for deviceID, rec := range s.p2pUpload {
		if rec.accCell <= 0 {
			continue
		}
		if !s.deviceInP2PReportScopeLocked(deviceID, labels, grants) {
			continue
		}
		out = append(out, CellularUploadOffender{DeviceID: deviceID, Bytes: rec.accCell, UpdatedAt: rec.updatedAt})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bytes != out[j].Bytes {
			return out[i].Bytes > out[j].Bytes
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out, nil
}

func (s *MockStore) deviceInP2PReportScopeLocked(deviceID string, labels map[string]string, grants []UserLabelGrant) bool {
	if !s.deviceLabelsMatchLocked(deviceID, labels) {
		return false
	}
	if grants == nil {
		return true
	}
	for _, grant := range grants {
		l, ok := s.deviceLabels[deviceID][grant.Key]
		if grant.Key != "" && ok && (grant.Value == "" || grant.Value == l.Value) {
			return true
		}
	}
	return false
}

// deviceLabelsMatchLocked:设备是否命中标签选择器(AND;调用方持锁)。
func (s *MockStore) deviceLabelsMatchLocked(deviceID string, labels map[string]string) bool {
	rows := s.deviceLabels[deviceID]
	for key, value := range labels {
		l, ok := rows[key]
		if !ok || l.Value != value {
			return false
		}
	}
	return true
}

// FilterSuperSeedsByLanAffinity:Mock 版 lan 亲和(语义与 PG 一致:同 lan 优先,无 lan 信息/无同 lan seed 回退)。
func (s *MockStore) FilterSuperSeedsByLanAffinity(_ context.Context, taskID string, seedIDs []string) ([]string, error) {
	if len(seedIDs) == 0 {
		return seedIDs, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	targetLans := map[string]bool{}
	for _, b := range s.releaseBatches {
		if b.TaskID != taskID || b.IsSeedBatch {
			continue
		}
		for _, d := range s.batchDevices {
			if d.BatchID != b.BatchID {
				continue
			}
			if l, ok := s.deviceLabels[d.DeviceID]["lan"]; ok {
				targetLans[l.Value] = true
			}
		}
	}
	if len(targetLans) == 0 {
		return seedIDs, nil
	}
	filtered := make([]string, 0, len(seedIDs))
	for _, id := range seedIDs {
		if l, ok := s.deviceLabels[id]["lan"]; ok && targetLans[l.Value] {
			filtered = append(filtered, id)
		}
	}
	if len(filtered) == 0 {
		return seedIDs, nil
	}
	return filtered, nil
}

// TorrentInfoHashExists:Mock 版 tracker 白名单(由 SetKnownInfoHashForTest 控制)。
func (s *MockStore) TorrentInfoHashExists(_ context.Context, infoHash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.knownInfoHashes[infoHash], nil
}

// SetKnownInfoHashForTest:测试用,标记某 info_hash 为已打种(tracker 白名单命中)。
func (s *MockStore) SetKnownInfoHashForTest(infoHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.knownInfoHashes == nil {
		s.knownInfoHashes = map[string]bool{}
	}
	s.knownInfoHashes[infoHash] = true
}
