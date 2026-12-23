// ============================================================
// types.go - 文件分发系统数据模型
// ============================================================

package store

import "time"

// File - 文件元数据
type File struct {
	FileMetadata
	SetupOnly   bool
	ID          int64
	FileID      string // UUID
	FileName    string
	FileSize    int64
	FileType    string // apk / system / windows_app
	SHA256      string
	MD5         string
	StoragePath string
	StorageMode string // local
	UploadMode  string // http
	HTTPURL     string
	InternalURL string
	TorrentPath string
	InfoHash    string
	ExpiresAt   *time.Time
	CreatedBy   string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	ScopeMode   string
	ScopeKey    string
	ScopeValue  string
	OwnerUserID string
}

const (
	SuperSeedRoleKey         = "role"
	SuperSeedRoleValue       = "super_seed"
	DownloadOnlyRoleValue    = "download_only"
	SeedBatchNumber          = 0
	SeedBatchStrategy        = "super_seed"
	SeedBatchIntervalMinutes = 0
)

type ReleaseTarget struct {
	Type  string
	Value string
}

// ReleaseTask - 升级任务
type ReleaseTask struct {
	ID                  int64
	TaskID              string // UUID
	Name                string
	Description         string
	FileID              string
	FileType            string
	UpgradeKind         string // empty for legacy tasks
	InstallArgs         string // 静默安装参数(如 Windows Inno `/VERYSILENT ...`);空=纯下载不安装
	InstallSuccessCodes string // 逗号分隔成功退出码(如 "0,3010");空=设备端按 "0"
	// 装前官方卸载(E4b,run_installer 复装→fresh,可选;非空才下发对应平铺键)。
	PreUninstallCommand             string // 完整卸载命令行(如 `"C:\...\unins000.exe" /VERYSILENT ...`)
	PreUninstallWaitRegistryKeyGone string // 卸载完成判据:该注册表键消失(Inno 卸载键全路径)
	PreUninstallTimeoutSeconds      int    // 注册表键消失轮询上限(秒);0=设备端缺省 60
	Strategy                        string // manual
	BatchIntervalMinutes            int
	TotalBatches                    int
	BatchSize                       int
	Status                          string // draft/running/paused/completed/cancelled
	CreatedBy                       string
	CreatedAt                       time.Time
	StartedAt                       *time.Time
	CompletedAt                     *time.Time
	PausedAt                        *time.Time
	TotalDevices                    int
	PendingDevices                  int
	DownloadingDevices              int
	InstallingDevices               int
	SucceededDevices                int
	FailedDevices                   int
	CancelledDevices                int
	NeedsAttendedDevices            int // 需人工接管(needs_attended)设备数;不计入 succeeded/failed
	UpdatedAt                       time.Time
}

// ReleaseBatch - 批次
type ReleaseBatch struct {
	ID                   int64
	TaskID               string
	BatchID              string // UUID
	BatchNumber          int
	Status               string // pending/pushing/completed/paused/failed
	Strategy             string
	BatchIntervalMinutes int
	StartedAt            *time.Time
	CompletedAt          *time.Time
	TotalDevices         int
	PendingDevices       int
	DownloadingDevices   int
	InstallingDevices    int
	SucceededDevices     int
	FailedDevices        int
	CancelledDevices     int
	IsSeedBatch          bool
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// ReleaseBatchDevice - 批次内设备状态
type ReleaseBatchDevice struct {
	ID              int64
	BatchID         string
	DeviceID        string
	FileID          string
	Status          string // pending/ready/downloading/downloaded/installing/installed/download_failed/install_failed/cancelled/retrying
	DownloadedBytes int64
	RetryCount      int
	MaxRetries      int
	ErrorCode       string
	ErrorMessage    string
	CompletionPath  string
	PeerBytes       int64
	WebSeedBytes    int64
	ReadyAt         *time.Time
	DownloadingAt   *time.Time
	DownloadedAt    *time.Time
	InstallingAt    *time.Time
	InstalledAt     *time.Time
	FailedAt        *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

type ReleaseAttendedAttempt struct {
	AttemptID    string
	BatchID      string
	DeviceID     string
	CommandID    string
	Revision     time.Time
	ActorID      string
	ActorName    string
	State        string
	RequestedAt  time.Time
	DispatchedAt *time.Time
	ExpiresAt    time.Time
	ResolvedAt   *time.Time
	ResultCode   string
}

type P2PStatsQuery struct {
	From          time.Time         `json:"from"`
	To            time.Time         `json:"to"`
	LabelSelector map[string]string `json:"label_selector,omitempty"`
	// Nil grants mean an unrestricted report. A non-nil slice restricts devices
	// to the union of matching labels, including no devices for an empty slice.
	LabelGrants []UserLabelGrant    `json:"-"`
	NodeScope   *RBACNodeProjection `json:"-"`
}

type P2PCompletionPathStat struct {
	Path            string  `json:"path"`
	Count           int     `json:"count"`
	DownloadedBytes int64   `json:"downloaded_bytes"`
	PeerBytes       int64   `json:"peer_bytes"`
	WebSeedBytes    int64   `json:"web_seed_bytes"`
	Ratio           float64 `json:"ratio"`
}

type P2PSavedBytesEstimate struct {
	Bytes    int64  `json:"bytes"`
	Estimate bool   `json:"estimate"`
	Basis    string `json:"basis"`
}

type P2PSavedBytesExact struct {
	Bytes    int64  `json:"bytes"`
	Estimate bool   `json:"estimate"`
	Basis    string `json:"basis"`
}

type P2PStats struct {
	From               time.Time               `json:"from"`
	To                 time.Time               `json:"to"`
	LabelSelector      map[string]string       `json:"label_selector,omitempty"`
	TotalCompleted     int                     `json:"total_completed"`
	Paths              []P2PCompletionPathStat `json:"paths"`
	P2PHitRate         float64                 `json:"p2p_hit_rate"`
	SavedBytesExact    P2PSavedBytesExact      `json:"saved_bytes_exact"`
	SavedBytesEstimate P2PSavedBytesEstimate   `json:"saved_bytes_estimate"`
}

// CellularUploadOffender:蜂窝期间产生过 P2P 上传的设备(守门违例,正常应为空)
type CellularUploadOffender struct {
	DeviceID  string    `json:"device_id"`
	Bytes     int64     `json:"bytes"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CellularUploadGuard:蜂窝上传守门汇总(ADR-20260612-01 D3)
type CellularUploadGuard struct {
	DeviceCount int                      `json:"device_count"`
	TotalBytes  int64                    `json:"total_bytes"`
	Devices     []CellularUploadOffender `json:"devices,omitempty"`
}

// FileDownloadLog - 下载日志
type FileDownloadLog struct {
	ID              int64
	FileID          string
	DeviceID        string
	BatchID         string
	BytesDownloaded int64
	TotalBytes      int64
	DurationMs      int
	Source          string // center
	ErrorCode       string
	ErrorMessage    string
	CreatedAt       time.Time
}

// RateLimitConfig - 全局限流配置
type RateLimitConfig struct {
	BPSLimit               int64
	MaxConcurrentPushes    int
	DeviceErrorThreshold   float64
	BandwidthFullThreshold float64
	ThrottleAfterNSamples  int
	ThrottleRatio          float64
	UpdatedAt              time.Time
}

// P2PConfig - P2P Alpha/Beta 全局配置。
type P2PConfig struct {
	SeedingTTLSeconds       int       `json:"seeding_ttl_seconds"`
	MaxShareRatio           float64   `json:"max_share_ratio"`
	CellularSeedingEnabled  bool      `json:"cellular_seeding_enabled"`
	MaxUploadKbps           int       `json:"max_upload_kbps"`
	P2PEnabled              bool      `json:"p2p_enabled"`
	SeedingEnabled          bool      `json:"seeding_enabled"`
	MaxUploadPeers          int       `json:"max_upload_peers"`
	LANUploadEnabled        bool      `json:"lan_upload_enabled"`
	WANUploadEnabled        bool      `json:"wan_upload_enabled"`
	CellularDownloadEnabled bool      `json:"cellular_download_enabled"`
	MinFileSizeMBForP2P     int       `json:"min_file_size_mb_for_p2p"`
	UpdatedAt               time.Time `json:"updated_at,omitempty"`
}

type NullableP2PConfig struct {
	SeedingTTLSeconds       *int     `json:"seeding_ttl_seconds,omitempty" yaml:"seeding_ttl_seconds,omitempty"`
	MaxShareRatio           *float64 `json:"max_share_ratio,omitempty" yaml:"max_share_ratio,omitempty"`
	CellularSeedingEnabled  *bool    `json:"cellular_seeding_enabled,omitempty" yaml:"cellular_seeding_enabled,omitempty"`
	MaxUploadKbps           *int     `json:"max_upload_kbps,omitempty" yaml:"max_upload_kbps,omitempty"`
	P2PEnabled              *bool    `json:"p2p_enabled,omitempty" yaml:"p2p_enabled,omitempty"`
	SeedingEnabled          *bool    `json:"seeding_enabled,omitempty" yaml:"seeding_enabled,omitempty"`
	MaxUploadPeers          *int     `json:"max_upload_peers,omitempty" yaml:"max_upload_peers,omitempty"`
	LANUploadEnabled        *bool    `json:"lan_upload_enabled,omitempty" yaml:"lan_upload_enabled,omitempty"`
	WANUploadEnabled        *bool    `json:"wan_upload_enabled,omitempty" yaml:"wan_upload_enabled,omitempty"`
	CellularDownloadEnabled *bool    `json:"cellular_download_enabled,omitempty" yaml:"cellular_download_enabled,omitempty"`
	MinFileSizeMBForP2P     *int     `json:"min_file_size_mb_for_p2p,omitempty" yaml:"min_file_size_mb_for_p2p,omitempty"`
}

type P2PPolicySelector struct {
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
}

type P2PPolicy struct {
	ID        int64               `json:"id" yaml:"id,omitempty"`
	Name      string              `json:"name" yaml:"name"`
	Priority  int                 `json:"priority" yaml:"priority"`
	Network   string              `json:"network" yaml:"network"`
	Enabled   bool                `json:"enabled" yaml:"enabled"`
	Config    NullableP2PConfig   `json:"config" yaml:"config"`
	Selectors []P2PPolicySelector `json:"selectors,omitempty" yaml:"selectors,omitempty"`
	UpdatedAt time.Time           `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

type P2PPolicySelectorOption struct {
	Key         string   `json:"key"`
	Kind        string   `json:"kind"`
	Controlled  bool     `json:"controlled"`
	Description string   `json:"description,omitempty"`
	Values      []string `json:"values,omitempty"`
}

type P2PPolicySelectorMatch struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	DeviceValue string `json:"device_value,omitempty"`
	Matched     bool   `json:"matched"`
}

type P2PPolicyPreviewItem struct {
	Policy           P2PPolicy                `json:"policy"`
	NetworkMatched   bool                     `json:"network_matched"`
	SelectorsMatched bool                     `json:"selectors_matched"`
	Matched          bool                     `json:"matched"`
	Applied          bool                     `json:"applied"`
	SelectorMatches  []P2PPolicySelectorMatch `json:"selector_matches,omitempty"`
}

type P2PPolicyResolvePreview struct {
	DeviceID        string                    `json:"device_id"`
	Network         string                    `json:"network"`
	Labels          []DeviceLabel             `json:"labels"`
	Config          P2PConfig                 `json:"config"`
	Policies        []P2PPolicyPreviewItem    `json:"policies"`
	SelectorOptions []P2PPolicySelectorOption `json:"selector_options,omitempty"`
}

type P2PPolicyImportRequest struct {
	Replace  bool        `json:"replace" yaml:"replace"`
	Policies []P2PPolicy `json:"policies" yaml:"policies"`
}

type P2PPolicyImportResult struct {
	Created  int         `json:"created"`
	Updated  int         `json:"updated"`
	Deleted  int         `json:"deleted"`
	Policies []P2PPolicy `json:"policies"`
}

// RateLimitSample - 限流时序采样
type RateLimitSample struct {
	ID                int64
	SampleTime        time.Time
	BPSLimit          int64
	CurrentRateBPS    float64
	ActiveConnections int
	TokenWaitCount    int64
	TokenWaitTotalMs  int64
	TokensAvailable   int64
}

const (
	LabelKindDimension = "dimension"
	LabelKindFree      = "free"
	LabelKindSystem    = "system"

	LabelSourceManual = "manual"
	LabelSourceAuto   = "auto"
	LabelSourceImport = "import"
)

// LabelKey describes one label dictionary key and its validation mode.
type LabelKey struct {
	Key         string   `json:"key"`
	Kind        string   `json:"kind"`
	Controlled  bool     `json:"controlled"`
	Description string   `json:"description,omitempty"`
	Values      []string `json:"values,omitempty"`
}

type LabelValue struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// DeviceLabel is a single-value key=value label on a device.
type DeviceLabel struct {
	DeviceID  string    `json:"device_id"`
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	Source    string    `json:"source"`
	Locked    bool      `json:"locked"`
	UpdatedAt time.Time `json:"updated_at"`
}

// DeviceTag is a multi-value free tag on a device.
type DeviceTag struct {
	DeviceID  string    `json:"device_id"`
	Tag       string    `json:"tag"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Project stores the display name and ordered dimension keys for one project.
type Project struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name"`
	Dimensions  []string  `json:"dimensions"`
	CreatedAt   time.Time `json:"created_at"`
}

type BatchLabelResult struct {
	Matched int `json:"matched"`
	Updated int `json:"updated"`
}

type LANClusterResult struct {
	Matched       int `json:"matched"`
	Updated       int `json:"updated"`
	SkippedLocked int `json:"skipped_locked"`
	SkippedEmpty  int `json:"skipped_empty"`
}

// DeviceNetworkInfo stores the latest network fingerprint reported by a device.
type DeviceNetworkInfo struct {
	DeviceID   string     `json:"device_id"`
	GatewayMAC string     `json:"gateway_mac,omitempty"`
	BSSID      string     `json:"bssid,omitempty"`
	LANIP      string     `json:"lan_ip,omitempty"`
	LANCIDR    string     `json:"lan_cidr,omitempty"`
	PublicIP   string     `json:"public_ip,omitempty"`
	NetType    string     `json:"net_type"`
	IsMetered  bool       `json:"is_metered"`
	IsRoaming  bool       `json:"is_roaming"`
	ReportedAt *time.Time `json:"reported_at,omitempty"`
	ReceivedAt *time.Time `json:"received_at,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
}
