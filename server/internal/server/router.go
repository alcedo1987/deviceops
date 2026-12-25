// ============================================================
// router.go - HTTP 路由注册
// ============================================================

package server

import (
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/QF1987/terminal-agent-go/internal/guac"
	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/tunnel"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

// Server - HTTP 服务器结构
type Server struct {
	setup          *setupHTTP
	terminalFiles  *terminalFileManagement
	terminalConfig *terminalConfigManagement
	recovery       recoveryJobs
	labEnrollment  *labEnrollmentGuard
	store          store.Store
	baseURL        string
	connMgr        *ConnectionManager
	circuitBreaker *CircuitBreaker
	tracker        *peerRegistry // 自建 BEP-3 tracker swarm(进程内存,ADR-20260613-01)
	tunnelRelay    *tunnel.Relay // 远程桌面反向隧道 relay(S2a-1 · ADR-20260614-04;nil=未启用)

	recoveryPreview      bool
	unifiedDashboard     bool
	rbacManagement       bool
	rbacEvents           authorityEvents
	moleHTTP             *store.MolePolicy
	ota                  *otaFeature
	jarvisRebootEnabled  bool
	jarvisAgentEnabled   atomic.Bool
	jarvisWorkerEnabled  atomic.Bool
	jarvisAgentStreams   jarvisAgentStreamLimits
	jarvisBuddy          jarvisBuddyReader
	jarvisRuntimeMu      sync.RWMutex
	jarvisRetriever      jarvisquery.Retriever
	jarvisConsolePlanner jarvisquery.Planner
	jarvisLLM            *JarvisLLMManager
	jarvisTraceMu        sync.Mutex
	jarvisTraceSink      TraceSink // test injection before use
	jarvisTracePublished atomic.Pointer[jarvisTraceSinkValue]
	jarvisTraceClosing   bool
	jarvisActionDraft    *jarvisActionDraftFeature
	cases                recoveryCaseReader
	releaseReview        releaseReviewReader
	shadowOncall         shadowOncallReader
	multiEntry           *multiEntryAuthority

	// 远程桌面 guacd 编排（S2a-2 · ADR-20260614-04 D4/D6）。共享依赖配齐才走真连接,
	guacEncoder           *guac.Encoder                   // guacamole-auth-json 编码
	guacIssuer            guac.Issuer                     // 换取一次性 authToken
	guacBaseURL           string                          // Guacamole web 基址(拼客户端 URL)
	guacRelayHost         string                          // guacd 连 relay 监听用的主机(空=用 relay 监听回环;Docker 设 host.docker.internal,RV-RD-05)
	rdTunnelsMu           sync.Mutex                      // 守 rdTunnels
	rdTunnels             map[string]*remoteDesktopTunnel // RD sessionID → relay 及占用释放通知
	enrollmentLimiter     *enrollmentLimiter              // 统一注册入口限流(按 key/IP/global)
	bootstrapRequireHTTPS bool                            // 引导链接拉取强制 HTTPS(线上 opt-in;默认 false 允许 http 测试/内网)
}

// SetBootstrapRequireHTTPS：线上环境 opt-in 强制 /bootstrap/{token} 走 HTTPS(serve.go 按 env 调用)。
func (srv *Server) SetBootstrapRequireHTTPS(on bool) { srv.bootstrapRequireHTTPS = on }

// SetTunnelRelay：注入远程桌面隧道 relay（serve.go 按 env opt-in 启动后调用）。
func (srv *Server) SetTunnelRelay(r *tunnel.Relay) { srv.tunnelRelay = r }

// SetGuacRelayHost：设置 guacd 连 relay 监听所用的主机名（RV-20260614-RD-05）。
// 空=用 relay 监听返回的回环地址（默认,行为不变）;guacd 在 Docker 等独立网络命名空间时
// 设为 host.docker.internal（配合 relay.SetListenHost 绑容器可达接口）。仅改 guacd 连接目标主机,
// 不改端口、不改"仅本会话/单设备"隔离(隔离由协议层数据帧 device 归属校验保证)。
func (srv *Server) SetGuacRelayHost(host string) { srv.guacRelayHost = host }

// SetRemoteDesktopGuac injects the Guacamole VNC connection dependencies.
func (srv *Server) SetRemoteDesktopGuac(enc *guac.Encoder, issuer guac.Issuer, baseURL string) {
	srv.guacEncoder = enc
	srv.guacIssuer = issuer
	srv.guacBaseURL = baseURL
}

// remoteDesktopGuacReady：guacd 真连接编排所需依赖是否齐备。
func (srv *Server) remoteDesktopGuacReady() bool {
	return srv.tunnelRelay != nil && srv.guacEncoder != nil &&
		srv.guacIssuer != nil && srv.guacBaseURL != ""
}

// NewServer - 创建 HTTP 服务器
func NewServer(s store.Store, cm *ConnectionManager, baseURL string, breakers ...*CircuitBreaker) *Server {
	var cb *CircuitBreaker
	if len(breakers) > 0 {
		cb = breakers[0]
	}
	return &Server{store: s, connMgr: cm, baseURL: baseURL, circuitBreaker: cb, tracker: newPeerRegistry(), enrollmentLimiter: newEnrollmentLimiter(),
		rdTunnels: make(map[string]*remoteDesktopTunnel)}
}

// EnableLabRecoveryDashboard connects the disposable recovery ledger before routing.
func (srv *Server) EnableLabRecoveryDashboard(jobs recoveryJobs) { srv.recovery = jobs }

// SetupRouter registers the HTTP routes.
func SetupRouter(srv *Server) *http.ServeMux {
	mux := http.NewServeMux()
	srv.registerSetupRoutes(mux)
	srv.registerTerminalFileManagement(mux)
	srv.registerTerminalConfigManagement(mux)
	mux.HandleFunc("POST "+jarvisBuddyPath, srv.handleJarvisBuddy)
	srv.registerRBACManagement(mux)
	srv.registerOperationReview(mux)
	srv.registerMoleManagement(mux)
	srv.registerOTAManagement(mux)

	// 文件上传下载
	mux.HandleFunc("POST /api/v1/files/upload", srv.handleFileUpload)
	mux.HandleFunc("GET /api/v1/files", srv.handleListFiles)
	mux.HandleFunc("GET /api/v1/files/{file_id}", srv.handleGetFile)
	mux.HandleFunc("GET /api/v1/files/{file_id}/download", srv.legacyArtifact(srv.handleFileDownload))
	mux.HandleFunc("GET /api/v1/files/{file_id}/torrent", srv.legacyArtifact(srv.handleFileTorrent))
	// 自建 tracker(跨现场 peer 发现,ADR-20260613-01;设备通道无 token,精确路径例外)
	mux.HandleFunc("GET /api/v1/tracker/announce", srv.legacyDistribution(srv.handleTrackerAnnounce))

	// 升级任务
	mux.HandleFunc("POST "+dashboardReleaseCreatePath, srv.handleDashboardCreateRelease)
	mux.HandleFunc("GET /api/v1/releases", srv.handleListReleases)
	mux.HandleFunc("GET /api/v1/releases/{task_id}", srv.releaseRoute(srv.handleGetRelease, false))
	mux.HandleFunc("POST /api/v1/releases/{task_id}/pause", srv.releaseRoute(srv.handlePauseRelease, true))
	mux.HandleFunc("GET /api/v1/releases/{task_id}/batches", srv.releaseRoute(srv.handleListBatches, false))
	mux.HandleFunc("GET /api/v1/releases/{task_id}/batches/{batch_id}/devices", srv.releaseRoute(srv.handleBatchDevices, false))
	mux.HandleFunc("POST /api/v1/releases/{task_id}/batches/{batch_id}/complete-batch", srv.releaseRoute(srv.handleCompleteBatch, true))

	// 报表
	mux.HandleFunc("GET /api/v1/reports/tasks", srv.handleReportTasks)
	mux.HandleFunc("GET /api/v1/reports/tasks/{task_id}/batches/{batch_id}", srv.releaseRoute(srv.handleReportBatchDetail, false))
	mux.HandleFunc("GET /api/v1/reports/devices/{device_id}", srv.deviceRead(srv.handleReportDeviceDetail))
	// Rate limiter configuration and samples are gateway-wide and have no device
	// attribution. Keep both bandwidth surfaces behind explicit global human auth.
	mux.HandleFunc("GET /api/v1/reports/bandwidth", srv.globalHumanRead(srv.handleReportBandwidth))
	mux.HandleFunc("GET /api/v1/reports/p2p", srv.handleReportP2P)

	// 运维面板
	webui.Register(mux)
	mux.HandleFunc("GET "+boardRequest, handleBoardRequest)
	mux.HandleFunc("GET /dashboard/", srv.dashboardEntry(srv.handleDashboardTasks))
	mux.HandleFunc("GET /dashboard/tasks/{task_id}", srv.releaseRoute(srv.dashboardEntry(srv.handleDashboardTask), false))
	mux.HandleFunc("GET /dashboard/batches/{batch_id}", srv.releaseRoute(srv.dashboardEntry(srv.handleDashboardBatch), false))
	mux.HandleFunc("GET /dashboard/devices", srv.dashboardEntry(srv.handleDashboardDevices))
	mux.HandleFunc("GET /dashboard/devices/{device_id}", srv.deviceRead(srv.dashboardEntry(srv.handleDashboardDevice)))
	mux.HandleFunc("GET /dashboard/bandwidth", srv.globalHumanRead(srv.dashboardEntry(srv.handleDashboardBandwidth)))
	mux.HandleFunc("GET /dashboard/p2p", srv.dashboardEntry(srv.handleDashboardP2P))
	mux.HandleFunc("GET /dashboard/enrollments", srv.dashboardEntry(srv.globalRead(srv.handleDashboardEnrollments)))
	mux.HandleFunc("GET /dashboard/enrollment-keys", srv.globalRead(srv.dashboardEntry(srv.handleDashboardEnrollmentKeys)))
	srv.registerModules(mux)
	srv.registerReports(mux)
	srv.registerRecoveryPreview(mux)
	srv.registerManagementPreview(mux)
	mux.HandleFunc("GET /api/v1/ops/reports/bandwidth", srv.administrationPreview(srv.globalHumanRead(srv.handleReportBandwidth)))
	mux.HandleFunc("GET /api/v1/ops/reports/p2p", srv.administrationPreview(srv.handleDashboardP2PReport))
	srv.registerConsoleCatalog(mux)
	srv.registerBusinessJarvis(mux)
	srv.registerJarvisAISettings(mux)
	// 实时大屏只读分享(S3a · ADR-20260614-01):派生 viewer-scoped 短 token + 一次性 nonce 深链。
	// 在 AuthMiddleware 之后(/api/v1/dashboard 已纳入受保护前缀)⇒ 调用方须已认证。
	mux.HandleFunc("POST /api/v1/dashboard/share", srv.handleDashboardShare)

	// 运维只读 API（Slice 1 · ADR-20260603-01 · chat 等客户端直连，复用 store）
	// 注意：单独命名在 /api/v1/ops/ 下，与设备侧 /api/v1/devices/{id}/{poll,report,release_status}
	// 隔离 —— AuthMiddleware 按路径前缀保护 /api/v1/ops，不会误锁设备侧 API。
	mux.HandleFunc("GET "+dashboardDevicesPath, srv.managementDevice(srv.handleListDevices))
	mux.HandleFunc("GET "+dashboardDevicesPath+"/{device_id}", srv.managementDevice(srv.deviceRead(srv.handleGetDeviceAPI)))
	mux.HandleFunc("GET /api/v1/ops/devices/{device_id}/stats", srv.managementDevice(srv.deviceRead(srv.handleDeviceStatsAPI)))
	mux.HandleFunc("GET /api/v1/ops/devices/{device_id}/terminal", srv.managementDevice(srv.deviceRead(srv.handleTerminalInfoAPI)))
	mux.HandleFunc("GET /api/v1/ops/devices/{device_id}/terminal/network", srv.managementDevice(srv.deviceRead(srv.handleTerminalNetworkAPI)))
	mux.HandleFunc("GET /api/v1/ops/logs", srv.handleListLogsAPI)
	mux.HandleFunc("GET /api/v1/ops/monitor/status", srv.handleMonitorStatusAPI)
	mux.HandleFunc("GET /api/v1/ops/monitor/alerts", srv.handleMonitorAlertsAPI)

	// 运维操作 API（Slice 2 · 写操作经 Store.CreateCommand 入队）
	mux.HandleFunc("GET /api/v1/ops/firmware/check", srv.handleFirmwareCheckAPI)
	mux.HandleFunc("POST /api/v1/ops/devices/{device_id}/reboot", srv.handleRebootDeviceAPI)
	mux.HandleFunc("POST /api/v1/ops/devices/reboot-batch", srv.handleBatchRebootAPI)

	// 设备分组标签（ADR-20260608-01 S1）
	mux.HandleFunc("GET /api/v1/ops/grouping/label-keys", srv.globalRead(srv.handleListLabelKeys))
	mux.HandleFunc("POST /api/v1/ops/grouping/label-keys", srv.realAdmin(srv.handleUpsertLabelKey))
	mux.HandleFunc("DELETE /api/v1/ops/grouping/label-keys/{key}", srv.realAdmin(srv.handleDeleteLabelKey))
	mux.HandleFunc("GET /api/v1/ops/grouping/label-keys/{key}/values", srv.globalRead(srv.handleListLabelValues))
	mux.HandleFunc("POST /api/v1/ops/grouping/label-keys/{key}/values", srv.realAdmin(srv.handleUpsertLabelValue))
	mux.HandleFunc("DELETE /api/v1/ops/grouping/label-keys/{key}/values/{value}", srv.realAdmin(srv.handleDeleteLabelValue))
	mux.HandleFunc("GET /api/v1/ops/grouping/devices/{device_id}", srv.managementDevice(srv.deviceRead(srv.handleListDeviceLabels)))
	mux.HandleFunc("POST /api/v1/ops/grouping/devices/{device_id}/labels", srv.managementDevice(srv.realAdmin(srv.handleUpsertDeviceLabel)))
	mux.HandleFunc("DELETE /api/v1/ops/grouping/devices/{device_id}/labels/{key}", srv.realAdmin(srv.handleDeleteDeviceLabel))
	mux.HandleFunc("POST /api/v1/ops/grouping/devices/{device_id}/tags", srv.deviceWrite(srv.handleAddDeviceTag))
	mux.HandleFunc("DELETE /api/v1/ops/grouping/devices/{device_id}/tags/{tag}", srv.deviceWrite(srv.handleDeleteDeviceTag))
	mux.HandleFunc("GET /api/v1/ops/grouping/projects", srv.globalRead(srv.handleListProjects))
	mux.HandleFunc("POST /api/v1/ops/grouping/projects", srv.realAdmin(srv.handleUpsertProject))
	mux.HandleFunc("GET /api/v1/ops/grouping/projects/{project_id}", srv.globalRead(srv.handleGetProject))
	mux.HandleFunc("DELETE /api/v1/ops/grouping/projects/{project_id}", srv.realAdmin(srv.handleDeleteProject))
	mux.HandleFunc("POST "+dashboardGroupingBatchLabelPath, srv.managementDevice(srv.realAdmin(srv.handleBatchLabel)))
	mux.HandleFunc("POST /api/v1/ops/grouping/import-region", srv.realAdmin(srv.handleImportRegionLabels))
	mux.HandleFunc("POST /api/v1/ops/grouping/cluster-lan", srv.realAdmin(srv.handleClusterLANLabels))

	// P2P 配置化策略层（ADR-20260609-01 S1）
	mux.HandleFunc("GET /api/v1/ops/p2p/policies", srv.globalRead(srv.handleListP2PPolicies))
	mux.HandleFunc("POST /api/v1/ops/p2p/policies", srv.realAdmin(srv.handleCreateP2PPolicy))
	mux.HandleFunc("POST /api/v1/ops/p2p/policies/import", srv.realAdmin(srv.handleImportP2PPolicies))
	mux.HandleFunc("GET /api/v1/ops/p2p/selector-options", srv.globalRead(srv.handleP2PPolicySelectorOptions))
	mux.HandleFunc("GET /api/v1/ops/p2p/policies/{policy_id}", srv.globalRead(srv.handleGetP2PPolicy))
	mux.HandleFunc("PUT /api/v1/ops/p2p/policies/{policy_id}", srv.realAdmin(srv.handleUpdateP2PPolicy))
	mux.HandleFunc("DELETE /api/v1/ops/p2p/policies/{policy_id}", srv.realAdmin(srv.handleDeleteP2PPolicy))
	mux.HandleFunc("GET /api/v1/ops/p2p/resolve/{device_id}", srv.deviceRead(srv.handleResolveP2PPolicy))

	// 统一设备注册审批/吊销管理（2026-06-19 S2）。Enroll 本身走 gRPC 免鉴权；
	// 这里全部在管理面受 AuthMiddleware 保护，写操作需 operator+。
	mux.HandleFunc("GET /api/v1/ops/enrollments", enrollmentCookieOrLegacy(srv.handleScopedEnrollmentList, srv.globalRead(srv.handleListEnrollments)))
	mux.HandleFunc("POST /api/v1/ops/enrollments/approve", enrollmentCookieOrLegacy(srv.handleScopedEnrollmentApproval, srv.globalWrite(srv.handleApproveEnrollments)))
	mux.HandleFunc("POST /api/v1/ops/enrollments/reject", srv.globalWrite(srv.handleRejectEnrollments))
	mux.HandleFunc("POST /api/v1/ops/enrollments/{device_id}/revoke", srv.globalWrite(srv.handleRevokeEnrollment))
	mux.HandleFunc("GET /api/v1/ops/enrollment-keys", srv.globalRead(srv.handleListInstallerKeys))
	mux.HandleFunc("POST /api/v1/ops/enrollment-keys", srv.globalWrite(srv.handleCreateInstallerKey))
	mux.HandleFunc("POST /api/v1/ops/enrollment-keys/{key_id}/rotate", srv.globalWrite(srv.handleRotateInstallerKey))
	mux.HandleFunc("POST /api/v1/ops/enrollment-keys/{key_id}/revoke", srv.globalWrite(srv.handleRevokeInstallerKey))
	mux.HandleFunc("GET /api/v1/ops/enrollment-keys/{key_id}/events", srv.globalRead(srv.handleListInstallerKeyEvents))

	// 引导链接(D2 装机分发)。签发/列出/吊销/审计在管理面,受 AuthMiddleware + operator+ 保护;
	// 拉取端点 GET /bootstrap/{token} 免鉴权(token 即凭据),见下方 + auth.go 单段例外加固。
	mux.HandleFunc("POST /api/v1/ops/bootstrap-links", srv.globalWrite(srv.handleCreateBootstrapLink))
	mux.HandleFunc("POST "+dashboardPackageUploadPath, srv.globalWrite(srv.handleDashboardPackageUpload))
	mux.HandleFunc("GET /api/v1/ops/bootstrap-links", srv.globalRead(srv.handleListBootstrapLinks))
	mux.HandleFunc("POST /api/v1/ops/bootstrap-links/{link_id}/revoke", srv.globalWrite(srv.handleRevokeBootstrapLink))
	mux.HandleFunc("GET /api/v1/ops/bootstrap-links/{link_id}/events", srv.globalRead(srv.handleListBootstrapLinkEvents))
	// 免鉴权拉取(token 受控:单段 path + 限流 + 短 TTL + 限量 + 可吊销 + 审计;生产须 HTTPS)。
	mux.HandleFunc("GET /bootstrap/{token}", srv.legacyDistribution(srv.handleBootstrapPull))

	// 登录（真实鉴权 · 不在 /api/v1/ops 下,不受 AuthMiddleware 保护）
	mux.HandleFunc("POST /api/v1/auth/login", srv.handleLoginAPI) // JSON API（Slice 1）
	mux.HandleFunc("GET /api/v1/auth/whoami", srv.handleAuthWhoamiAPI)
	mux.HandleFunc("POST /api/v1/auth/logout", srv.handleLogoutAPI)
	// 浏览器登录页 + loopback 回调（Slice 4 · gh/vercel 式）
	mux.HandleFunc("GET /login", srv.handleLoginPage)
	mux.HandleFunc("POST "+dashboardLogoutPath, srv.handleDashboardLogout)
	mux.HandleFunc("POST /login", srv.handleLoginSubmit)

	// 运维授权 API（whoami Slice 1 已真实化;grant/revoke 仍 stub → Slice 3 · 见 RV-20260604-25）
	mux.HandleFunc("GET "+dashboardWhoamiPath, srv.handleWhoamiAPI)
	mux.HandleFunc("GET "+authorityEventsPath, srv.handleAuthorityEvents)
	mux.HandleFunc(accountPasswordPath, srv.handleAccountPassword)
	mux.HandleFunc(accountSessionsPath, srv.handleAccountSessions)
	mux.HandleFunc(accountSessionsPath+"/{session_id}", srv.handleRevokeAccountSession)
	// 用户管理（Slice 3 · admin-only）
	mux.HandleFunc("GET /api/v1/ops/auth/users", srv.handleListUsersAPI)
	mux.HandleFunc("POST /api/v1/ops/auth/users", srv.handleCreateUserAPI)

	// 设备状态上报
	mux.HandleFunc("POST /api/v1/devices/{device_id}/release_status", srv.legacyDeviceCommandHTTP(srv.handleDeviceReleaseStatus))
	// 设备轮询获取命令（替代 gRPC CommandStream）
	mux.HandleFunc("GET /api/v1/devices/{device_id}/poll", srv.legacyDeviceCommandHTTP(srv.handleDevicePoll))
	mux.HandleFunc("POST /api/v1/devices/{device_id}/report", srv.legacyDeviceCommandHTTP(srv.handleReportStatus))

	return mux
}
