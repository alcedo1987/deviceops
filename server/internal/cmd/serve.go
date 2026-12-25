// ============================================================
// serve.go - gRPC + HTTP 服务启动命令
// ============================================================
// device-ctl serve --grpc-port 9090 --http-port 8080
// 启动 gRPC 服务（设备连接）和 HTTP 服务（管理 API）
// ============================================================

package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt" // 格式化输出
	"github.com/QF1987/terminal-agent-go/internal/features"
	"io"  // io 操作
	"log" // 日志
	"net" // 网络监听
	"net/http"
	"net/url"
	"os"        // 系统调用
	"os/signal" // 信号处理
	"path/filepath"
	"strconv" // 字符串处理
	"strings"
	"syscall" // 系统信号
	"time"    // 时间（keepalive）

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra" // CLI 框架
	"google.golang.org/grpc" // gRPC 框架
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive" // gRPC keepalive
)

var (
	serveGRPCPort             int // gRPC 监听端口，默认 9090
	serveHTTPPort             int // HTTP 监听端口，默认 8080
	serveHTTPSPort            int // HTTPS 监听端口，0 表示关闭
	serveMetricsPort          int // Metrics 监听端口，默认 9091
	serveMetricsLoopback      bool
	serveBaseURL              string // 外部可访问的基础 URL（设备下载文件用），默认自动检测
	serveTLSCert              string // HTTPS 服务端证书 PEM
	serveTLSKey               string // HTTPS 服务端私钥 PEM
	serveDashboardProxySocket string
	serveDashboardProxyOrigin string
	serveJarvisRecoveryAddr   string
	serveJarvisRecoveryCert   string
	serveJarvisRecoveryKey    string
	serveJarvisRecoveryCA     string
	serveTerminalFilePull     terminalFilePullServeConfig
	serveDeviceCarrier        deviceCarrierServeConfig
)

type httpsServeConfig struct {
	addr      string
	tlsConfig *tls.Config
}

const serveShutdownBudget = 5 * time.Second

func newServeMetricsServer(host string, port int, loopback bool) *http.Server {
	if loopback {
		host = "127.0.0.1"
	}
	var handler http.Handler
	if host == "127.0.0.1" {
		gatherers := prometheus.Gatherers{prometheus.DefaultGatherer, server.JarvisTraceExportGatherer()}
		handler = promhttp.InstrumentMetricHandler(prometheus.DefaultRegisterer, promhttp.HandlerFor(gatherers, promhttp.HandlerOpts{}))
	} else {
		handler = promhttp.Handler()
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", handler)
	return &http.Server{Addr: net.JoinHostPort(host, strconv.Itoa(port)), Handler: mux}
}

func stopServeGRPC(ctx context.Context, srv *grpc.Server) {
	if ctx.Err() != nil {
		srv.Stop()
		return
	}
	stopped := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-ctx.Done():
		// GracefulStop may still hold the server lock while waiting for handlers.
		go srv.Stop()
	}
}

// prepareHTTPSConfig 在打开任何监听端口前校验 HTTPS 配置并加载证书。
// 这样 cert/key 缺失或证书损坏会让 serve 明确失败，而不是只在后台 goroutine 里留下日志。
func prepareHTTPSConfig(httpPort, httpsPort int, baseURL, certPath, keyPath string) (*httpsServeConfig, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if httpsPort == 0 && certPath == "" && keyPath == "" {
		return nil, nil
	}
	if httpsPort <= 0 {
		return nil, fmt.Errorf("配置 --tls-cert/--tls-key 时必须同时设置 --https-port")
	}
	if httpsPort == httpPort {
		return nil, fmt.Errorf("--https-port 不能与 --http-port 相同")
	}
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("启用 --https-port 时 --tls-cert 与 --tls-key 必须成对提供")
	}
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, fmt.Errorf("启用 HTTPS 时必须显式设置 --base-url https://<设备可达地址>:<https-port>")
	}
	u, err := url.Parse(baseURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, fmt.Errorf("启用 HTTPS 时 --base-url 必须是有效的 https URL: %q", baseURL)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("加载 HTTPS 证书失败: %w", err)
	}
	return &httpsServeConfig{
		addr: fmt.Sprintf(":%d", httpsPort),
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
	}, nil
}

// serveCmd：服务启动命令
var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "启动 gRPC + HTTP 服务",
	Long: `启动 terminal-agent 服务，支持 gRPC（设备连接）和 HTTP（管理 API）。

gRPC 服务（设备连接）：
  - 发送心跳（Heartbeat）
  - 上报状态（ReportStatus）
  - 上报事件（ReportEvent）
  - 接收指令（CommandStream）
  - 回报指令执行结果（ReportCommandResult）

HTTP 服务（管理 API）：
  - POST /api/v1/files/upload - 上传文件
  - GET /api/v1/files - 列出文件
  - GET /api/v1/files/{file_id}/download - 下载文件（支持 Range 断点续传）
  - POST /api/v1/releases - 创建升级任务
  - GET /api/v1/releases - 列出升级任务
  - POST /api/v1/releases/{task_id}/start - 启动任务
  - POST /api/v1/releases/{task_id}/batches/{batch_id}/push - 推送批次
  - POST /api/v1/devices/{device_id}/release_status - 设备状态上报

示例：
  device-ctl serve                              # gRPC :9090, HTTP :8080
  device-ctl serve --grpc-port 50051            # 自定义 gRPC 端口
  device-ctl serve --http-port 9000              # 自定义 HTTP 端口
  device-ctl serve --https-port 8443 --tls-cert ./server.crt --tls-key ./server.key \
    --base-url https://gateway.example.com:8443          # 可选 HTTPS（bootstrap 推荐）
  device-ctl serve --metrics-port 9091           # 自定义 metrics 端口`,
	RunE: func(cmd *cobra.Command, args []string) error {
		carrierConfig, err := serveDeviceCarrier.resolve(serveTerminalFilePull)
		if err != nil {
			log.Fatal(err)
		}
		httpsCfg, err := prepareHTTPSConfig(serveHTTPPort, serveHTTPSPort, serveBaseURL, serveTLSCert, serveTLSKey)
		if err != nil {
			log.Fatalf("HTTPS 配置错误: %v", err)
		}

		proxyListener, proxyHost, err := openDashboardProxy(serveDashboardProxySocket, serveDashboardProxyOrigin)
		if err != nil {
			log.Fatalf("Dashboard TLS 代理配置错误: %v", err)
		}
		if proxyListener != nil {
			if _, ok := Store.(*store.PGStore); !ok {
				_ = proxyListener.Close()
				log.Fatal("Dashboard TLS 代理需要已完成凭据迁移的 PostgreSQL Store")
			}
			defer proxyListener.Close()
		}

		// ─── 确保数据目录存在 ─────────────────────────────
		lab := os.Getenv("DEVICEOPS_LAB_RECOVERY_DASHBOARD_ROOT")
		var storageDir string
		if lab != "" {
			if os.Getenv("DEVICEOPS_LAB_ENROLLMENT_AUTH") != "1" {
				log.Fatal("实验故障恢复 Dashboard 需要开启实验注册鉴权")
			}
			storageDir = filepath.Join(lab, "uploads")
		} else {
			storageDir, err = server.FileStorageDir()
			if err != nil {
				return err
			}
		}
		if err := os.MkdirAll(storageDir, 0755); err != nil {
			log.Printf("⚠️  无法创建存储目录 %s: %v", storageDir, err)
		} else {
			log.Printf("📁 文件存储目录: %s", storageDir)
		}

		isolatedEnrollment := os.Getenv("DEVICEOPS_LAB_ENROLLMENT_AUTH") == "1"
		bindHost := ""
		if isolatedEnrollment {
			if _, ok := Store.(*store.PGStore); !ok || proxyListener != nil {
				log.Fatal("实验注册鉴权需要 PostgreSQL，且不允许 TLS 终止代理转发")
			}
			bindHost = "127.0.0.1"
			if httpsCfg != nil {
				httpsCfg.addr = bindHost + httpsCfg.addr
			}
		}

		setupTLS, setupCA, err := serveSetup.prepareTLS(serveGRPCPort, serveHTTPPort, serveHTTPSPort, serveMetricsPort)
		if err != nil {
			log.Fatal(err)
		}
		var setupGRPCListener net.Listener
		if setupTLS != nil {
			setupGRPCListener, err = net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(serveSetup.grpcPort)))
			if err != nil {
				log.Fatalf("设备 TLS gRPC 监听失败: %v", err)
			}
			defer setupGRPCListener.Close()
		}

		// ─── 启动 gRPC 服务 ───────────────────────────────
		grpcAddr := bindHost + fmt.Sprintf(":%d", serveGRPCPort)
		lis, err := net.Listen("tcp", grpcAddr)
		if err != nil {
			log.Fatalf("监听 gRPC %s 失败: %v", grpcAddr, err)
		}
		defer lis.Close()

		enforcementPolicy := keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}
		serverOpts := []grpc.ServerOption{
			grpc.KeepaliveEnforcementPolicy(enforcementPolicy),
			grpc.KeepaliveParams(keepalive.ServerParameters{
				MaxConnectionIdle:     0,
				MaxConnectionAge:      0,
				MaxConnectionAgeGrace: 0,
				Time:                  30 * time.Second,
				Timeout:               10 * time.Second,
			}),
		}
		var installEnrollmentGuard func(*server.Server)
		if isolatedEnrollment {
			opts, install := server.LabEnrollmentOptions(Store)
			serverOpts = append(serverOpts, opts...)
			installEnrollmentGuard = install
		}
		// 注册 DeviceService + CommandService
		connMgr := server.NewConnectionManager()

		// ─── 启动 HTTP 服务 ───────────────────────────────
		httpAddr := bindHost + fmt.Sprintf(":%d", serveHTTPPort)
		// 自动检测外部可访问的 IP
		if serveBaseURL == "" && serveSetup.on {
			serveBaseURL = serveSetup.origin
		}
		if serveBaseURL == "" && isolatedEnrollment {
			serveBaseURL = "http://" + httpAddr
		}
		if serveBaseURL == "" {
			if extIP := detectExternalIP(); extIP != "" && net.ParseIP(extIP) != nil {
				serveBaseURL = fmt.Sprintf("http://%s:%d", extIP, serveHTTPPort)
				log.Printf("自动检测到外部 IP: %s", serveBaseURL)
			} else {
				serveBaseURL = fmt.Sprintf("http://localhost:%d", serveHTTPPort)
				log.Printf("未检测到外部 IP，使用 localhost")
			}
		}
		baseURL := serveBaseURL

		limiter := server.GetGlobalLimiter()
		cb := server.NewCircuitBreaker(Store, limiter)
		httpSrv := server.NewServer(Store, connMgr, baseURL, cb)
		if installEnrollmentGuard != nil {
			installEnrollmentGuard(httpSrv)
		}
		// 引导链接拉取强制 HTTPS：线上 opt-in（BOOTSTRAP_LINK_REQUIRE_HTTPS=1）；
		// 默认关闭，允许测试/内网走 http（Human 决策 2026-06-21）。
		if v := strings.TrimSpace(os.Getenv("BOOTSTRAP_LINK_REQUIRE_HTTPS")); v == "1" || strings.EqualFold(v, "true") {
			httpSrv.SetBootstrapRequireHTTPS(true)
			log.Printf("引导链接拉取已强制 HTTPS (BOOTSTRAP_LINK_REQUIRE_HTTPS)")
		}
		// 远程桌面反向隧道 relay（S2a · opt-in，需 RD_TUNNEL_ADDR）；/connection 编排属 S2a-2。
		if !isolatedEnrollment {
			if relay := startRemoteDesktopTunnel(httpSrv); relay != nil {
				defer relay.Close()
			}
		}
		defer configureLabs(cmd, httpSrv, lab)()
		httpSrv.EnableUnifiedDashboard()
		// Open-source default: enable built-in Jarvis console, retrieval (BM25
		// fallback until Embedding is configured), Buddy read-only queries (when
		// deviceops_ro DSN is provided), and hot-swappable LLM settings in formal
		// Full mode. Operators can opt out with =0 or lock config via env.
		if lab == "" && os.Getenv("DEVICEOPS_JARVIS_RETRIEVER") != "0" {
			configureJarvisRetriever(cmd.Context(), httpSrv)
		}
		if dsn := os.Getenv("DEVICEOPS_DB_READ_URL"); lab == "" && os.Getenv("DEVICEOPS_JARVIS_BUDDY") != "0" && dsn != "" {
			if reader := openJarvisBuddyReader(cmd.Context(), dsn, Store); reader != nil {
				defer reader.Close()
				httpSrv.EnableJarvisBuddy(reader)
			}
		}
		if os.Getenv("DEVICEOPS_RBAC_MANAGEMENT") == "1" {
			httpSrv.EnableRBACManagement()
		}
		molePolicy := store.MolePolicy{
			AliasCatalog:   map[uint16]string{1: "Device Agent"},
			ProcessEnabled: os.Getenv("DEVICEOPS_MOLE_PROCESS") == "1",
		}
		if raw := os.Getenv("DEVICEOPS_MOLE_PERIPHERAL_MASK"); raw != "" {
			mask, err := strconv.ParseUint(raw, 10, 3)
			if err != nil || strconv.FormatUint(mask, 10) != raw {
				log.Fatal("Mole peripheral mask must be an integer from 0 to 7")
			}
			molePolicy.AllowedPeripheralMask = uint8(mask)
		}
		if os.Getenv("DEVICEOPS_MOLE_HTTP") == "1" {
			httpSrv.EnableMoleManagement(molePolicy)
		}
		moleIngest := os.Getenv("DEVICEOPS_MOLE_INGEST") == "1"
		if moleIngest && setupGRPCListener == nil {
			log.Fatal("Mole ingest requires the trusted device TLS listener")
		}
		var jarvisConsoleBootstrapped bool
		if lab == "" && features.Full && os.Getenv("DEVICEOPS_JARVIS_CONSOLE") != "0" {
			draftKey, err := loadJarvisDraftPreviewKey()
			if err != nil {
				log.Fatal(err)
			}
			masterKey, _, err := store.LoadLLMSettingsMasterKey()
			if err != nil {
				log.Fatal(err)
			}
			locked := os.Getenv("DEVICEOPS_LLM_CONFIG_LOCKED") == "1" ||
				strings.EqualFold(os.Getenv("DEVICEOPS_LLM_CONFIG_LOCKED"), "true")
			pgStore, _ := Store.(*store.PGStore)
			llmMgr := server.NewJarvisLLMManager(httpSrv, pgStore, masterKey, draftKey, locked)
			httpSrv.ConfigureJarvisLLMManager(llmMgr)
			llmMgr.Bootstrap(cmd.Context())
			if pgStore != nil {
				httpSrv.EnableJarvisAgentChat()
				jarvisConsoleBootstrapped = true
			}
		} else if lab == "" {
			if err := configureJarvisDraft(httpSrv); err != nil {
				log.Fatal(err)
			}
		}
		setupStore, err := serveSetup.enable(httpSrv, Store, storageDir, proxyHost, setupCA, httpsCfg != nil)
		if err != nil {
			log.Fatal(err)
		}
		plainOptions := append(append([]grpc.ServerOption(nil), serverOpts...), server.SetupGRPCOptions(Store, nil, false)...)
		grpcServer := grpc.NewServer(plainOptions...)
		server.RegisterServices(grpcServer, Store, connMgr)
		if isolatedEnrollment && os.Getenv("DEVICEOPS_STRICT_DOWNLOAD") == "1" {
			if err := httpSrv.RegisterStrictDownloads(grpcServer, storageDir); err != nil {
				log.Fatal(err)
			}
		}
		var setupGRPC *grpc.Server
		var setupFailures <-chan error
		if setupGRPCListener != nil {
			opts := append(append([]grpc.ServerOption(nil), serverOpts...), grpc.Creds(credentials.NewTLS(setupTLS)))
			opts = append(opts, server.SetupGRPCOptions(Store, setupStore, true)...)
			setupGRPC = grpc.NewServer(opts...)
			server.RegisterTrustedDeviceServices(setupGRPC, Store, connMgr, moleIngest, molePolicy)
			defer setupGRPC.Stop()
			failures := make(chan error, 1)
			setupFailures = failures
			go func() {
				if err := setupGRPC.Serve(setupGRPCListener); err != nil && err != grpc.ErrServerStopped {
					failures <- err
				}
			}()
		}
		deviceCarrier, err := carrierConfig.open(httpSrv, Store, serveTerminalFilePull, serveJarvisRecoveryCA, storageDir)
		if err != nil {
			log.Printf("共享设备 mTLS 入口启动失败: %v", err)
		}
		var terminalConfigCarrier *server.TerminalConfigCarrier
		if deviceCarrier != nil {
			terminalConfigCarrier = deviceCarrier.terminalConfig
		}
		httpSrv.BindTerminalConfigManagement(terminalConfigCarrier, carrierConfig.terminalConfig && terminalConfigCarrier != nil)
		if deviceCarrier != nil {
			deviceCarrier.start(cmd.Context())
		}
		var recoveryRPC *grpc.Server
		var recoveryFailures <-chan error
		if serveJarvisRecoveryAddr != "" || serveJarvisRecoveryCert != "" || serveJarvisRecoveryKey != "" || serveJarvisRecoveryCA != "" {
			if !features.Full || isolatedEnrollment || lab != "" || serveJarvisRecoveryAddr == "" ||
				serveJarvisRecoveryCert == "" || serveJarvisRecoveryKey == "" || serveJarvisRecoveryCA == "" {
				log.Fatal("Jarvis 恢复需要正式 PG SPA、独立监听地址及双向 TLS 证书")
			}
			cert, err := tls.LoadX509KeyPair(serveJarvisRecoveryCert, serveJarvisRecoveryKey)
			if err != nil {
				log.Fatalf("无法加载 Jarvis 恢复 TLS 证书: %v", err)
			}
			clientCA, err := os.ReadFile(serveJarvisRecoveryCA)
			clientCAs := x509.NewCertPool()
			if err != nil || !clientCAs.AppendCertsFromPEM(clientCA) {
				log.Fatal("无法加载 Jarvis 恢复设备 CA")
			}
			listener, err := net.Listen("tcp", serveJarvisRecoveryAddr)
			if err != nil {
				log.Fatalf("无法监听 Jarvis 恢复 TLS 地址: %v", err)
			}
			recoveryRPC, err = httpSrv.NewJarvisRecoveryGRPC(cert, clientCAs)
			if err != nil {
				_ = listener.Close()
				log.Fatal(err)
			}
			defer recoveryRPC.Stop()
			failures := make(chan error, 1)
			recoveryFailures = failures
			go func() {
				log.Printf("Jarvis 恢复 TLS gRPC 监听 %s", listener.Addr())
				if err := recoveryRPC.Serve(listener); err != nil && err != grpc.ErrServerStopped {
					failures <- err
				}
			}()
		}
		agentRuntime, err := serveJarvisAgent.open(cmd.Context(), httpSrv, Store,
			lab == "", molePolicy.AllowedPeripheralMask,
			serveJarvisRecoveryCA, carrierConfig.ca, serveSetup.caFile)
		if err != nil {
			return err
		}
		if jarvisConsoleBootstrapped {
			httpSrv.SetJarvisWorkerEnabled(agentRuntime != nil)
		}
		defer func() {
			if agentRuntime != nil {
				shutdown, finish := context.WithTimeout(context.Background(), serveShutdownBudget)
				defer finish()
				shutdownJarvisAgent(shutdown, httpSrv, agentRuntime, nil)
			} else if jarvisConsoleBootstrapped {
				shutdown, finish := context.WithTimeout(context.Background(), serveShutdownBudget)
				defer finish()
				httpSrv.CloseJarvisTrace(shutdown)
			}
		}()
		stopOTA, err := startFixtureOTA(cmd.Context(), httpSrv, Store, storageDir, carrierConfig.ca, serveJarvisRecoveryCA, serveSetup.caFile, serveJarvisAgent.ca)
		if err != nil {
			return err
		}
		defer stopOTA()
		authorityEventsCtx, stopAuthorityEvents := context.WithCancel(cmd.Context())
		defer stopAuthorityEvents()
		httpSrv.StartRBACAuthorityEvents(authorityEventsCtx)
		mux := server.SetupRouter(httpSrv) // exported via SetupRouter

		httpServer := &http.Server{
			Addr:    httpAddr,
			Handler: httpSrv.WithRecoveryNavigation(server.AuthMiddleware(mux, Store)), // 传 Store 启用 Bearer token 校验（真实鉴权）
		}
		var proxyServer *http.Server
		if proxyListener != nil {
			proxyServer = &http.Server{Handler: server.DashboardTLSProxyHandler(proxyHost, httpServer.Handler)}
		}
		var httpsServer *http.Server
		var httpsListener net.Listener
		if httpsCfg != nil {
			baseListener, listenErr := net.Listen("tcp", httpsCfg.addr)
			if listenErr != nil {
				return fmt.Errorf("监听 HTTPS %s 失败: %w", httpsCfg.addr, listenErr)
			}
			httpsListener = tls.NewListener(baseListener, httpsCfg.tlsConfig)
			httpsServer = &http.Server{
				Addr:    httpsCfg.addr,
				Handler: httpServer.Handler,
			}
		}
		metricsServer := newServeMetricsServer(bindHost, serveMetricsPort, serveMetricsLoopback)

		// ─── 优雅关停 ────────────────────────────────────
		stopCh := make(chan os.Signal, 1)
		signal.Notify(stopCh, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(stopCh)
		samplerCtx, stopSampler := context.WithCancel(context.Background())
		defer stopSampler()
		draftMaintenanceDone := httpSrv.StartJarvisActionDraftMaintenance(samplerCtx)
		sampler := server.NewMetricsSampler(Store, limiter, 5*time.Second, cb)
		go sampler.Run(samplerCtx)
		if pg, ok := Store.(*store.PGStore); ok {
			go purgeMoleSnapshots(samplerCtx, pg)
		}
		if setupStore != nil {
			go func() {
				tick := time.NewTicker(30 * time.Second)
				defer tick.Stop()
				for {
					select {
					case <-samplerCtx.Done():
						return
					case <-tick.C:
						ctx, cancel := context.WithTimeout(samplerCtx, 5*time.Second)
						_, err := setupStore.Expire(ctx, 100)
						cancel()
						if err != nil && samplerCtx.Err() == nil {
							log.Print("Web 装机清理失败")
						}
					}
				}
			}()
		}
		if !isolatedEnrollment {
			p2pPusher := server.NewP2PConfigPusher(Store, connMgr, 30*time.Second)
			go p2pPusher.Run(samplerCtx)
		}

		// Each listener can send one failure even if another listener triggers shutdown first.
		serveFailures := make(chan error, 5)

		// 启动 gRPC
		go func() {
			log.Printf("🚀 gRPC 服务已启动，监听 %s", grpcAddr)
			log.Printf("📡 DeviceService + CommandService")
			if err := grpcServer.Serve(lis); err != nil && err != grpc.ErrServerStopped {
				serveFailures <- fmt.Errorf("gRPC 服务异常: %w", err)
			}
		}()

		// 启动 HTTP
		go func() {
			log.Printf("🚀 HTTP 服务已启动，监听 %s", httpAddr)
			log.Printf("📡 文件分发 API + 升级任务 API")
			if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				serveFailures <- fmt.Errorf("HTTP 服务异常: %w", err)
			}
		}()

		if httpsServer != nil {
			go func() {
				log.Printf("🔐 HTTPS 服务已启动，监听 %s (TLS >= 1.2)", httpsCfg.addr)
				if err := httpsServer.Serve(httpsListener); err != nil && err != http.ErrServerClosed {
					serveFailures <- fmt.Errorf("HTTPS 服务异常: %w", err)
				}
			}()
		}
		if proxyServer != nil {
			go func() {
				if err := proxyServer.Serve(proxyListener); err != nil && err != http.ErrServerClosed {
					serveFailures <- fmt.Errorf("Dashboard TLS 代理监听异常: %w", err)
				}
			}()
		}

		// 启动 Metrics
		go func() {
			log.Printf("🚀 Metrics 服务已启动，监听 %s", metricsServer.Addr)
			log.Printf("📡 Prometheus /metrics")
			if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				serveFailures <- fmt.Errorf("Metrics 服务异常: %w", err)
			}
		}()

		var serveErr error
		select {
		case <-stopCh:
		case <-cmd.Context().Done():
		case err := <-setupFailures:
			log.Printf("设备 TLS gRPC 异常: %v", err)
		case err := <-recoveryFailures:
			serveErr = fmt.Errorf("Jarvis 恢复 TLS gRPC 异常: %w", err)
		case serveErr = <-serveFailures:
		}
		log.Printf("\n正在关闭服务...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), serveShutdownBudget)
		defer cancel()
		httpSrv.StopJarvisTraceAdmissions()
		httpSrv.DisableJarvisAgentChat()
		stopAuthorityEvents()

		if recoveryRPC != nil {
			recoveryRPC.Stop()
		}
		stopSampler()
		shutdownJarvisAgent(shutdownCtx, httpSrv, agentRuntime, func(producerCtx context.Context) {
			select {
			case <-draftMaintenanceDone:
			case <-producerCtx.Done():
			}
			if deviceCarrier != nil {
				deviceCarrier.stop(producerCtx)
			}
		}, httpServer, httpsServer, proxyServer)
		agentRuntime = nil
		metricsServer.Shutdown(shutdownCtx)
		if setupGRPC != nil {
			setupGRPC.Stop()
		}
		stopServeGRPC(shutdownCtx, grpcServer)

		log.Printf("服务已关闭")
		return serveErr
	},
}

// detectExternalIP：尝试通过外网服务检测本机外部 IP
func detectExternalIP() string {
	// 优先用 api.ipify.org（返回纯 IP，无 HTML）
	services := []string{
		"http://api.ipify.org",
		"http://icanhazip.com",
		"http://ipinfo.io/ip",
	}
	for _, svc := range services {
		if resp, err := http.Get(svc); err == nil {
			defer resp.Body.Close()
			if bs, err := io.ReadAll(resp.Body); err == nil {
				ip := strings.TrimSpace(string(bs))
				// 简单验证：是否为有效 IP 格式
				if net.ParseIP(ip) != nil {
					return ip
				}
			}
		}
	}
	return ""
}

func init() {
	// 注册 serve 子命令到根命令
	rootCmd.AddCommand(serveCmd)

	// 定义参数
	addSetupServeFlags(serveCmd)
	addJarvisAgentServeFlags(serveCmd)
	serveCmd.Flags().IntVarP(&serveGRPCPort, "grpc-port", "g", 9090, "gRPC 监听端口")
	serveCmd.Flags().IntVarP(&serveHTTPPort, "http-port", "H", 8080, "HTTP API 监听端口")
	serveCmd.Flags().IntVar(&serveHTTPSPort, "https-port", 0, "HTTPS API 监听端口（0=关闭）")
	serveCmd.Flags().IntVar(&serveMetricsPort, "metrics-port", 9091, "Prometheus metrics 监听端口")
	serveCmd.Flags().BoolVar(&serveMetricsLoopback, "metrics-loopback", false, "仅在 127.0.0.1 监听 Prometheus metrics")
	serveCmd.Flags().StringVarP(&serveBaseURL, "base-url", "b", "", "外部可访问的基础 URL（不填则自动检测）")
	serveCmd.Flags().StringVar(&serveTLSCert, "tls-cert", "", "HTTPS 服务端证书 PEM 路径")
	serveCmd.Flags().StringVar(&serveDashboardProxySocket, "dashboard-proxy-socket", "", "TLS 终止代理的私有 Unix socket")
	serveCmd.Flags().StringVar(&serveDashboardProxyOrigin, "dashboard-proxy-origin", "", "TLS 终止代理的对外 HTTPS origin")
	serveCmd.Flags().StringVar(&serveTLSKey, "tls-key", "", "HTTPS 服务端私钥 PEM 路径")
	serveCmd.Flags().StringVar(&serveJarvisRecoveryAddr, "jarvis-recovery-grpc-addr", "", "独立 Jarvis 恢复 TLS gRPC 地址")
	serveCmd.Flags().StringVar(&serveJarvisRecoveryCert, "jarvis-recovery-tls-cert", "", "Jarvis 恢复 gRPC 证书 PEM")
	serveCmd.Flags().StringVar(&serveJarvisRecoveryKey, "jarvis-recovery-tls-key", "", "Jarvis 恢复 gRPC 私钥 PEM")
	serveCmd.Flags().StringVar(&serveJarvisRecoveryCA, "jarvis-recovery-client-ca", "", "Jarvis 恢复设备 CA PEM")
	serveCmd.Flags().BoolVar(&serveDeviceCarrier.terminalConfig, "terminal-config", false, "启用终端配置专用 mTLS 通道")
	serveCmd.Flags().StringVar(&serveDeviceCarrier.addr, "device-carrier-grpc-addr", "", "共享设备 mTLS gRPC 监听地址")
	serveCmd.Flags().StringVar(&serveDeviceCarrier.cert, "device-carrier-tls-cert", "", "共享设备 mTLS 服务端证书 PEM")
	serveCmd.Flags().StringVar(&serveDeviceCarrier.key, "device-carrier-tls-key", "", "共享设备 mTLS 服务端私钥 PEM")
	serveCmd.Flags().StringVar(&serveDeviceCarrier.ca, "device-carrier-client-ca", "", "共享设备 mTLS 客户端 CA PEM")
	serveCmd.Flags().BoolVar(&serveTerminalFilePull.enabled, "terminal-file-pull", false, "启用终端文件 mTLS 通道与管理入口")
	serveCmd.Flags().BoolVar(&serveTerminalFilePull.isolated, "terminal-file-pull-isolated", false, "仅在 loopback 启用终端文件通道")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.addr, "terminal-file-pull-grpc-addr", "", "终端文件 mTLS gRPC 专用监听地址")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.cert, "terminal-file-pull-tls-cert", "", "终端文件 mTLS gRPC 服务端 PEM")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.key, "terminal-file-pull-tls-key", "", "终端文件 mTLS gRPC 服务端私钥 PEM")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.ca, "terminal-file-pull-client-ca", "", "终端文件通道独立设备 CA PEM")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.uploadAddr, "terminal-file-pull-upload-addr", "", "终端文件 mTLS HTTPS 上传专用监听地址")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.uploadCert, "terminal-file-pull-upload-tls-cert", "", "终端文件 mTLS HTTPS 服务端 PEM")
	serveCmd.Flags().StringVar(&serveTerminalFilePull.uploadKey, "terminal-file-pull-upload-tls-key", "", "终端文件 mTLS HTTPS 服务端私钥 PEM")
}

// Purge continues when collection and reads are rolled back.
func purgeMoleSnapshots(ctx context.Context, pg *store.PGStore) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		work, cancel := context.WithTimeout(ctx, 5*time.Second)
		for {
			deleted, err := pg.PurgeMoleTelemetry(work, 500)
			if err != nil && ctx.Err() == nil {
				log.Print("MOLE_SNAPSHOT_PURGE_DEFERRED")
			}
			if err != nil || deleted < 500 {
				break
			}
		}
		cancel()
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}
