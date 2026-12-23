// ============================================================
// grpc_server.go - gRPC 服务端实现
// ============================================================
// 实现 DeviceService 和 CommandService 两个 gRPC 服务
// 把 gRPC 请求转换成对 Store 的操作
// ============================================================

package server

import (
	"context" // 上下文，用于请求生命周期管理
	"errors"
	"fmt" // 格式化输出
	"log" // 日志
	"net"
	"strings" // 字符串处理
	"sync"    // 同步原语（互斥锁）
	"time"    // 时间处理

	"google.golang.org/grpc" // gRPC 框架
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1" // protoc 生成的代码
	"github.com/QF1987/terminal-agent-go/internal/device"          // 设备数据模型
	"github.com/QF1987/terminal-agent-go/internal/store"           // 数据存储接口
)

// ─── 设备连接管理 ─────────────────────────────────────────

// DeviceStream：记录一个设备的 CommandStream 连接
type DeviceStream struct {
	DeviceID string
	Stream   grpc.ServerStreamingServer[v1.Command] // server streaming 接口
}

// ConnectionManager：管理所有在线设备的 CommandStream 长连接
// 线程安全，用 RWMutex 保护内部 map
type ConnectionManager struct {
	mu      sync.RWMutex             // 读写锁
	streams map[string]*DeviceStream // device_id → DeviceStream
}

// NewConnectionManager：创建连接管理器
func NewConnectionManager() *ConnectionManager {
	return &ConnectionManager{
		streams: make(map[string]*DeviceStream),
	}
}

// Register：注册一个设备的 stream 连接
func (cm *ConnectionManager) Register(deviceID string, stream grpc.ServerStreamingServer[v1.Command]) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	cm.streams[deviceID] = &DeviceStream{
		DeviceID: deviceID,
		Stream:   stream,
	}
	log.Printf("[ConnMgr] 设备 %s CommandStream 已连接", deviceID)
}

// Unregister：注销一个设备的 stream 连接
func (cm *ConnectionManager) Unregister(deviceID string) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	delete(cm.streams, deviceID)
	log.Printf("[ConnMgr] 设备 %s CommandStream 已断开", deviceID)
}

func (cm *ConnectionManager) unregisterStream(deviceID string, stream grpc.ServerStreamingServer[v1.Command]) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if current := cm.streams[deviceID]; current != nil && current.Stream == stream {
		delete(cm.streams, deviceID)
	}
}

// Send：向指定设备推送指令
// 返回 true 表示推送成功，false 表示设备不在线或发送失败
func (cm *ConnectionManager) Send(deviceID string, cmd *v1.Command) bool {
	sent, _ := cm.sendCommand(deviceID, cmd)
	return sent
}

// An error after entering Stream.Send leaves delivery uncertain.
func (cm *ConnectionManager) sendCommand(deviceID string, cmd *v1.Command) (bool, error) {
	if cmd == nil || isTerminalFileCommand(cmd) || isTerminalConfigCommand(cmd) {
		return false, nil
	}
	cm.mu.RLock()
	ds, ok := cm.streams[deviceID]
	cm.mu.RUnlock()
	if !ok || ds.Stream == nil {
		return false, nil
	}
	// The strict stream's handler is its only transport writer. Persisted
	// commands reach it through the backlog instead of direct pushes.
	if strictCommandStream(ds.Stream) != nil {
		return false, nil
	}

	err := ds.Stream.Send(cmd)
	if err != nil {
		log.Printf("[ConnMgr] 向设备 %s 推送指令失败: %v", deviceID, err)
		cm.unregisterStream(deviceID, ds.Stream)
		return false, err
	}
	return true, nil
}

// OnlineDevices：返回当前在线的设备 ID 列表
func (cm *ConnectionManager) OnlineDevices() []string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	ids := make([]string, 0, len(cm.streams))
	for id := range cm.streams {
		ids = append(ids, id)
	}
	return ids
}

// Count：返回当前在线设备数
func (cm *ConnectionManager) Count() int {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return len(cm.streams)
}

// IsDeviceOnline：检查指定设备是否在线（仅 gRPC CommandStream）
func (cm *ConnectionManager) IsDeviceOnline(deviceID string) bool {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	_, ok := cm.streams[deviceID]
	return ok
}

// ─── gRPC 服务实现 ─────────────────────────────────────────

// DeviceGRPCServer：实现 DeviceServiceServer 接口
type DeviceGRPCServer struct {
	v1.UnimplementedDeviceServiceServer                    // 嵌入未实现的基类，保证向前兼容
	store                               store.Store        // 数据存储
	connMgr                             *ConnectionManager // 连接管理器
	enrollmentLimiter                   *enrollmentLimiter
	mole                                *moleIngress
}

// CommandGRPCServer：实现 CommandServiceServer 接口
type CommandGRPCServer struct {
	v1.UnimplementedCommandServiceServer
	store      store.Store
	connMgr    *ConnectionManager
	pushCounts map[string]int // command_id → 重推次数
	pushMu     sync.Mutex     // 保护 pushCounts
}

const MaxCommandRetries = 5 // 同一条命令最多重推次数

// NewDeviceGRPCServer：创建设备服务端
func NewDeviceGRPCServer(s store.Store, cm *ConnectionManager) *DeviceGRPCServer {
	return &DeviceGRPCServer{
		store:             s,
		connMgr:           cm,
		enrollmentLimiter: newEnrollmentLimiter(),
	}
}

// NewCommandGRPCServer：创建指令服务端
func NewCommandGRPCServer(s store.Store, cm *ConnectionManager) *CommandGRPCServer {
	return &CommandGRPCServer{
		store:      s,
		connMgr:    cm,
		pushCounts: make(map[string]int),
	}
}

// ─── DeviceService 实现 ───────────────────────────────────

// Enroll：设备首启自助注册。该 RPC 免鉴权，但必须通过装机密钥、TTL/限量、
// nonce/timestamp 防重放和入口限流后才会签发设备 token。
func (s *DeviceGRPCServer) Enroll(ctx context.Context, req *v1.EnrollRequest) (*v1.EnrollResponse, error) {
	client := grpcPeerIP(ctx)
	if s.enrollmentLimiter != nil && !s.enrollmentLimiter.allow(req.InstallerKeyId, client, time.Now()) {
		log.Printf("[Enroll] 限流拒绝: device=%s key=%s ip=%s", req.DeviceId, req.InstallerKeyId, client)
		return enrollResponse(store.EnrollmentResult{
			Status:            store.EnrollmentStatusRejected,
			Accepted:          false,
			Message:           "rate limited",
			DeviceID:          req.DeviceId,
			RetryAfterSeconds: store.DefaultEnrollmentRetryAfterSeconds,
		}), nil
	}
	enrollment := enrollmentRequest(ctx, req)
	var result store.EnrollmentResult
	var err error
	enroll := func(held context.Context) { result, err = s.store.EnrollDevice(held, enrollment) }
	if authority, ok := s.store.(store.ContextScopeAuthority); ok {
		if lockErr := authority.WithScopeAuthorityContext(ctx, true, enroll); lockErr != nil {
			return nil, lockErr
		}
	} else if authority, ok := s.store.(store.ScopeAuthority); ok {
		if lockErr := authority.WithScopeAuthority(ctx, true, func() { enroll(ctx) }); lockErr != nil {
			return nil, lockErr
		}
	} else {
		enroll(ctx)
	}
	if err != nil {
		if errors.Is(err, store.ErrEnrollmentReplay) {
			return enrollResponse(store.EnrollmentResult{
				Status:            store.EnrollmentStatusRejected,
				Message:           "replay rejected",
				DeviceID:          req.DeviceId,
				RetryAfterSeconds: store.DefaultEnrollmentRetryAfterSeconds,
			}), nil
		}
		log.Printf("[Enroll] 注册失败: device=%s key=%s err=%v", req.DeviceId, req.InstallerKeyId, err)
		return nil, err
	}
	log.Printf("[Enroll] device=%s key=%s status=%s accepted=%v", result.DeviceID, req.InstallerKeyId, result.Status, result.Accepted)
	return enrollResponse(result), nil
}

func enrollmentRequest(ctx context.Context, req *v1.EnrollRequest) store.EnrollmentRequest {
	return store.EnrollmentRequest{
		DeviceID:                req.DeviceId,
		HardwareFingerprintHash: req.HardwareFingerprintHash,
		InstallerKeyID:          req.InstallerKeyId,
		InstallerKeyProof:       req.InstallerKeyProof,
		Nonce:                   req.Nonce,
		Timestamp:               time.Unix(req.TimestampUnixSeconds, 0),
		ShortCode:               req.ShortCode,
		Hostname:                req.Hostname,
		Platform:                req.Platform,
		OSArch:                  req.OsArch,
		AgentVersion:            req.AgentVersion,
		ClientIP:                grpcPeerIP(ctx),
	}
}

func enrollResponse(result store.EnrollmentResult) *v1.EnrollResponse {
	return &v1.EnrollResponse{
		Status:                enrollmentStatusToProto(result.Status),
		Accepted:              result.Accepted,
		Message:               result.Message,
		DeviceId:              result.DeviceID,
		DeviceToken:           result.DeviceToken,
		RetryAfterSeconds:     int32(result.RetryAfterSeconds),
		ServerTimeUnixSeconds: time.Now().Unix(),
	}
}

func enrollmentStatusToProto(status string) v1.EnrollmentStatus {
	switch status {
	case store.EnrollmentStatusPending:
		return v1.EnrollmentStatus_ENROLLMENT_STATUS_PENDING
	case store.EnrollmentStatusActive:
		return v1.EnrollmentStatus_ENROLLMENT_STATUS_ACTIVE
	case store.EnrollmentStatusRejected:
		return v1.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED
	case store.EnrollmentStatusRevoked:
		return v1.EnrollmentStatus_ENROLLMENT_STATUS_REVOKED
	default:
		return v1.EnrollmentStatus_ENROLLMENT_STATUS_UNSPECIFIED
	}
}

func grpcPeerIP(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}

// Heartbeat：处理设备心跳
// 1. 更新 devices 表的 last_heartbeat
// 2. 如果带了 capability，更新设备能力
// 3. 检查是否有待下发指令，通过响应告知设备
func (s *DeviceGRPCServer) Heartbeat(ctx context.Context, req *v1.HeartbeatRequest) (*v1.HeartbeatResponse, error) {
	log.Printf("[Heartbeat] 设备 %s 心跳到达", req.DeviceId)

	var capability *device.DeviceCapability
	if supplied := req.GetCapability(); supplied != nil {
		capability = &device.DeviceCapability{FirmwareVersion: supplied.FirmwareVersion,
			ProtoVersion: supplied.ProtoVersion, SupportedFeatures: supplied.SupportedFeatures}
	}
	strict, _ := ctx.Value(strictEnrollmentCommandContext{}).(bool)
	if pg, ok := s.store.(*store.PGStore); ok && !strict {
		token := setupGRPCMetadata(ctx, req.DeviceId)
		reply := &v1.HeartbeatResponse{ServerTime: time.Now().UnixMilli()}
		if token != "" && pg.RecordCommandHeartbeat(ctx, req.DeviceId, token, capability) == nil {
			reply.HasPendingCommand = ordinaryCommandHint(ctx, s.store, req.DeviceId, token)
		}
		return reply, nil
	}

	// 检查设备是否存在
	_, err := s.store.GetDevice(req.DeviceId)
	if err != nil {
		log.Printf("[Heartbeat] 设备 %s 不存在: %v", req.DeviceId, err)
		return &v1.HeartbeatResponse{
			HasPendingCommand: false,
			ServerTime:        time.Now().UnixMilli(),
		}, nil // 不返回错误，避免设备端重试风暴
	}
	if err := s.store.TouchLastHeartbeat(req.DeviceId); err != nil {
		log.Printf("[Heartbeat] 刷新设备 %s 心跳失败: %v", req.DeviceId, err)
	}

	// 如果心跳带了 capability，更新设备能力
	if capability != nil {
		if err := s.store.UpdateDeviceCapabilities(req.DeviceId, *capability); err != nil {
			log.Printf("[Heartbeat] 更新设备 %s 能力失败: %v", req.DeviceId, err)
		}
	}

	// 检查是否有待下发指令
	hasPending := ordinaryCommandHint(ctx, s.store, req.DeviceId, setupGRPCMetadata(ctx, req.DeviceId))

	return &v1.HeartbeatResponse{
		HasPendingCommand: hasPending,
		ServerTime:        time.Now().UnixMilli(),
	}, nil
}

// ReportStatus：处理设备状态上报
// 更新 devices 状态/配置，并原子持久化 inventory、telemetry 与 network。
func (s *DeviceGRPCServer) ReportStatus(ctx context.Context, req *v1.StatusReport) (*v1.StatusReportResponse, error) {
	log.Printf("[Status] 设备 %s 状态上报: status=%s firmware=%s",
		req.DeviceId, req.Status, req.FirmwareVersion)

	// 检查设备是否存在
	dev, err := s.store.GetDevice(req.DeviceId)
	if err != nil {
		return &v1.StatusReportResponse{
			Accepted: false,
			Message:  fmt.Sprintf("设备不存在: %s", req.DeviceId),
		}, nil
	}

	// 如果有配置信息，更新配置
	if req.Config != nil {
		config := device.DeviceConfig{
			ScreenBrightness:  int(req.Config.ScreenBrightness),
			VolumeLevel:       int(req.Config.VolumeLevel),
			AutoRebootEnabled: req.Config.AutoRebootEnabled,
			AutoRebootTime:    req.Config.AutoRebootTime,
			CustomConfigJSON:  req.Config.CustomConfigJson,
		}
		if err := s.store.UpdateDeviceConfig(req.DeviceId, config); err != nil {
			log.Printf("[Status] 更新设备 %s 配置失败: %v", req.DeviceId, err)
		}
	}

	// 更新设备状态
	if req.Status != "" {
		if err := s.store.UpdateDeviceStatus(req.DeviceId, req.Status); err != nil {
			log.Printf("[Status] 更新设备 %s 状态失败: %v", req.DeviceId, err)
		}
	}

	report := observabilityReportFromProto(dev, req, time.Now())
	cellDelta, err := s.store.PersistDeviceObservability(ctx, report)
	if err != nil {
		log.Printf("[Status] 持久化设备 %s observability 失败: %v", req.DeviceId, err)
		return &v1.StatusReportResponse{Accepted: false, Message: "observability persistence failed"}, nil
	}
	recordCellularUploadDelta(cellDelta)
	return &v1.StatusReportResponse{
		Accepted: true,
		Message:  "ok",
	}, nil
}

func deviceSupportsFeature(dev *device.Device, feature string) bool {
	for _, candidate := range dev.Capabilities.SupportedFeatures {
		if strings.EqualFold(strings.TrimSpace(candidate), feature) {
			return true
		}
	}
	return false
}

func observabilityReportFromProto(dev *device.Device, req *v1.StatusReport, receivedAt time.Time) store.DeviceObservabilityReport {
	var reportedAt *time.Time
	if req.Timestamp > 0 {
		t := time.UnixMilli(req.Timestamp)
		reportedAt = &t
	}
	report := store.DeviceObservabilityReport{
		DeviceID: req.DeviceId, ReportedAt: reportedAt, ReceivedAt: receivedAt,
	}
	if req.Inventory != nil && deviceSupportsFeature(dev, "inventory_basic") {
		i := req.Inventory
		report.Platform, report.OSArch, report.AgentVersion = i.Platform, i.OsArch, i.AgentVersion
		report.Inventory = &store.DeviceInventory{
			Hostname: stringPointerOrNil(i.Hostname), OSName: stringPointerOrNil(i.OsName),
			OSVersion: stringPointerOrNil(i.OsVersion), CPUModel: stringPointerOrNil(i.CpuModel),
			CPULogicalCount:      positiveInt32PointerOrNil(i.CpuLogicalCount),
			MemoryTotalBytes:     positiveInt64PointerOrNil(i.MemoryTotalBytes),
			SystemDiskTotalBytes: positiveInt64PointerOrNil(i.SystemDiskTotalBytes),
		}
	}
	if req.Metrics != nil {
		m := req.Metrics
		report.P2PCountersPresent = true
		report.P2PUpload, report.P2PCellular = m.P2PUploadBytes, m.P2PUploadBytesCellular
		if deviceSupportsFeature(dev, "heartbeat_metrics") {
			report.Metrics = deviceTelemetryFromProto(m)
		}
	}
	if req.NetworkInfo != nil && deviceSupportsFeature(dev, "network_info") {
		n := deviceNetworkInfoFromProto(req.DeviceId, req.NetworkInfo)
		report.Network = &n
	}
	return report
}

func deviceTelemetryFromProto(m *v1.DeviceMetrics) *store.DeviceTelemetrySample {
	presence := m.GetTelemetryPresence()
	legacy := presence == nil
	if !legacy && !presence.CpuPercent && !presence.MemoryPercent && !presence.DiskPercent &&
		!presence.NetworkRxBytes && !presence.NetworkTxBytes && !presence.UptimeSeconds {
		return nil
	}

	sample := &store.DeviceTelemetrySample{}
	if legacy || presence.CpuPercent {
		sample.CPUPercent = float32Pointer(m.CpuPercent)
	}
	if legacy || presence.MemoryPercent {
		sample.MemoryPercent = float32Pointer(m.MemoryPercent)
	}
	if legacy || presence.DiskPercent {
		sample.DiskPercent = float32Pointer(m.DiskPercent)
	}
	if legacy || presence.NetworkRxBytes {
		sample.NetworkRxBytes = int64Pointer(m.NetworkRxBytes)
	}
	if legacy || presence.NetworkTxBytes {
		sample.NetworkTxBytes = int64Pointer(m.NetworkTxBytes)
	}
	if legacy || presence.UptimeSeconds {
		sample.UptimeSeconds = int32Pointer(m.UptimeSeconds)
	}
	return sample
}

func stringPointerOrNil(v string) *string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return &v
}

func positiveInt32PointerOrNil(v int32) *int32 {
	if v <= 0 {
		return nil
	}
	return &v
}

func positiveInt64PointerOrNil(v int64) *int64 {
	if v <= 0 {
		return nil
	}
	return &v
}

func float32Pointer(v float32) *float32 { return &v }
func int32Pointer(v int32) *int32       { return &v }
func int64Pointer(v int64) *int64       { return &v }

func deviceNetworkInfoFromProto(deviceID string, in *v1.NetworkInfo) store.DeviceNetworkInfo {
	return store.DeviceNetworkInfo{
		DeviceID:   deviceID,
		GatewayMAC: in.GatewayMac,
		BSSID:      in.Bssid,
		LANIP:      in.LanIp,
		LANCIDR:    in.LanCidr,
		PublicIP:   in.PublicIp,
		NetType:    in.NetType.String(),
		IsMetered:  in.IsMetered,
		IsRoaming:  in.IsRoaming,
	}
}

// ReportEvent：处理设备事件上报
// 写入 fault_logs 表
func (s *DeviceGRPCServer) ReportEvent(ctx context.Context, req *v1.EventReport) (*v1.EventReportResponse, error) {
	log.Printf("[Event] 设备 %s 事件: type=%s severity=%s msg=%s",
		req.DeviceId, req.EventType, req.Severity, req.Message)

	// 检查设备是否存在
	_, err := s.store.GetDevice(req.DeviceId)
	if err != nil {
		return &v1.EventReportResponse{
			Accepted: false,
			Message:  fmt.Sprintf("设备不存在: %s", req.DeviceId),
		}, nil
	}

	// 生成日志 ID 和写入 fault_logs
	logEntry := device.FaultLog{
		ID:        fmt.Sprintf("LOG-%d", time.Now().UnixNano()),
		DeviceID:  req.DeviceId,
		Timestamp: time.UnixMilli(req.Timestamp),
		Type:      req.EventType,
		Severity:  req.Severity,
		Message:   req.Message,
		Resolved:  false,
	}
	if err := s.store.CreateFaultLog(logEntry); err != nil {
		log.Printf("[Event] 写入 fault_logs 失败: %v", err)
		return &v1.EventReportResponse{
			Accepted: false,
			Message:  fmt.Sprintf("写入日志失败: %v", err),
		}, nil
	}

	return &v1.EventReportResponse{
		Accepted: true,
		Message:  "ok",
	}, nil
}

// ReportCommandResult：处理设备指令执行结果回报
func (s *DeviceGRPCServer) ReportCommandResult(ctx context.Context, req *v1.CommandResult) (*v1.CommandResultResponse, error) {
	if req.GetOta() != nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, status.Error(codes.PermissionDenied, otaCarrierRequired)
	}
	if req.GetTerminalConfig() != nil {
		return nil, status.Error(codes.PermissionDenied, terminalConfigCarrierRequired)
	}
	if req.GetTerminalFile() != nil {
		return nil, status.Error(codes.PermissionDenied, terminalFileCarrierRequired)
	}
	carrier, err := ordinaryCommandIDCarrier(ctx, s.store, req.GetCommandId())
	if err != nil {
		return nil, status.Error(codes.Unavailable, "device command carrier temporarily unavailable")
	}
	if carrier != "" {
		return nil, status.Error(codes.PermissionDenied, carrier)
	}
	log.Printf("[CmdResult] 设备 %s 指令 %s 结果: status=%s msg=%s",
		req.DeviceId, req.CommandId, req.Status, req.Message)

	if pg, ok := s.store.(*store.PGStore); ok {
		err := pg.SettleAuthorizedCommand(ctx, req.GetDeviceId(), setupGRPCMetadata(ctx, req.GetDeviceId()),
			req.GetCommandId(), normalizedCommandOutcome(req.GetStatus()), req.GetMessage())
		switch {
		case commandReceiptDenied(err):
			return nil, status.Error(codes.PermissionDenied, "command receipt is not authorized")
		case err != nil:
			return nil, status.Error(codes.Unavailable, "command receipt temporarily unavailable")
		default:
			return &v1.CommandResultResponse{Accepted: true, Message: "ok"}, nil
		}
	}
	err = s.store.UpdateCommandResultByUUID(req.CommandId, req.Status, req.Message)
	if err != nil {
		// gRPC 推送的命令不在 DB 中，只记录不报错
		log.Printf("[CmdResult] 命令 %s 不在 DB（gRPC 推送），仅记录: status=%s", req.CommandId, req.Status)
	}

	return &v1.CommandResultResponse{
		Accepted: true,
		Message:  "ok",
	}, nil
}

// ReportReleaseStatus：处理设备下载/安装状态上报
// 设备在 download_ready 指令执行过程中上报进度
func (s *DeviceGRPCServer) ReportReleaseStatus(ctx context.Context, req *v1.ReleaseStatusRequest) (*v1.ReleaseStatusResponse, error) {
	if terminalFileUnknownFields(req.ProtoReflect()) {
		return nil, status.Error(codes.PermissionDenied, otaCarrierRequired)
	}
	req.DeviceId = strings.TrimSpace(req.DeviceId)
	req.BatchId = strings.TrimSpace(req.BatchId)
	status := store.ReleaseDeviceStatusString(req.Status)
	errorCode := store.ReleaseErrorCodeString(req.ErrorCode)
	completionPath := store.CompletionPathString(req.CompletionPath)
	if req.DeviceId == "" || req.BatchId == "" || status == "" {
		log.Printf("[ReleaseStatus] 拒绝无效上报: device=%q batch=%q status=%q",
			req.DeviceId, req.BatchId, req.Status.String())
		return &v1.ReleaseStatusResponse{
			Accepted: false,
			Message:  "device_id, batch_id and status are required",
		}, nil
	}
	if req.CompletionPath == v1.CompletionPath_COMPLETION_PATH_UNSPECIFIED {
		recordUnspecifiedCompletionPath(req.DeviceId, req.BatchId, status)
	}

	// NEEDS_ATTENDED 物化(零 proto):device-agent 以 INSTALL_FAILED + BUSINESS_ERROR +
	// "NEEDS_ATTENDED:" sentinel 上报「不可静默、需人工接管」。识别前缀 → 落独立子态
	// needs_attended + 存净化后的 reason 到 error_message;不计入灰度"已装"、不自动重试。
	errorMessage := req.ErrorMessage
	needsAttended := false
	if req.Status == v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED {
		if reason, ok := store.ParseNeedsAttended(req.ErrorMessage); ok {
			needsAttended = true
			status = store.ReleaseDeviceStatusNeedsAttended
			errorMessage = reason
		}
	}

	log.Printf("[ReleaseStatus] 设备 %s 批次 %s 状态: %s bytes=%d",
		req.DeviceId, req.BatchId, status, req.DownloadedBytes)

	// 构建更新对象
	now := time.Now()
	d := &store.ReleaseBatchDevice{
		DeviceID:        req.DeviceId,
		BatchID:         req.BatchId,
		Status:          status,
		DownloadedBytes: req.DownloadedBytes,
		ErrorCode:       errorCode,
		ErrorMessage:    errorMessage,
		CompletionPath:  completionPath,
		PeerBytes:       req.PeerBytes,
		WebSeedBytes:    req.WebSeedBytes,
		UpdatedAt:       now,
	}

	// 设置对应时间戳
	switch req.Status {
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_PENDING:
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_READY:
		d.ReadyAt = &now
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADING:
		d.DownloadingAt = &now
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED:
		d.DownloadedAt = &now
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLING:
		d.InstallingAt = &now
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED:
		d.InstalledAt = &now
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOAD_FAILED,
		v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED,
		v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_CANCELLED,
		v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_RETRYING:
		d.FailedAt = &now
	}
	// needs_attended 非终态失败:不打 failed_at,避免被错误率/自动重试当作普通 failure。
	if needsAttended {
		d.FailedAt = nil
	}

	// The store decides under lock whether this report needs attendance evidence.
	written, err := s.store.ApplyReleaseStatusReport(ctx, d, store.ReleaseAttendanceEvidence{
		FileID: req.FileId, DeviceIDs: metadata.ValueFromIncomingContext(ctx, deviceIDMetadataKey),
		Tokens: metadata.ValueFromIncomingContext(ctx, deviceTokenMetadataKey),
	})
	if errors.Is(err, store.ErrReleaseAttendanceEvidence) {
		return &v1.ReleaseStatusResponse{Accepted: false, Message: "active enrollment credential and matching release file required"}, nil
	}
	if err != nil {
		log.Printf("[ReleaseStatus] 更新失败: %v", err)
		return &v1.ReleaseStatusResponse{
			Accepted: false,
			Message:  fmt.Sprintf("更新失败: %v", err),
		}, nil
	}
	if !written {
		return &v1.ReleaseStatusResponse{Accepted: true, Message: "ok"}, nil
	}
	if status == "downloaded" || status == "installed" {
		if batch, err := s.store.GetReleaseBatchByID(req.BatchId); err == nil {
			recordP2PCompletion(completionPath, req.DownloadedBytes, batch.IsSeedBatch)
		} else {
			log.Printf("[ReleaseStatus] 查询批次 %s 以记录 P2P 指标失败: %v", req.BatchId, err)
		}
	}

	// 重新统计批次和任务
	go func() {
		if err := s.store.RecalcReleaseBatchStats(req.BatchId); err != nil {
			log.Printf("[ReleaseStatus] 重新统计批次 %s 失败: %v", req.BatchId, err)
		}
		batch, err := s.store.GetReleaseBatchByID(req.BatchId)
		if err != nil {
			log.Printf("[ReleaseStatus] 查询批次 %s 失败: %v", req.BatchId, err)
			return
		}
		if err := s.store.RecalcReleaseTaskStats(batch.TaskID); err != nil {
			log.Printf("[ReleaseStatus] 重新统计任务 %s 失败: %v", batch.TaskID, err)
		}
		if err := completeReleaseBatchIfTerminal(s.store, req.BatchId); err != nil {
			log.Printf("[ReleaseStatus] 自动完成批次 %s 失败: %v", req.BatchId, err)
		}
	}()

	log.Printf("[ReleaseStatus] ✓ 设备 %s 批次 %s 状态已更新: %s", req.DeviceId, req.BatchId, status)
	return &v1.ReleaseStatusResponse{
		Accepted: true,
		Message:  "ok",
	}, nil
}

// PushCommand：CLI / 管理端向设备推送指令
// 内部通过 ConnectionManager 发送到设备的 CommandStream
func (s *DeviceGRPCServer) PushCommand(ctx context.Context, req *v1.Command) (*v1.CommandResultResponse, error) {
	known, err := otaCommandKnown(ctx, s.store, req.GetCommandId())
	if err != nil {
		return nil, status.Error(codes.Unavailable, "device command carrier temporarily unavailable")
	}
	if isOTACommandType(req.GetCommandType()) || req.GetOta() != nil || known || len(req.ProtoReflect().GetUnknown()) != 0 {
		return nil, status.Error(codes.PermissionDenied, otaCarrierRequired)
	}
	if isTerminalConfigCommand(req) {
		return nil, status.Error(codes.PermissionDenied, terminalConfigCarrierRequired)
	}
	if isTerminalFileCommand(req) {
		return nil, status.Error(codes.PermissionDenied, terminalFileCarrierRequired)
	}
	if _, ok := s.store.(*store.PGStore); ok {
		return nil, status.Error(codes.PermissionDenied, "persisted command authority is required")
	}
	deviceID := req.DeviceId
	log.Printf("[PushCommand] 收到指令: device=%s type=%s id=%s",
		deviceID, req.CommandType, req.CommandId)
	allowed, action, reason, err := recheckCommandDelivery(s.store, deviceID, req.CommandType, req.PayloadJson)
	if err != nil {
		log.Printf("[PushCommand] capability recheck 失败，未发送且保留指令状态: device=%s type=%s err=%v", deviceID, req.CommandType, err)
		return &v1.CommandResultResponse{Accepted: false, Message: "CAPABILITY_RECHECK_FAILED"}, nil
	}
	if !allowed {
		log.Printf("[PushCommand] 拒绝指令: device=%s type=%s reason=%s", deviceID, req.CommandType, reason)
		if err := rejectCapabilityDeniedProto(s.store, req, action, reason); err != nil {
			log.Printf("[PushCommand] capability deny 收口失败，保留指令状态: device=%s type=%s err=%v", deviceID, req.CommandType, err)
			return &v1.CommandResultResponse{Accepted: false, Message: "CAPABILITY_RECHECK_FAILED"}, nil
		}
		return &v1.CommandResultResponse{Accepted: false, Message: reason}, nil
	}
	durableReason, err := recheckDurableCommandCarrier(s.store, device.Command{
		CommandID: req.CommandId, DeviceID: req.DeviceId, CommandType: req.CommandType, PayloadJSON: req.PayloadJson,
	})
	if err != nil {
		log.Printf("[PushCommand] durable carrier 复核失败，未发送且保留指令状态: device=%s type=%s err=%v", deviceID, req.CommandType, err)
		return &v1.CommandResultResponse{Accepted: false, Message: "CAPABILITY_RECHECK_FAILED"}, nil
	}
	if durableReason != "" {
		log.Printf("[PushCommand] durable carrier 已终态，跳过发送: device=%s type=%s reason=%s", deviceID, req.CommandType, durableReason)
		return &v1.CommandResultResponse{Accepted: false, Message: durableReason}, nil
	}

	// 检查设备是否在线
	cmds := s.connMgr.OnlineDevices()
	online := false
	for _, id := range cmds {
		if id == deviceID {
			online = true
			break
		}
	}
	if !online {
		log.Printf("[PushCommand] 设备 %s 不在线", deviceID)
		return &v1.CommandResultResponse{
			Accepted: false,
			Message:  fmt.Sprintf("设备 %s 不在线", deviceID),
		}, nil
	}

	// 通过 ConnectionManager 发送
	ok := s.connMgr.Send(deviceID, req)
	if !ok {
		return &v1.CommandResultResponse{
			Accepted: false,
			Message:  "发送失败",
		}, nil
	}

	log.Printf("[PushCommand] ✓ 指令已推送给设备 %s", deviceID)
	return &v1.CommandResultResponse{
		Accepted: true,
		Message:  "ok",
	}, nil
}

// ─── CommandService 实现 ──────────────────────────────────

// CommandStream：处理设备的指令流长连接
// 设备调用后建立 server streaming 连接
// 服务端有待下发指令时通过 stream 推送给设备
func (s *CommandGRPCServer) CommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	if req.OtaVersion != nil || len(req.ProtoReflect().GetUnknown()) != 0 {
		return status.Error(codes.PermissionDenied, otaCarrierRequired)
	}
	if req.TerminalConfigVersion != nil {
		return status.Error(codes.PermissionDenied, terminalConfigCarrierRequired)
	}
	deviceID := req.DeviceId
	log.Printf("[CmdStream] 设备 %s 建立指令流连接", deviceID)

	guarded := strictCommandStream(stream)
	if pg, ok := s.store.(*store.PGStore); ok && guarded == nil {
		err := pg.CheckCommandDeviceToken(stream.Context(), deviceID, setupGRPCMetadata(stream.Context(), deviceID))
		if errors.Is(err, store.ErrStrictEnrollmentInactive) {
			return status.Error(codes.Unauthenticated, "active enrollment credential required")
		}
		if err != nil {
			return status.Error(codes.Unavailable, "device enrollment temporarily unavailable")
		}
	}

	strict := guarded != nil
	if strict {
		if err := guarded.attach(req, s.connMgr, stream); err != nil {
			return err
		}
		defer guarded.detach()
	} else {
		s.connMgr.Register(deviceID, stream)
		defer s.connMgr.unregisterStream(deviceID, stream)
	}

	// 连接建立时，检查并推送积压的待下发指令
	pending, err := s.store.GetPendingCommands(deviceID)
	if err == nil && len(pending) > 0 {
		log.Printf("[CmdStream] 设备 %s 有 %d 条积压指令，推送中", deviceID, len(pending))
		for _, cmd := range pending {
			if !s.pushCommand(deviceID, cmd, stream) {
				if strict {
					return context.Cause(guarded.ctx)
				}
				return nil
			}
		}
	}

	if err := s.sendReleaseOperationAttendance(deviceID, stream); err != nil {
		return err
	}

	// 保持连接，等待新指令
	// 用 context 控制连接生命周期
	ctx := stream.Context()
	ticker := time.NewTicker(5 * time.Second) // 每 5 秒检查一次是否有新指令
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Printf("[CmdStream] 设备 %s 连接关闭: %v", deviceID, ctx.Err())
			if strict {
				return context.Cause(ctx)
			}
			return ctx.Err()

		case <-ticker.C:
			if strict {
				if err := guarded.checkEnrollment(); err != nil {
					return err
				}
			}
			if err := s.sendReleaseOperationAttendance(deviceID, stream); err != nil {
				return err
			}

			// 定期检查是否有新的待下发指令
			pending, err := s.store.GetPendingCommands(deviceID)
			if err != nil || len(pending) == 0 {
				continue
			}
			for _, cmd := range pending {
				if !s.pushCommand(deviceID, cmd, stream) {
					if strict {
						return context.Cause(ctx)
					}
					return nil
				}
			}
		}
	}
}

// pushCommand：将一条指令推送给设备，并更新数据库状态
func (s *CommandGRPCServer) pushCommand(deviceID string, cmd device.Command, stream grpc.ServerStreamingServer[v1.Command]) bool {
	if isTerminalFileCommandType(cmd.CommandType) || isTerminalConfigCommandType(cmd.CommandType) {
		return true
	}
	guarded := strictCommandStream(stream)
	if pg, ok := s.store.(*store.PGStore); ok && guarded == nil {
		if !ordinaryCommandCandidate(cmd.CommandType) {
			return true
		}
		ctx := stream.Context()
		row, err := pg.InspectCommandDelivery(ctx, deviceID, setupGRPCMetadata(ctx, deviceID),
			cmd.CommandID, true, evaluateAuthorizedCommand)
		if errors.Is(err, store.ErrStrictEnrollmentInactive) {
			return false
		}
		if err != nil {
			log.Printf("[CmdStream] command authority temporarily unavailable: command=%s err=%v", cmd.CommandID, err)
			return true
		}
		if row == nil {
			return true
		}
		err = stream.Send(commandFrame(*row))
		recordCommandSend(ctx, pg, row.CommandID, err == nil)
		return err == nil
	}
	strict := guarded != nil
	if strict && (!strictCommandTypeAllowed(cmd.CommandType) || cmd.Status != device.CommandStatusPending || cmd.SentAt != nil) {
		return true
	}
	if strict && stream.Context().Err() != nil {
		return false
	}
	if pg, ok := s.store.(*store.PGStore); ok && strict {
		named, err := pg.CommandHasAuthority(stream.Context(), cmd.CommandID)
		if err != nil {
			log.Printf("[CmdStream] command authority temporarily unavailable: command=%s err=%v", cmd.CommandID, err)
			return true
		}
		if named {
			// The strict stream's SendMsg owns the named claim and capability
			// rejection. The synthetic probe logic below cannot settle it.
			err := stream.Send(commandFrame(cmd))
			return err == nil || errors.Is(err, errStrictCommandNotDeliverable)
		}
	}

	allowed, action, reason, err := recheckCommandDelivery(s.store, deviceID, cmd.CommandType, cmd.PayloadJSON)
	if err != nil {
		log.Printf("[CmdStream] capability recheck 失败，保留积压指令等待重试 %s: device=%s type=%s err=%v", cmd.CommandID, deviceID, cmd.CommandType, err)
		return true
	}
	if !allowed {
		if strict {
			return guarded.rejectQueuedCommand(cmd, action, reason)
		}
		log.Printf("[CmdStream] 拒绝积压指令 %s: device=%s type=%s reason=%s", cmd.CommandID, deviceID, cmd.CommandType, reason)
		if err := rejectCapabilityDeniedCommand(s.store, cmd, action, reason); err != nil {
			log.Printf("[CmdStream] capability deny 收口失败，保留积压指令 %s: err=%v", cmd.CommandID, err)
		}
		return true
	}
	durableReason, err := recheckDurableCommandCarrier(s.store, cmd)
	if err != nil {
		log.Printf("[CmdStream] durable carrier 复核失败，保留积压指令等待重试 %s: err=%v", cmd.CommandID, err)
		return true
	}
	if durableReason != "" {
		log.Printf("[CmdStream] durable carrier 已终态，跳过积压指令 %s: reason=%s", cmd.CommandID, durableReason)
		return true
	}
	if !strict && s.legacyRetryLimitReached(cmd.CommandID) {
		return true
	}

	// 转换成 proto 消息
	protoCmd := &v1.Command{
		CommandId:      cmd.CommandID,
		CommandType:    cmd.CommandType,
		PayloadJson:    cmd.PayloadJSON,
		IssuedAt:       cmd.IssuedAt,
		TimeoutSeconds: cmd.TimeoutSeconds,
	}

	// 通过 stream 推送
	err = stream.Send(protoCmd)
	if errors.Is(err, errStrictCommandNotDeliverable) {
		return true
	}
	if err != nil {
		log.Printf("[CmdStream] 向设备 %s 推送指令 %s 失败: %v", deviceID, cmd.CommandID, err)
		return false
	}

	// Strict delivery already left the replay queue before SendMsg.
	if strict {
		return true
	}
	if err := s.store.UpdateCommandStatus(cmd.ID, device.CommandStatusSent, ""); err != nil {
		log.Printf("[CmdStream] 更新指令 %s 状态失败: %v", cmd.ID, err)
	}

	log.Printf("[CmdStream] 指令 %s 已推送给设备 %s (type=%s)", cmd.CommandID, deviceID, cmd.CommandType)
	return true
}

func (s *CommandGRPCServer) legacyRetryLimitReached(commandID string) bool {
	s.pushMu.Lock()
	s.pushCounts[commandID]++
	count := s.pushCounts[commandID]
	s.pushMu.Unlock()
	if count <= MaxCommandRetries {
		return false
	}
	log.Printf("[CmdStream] 指令 %s 已重推 %d 次（超过上限 %d），标记为 failed", commandID, count, MaxCommandRetries)
	if err := s.store.UpdateCommandResultByUUID(commandID, device.CommandStatusFailed, fmt.Sprintf("exceeded max retries (%d)", MaxCommandRetries)); err != nil {
		log.Printf("[CmdStream] 更新指令 %s 状态失败: %v", commandID, err)
	}
	s.pushMu.Lock()
	delete(s.pushCounts, commandID)
	s.pushMu.Unlock()
	return true
}

// ─── 注册到 gRPC Server ──────────────────────────────────

// RegisterServices：将两个服务注册到 gRPC server
func RegisterServices(s *grpc.Server, storeInterface store.Store, connMgr *ConnectionManager) {
	registerDeviceServices(s, storeInterface, connMgr, nil)
}

// RegisterTrustedDeviceServices enables Mole only on the ordinary TLS listener.
func RegisterTrustedDeviceServices(s *grpc.Server, st store.Store, cm *ConnectionManager, enableMole bool, policy store.MolePolicy) {
	var ingress *moleIngress
	if enableMole {
		ingress = newMoleIngress(policy)
	}
	registerDeviceServices(s, st, cm, ingress)
}

func registerDeviceServices(s *grpc.Server, storeInterface store.Store, connMgr *ConnectionManager, ingress *moleIngress) {
	// connMgr 由调用方传入（serve.go 创建后传入）

	// 注入 Commander：让 cmd 包的批量命令能通过 ConnectionManager 发送指令
	commander := NewGRPCCommander(storeInterface, connMgr)
	store.SetCommander(commander)

	deviceService := NewDeviceGRPCServer(storeInterface, connMgr)
	deviceService.mole = ingress
	v1.RegisterDeviceServiceServer(s, deviceService)
	v1.RegisterCommandServiceServer(s, NewCommandGRPCServer(storeInterface, connMgr))

	log.Printf("[gRPC] DeviceService + CommandService 已注册，在线设备数: %d", connMgr.Count())
}
