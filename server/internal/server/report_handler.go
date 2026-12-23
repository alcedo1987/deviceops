package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	defaultReportPageSize = 20
	maxReportPageSize     = 100
)

type reportTasksResponse struct {
	Tasks    []*reportTask `json:"tasks"`
	Total    int           `json:"total"`
	Page     int           `json:"page"`
	PageSize int           `json:"page_size"`
}

type reportTask struct {
	TaskID               string     `json:"task_id"`
	Name                 string     `json:"name"`
	Description          string     `json:"description"`
	FileID               string     `json:"file_id"`
	FileType             string     `json:"file_type"`
	FileName             *string    `json:"file_name,omitempty"`
	ArtifactVersion      *string    `json:"artifact_version,omitempty"`
	UpgradeKind          *string    `json:"upgrade_kind,omitempty"`
	Status               string     `json:"status"`
	CreatedBy            string     `json:"created_by"`
	CreatedAt            time.Time  `json:"created_at"`
	StartedAt            *time.Time `json:"started_at,omitempty"`
	CompletedAt          *time.Time `json:"completed_at,omitempty"`
	TotalDevices         int        `json:"total_devices"`
	PendingDevices       int        `json:"pending_devices"`
	DownloadingDevices   int        `json:"downloading_devices"`
	InstallingDevices    int        `json:"installing_devices"`
	SucceededDevices     int        `json:"succeeded_devices"`
	FailedDevices        int        `json:"failed_devices"`
	CancelledDevices     int        `json:"cancelled_devices"`
	NeedsAttendedDevices int        `json:"needs_attended_devices"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

type reportBatchDetailResponse struct {
	Batch          reportBatch          `json:"batch"`
	StatusCounts   map[string]int       `json:"status_counts"`
	ErrorCodeStats map[string]int       `json:"error_code_stats"`
	Devices        []*reportBatchDevice `json:"devices"`
	Total          int                  `json:"total"`
	Page           int                  `json:"page"`
	PageSize       int                  `json:"page_size"`
}

type reportBatch struct {
	TaskID             string     `json:"task_id"`
	BatchID            string     `json:"batch_id"`
	BatchNumber        int        `json:"batch_number"`
	Status             string     `json:"status"`
	Strategy           string     `json:"strategy"`
	StartedAt          *time.Time `json:"started_at,omitempty"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"`
	TotalDevices       int        `json:"total_devices"`
	PendingDevices     int        `json:"pending_devices"`
	DownloadingDevices int        `json:"downloading_devices"`
	InstallingDevices  int        `json:"installing_devices"`
	SucceededDevices   int        `json:"succeeded_devices"`
	FailedDevices      int        `json:"failed_devices"`
	CancelledDevices   int        `json:"cancelled_devices"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type reportBatchDevice struct {
	DeviceID        string     `json:"device_id"`
	BatchID         string     `json:"batch_id"`
	FileID          string     `json:"file_id"`
	Status          string     `json:"status"`
	DownloadedBytes int64      `json:"downloaded_bytes"`
	RetryCount      int        `json:"retry_count"`
	MaxRetries      int        `json:"max_retries"`
	ErrorCode       string     `json:"error_code,omitempty"`
	ErrorMessage    string     `json:"error_message,omitempty"`
	CompletionPath  string     `json:"completion_path,omitempty"`
	ReadyAt         *time.Time `json:"ready_at,omitempty"`
	DownloadingAt   *time.Time `json:"downloading_at,omitempty"`
	DownloadedAt    *time.Time `json:"downloaded_at,omitempty"`
	InstallingAt    *time.Time `json:"installing_at,omitempty"`
	InstalledAt     *time.Time `json:"installed_at,omitempty"`
	FailedAt        *time.Time `json:"failed_at,omitempty"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type reportAttendance struct {
	AttemptID           string     `json:"attempt_id"`
	State               string     `json:"state"`
	StartedAt           time.Time  `json:"started_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	FinishedAt          *time.Time `json:"finished_at"`
	ResultCode          *string    `json:"result_code"`
	NeedsReconciliation bool       `json:"needs_reconciliation"`
}

type reportManagementBatchDevice struct {
	reportBatchDevice
	Attendance     *reportAttendance `json:"attendance"`
	AllowedActions []string          `json:"allowed_actions,omitempty"`
}

type reportManagementBatchDetail struct {
	reportBatchDetailResponse
	Devices []reportManagementBatchDevice `json:"devices"`
}

type reportDeviceDetailResponse struct {
	Device  *device.Device       `json:"device"`
	Batches []*reportBatchDevice `json:"batches"`
}

type reportBandwidthResponse struct {
	Config  reportRateLimitConfig    `json:"config"`
	Current *reportRateLimitSample   `json:"current"`
	Samples []*reportRateLimitSample `json:"samples"`
}

type reportRateLimitConfig struct {
	BPSLimit            int64     `json:"bps_limit"`
	MaxConcurrentPushes int       `json:"max_concurrent_pushes"`
	UpdatedAt           time.Time `json:"updated_at"`
}

type reportRateLimitSample struct {
	ID                int64     `json:"id"`
	SampleTime        time.Time `json:"sample_time"`
	BPSLimit          int64     `json:"bps_limit"`
	CurrentRateBPS    float64   `json:"current_rate_bps"`
	ActiveConnections int       `json:"active_connections"`
	TokenWaitCount    int64     `json:"token_wait_count"`
	TokenWaitTotalMs  int64     `json:"token_wait_total_ms"`
	TokensAvailable   int64     `json:"tokens_available"`
}

type reportP2PResponse struct {
	From               time.Time                     `json:"from"`
	To                 time.Time                     `json:"to"`
	LabelSelector      map[string]string             `json:"label_selector,omitempty"`
	TotalCompleted     int                           `json:"total_completed"`
	Paths              []store.P2PCompletionPathStat `json:"paths"`
	P2PHitRate         float64                       `json:"p2p_hit_rate"`
	SavedBytesExact    store.P2PSavedBytesExact      `json:"saved_bytes_exact"`
	SavedBytesEstimate store.P2PSavedBytesEstimate   `json:"saved_bytes_estimate"`
	// 蜂窝上传守门(ADR-20260612-01):正常应 device_count=0;非窗口化,反映设备累计状态
	CellularUploadGuard store.CellularUploadGuard `json:"cellular_upload_guard"`
}

func (srv *Server) handleReportTasks(w http.ResponseWriter, r *http.Request) {
	page, pageSize, ok := parseReportPagination(w, r)
	if !ok {
		return
	}

	status := r.URL.Query().Get("status")
	tasks, total, err := srv.scopedReleaseTasks(r, status, page, pageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询任务失败: %v", err))
		return
	}

	resp := reportTasksResponse{
		Tasks:    make([]*reportTask, 0, len(tasks)),
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}
	for _, task := range tasks {
		resp.Tasks = append(resp.Tasks, srv.reportTaskForRequest(r, task))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (srv *Server) handleReportBatchDetail(w http.ResponseWriter, r *http.Request) {
	srv.reportBatchDetail(w, r, false)
}

func (srv *Server) reportBatchDetail(w http.ResponseWriter, r *http.Request, includeAttended bool) {
	page, pageSize, ok := parseReportPagination(w, r)
	if !ok {
		return
	}

	taskID := r.PathValue("task_id")
	batchID := r.PathValue("batch_id")
	if taskID == "" || batchID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "缺少 task_id 或 batch_id")
		return
	}

	batch, err := srv.store.GetReleaseBatchByID(batchID)
	if err != nil {
		writeReportStoreError(w, err, "BATCH_NOT_FOUND", fmt.Sprintf("批次不存在: %s", batchID), "查询批次失败")
		return
	}
	if batch.TaskID != taskID {
		writeError(w, http.StatusNotFound, "BATCH_NOT_FOUND", fmt.Sprintf("批次不存在: %s", batchID))
		return
	}

	pending, downloading, installing, succeeded, failed, err := srv.store.CountReleaseBatchDevicesByStatus(batchID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询状态分布失败: %v", err))
		return
	}

	errorStats, err := srv.getErrorCodeStats(batchID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询错误码分布失败: %v", err))
		return
	}

	resp := reportBatchDetailResponse{
		Batch: toReportBatch(batch),
		StatusCounts: map[string]int{
			"pending":     pending,
			"downloading": downloading,
			"installing":  installing,
			"succeeded":   succeeded,
			"failed":      failed,
			"cancelled":   batch.CancelledDevices,
		},
		ErrorCodeStats: errorStats,
		Page:           page,
		PageSize:       pageSize,
	}
	if includeAttended {
		srv.reportManagementBatchAttendance(w, r, batchID, resp)
		return
	}
	status := r.URL.Query().Get("status")
	devices, total, err := srv.store.GetReleaseBatchDevices(batchID, status, page, pageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}
	resp.Total = total
	resp.Devices = make([]*reportBatchDevice, 0, len(devices))
	for _, d := range devices {
		resp.Devices = append(resp.Devices, toReportBatchDevice(d))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (srv *Server) reportManagementBatchAttendance(w http.ResponseWriter, r *http.Request, batchID string, base reportBatchDetailResponse) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	filter := values.Get("attendance")
	if err != nil || values.Has("attendance") && (len(values["attendance"]) != 1 ||
		filter != store.ReleaseDeviceStatusNeedsAttended && filter != store.ReleaseAttendanceAttending) {
		writeError(w, http.StatusBadRequest, "INVALID_ATTENDANCE_FILTER", "人工接管筛选无效")
		return
	}
	reader, ok := srv.store.(store.ReleaseAttendanceBatchReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "人工接管状态暂不可读取")
		return
	}
	page, err := reader.ReadReleaseAttendanceBatch(r.Context(), batchID, values.Get("status"), filter, base.Page, base.PageSize)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "人工接管状态暂不可读取")
		return
	}
	base.Total = page.Total
	base.StatusCounts[store.ReleaseDeviceStatusNeedsAttended] = page.NeedsAttended
	base.StatusCounts[store.ReleaseAttendanceAttending] = page.Attending
	resp := reportManagementBatchDetail{
		reportBatchDetailResponse: base,
		Devices:                   make([]reportManagementBatchDevice, 0, len(page.Devices)),
	}
	now := time.Now()
	for _, device := range page.Devices {
		row := reportManagementBatchDevice{
			reportBatchDevice: *toReportBatchDevice(device),
			Attendance:        attendanceProjection(page.Attempts[device.DeviceID], now),
		}
		if _, pg := srv.store.(*store.PGStore); pg && w.Header().Get(managementWriteHeader) == "1" &&
			device.Status == store.ReleaseDeviceStatusNeedsAttended &&
			srv.dashboardExactWriteCapability(r, []string{device.DeviceID}, "operation.software_release.draft.create") {
			row.AllowedActions = []string{"attend_install"}
		}
		resp.Devices = append(resp.Devices, row)
	}
	writeJSON(w, http.StatusOK, resp)
}

func attendanceProjection(attempt *store.ReleaseAttendedAttempt, now time.Time) *reportAttendance {
	if attempt == nil {
		return nil
	}
	state := attempt.State
	if state == store.ReleaseAttendanceDispatching {
		// A committed reservation cannot prove whether a gateway sent the command.
		state = store.ReleaseAttendanceDeliveryUnknown
	}
	out := &reportAttendance{
		AttemptID: attempt.AttemptID, State: state, StartedAt: attempt.RequestedAt,
		ExpiresAt: attempt.ExpiresAt, FinishedAt: attempt.ResolvedAt,
		NeedsReconciliation: state == store.ReleaseAttendanceDeliveryUnknown ||
			attempt.InFlight() && now.After(attempt.ExpiresAt),
	}
	if attempt.ResultCode != "" {
		code := attempt.ResultCode
		out.ResultCode = &code
	}
	return out
}

func (srv *Server) handleManagementAttendanceAudit(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePositiveQueryInt(w, r, "page", 1)
	if !ok {
		return
	}
	size, ok := parsePositiveQueryInt(w, r, "page_size", 10)
	if !ok {
		return
	}
	size = min(size, maxReportPageSize)
	reader, ok := srv.store.(store.ReleaseAttendanceReports)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "人工接管审计暂不可读取")
		return
	}
	attempts, total, err := reader.ListReleaseAttendanceAudit(r.Context(), r.PathValue("batch_id"), page, size)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "人工接管审计暂不可读取")
		return
	}
	type auditAttempt struct {
		*reportAttendance
		DeviceID  string `json:"device_id"`
		ActorName string `json:"actor_name"`
	}
	items := make([]auditAttempt, 0, len(attempts))
	now := time.Now()
	for _, attempt := range attempts {
		items = append(items, auditAttempt{
			reportAttendance: attendanceProjection(attempt, now),
			DeviceID:         attempt.DeviceID, ActorName: attempt.ActorName,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"attempts": items, "total": total, "page": page, "page_size": size})
}

func (srv *Server) handleReportDeviceDetail(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_DEVICE_ID", "缺少 device_id")
		return
	}

	dev, err := srv.store.GetDevice(deviceID)
	if err != nil {
		writeReportStoreError(w, err, "DEVICE_NOT_FOUND", fmt.Sprintf("设备不存在: %s", deviceID), "查询设备失败")
		return
	}
	batches, err := srv.scopedDeviceBatches(r, deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备批次失败: %v", err))
		return
	}

	resp := reportDeviceDetailResponse{
		Device:  dev,
		Batches: make([]*reportBatchDevice, 0, len(batches)),
	}
	for _, b := range batches {
		resp.Batches = append(resp.Batches, toReportBatchDevice(b))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (srv *Server) handleReportBandwidth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg, err := srv.store.GetRateLimitConfig(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询限流配置失败: %v", err))
		return
	}

	latest, err := srv.store.GetLatestRateLimitSample(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询最新采样失败: %v", err))
		return
	}

	samples, err := srv.store.GetRateLimitSamples(ctx, time.Now().Add(-1*time.Hour), 60)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询采样历史失败: %v", err))
		return
	}

	resp := reportBandwidthResponse{
		Config: reportRateLimitConfig{
			BPSLimit:            cfg.BPSLimit,
			MaxConcurrentPushes: cfg.MaxConcurrentPushes,
			UpdatedAt:           cfg.UpdatedAt,
		},
		Current: toReportRateLimitSample(latest),
		Samples: make([]*reportRateLimitSample, 0, len(samples)),
	}
	for _, sample := range samples {
		resp.Samples = append(resp.Samples, toReportRateLimitSample(sample))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (srv *Server) handleReportP2P(w http.ResponseWriter, r *http.Request) {
	srv.reportP2P(w, r, false)
}

func (srv *Server) handleDashboardP2PReport(w http.ResponseWriter, r *http.Request) {
	srv.reportP2P(w, r, true)
}

func (srv *Server) reportP2P(w http.ResponseWriter, r *http.Request, dashboard bool) {
	q, ok := p2pReportScope(w, r, false)
	if !ok {
		return
	}
	if dashboard {
		params, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || params.Has("from") != params.Has("to") || len(params["from"]) > 1 || len(params["to"]) > 1 ||
			params.Has("from") && (params.Get("from") == "" || params.Get("to") == "") {
			writeError(w, http.StatusBadRequest, "INVALID_TIME_WINDOW", "请同时提供唯一的 from 与 to")
			return
		}
		q.From, q.To, ok = parseDashboardP2PTimeWindow(w, r)
	} else {
		q.From, q.To, ok = parseReportTimeWindow(w, r)
	}
	if !ok {
		return
	}
	stats, guard, ok := srv.readP2PReport(w, r, q)
	if !ok {
		return
	}
	response := reportP2PResponse{
		From:                stats.From,
		To:                  stats.To,
		LabelSelector:       stats.LabelSelector,
		TotalCompleted:      stats.TotalCompleted,
		Paths:               stats.Paths,
		P2PHitRate:          stats.P2PHitRate,
		SavedBytesExact:     stats.SavedBytesExact,
		SavedBytesEstimate:  stats.SavedBytesEstimate,
		CellularUploadGuard: guard,
	}
	if dashboard {
		unspecified := 0.0
		for _, bucket := range stats.Paths {
			if bucket.Path == "unspecified" && stats.TotalCompleted > 0 {
				unspecified = float64(bucket.Count) / float64(stats.TotalCompleted)
			}
		}
		writeJSON(w, http.StatusOK, struct {
			reportP2PResponse
			UnspecifiedRatio float64 `json:"unspecified_ratio"`
		}{response, unspecified})
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (srv *Server) getErrorCodeStats(batchID string) (map[string]int, error) {
	return srv.store.GetErrorCodeStats(batchID)
}

func parseReportPagination(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	page, ok := parsePositiveQueryInt(w, r, "page", 1)
	if !ok {
		return 0, 0, false
	}
	pageSize, ok := parsePositiveQueryInt(w, r, "page_size", defaultReportPageSize)
	if !ok {
		return 0, 0, false
	}
	if pageSize > maxReportPageSize {
		pageSize = maxReportPageSize
	}
	return page, pageSize, true
}

func parsePositiveQueryInt(w http.ResponseWriter, r *http.Request, key string, fallback int) (int, bool) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return fallback, true
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		writeError(w, http.StatusBadRequest, "INVALID_PAGINATION", fmt.Sprintf("%s 必须是正整数", key))
		return 0, false
	}
	return value, true
}

func parseReportTimeWindow(w http.ResponseWriter, r *http.Request) (time.Time, time.Time, bool) {
	to := time.Now()
	from := to.Add(-24 * time.Hour)
	var err error
	if raw := r.URL.Query().Get("to"); raw != "" {
		to, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_TIME_WINDOW", "to 必须是 RFC3339 时间")
			return time.Time{}, time.Time{}, false
		}
	}
	if raw := r.URL.Query().Get("from"); raw != "" {
		from, err = time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_TIME_WINDOW", "from 必须是 RFC3339 时间")
			return time.Time{}, time.Time{}, false
		}
	}
	if !from.Before(to) {
		writeError(w, http.StatusBadRequest, "INVALID_TIME_WINDOW", "from 必须早于 to")
		return time.Time{}, time.Time{}, false
	}
	return from, to, true
}

func writeReportStoreError(w http.ResponseWriter, err error, notFoundCode, notFoundMessage, dbMessage string) {
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, notFoundCode, notFoundMessage)
		return
	}
	writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("%s: %v", dbMessage, err))
}

// Release artifact metadata is available only through the management
// projection and remains subject to the file's current access rules.
func (srv *Server) reportTaskForRequest(r *http.Request, task *store.ReleaseTask) *reportTask {
	out := toReportTask(task)
	if r.Context().Value(managementCookieKey{}) != true {
		return out
	}
	var name, version, kind string
	out.FileName, out.ArtifactVersion, out.UpgradeKind = &name, &version, &kind
	if task.FileID == "" {
		return out
	}
	file, err := srv.store.GetFileByID(task.FileID)
	if err != nil || file == nil {
		return out
	}
	if allowed, err := srv.releaseFileLinkAllowed(r, principalFromRequest(r), file); err != nil || !allowed {
		return out
	}
	name, version, kind = file.FileName, file.ArtifactVersion, task.UpgradeKind
	if kind == "" {
		metadata, _ := file.EffectiveMetadata()
		if store.ValidFileUpgradeKind(metadata.Purpose) {
			kind = metadata.Purpose
		}
	}
	return out
}

func toReportTask(t *store.ReleaseTask) *reportTask {
	return &reportTask{
		TaskID:               t.TaskID,
		Name:                 t.Name,
		Description:          t.Description,
		FileID:               t.FileID,
		FileType:             t.FileType,
		Status:               t.Status,
		CreatedBy:            t.CreatedBy,
		CreatedAt:            t.CreatedAt,
		StartedAt:            t.StartedAt,
		CompletedAt:          t.CompletedAt,
		TotalDevices:         t.TotalDevices,
		PendingDevices:       t.PendingDevices,
		DownloadingDevices:   t.DownloadingDevices,
		InstallingDevices:    t.InstallingDevices,
		SucceededDevices:     t.SucceededDevices,
		FailedDevices:        t.FailedDevices,
		CancelledDevices:     t.CancelledDevices,
		NeedsAttendedDevices: t.NeedsAttendedDevices,
		UpdatedAt:            t.UpdatedAt,
	}
}

func toReportBatch(b *store.ReleaseBatch) reportBatch {
	return reportBatch{
		TaskID:             b.TaskID,
		BatchID:            b.BatchID,
		BatchNumber:        b.BatchNumber,
		Status:             b.Status,
		Strategy:           b.Strategy,
		StartedAt:          b.StartedAt,
		CompletedAt:        b.CompletedAt,
		TotalDevices:       b.TotalDevices,
		PendingDevices:     b.PendingDevices,
		DownloadingDevices: b.DownloadingDevices,
		InstallingDevices:  b.InstallingDevices,
		SucceededDevices:   b.SucceededDevices,
		FailedDevices:      b.FailedDevices,
		CancelledDevices:   b.CancelledDevices,
		CreatedAt:          b.CreatedAt,
		UpdatedAt:          b.UpdatedAt,
	}
}

func toReportBatchDevice(d *store.ReleaseBatchDevice) *reportBatchDevice {
	return &reportBatchDevice{
		DeviceID:        d.DeviceID,
		BatchID:         d.BatchID,
		FileID:          d.FileID,
		Status:          d.Status,
		DownloadedBytes: d.DownloadedBytes,
		RetryCount:      d.RetryCount,
		MaxRetries:      d.MaxRetries,
		ErrorCode:       d.ErrorCode,
		ErrorMessage:    d.ErrorMessage,
		CompletionPath:  d.CompletionPath,
		ReadyAt:         d.ReadyAt,
		DownloadingAt:   d.DownloadingAt,
		DownloadedAt:    d.DownloadedAt,
		InstallingAt:    d.InstallingAt,
		InstalledAt:     d.InstalledAt,
		FailedAt:        d.FailedAt,
		UpdatedAt:       d.UpdatedAt,
	}
}

func toReportRateLimitSample(sample *store.RateLimitSample) *reportRateLimitSample {
	if sample == nil {
		return nil
	}
	return &reportRateLimitSample{
		ID:                sample.ID,
		SampleTime:        sample.SampleTime,
		BPSLimit:          sample.BPSLimit,
		CurrentRateBPS:    sample.CurrentRateBPS,
		ActiveConnections: sample.ActiveConnections,
		TokenWaitCount:    sample.TokenWaitCount,
		TokenWaitTotalMs:  sample.TokenWaitTotalMs,
		TokensAvailable:   sample.TokensAvailable,
	}
}
