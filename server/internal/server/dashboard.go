package server

import (
	"database/sql"
	"errors"
	"fmt"
	"github.com/QF1987/terminal-agent-go/internal/features"
	"net/http"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type dashboardTasksData struct {
	Tasks            []*reportTask
	Total            int
	CanWrite         bool
	Files            []dashboardReleaseFile
	FilesUnavailable bool
}

type dashboardReleaseFile struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
	FileType string `json:"file_type"`
	FileSize int64  `json:"file_size"`
}

type dashboardTaskData struct {
	Task             *reportTask   `json:"task"`
	Batches          []reportBatch `json:"batches"`
	AllowedActions   []string      `json:"allowed_actions,omitempty"`
	RequiresPlanName bool          `json:"requires_plan_name"`
}

type dashboardBatchData struct {
	Batch            reportBatch
	StatusCounts     map[string]int
	ErrorCodeStats   map[string]int
	Devices          []*reportBatchDevice
	Total            int
	CanRemoteDesktop bool
}

type dashboardDeviceData struct {
	Device           *device.Device
	Batches          []*reportBatchDevice
	CanRemoteDesktop bool
}

type dashboardBandwidthData struct {
	Config  reportRateLimitConfig
	Current *reportRateLimitSample
	Samples []*reportRateLimitSample
}

type dashboardP2PData struct {
	LabelSelector map[string]string
	From          time.Time
	To            time.Time

	TotalCompleted      int
	Paths               []store.P2PCompletionPathStat
	P2PHitRate          float64
	UnspecifiedRatio    float64
	SavedBytesExact     store.P2PSavedBytesExact
	SavedBytesEstimate  store.P2PSavedBytesEstimate
	CellularUploadGuard store.CellularUploadGuard
}

type dashboardEnrollmentsData struct {
	RequireShortCode bool
	Records          []dashboardEnrollmentRow
	Total            int
	Status           string
	InstallerKeyID   string
	BatchLabel       string
	LabelKey         string
	LabelValue       string
	PendingCount     int
	ActiveCount      int
	RejectedCount    int
	RevokedCount     int
	CanWrite         bool
}

type dashboardEnrollmentRow struct {
	store.EnrollmentRecord
	CanLinkDevice bool `json:"can_link_device"`
}

type dashboardInstallerKeysData struct {
	Keys           []installerKeyResponse
	Total          int
	BatchLabel     string
	LabelKey       string
	LabelValue     string
	IncludeRevoked bool
	CanWrite       bool
}

func (srv *Server) dashboardLegacyWrite(r *http.Request) bool {
	_, pg := srv.store.(*store.PGStore)
	return !pg && principalFromRequest(r).canWrite()
}

// dashboardExactWriteCapability projects a control for its exact targets.
// An empty target set requires an explicit global grant.
func (srv *Server) dashboardExactWriteCapability(r *http.Request, deviceIDs []string, actions ...string) bool {
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		return srv.dashboardLegacyWrite(r)
	}
	u := UserFromContext(r)
	if u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil || isShare(r) || len(actions) == 0 {
		return false
	}
	for _, action := range actions {
		authority, err := pg.ReadScopedRBACAction(r.Context(), u.ID, action, deviceIDs)
		if err != nil || !authority.Allowed {
			return false
		}
	}
	return true
}

func (srv *Server) dashboardReleaseLifecycleAllowed(r *http.Request, taskID string) bool {
	return srv.dashboardReleaseWholeTaskActionAllowed(r, taskID, "device.read")
}

func (srv *Server) dashboardReleaseWholeTaskActionAllowed(r *http.Request, taskID string, actions ...string) bool {
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		return srv.dashboardLegacyWrite(r)
	}
	u := UserFromContext(r)
	if u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil || isShare(r) {
		return false
	}
	ctx := r.Context()
	scope, err := pg.ReadRBACNodeProjection(ctx, u.ID, "release.lifecycle")
	if err != nil || !scope.Allowed() {
		return false
	}
	visible, err := pg.ReleaseTaskVisibleInRBACScope(ctx, taskID, scope)
	if err != nil || !visible {
		return false
	}
	// The release projection covers the artifact and every batch, including the
	// seed batch. The lifecycle owner also requires inventory access per member.
	batches, err := srv.store.GetReleaseBatches(taskID)
	if err != nil {
		return false
	}
	seen := false
	for _, batch := range batches {
		for page := 1; ; page++ {
			rows, total, err := srv.store.GetReleaseBatchDevices(batch.BatchID, "", page, scopePageSize)
			if err != nil {
				return false
			}
			deviceIDs := make([]string, 0, len(rows))
			for _, row := range rows {
				deviceIDs = append(deviceIDs, row.DeviceID)
			}
			if len(deviceIDs) > 0 {
				if !srv.dashboardExactWriteCapability(r, deviceIDs, actions...) {
					return false
				}
				seen = true
			}
			if page*scopePageSize >= total {
				break
			}
			if len(rows) != scopePageSize {
				return false
			}
		}
	}
	return seen
}

func (srv *Server) handleDashboardTasks(w http.ResponseWriter, r *http.Request) {
	tasks, total, err := srv.scopedReleaseTasks(r, "", 1, maxReportPageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询任务失败: %v", err))
		return
	}
	p := principalFromRequest(r)
	data := dashboardTasksData{
		Tasks: make([]*reportTask, 0, len(tasks)), Total: total,
		CanWrite: managementWriteCapability(r, srv.store, srv.dashboardLegacyWrite(r), "release.create"),
	}
	for _, task := range tasks {
		data.Tasks = append(data.Tasks, toReportTask(task))
	}
	if data.CanWrite {
		data.Files, data.FilesUnavailable = srv.dashboardReleaseFiles(r, p)
	}
	serveBoard(w, r, "任务列表", "tasks", boardTasks(data))
}

func (srv *Server) dashboardReleaseFiles(r *http.Request, p principal) (files []dashboardReleaseFile, unavailable bool) {
	catalog, ok := srv.store.(store.ScopedFileCatalog)
	if !ok {
		return nil, true
	}
	var scope store.FileCatalogScope
	if pg, ok := srv.store.(*store.PGStore); ok {
		projections, err := pg.ReadRBACNodeProjections(r.Context(), p.id, "release.create", "file.read")
		if err != nil {
			return nil, true
		}
		create, read := projections["release.create"], projections["file.read"]
		if !create.Allowed() || !read.Allowed() {
			return nil, false
		}
		scope = intersectFileCatalogScopes(store.FileCatalogScopeForRBAC(create), store.FileCatalogScopeForRBAC(read))
	} else {
		scope = fileCatalogScope(p)
	}
	rows, _, err := catalog.ListFilesForScope(r.Context(), scope, "", 1, 100)
	if err != nil {
		return nil, true
	}
	for _, f := range rows {
		files = append(files, dashboardReleaseFile{FileID: f.FileID, FileName: f.FileName, FileType: f.FileType, FileSize: f.FileSize})
	}
	return files, false
}

func (srv *Server) handleDashboardTask(w http.ResponseWriter, r *http.Request) {
	if data, ok := srv.dashboardTaskProjection(w, r); ok {
		serveBoard(w, r, "任务详情", "task", data)
	}
}

func (srv *Server) dashboardTaskProjection(w http.ResponseWriter, r *http.Request) (dashboardTaskData, bool) {
	taskID := r.PathValue("task_id")
	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeDashboardStoreError(w, err, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID), "查询任务失败")
		return dashboardTaskData{}, false
	}
	if task == nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在")
		return dashboardTaskData{}, false
	}
	batches, err := srv.store.GetReleaseBatches(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询批次失败: %v", err))
		return dashboardTaskData{}, false
	}
	data := dashboardTaskData{Task: srv.reportTaskForRequest(r, task), Batches: make([]reportBatch, 0, len(batches)), RequiresPlanName: task.InstallArgs != ""}
	for _, batch := range batches {
		if batch.IsSeedBatch {
			continue
		}
		data.Batches = append(data.Batches, toReportBatch(batch))
	}
	return data, true
}

func (srv *Server) handleDashboardBatch(w http.ResponseWriter, r *http.Request) {
	batchID := r.PathValue("batch_id")
	batch, err := srv.store.GetReleaseBatchByID(batchID)
	if err != nil {
		writeDashboardStoreError(w, err, "BATCH_NOT_FOUND", fmt.Sprintf("批次不存在: %s", batchID), "查询批次失败")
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
	devices, total, err := srv.store.GetReleaseBatchDevices(batchID, "", 1, maxReportPageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}
	// needs_attended 不在 CountReleaseBatchDevicesByStatus 的五分类内(零迁移、不改其签名),
	// 从设备列表统计供看板独立态汇总。
	var attendedIDs []string
	for _, device := range devices {
		if device.Status == store.ReleaseDeviceStatusNeedsAttended {
			attendedIDs = append(attendedIDs, device.DeviceID)
		}
	}
	canAttend := srv.dashboardLegacyWrite(r)
	if _, pg := srv.store.(*store.PGStore); pg && len(attendedIDs) > 0 {
		canAttend = srv.dashboardExactWriteCapability(r, attendedIDs, "remote_desktop.session.manage") &&
			srv.dashboardReleaseLifecycleAllowed(r, batch.TaskID)
	}
	data := dashboardBatchData{
		Batch: toReportBatch(batch),
		StatusCounts: map[string]int{
			"pending":        pending,
			"downloading":    downloading,
			"installing":     installing,
			"succeeded":      succeeded,
			"failed":         failed,
			"needs_attended": len(attendedIDs),
			"cancelled":      batch.CancelledDevices,
		},
		ErrorCodeStats:   errorStats,
		Devices:          make([]*reportBatchDevice, 0, len(devices)),
		Total:            total,
		CanRemoteDesktop: features.Full && canAttend,
	}
	for _, device := range devices {
		data.Devices = append(data.Devices, toReportBatchDevice(device))
	}
	serveBoard(w, r, "批次详情", "batch", data)
}

func (srv *Server) handleDashboardDevices(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	devices, err := srv.scopedDevices(r, device.DeviceFilters{})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备列表暂不可用")
		return
	}
	serveBoard(w, r, "设备列表", "devices", boardDevices(devices))
}

func (srv *Server) handleDashboardDevice(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	dev, err := srv.store.GetDevice(deviceID)
	if err != nil {
		writeDashboardStoreError(w, err, "DEVICE_NOT_FOUND", fmt.Sprintf("设备不存在: %s", deviceID), "查询设备失败")
		return
	}
	batches, err := srv.scopedDeviceBatches(r, deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备批次失败: %v", err))
		return
	}
	data := dashboardDeviceData{
		Device:           dev,
		Batches:          make([]*reportBatchDevice, 0, len(batches)),
		CanRemoteDesktop: features.Full && srv.dashboardExactWriteCapability(r, []string{deviceID}, "remote_desktop.session.manage", "device.read"),
	}
	for _, batch := range batches {
		data.Batches = append(data.Batches, toReportBatchDevice(batch))
	}
	serveBoard(w, r, "设备详情", "device", map[string]any{"Device": boardDevice(*data.Device), "Batches": data.Batches, "CanRemoteDesktop": data.CanRemoteDesktop})
}

func (srv *Server) handleDashboardBandwidth(w http.ResponseWriter, r *http.Request) {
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
	data := dashboardBandwidthData{
		Config: reportRateLimitConfig{
			BPSLimit:            cfg.BPSLimit,
			MaxConcurrentPushes: cfg.MaxConcurrentPushes,
			UpdatedAt:           cfg.UpdatedAt,
		},
		Current: toReportRateLimitSample(latest),
		Samples: make([]*reportRateLimitSample, 0, len(samples)),
	}
	for _, sample := range samples {
		data.Samples = append(data.Samples, toReportRateLimitSample(sample))
	}
	serveBoard(w, r, "带宽状态", "bandwidth", data)
}

func (srv *Server) handleDashboardP2P(w http.ResponseWriter, r *http.Request) {
	q, ok := p2pReportScope(w, r, true)
	if !ok {
		return
	}
	q.From, q.To, ok = parseDashboardP2PTimeWindow(w, r)
	if !ok {
		return
	}
	stats, guard, ok := srv.readP2PReport(w, r, q)
	if !ok {
		return
	}
	data := dashboardP2PData{
		LabelSelector: stats.LabelSelector,
		From:          stats.From,
		To:            stats.To,

		TotalCompleted:      stats.TotalCompleted,
		Paths:               stats.Paths,
		P2PHitRate:          stats.P2PHitRate,
		SavedBytesExact:     stats.SavedBytesExact,
		SavedBytesEstimate:  stats.SavedBytesEstimate,
		CellularUploadGuard: guard,
	}
	for _, path := range stats.Paths {
		if path.Path == "unspecified" && stats.TotalCompleted > 0 {
			data.UnspecifiedRatio = float64(path.Count) / float64(stats.TotalCompleted)
			break
		}
	}
	serveBoard(w, r, "P2P 监控", "p2p", data)
}

func (srv *Server) handleDashboardEnrollments(w http.ResponseWriter, r *http.Request) {
	if data, ok := srv.dashboardEnrollmentProjection(w, r); ok {
		serveBoard(w, r, "注册审批", "enrollments", boardEnrollments(data))
	}
}

func (srv *Server) dashboardEnrollmentProjection(w http.ResponseWriter, r *http.Request) (dashboardEnrollmentsData, bool) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	status := q.Get("status")
	if status == "" {
		status = store.EnrollmentStatusPending
	}
	limit := 200
	records, err := srv.store.ListEnrollments(r.Context(), store.EnrollmentFilter{
		ManualOnly:     true,
		Status:         status,
		DeviceID:       q.Get("device_id"),
		InstallerKeyID: q.Get("installer_key_id"),
		BatchLabel:     q.Get("batch_label"),
		LabelKey:       q.Get("label_key"),
		LabelValue:     q.Get("label_value"),
		Limit:          limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询注册队列失败: %v", err))
		return dashboardEnrollmentsData{}, false
	}
	counts, err := srv.dashboardEnrollmentCounts(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询注册状态汇总失败: %v", err))
		return dashboardEnrollmentsData{}, false
	}
	rows := make([]dashboardEnrollmentRow, 0, len(records))
	for _, record := range records {
		rows = append(rows, dashboardEnrollmentRow{
			EnrollmentRecord: record,
			CanLinkDevice:    srv.enrollmentDeviceLinkAllowed(r, record),
		})
	}
	data := dashboardEnrollmentsData{
		RequireShortCode: srv.labEnrollment != nil,
		Records:          rows,
		Total:            len(records),
		Status:           status,
		InstallerKeyID:   q.Get("installer_key_id"),
		BatchLabel:       q.Get("batch_label"),
		LabelKey:         q.Get("label_key"),
		LabelValue:       q.Get("label_value"),
		PendingCount:     counts[store.EnrollmentStatusPending],
		ActiveCount:      counts[store.EnrollmentStatusActive],
		RejectedCount:    counts[store.EnrollmentStatusRejected],
		RevokedCount:     counts[store.EnrollmentStatusRevoked],
		CanWrite:         srv.dashboardExactWriteCapability(r, nil, "enrollment.approve", "enrollment.manage"),
	}
	return data, true
}

func (srv *Server) enrollmentDeviceLinkAllowed(r *http.Request, record store.EnrollmentRecord) bool {
	if isShare(r) || record.Status == store.EnrollmentStatusPending || record.Status == store.EnrollmentStatusRejected {
		return false
	}
	d, err := srv.store.GetDevice(record.DeviceID)
	if err != nil || d == nil {
		return false
	}
	allowed, err := srv.deviceAllowed(r.Context(), principalFromRequest(r), d)
	return err == nil && allowed
}

func (srv *Server) dashboardEnrollmentCounts(r *http.Request) (map[string]int, error) {
	out := map[string]int{}
	for _, status := range []string{store.EnrollmentStatusPending, store.EnrollmentStatusActive, store.EnrollmentStatusRejected, store.EnrollmentStatusRevoked} {
		records, err := srv.store.ListEnrollments(r.Context(), store.EnrollmentFilter{ManualOnly: true, Status: status, Limit: 500})
		if err != nil {
			return nil, err
		}
		out[status] = len(records)
	}
	return out, nil
}

func (srv *Server) handleDashboardEnrollmentKeys(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	revoked := false
	includeRevoked := q.Get("revoked") == "true"
	var revokedFilter *bool
	if !includeRevoked {
		revokedFilter = &revoked
	}
	keys, err := srv.store.ListInstallerKeys(r.Context(), store.EnrollmentInstallerKeyFilter{
		BatchLabel: q.Get("batch_label"),
		LabelKey:   q.Get("label_key"),
		LabelValue: q.Get("label_value"),
		Revoked:    revokedFilter,
		Limit:      200,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询 installer key 失败: %v", err))
		return
	}
	resp := make([]installerKeyResponse, 0, len(keys))
	for _, key := range keys {
		resp = append(resp, installerKeyDTO(key, time.Now()))
	}
	data := dashboardInstallerKeysData{
		Keys:           resp,
		Total:          len(resp),
		BatchLabel:     q.Get("batch_label"),
		LabelKey:       q.Get("label_key"),
		LabelValue:     q.Get("label_value"),
		IncludeRevoked: includeRevoked,
		CanWrite:       srv.dashboardExactWriteCapability(r, nil, "enrollment.manage"),
	}

	serveBoard(w, r, "装机密钥", "keys", data)
}

func parseDashboardP2PTimeWindow(w http.ResponseWriter, r *http.Request) (time.Time, time.Time, bool) {
	to := time.Now()
	from := to.Add(-7 * 24 * time.Hour)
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

func writeDashboardStoreError(w http.ResponseWriter, err error, notFoundCode, notFoundMessage, dbMessage string) {
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, notFoundCode, notFoundMessage)
		return
	}
	writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("%s: %v", dbMessage, err))
}
