package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const managementWriteHeader = "X-DeviceOps-Management-Write"

func (srv *Server) registerManagementPreview(mux *http.ServeMux) {
	mux.HandleFunc("GET "+dashboardDevicesPath+"/{device_id}/"+terminalPolicyProjection, srv.handleApplicableTerminalPolicies)
	for _, route := range []struct {
		pattern string
		handler http.HandlerFunc
	}{
		{"GET " + dashboardReleaseCreatePath, srv.handleReportTasks},
		{"GET " + dashboardReleaseCreatePath + "/draft-files", srv.handleManagementDraftFiles},
		{"GET " + dashboardReleaseCreatePath + "/{task_id}", srv.releaseRoute(srv.handleManagementTask, false)},
		{"GET " + dashboardReleaseCreatePath + "/{task_id}/batches/{batch_id}", srv.releaseRoute(srv.handleManagementBatch, false)},
		{"GET " + dashboardReleaseCreatePath + "/{task_id}/batches/{batch_id}/attendance", srv.releaseRoute(srv.handleManagementAttendanceAudit, false)},
		{"POST " + dashboardReleaseCreatePath + "/{task_id}/start", srv.releaseRoute(srv.handleStartRelease, true)},
		{"POST " + dashboardReleaseCreatePath + "/{task_id}/pause", srv.releaseRoute(srv.handlePauseRelease, true)},
		{"POST " + dashboardReleaseCreatePath + "/{task_id}/resume", srv.releaseRoute(srv.handleResumeRelease, true)},
		{"POST " + dashboardReleaseCreatePath + "/{task_id}/batches/{batch_id}/push", srv.releaseRoute(srv.handlePushBatch, true)},
		{"POST " + dashboardReleaseCreatePath + "/{task_id}/batches/{batch_id}/complete-batch", srv.releaseRoute(srv.handleCompleteBatch, true)},
		{"POST " + dashboardReleaseCreatePath + "/{task_id}/batches/{batch_id}/devices/{device_id}/attend-install", srv.releaseRoute(srv.handleAttendInstall, true)},
		{"GET " + dashboardDevicesPath + "/{device_id}/release-batches", srv.deviceRead(srv.handleManagementDeviceBatches)},
		{"GET " + dashboardDevicesPath + "/{device_id}/" + dashboardRemoteDesktopAuditResource, srv.deviceRead(srv.handleManagementRemoteDesktopAudit)},
		{"POST " + dashboardRemoteSessionsPath, srv.handleRemoteDesktopInitiate},
		{"POST " + dashboardRemoteSessionsPath + "/{session_id}/confirm", srv.handleRemoteDesktopConfirm},
	} {
		mux.HandleFunc(route.pattern, srv.managementPreview(route.handler))
	}
}

func (r consolePageRoute) allowsManagementFilter(key string) bool {
	if r.view == "devices" {
		return oneOfConsoleTabs(key, "device_id", "org_node_id", "q", "status", "platform")
	}
	return r.tab == "software" && oneOfConsoleTabs(key, "task_id", "batch_id", "org_node_id", "q", "status")
}

func (srv *Server) managementPreview(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		route := dashboardManagementRoute(r)
		if !srv.consoleEnabled() || route == managementNone {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "管理入口不存在")
			return
		}
		if r.Context().Value(managementCookieKey{}) != true || !recoveryPreviewBrowserSession(r) {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
			return
		}
		p := principalFromRequest(r)
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !requireWrite(w, p) {
			return
		}
		if srv.managementPreviewCanWrite(r, route, p) {
			w.Header().Set(managementWriteHeader, "1")
		}
		next(w, r)
	}
}

func (srv *Server) managementPreviewCanWrite(r *http.Request, route managementRoute, p principal) bool {
	if _, pg := srv.store.(*store.PGStore); !pg {
		grouping := route == managementGroupingRead || route == managementGroupingWrite
		return p.canWrite() && (!grouping || p.global && p.role == "admin")
	}
	switch route {
	case managementGroupingRead, managementGroupingWrite:
		return managementWriteCapability(r, srv.store, false, "catalog.write")
	case managementReleaseLifecycle, managementAttend:
		return managementWriteCapability(r, srv.store, false, "release.lifecycle")
	case managementRemoteInitiate, managementRemoteConfirm:
		return managementWriteCapability(r, srv.store, false, "remote_desktop.session.manage")
	case managementDeviceRead:
		if r.PathValue("device_id") != "" {
			// Device detail derives this compatibility header from its exact action list.
			return false
		}
		return managementWriteCapability(r, srv.store, false, "remote_desktop.session.manage")
	case managementRead:
		if taskID := r.PathValue("task_id"); taskID != "" {
			return srv.dashboardReleaseLifecycleAllowed(r, taskID)
		}
		if id := r.PathValue("device_id"); id != "" {
			switch {
			case strings.HasSuffix(r.URL.Path, "/"+dashboardRemoteDesktopAuditResource):
				return srv.dashboardExactWriteCapability(r, []string{id}, "device.read", "remote_desktop.session.manage")
			case strings.HasSuffix(r.URL.Path, "/release-batches"):
				return srv.dashboardExactWriteCapability(r, []string{id}, "device.read", "release.lifecycle")
			}
			return false
		}
		return managementWriteCapability(r, srv.store, false, "release.create")
	}
	return false
}

func (srv *Server) managementDevice(next http.HandlerFunc) http.HandlerFunc {
	preview := srv.managementPreview(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Value(managementCookieKey{}) == true {
			preview(w, r)
			return
		}
		next(w, r)
	}
}

func (srv *Server) handleManagementDraftFiles(w http.ResponseWriter, r *http.Request) {
	p := principalFromRequest(r)
	if _, ok := srv.store.(*store.PGStore); ok {
		access, ok := requestRBACScope(r)
		if !ok || access.route.Action != "release.create" || !access.scope.Allowed() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "未获创建发布的授权")
			return
		}
	} else if !requireWrite(w, p) {
		return
	}
	files, unavailable := srv.dashboardReleaseFiles(r, p)
	if unavailable {
		writeError(w, http.StatusServiceUnavailable, "CATALOG_UNAVAILABLE", "文件目录暂不可用")
		return
	}
	if files == nil {
		files = []dashboardReleaseFile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

func (srv *Server) handleManagementTask(w http.ResponseWriter, r *http.Request) {
	if data, ok := srv.dashboardTaskProjection(w, r); ok {
		data.AllowedActions = []string{}
		if _, pg := srv.store.(*store.PGStore); pg && w.Header().Get(managementWriteHeader) == "1" {
			data.AllowedActions = append(data.AllowedActions, "pause")
			if srv.dashboardReleaseWholeTaskActionAllowed(r, r.PathValue("task_id"), "operation.software_release.draft.create", "file.read") {
				data.AllowedActions = append(data.AllowedActions, "review_plan")
			}
		}
		writeJSON(w, http.StatusOK, data)
	}
}

func (srv *Server) handleManagementBatch(w http.ResponseWriter, r *http.Request) {
	srv.reportBatchDetail(w, r, true)
}

func (srv *Server) handleManagementDeviceBatches(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	rows, err := srv.store.GetDeviceBatches(deviceID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备批次范围暂不可验证")
		return
	}
	type deviceBatch struct {
		reportManagementBatchDevice
		TaskID       string `json:"task_id"`
		TaskName     string `json:"task_name"`
		TaskStatus   string `json:"task_status"`
		BatchNumber  int    `json:"batch_number"`
		TotalBatches int    `json:"total_batches"`
		IsSeedBatch  bool   `json:"is_seed_batch"`
	}
	visible := make([]deviceBatch, 0, len(rows))
	batchIDs := make([]string, 0, len(rows))
	tasks := make(map[string]*store.ReleaseTask)
	for _, row := range rows {
		batch, err := srv.store.GetReleaseBatchByID(row.BatchID)
		if err != nil || batch == nil {
			continue
		}
		task, checked := tasks[batch.TaskID]
		if !checked {
			task, err = srv.scopedReleaseTask(r, batch.TaskID)
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "发布范围暂不可验证")
				return
			}
			tasks[batch.TaskID] = task
		}
		if task == nil {
			continue
		}
		batchIDs = append(batchIDs, row.BatchID)
		visible = append(visible, deviceBatch{
			reportManagementBatchDevice: reportManagementBatchDevice{reportBatchDevice: *toReportBatchDevice(row)},
			TaskID:                      batch.TaskID,
			TaskName:                    task.Name,
			TaskStatus:                  task.Status,
			BatchNumber:                 batch.BatchNumber,
			TotalBatches:                task.TotalBatches,
			IsSeedBatch:                 batch.IsSeedBatch,
		})
	}
	reader, ok := srv.store.(store.ReleaseAttendanceReports)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "人工接管状态暂不可读取")
		return
	}
	attempts, err := reader.ListDeviceReleaseAttendances(r.Context(), deviceID, batchIDs)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "人工接管状态暂不可读取")
		return
	}
	now := time.Now()
	for i := range visible {
		visible[i].Attendance = attendanceProjection(attempts[visible[i].BatchID], now)
	}
	writeJSON(w, http.StatusOK, map[string]any{"batches": visible})
}
