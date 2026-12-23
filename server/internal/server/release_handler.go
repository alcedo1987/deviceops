// ============================================================
// release_handler.go - 升级任务 HTTP Handler
// ============================================================

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

// CreateReleaseRequest - 创建升级任务请求体
type CreateReleaseRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	FileID      string `json:"file_id"`
	FileType    string `json:"file_type"`
	UpgradeKind string `json:"upgrade_kind"`
	Target      struct {
		Type  string `json:"type"` // all / region / ids / label / tags
		Value string `json:"value"`
	} `json:"target"`
	Strategy             string `json:"strategy"` // manual
	BatchSize            int    `json:"batch_size"`
	BatchIntervalMinutes int    `json:"batch_interval_minutes"`
	// InstallArgs 非空 ⇒ 设备下载后静默安装(如 Windows `windows_app`);空 ⇒ 纯下载(APK/system 现状)。
	InstallArgs         string `json:"install_args"`
	InstallSuccessCodes string `json:"install_success_codes"`
	// 装前官方卸载(E4b,复装→fresh,可选);非空才下发对应平铺键到设备。
	PreUninstallCommand             string `json:"pre_uninstall_command"`
	PreUninstallWaitRegistryKeyGone string `json:"pre_uninstall_wait_registry_key_gone"`
	PreUninstallTimeoutSeconds      int    `json:"pre_uninstall_timeout_seconds"`
}

type pushBatchRequest struct {
	ConfirmTaskName string `json:"confirm_task_name"`
	SkipCanary      bool   `json:"skip_canary"`
}

type attendInstallRequest struct {
	AttendedTimeoutSeconds int             `json:"attended_timeout_seconds"`
	Revision               json.RawMessage `json:"revision"`
}

// handleCreateRelease - POST /api/v1/releases
func (srv *Server) handleCreateRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	srv.createRelease(w, r, false)
}

func (srv *Server) handleDashboardCreateRelease(w http.ResponseWriter, r *http.Request) {
	if !isDashboardReleaseCreate(r) {
		http.NotFound(w, r)
		return
	}
	srv.createRelease(w, r, true)
}

func (srv *Server) createRelease(w http.ResponseWriter, r *http.Request, dashboardDraft bool) {
	p := principalFromRequest(r)
	if !requireWrite(w, p) {
		return
	}
	var req CreateReleaseRequest
	if _, pg := srv.store.(*store.PGStore); pg {
		if _, ok := srv.operationBrowserActor(w, r); !ok || !readOperationJSON(w, r, &req) {
			return
		}
	} else if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "JSON_ERROR", fmt.Sprintf("解析请求体失败: %v", err))
		return
	}

	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "MISSING_NAME", "任务名称不能为空")
		return
	}
	if req.FileID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_FILE_ID", "file_id 不能为空")
		return
	}
	if req.FileType == "" {
		writeError(w, http.StatusBadRequest, "MISSING_FILE_TYPE", "file_type 不能为空")
		return
	}
	if req.BatchSize < 1 {
		req.BatchSize = 100
	}
	if req.Strategy == "" {
		req.Strategy = "manual"
	}

	f, err := srv.store.GetFileByID(req.FileID)
	if err != nil {
		fileNotFound(w)
		return
	}
	allowed, err := srv.releaseFileLinkAllowed(r, p, f)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "文件范围暂不可验证")
		return
	}
	if !allowed {
		fileNotFound(w)
		return
	}
	if req.FileType != f.FileType {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_TYPE", "file_type 与已登记文件不一致")
		return
	}
	if req.UpgradeKind != "" && !store.ValidFileUpgradeKind(req.UpgradeKind) {
		writeError(w, http.StatusBadRequest, "INVALID_UPGRADE_KIND", "升级类型须为 business_app 或 device_agent")
		return
	}
	if err := store.ValidateReleaseFileBinding(f, req.UpgradeKind); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_FILE_PURPOSE", "文件用途不适用于此发布任务")
		return
	}
	if isWindowsZIP(req.FileType, f.FileName) && strings.TrimSpace(req.InstallArgs) != "" {
		writeError(w, http.StatusBadRequest, "ZIP_INSTALL_UNSUPPORTED", "Windows ZIP 包仅支持下载")
		return
	}

	// 查询目标设备
	var deviceIDs []string
	switch req.Target.Type {
	case "region":
		if strings.TrimSpace(req.Target.Value) == "" {
			writeError(w, http.StatusBadRequest, "INVALID_TARGET", "region target value 不能为空")
			return
		}
		deviceIDs, err = srv.deviceIDsByFilter(device.DeviceFilters{Region: req.Target.Value})
	case "ids":
		ids := strings.Split(req.Target.Value, ",")
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id != "" {
				deviceIDs = append(deviceIDs, id)
			}
		}
	case "label":
		labels, parseErr := parseLabelTarget(req.Target.Value)
		if parseErr != nil || len(labels) == 0 {
			writeError(w, http.StatusBadRequest, "INVALID_TARGET", "label target 需要有效的键和值")
			return
		}
		deviceIDs, err = srv.deviceIDsByFilter(device.DeviceFilters{LabelFilters: labels})
	case "tags":
		tags := parseCSV(req.Target.Value)
		if len(tags) == 0 {
			writeError(w, http.StatusBadRequest, "INVALID_TARGET", "tags target value 不能为空")
			return
		}
		deviceIDs, err = srv.deviceIDsByFilter(device.DeviceFilters{Tags: tags})
	case "", "all":
		deviceIDs, err = srv.store.GetOnlineDeviceIDs()
	default:
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "目标类型无效")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DEVICE_QUERY_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}

	deviceIDs = store.SortedUniqueStrings(deviceIDs)
	if len(deviceIDs) == 0 {
		writeError(w, http.StatusBadRequest, "NO_DEVICES", "没有找到符合条件的设备")
		return
	}
	target := store.ReleaseTarget{Type: req.Target.Type, Value: req.Target.Value}
	seedIDs, err := srv.store.FindSuperSeeds(target)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "种子目标暂不可验证")
		return
	}
	seedIDs = store.SortedUniqueStrings(seedIDs)
	// Resolve the full seed candidate set once. LAN affinity can only narrow it
	// later. Nothing is persisted or prefetched if any candidate is out of scope.
	for _, ids := range [][]string{deviceIDs, seedIDs} {
		for _, id := range ids {
			ok, err := srv.releaseFileTargetAllowed(r, p, f, id)
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "发布目标暂不可验证")
				return
			}
			if !ok {
				writeError(w, http.StatusForbidden, "FORBIDDEN", "文件分区或调用者范围未覆盖全部发布目标")
				return
			}
		}
	}

	// 计算批次
	totalBatches := 1 + (len(deviceIDs)-1)/req.BatchSize
	taskID := uuid.New().String()

	// 获取创建者
	createdBy := r.Header.Get("X-Upload-By")
	if dashboardDraft {
		createdBy = UserFromContext(r).Username
	} else if createdBy == "" {
		createdBy = "api"
	}

	// 创建任务
	task := &store.ReleaseTask{
		TaskID:                          taskID,
		Name:                            req.Name,
		Description:                     req.Description,
		FileID:                          req.FileID,
		FileType:                        req.FileType,
		UpgradeKind:                     req.UpgradeKind,
		InstallArgs:                     strings.TrimSpace(req.InstallArgs),
		InstallSuccessCodes:             strings.TrimSpace(req.InstallSuccessCodes),
		PreUninstallCommand:             strings.TrimSpace(req.PreUninstallCommand),
		PreUninstallWaitRegistryKeyGone: strings.TrimSpace(req.PreUninstallWaitRegistryKeyGone),
		PreUninstallTimeoutSeconds:      req.PreUninstallTimeoutSeconds,
		Strategy:                        req.Strategy,
		BatchIntervalMinutes:            req.BatchIntervalMinutes,
		TotalBatches:                    totalBatches,
		BatchSize:                       req.BatchSize,
		Status:                          "draft",
		CreatedBy:                       createdBy,
		TotalDevices:                    len(deviceIDs),
		PendingDevices:                  len(deviceIDs),
	}

	// 切分批次
	batches := make([]*store.ReleaseBatch, 0, totalBatches)
	batchDeviceMap := make(map[string][]string) // batchID -> deviceIDs
	for i := 0; i < totalBatches; i++ {
		batchID := uuid.New().String()
		start := i * req.BatchSize
		end := start + min(req.BatchSize, len(deviceIDs)-start)
		batchDeviceIDs := deviceIDs[start:end]

		batch := &store.ReleaseBatch{
			TaskID:               taskID,
			BatchID:              batchID,
			BatchNumber:          i + 1,
			Status:               "pending",
			Strategy:             req.Strategy,
			BatchIntervalMinutes: req.BatchIntervalMinutes,
			TotalDevices:         len(batchDeviceIDs),
			PendingDevices:       len(batchDeviceIDs),
		}
		batches = append(batches, batch)
		batchDeviceMap[batchID] = batchDeviceIDs
	}

	seedIDs, err = srv.selectReleaseDraftSeeds(r.Context(), deviceIDs, seedIDs)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "种子位置暂不可验证")
		return
	}
	if len(seedIDs) > 0 {
		seedBatch := &store.ReleaseBatch{
			TaskID: taskID, BatchID: uuid.NewString(), BatchNumber: store.SeedBatchNumber,
			Status: "pending", Strategy: store.SeedBatchStrategy, TotalDevices: len(seedIDs),
			PendingDevices: len(seedIDs), IsSeedBatch: true,
		}
		batches = append(batches, seedBatch)
		batchDeviceMap[seedBatch.BatchID] = seedIDs
	}
	if err := srv.persistReleaseDraft(r.Context(), task, batches, batchDeviceMap); err != nil {
		if errors.Is(err, store.ErrInvalidReleaseFileBinding) {
			writeError(w, http.StatusBadRequest, "INVALID_FILE_PURPOSE", "文件用途不适用于此发布任务")
			return
		}
		log.Printf("[Release] 创建发布草稿失败: %v", err)
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "创建发布草稿失败")
		return
	}

	log.Printf("[Release] 创建升级任务: task_id=%s name=%s devices=%d batches=%d file=%s",
		taskID, req.Name, len(deviceIDs), totalBatches, f.FileName)

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"task_id":       taskID,
		"name":          req.Name,
		"total_devices": len(deviceIDs),
		"total_batches": totalBatches,
		"file_name":     f.FileName,
		"status":        "draft",
	})
}

func (srv *Server) persistReleaseDraft(ctx context.Context, task *store.ReleaseTask, batches []*store.ReleaseBatch, members map[string][]string) error {
	if drafts, ok := srv.store.(store.ReleaseDraftStore); ok {
		return drafts.CreateReleaseDraft(ctx, task, batches, members)
	}
	if err := srv.store.CreateReleaseTask(task); err != nil {
		return err
	}
	if err := srv.store.CreateReleaseBatches(task.TaskID, batches); err != nil {
		return err
	}
	for _, batch := range batches {
		if err := srv.store.CreateReleaseBatchDevices(batch.BatchID, members[batch.BatchID], task.FileID); err != nil {
			return err
		}
	}
	return nil
}

func (srv *Server) selectReleaseDraftSeeds(ctx context.Context, deviceIDs, seeds []string) ([]string, error) {
	if len(seeds) == 0 {
		return nil, nil
	}
	targetLAN := make(map[string]bool)
	for _, id := range deviceIDs {
		labels, err := srv.store.ListDeviceLabels(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, label := range labels {
			if label.Key == "lan" {
				targetLAN[label.Value] = true
			}
		}
	}
	if len(targetLAN) == 0 {
		return seeds, nil
	}
	selected := make([]string, 0, len(seeds))
	for _, id := range seeds {
		labels, err := srv.store.ListDeviceLabels(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, label := range labels {
			if label.Key == "lan" && targetLAN[label.Value] {
				selected = append(selected, id)
				break
			}
		}
	}
	if len(selected) == 0 {
		return seeds, nil
	}
	return selected, nil
}

func (srv *Server) deviceIDsByFilter(filters device.DeviceFilters) ([]string, error) {
	filters.Status = device.StatusOnline
	devices, err := srv.store.ListDevices(filters)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(devices))
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	return ids, nil
}

func parseLabelTarget(raw string) (map[string]string, error) {
	labels := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || key == "" || value == "" {
			return nil, fmt.Errorf("label target value 必须是 key=value[,key=value...]")
		}
		labels[key] = value
	}
	if len(labels) == 0 {
		return nil, fmt.Errorf("label target value 不能为空")
	}
	return labels, nil
}

func parseCSV(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

// handleListReleases - GET /api/v1/releases
func (srv *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}

	status := r.URL.Query().Get("status")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	tasks, total, err := srv.scopedReleaseTasks(r, status, page, pageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询任务失败: %v", err))
		return
	}

	var taskList []map[string]interface{}
	for _, t := range tasks {
		progress := 0.0
		if t.TotalDevices > 0 {
			progress = float64(t.SucceededDevices+t.FailedDevices) / float64(t.TotalDevices) * 100
		}
		taskList = append(taskList, map[string]interface{}{
			"task_id":           t.TaskID,
			"name":              t.Name,
			"file_type":         t.FileType,
			"status":            t.Status,
			"strategy":          t.Strategy,
			"total_devices":     t.TotalDevices,
			"succeeded_devices": t.SucceededDevices,
			"failed_devices":    t.FailedDevices,
			"progress":          fmt.Sprintf("%.1f%%", progress),
			"created_by":        t.CreatedBy,
			"created_at":        t.CreatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"tasks":     taskList,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// handleGetRelease - GET /api/v1/releases/{task_id}
func (srv *Server) handleGetRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}

	taskID := extractPathVar(r.URL.Path, 4) // /api/v1/releases/{task_id}
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_TASK_ID", "缺少 task_id")
		return
	}

	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID))
		return
	}

	progress := 0.0
	if task.TotalDevices > 0 {
		progress = float64(task.SucceededDevices+task.FailedDevices) / float64(task.TotalDevices) * 100
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"task_id":                              task.TaskID,
		"name":                                 task.Name,
		"description":                          task.Description,
		"file_id":                              task.FileID,
		"file_type":                            task.FileType,
		"install_args":                         task.InstallArgs,
		"install_success_codes":                task.InstallSuccessCodes,
		"pre_uninstall_command":                task.PreUninstallCommand,
		"pre_uninstall_wait_registry_key_gone": task.PreUninstallWaitRegistryKeyGone,
		"pre_uninstall_timeout_seconds":        task.PreUninstallTimeoutSeconds,
		"status":                               task.Status,
		"strategy":                             task.Strategy,
		"total_batches":                        task.TotalBatches,
		"batch_size":                           task.BatchSize,
		"total_devices":                        task.TotalDevices,
		"pending_devices":                      task.PendingDevices,
		"downloading_devices":                  task.DownloadingDevices,
		"installing_devices":                   task.InstallingDevices,
		"succeeded_devices":                    task.SucceededDevices,
		"failed_devices":                       task.FailedDevices,
		"cancelled_devices":                    task.CancelledDevices,
		"progress":                             fmt.Sprintf("%.1f%%", progress),
		"created_by":                           task.CreatedBy,
		"created_at":                           task.CreatedAt,
		"started_at":                           task.StartedAt,
		"completed_at":                         task.CompletedAt,
		"paused_at":                            task.PausedAt,
	})
}

func releaseLifecyclePathValue(r *http.Request, key string, legacySegment int) string {
	if id := r.PathValue(key); id != "" {
		return id
	}
	// Direct callers of the older handlers do not pass through ServeMux.
	if strings.HasPrefix(r.URL.Path, "/api/v1/releases/") {
		return extractPathVar(r.URL.Path, legacySegment)
	}
	return ""
}

// handleStartRelease - POST /api/v1/releases/{task_id}/start
func (srv *Server) handleStartRelease(w http.ResponseWriter, r *http.Request) {
	if _, ok := srv.store.(*store.PGStore); ok {
		srv.handleReviewedReleasePlan(w, r, store.OperationReleaseStart)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	if !requireWrite(w, principalFromRequest(r)) { // RBAC(RV-20260605-26):operator+
		return
	}

	taskID := releaseLifecyclePathValue(r, "task_id", 4)
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_TASK_ID", "缺少 task_id")
		return
	}

	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID))
		return
	}

	if task.Status != "draft" && task.Status != "paused" {
		writeError(w, http.StatusBadRequest, "INVALID_STATUS", fmt.Sprintf("任务状态不能启动: %s", task.Status))
		return
	}

	now := time.Now()
	task.Status = "running"
	task.StartedAt = &now

	if err := srv.store.UpdateReleaseTask(task); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("更新任务失败: %v", err))
		return
	}

	log.Printf("[Release] 任务已启动: task_id=%s", taskID)
	writeJSON(w, http.StatusOK, map[string]interface{}{"task_id": taskID, "status": "running"})
}

// handlePauseRelease - POST /api/v1/releases/{task_id}/pause
func (srv *Server) handlePauseRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	if !requireWrite(w, principalFromRequest(r)) { // RBAC(RV-20260605-26):operator+
		return
	}

	taskID := releaseLifecyclePathValue(r, "task_id", 4)
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_TASK_ID", "缺少 task_id")
		return
	}

	if pg, ok := srv.store.(*store.PGStore); ok {
		if err := pg.PauseReleaseOperation(r.Context(), taskID, principalFromRequest(r).id); err != nil {
			writeReleaseOperationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"task_id": taskID, "status": "paused"})
		return
	}

	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID))
		return
	}

	if task.Status != "running" {
		writeError(w, http.StatusBadRequest, "INVALID_STATUS", fmt.Sprintf("任务状态不能暂停: %s", task.Status))
		return
	}

	now := time.Now()
	task.Status = "paused"
	task.PausedAt = &now

	if err := srv.store.UpdateReleaseTask(task); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("更新任务失败: %v", err))
		return
	}

	log.Printf("[Release] 任务已暂停: task_id=%s", taskID)
	writeJSON(w, http.StatusOK, map[string]interface{}{"task_id": taskID, "status": "paused"})
}

// handleResumeRelease - POST /api/v1/releases/{task_id}/resume
func (srv *Server) handleResumeRelease(w http.ResponseWriter, r *http.Request) {
	if _, ok := srv.store.(*store.PGStore); ok {
		srv.handleReviewedReleasePlan(w, r, store.OperationReleaseResume)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	if !requireWrite(w, principalFromRequest(r)) { // RBAC(RV-20260605-26):operator+
		return
	}

	taskID := releaseLifecyclePathValue(r, "task_id", 4)
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_TASK_ID", "缺少 task_id")
		return
	}

	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID))
		return
	}

	if task.Status != "paused" {
		writeError(w, http.StatusBadRequest, "INVALID_STATUS", fmt.Sprintf("任务状态不能恢复: %s", task.Status))
		return
	}

	task.Status = "running"

	if err := srv.store.UpdateReleaseTask(task); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("更新任务失败: %v", err))
		return
	}

	log.Printf("[Release] 任务已恢复: task_id=%s", taskID)
	writeJSON(w, http.StatusOK, map[string]interface{}{"task_id": taskID, "status": "running"})
}

// handleListBatches - GET /api/v1/releases/{task_id}/batches
func (srv *Server) handleListBatches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}

	taskID := extractPathVar(r.URL.Path, 4) // /api/v1/releases/{task_id}/batches
	if taskID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_TASK_ID", "缺少 task_id")
		return
	}

	batches, err := srv.store.GetReleaseBatches(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询批次失败: %v", err))
		return
	}

	var batchList []map[string]interface{}
	for _, b := range batches {
		if b.IsSeedBatch {
			continue
		}
		progress := 0.0
		if b.TotalDevices > 0 {
			progress = float64(b.SucceededDevices+b.FailedDevices) / float64(b.TotalDevices) * 100
		}
		batchList = append(batchList, map[string]interface{}{
			"batch_id":          b.BatchID,
			"batch_number":      b.BatchNumber,
			"status":            b.Status,
			"total_devices":     b.TotalDevices,
			"succeeded_devices": b.SucceededDevices,
			"failed_devices":    b.FailedDevices,
			"cancelled_devices": b.CancelledDevices,
			"progress":          fmt.Sprintf("%.1f%%", progress),
			"created_at":        b.CreatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"task_id": taskID,
		"batches": batchList,
	})
}

// handlePushBatch - POST /api/v1/releases/{task_id}/batches/{batch_id}/push
// 向批次内所有 pending 设备推送 download_ready 命令
func (srv *Server) handlePushBatch(w http.ResponseWriter, r *http.Request) {
	if pg, ok := srv.store.(*store.PGStore); ok {
		srv.handleReviewedReleasePush(w, r, pg)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	if !requireWrite(w, principalFromRequest(r)) { // RBAC(RV-20260605-26):operator+
		return
	}

	taskID := releaseLifecyclePathValue(r, "task_id", 4)
	batchID := releaseLifecyclePathValue(r, "batch_id", 6)
	if taskID == "" || batchID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "缺少 task_id 或 batch_id")
		return
	}

	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID))
		return
	}

	if task.Status != "running" {
		writeError(w, http.StatusBadRequest, "INVALID_STATUS", fmt.Sprintf("任务未运行: %s", task.Status))
		return
	}

	pushReq, err := parsePushBatchRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "JSON_ERROR", fmt.Sprintf("解析请求体失败: %v", err))
		return
	}
	isInstallRelease := strings.TrimSpace(task.InstallArgs) != ""
	if isInstallRelease && pushReq.ConfirmTaskName != task.Name {
		writeError(w, http.StatusBadRequest, "INSTALL_CONFIRM_REQUIRED", "安装型 release 需二次确认:请回带 confirm_task_name=<任务名>")
		return
	}

	file, err := srv.store.GetFileByID(task.FileID)
	if err != nil {
		writeError(w, http.StatusNotFound, "FILE_NOT_FOUND", fmt.Sprintf("文件不存在: %s", task.FileID))
		return
	}
	if file == nil || file.Purpose == store.FilePurposeOTAFirmware {
		fileNotFound(w)
		return
	}
	if isInstallRelease && isWindowsZIP(task.FileType, file.FileName) {
		writeError(w, http.StatusBadRequest, "ZIP_INSTALL_UNSUPPORTED", "Windows ZIP 包仅支持下载")
		return
	}

	batches, err := srv.store.GetReleaseBatches(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询批次失败: %v", err))
		return
	}

	var targetBatch *store.ReleaseBatch
	for _, b := range batches {
		if b.BatchID == batchID {
			targetBatch = b
			break
		}
	}
	if targetBatch == nil {
		writeError(w, http.StatusNotFound, "BATCH_NOT_FOUND", fmt.Sprintf("批次不存在: %s", batchID))
		return
	}
	if isInstallRelease && !pushReq.SkipCanary {
		ready, err := srv.installCanaryReady(targetBatch, batches)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询灰度状态失败: %v", err))
			return
		}
		if !ready {
			writeError(w, http.StatusConflict, "CANARY_NOT_READY", "灰度未就绪:上一批尚无设备装成,确认继续请带 skip_canary=true / CLI --skip-canary")
			return
		}
	}

	// 获取 pending 设备
	devices, _, err := srv.store.GetReleaseBatchDevices(batchID, "pending", 1, 9999)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}

	if len(devices) == 0 {
		writeError(w, http.StatusBadRequest, "NO_PENDING_DEVICES", "没有待推送的设备")
		return
	}

	cfg, err := srv.store.GetRateLimitConfig(r.Context())
	maxConcurrentPushes := cfg.MaxConcurrentPushes
	if err != nil {
		log.Printf("[PushBatch] 读取推送并发配置失败，使用默认值: %v", err)
	}
	if maxConcurrentPushes <= 0 {
		maxConcurrentPushes = 50
	}

	// 获取 Commander（通过全局实例）
	commander := store.GetCommanderInstance()

	// 向每个设备发送 download_ready 命令
	var (
		successCount int
		failCount    int
		skippedCount int
		mu           sync.Mutex
		wg           sync.WaitGroup
		sem          = make(chan struct{}, maxConcurrentPushes)
	)
	now := time.Now()

	countResult := func(result pushBatchDeviceResult) {
		if result.success {
			successCount++
		} else {
			failCount++
			if result.skipped {
				skippedCount++
			}
		}
	}
	if _, pg := srv.store.(*store.PGStore); pg {
		// Request-scope transactions may share one connection.
		for _, dev := range devices {
			countResult(srv.pushBatchDevice(r, "release.lifecycle", batchID, task, file, dev, commander))
		}
	} else {
		for _, dev := range devices {
			dev := dev
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()

				result := srv.pushBatchDevice(r, "release.lifecycle", batchID, task, file, dev, commander)
				mu.Lock()
				defer mu.Unlock()
				countResult(result)
			}()
		}
		wg.Wait()
	}

	// 更新批次状态
	targetBatch.Status = "pushing"
	targetBatch.StartedAt = &now
	srv.store.UpdateReleaseBatch(targetBatch)

	log.Printf("[PushBatch] 推送完成: batch_id=%s success=%d fail=%d skipped=%d",
		batchID, successCount, failCount, skippedCount)

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"batch_id":      batchID,
		"total_devices": len(devices),
		"success_count": successCount,
		"fail_count":    failCount,
		"skipped_count": skippedCount,
	})
}

func parsePushBatchRequest(r *http.Request) (pushBatchRequest, error) {
	var req pushBatchRequest
	if r.Body == nil || r.Body == http.NoBody {
		return req, nil
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		if err == io.EOF {
			return req, nil
		}
		return req, err
	}
	return req, nil
}

func (srv *Server) installCanaryReady(targetBatch *store.ReleaseBatch, batches []*store.ReleaseBatch) (bool, error) {
	firstBatchNumber := 0
	for _, b := range batches {
		if b == nil || b.IsSeedBatch {
			continue
		}
		if firstBatchNumber == 0 || b.BatchNumber < firstBatchNumber {
			firstBatchNumber = b.BatchNumber
		}
	}
	if firstBatchNumber == 0 || targetBatch.BatchNumber == firstBatchNumber {
		return true, nil
	}

	earlier := make([]*store.ReleaseBatch, 0, len(batches))
	for _, b := range batches {
		if b != nil && !b.IsSeedBatch && b.BatchNumber < targetBatch.BatchNumber {
			earlier = append(earlier, b)
		}
	}
	sort.Slice(earlier, func(i, j int) bool {
		return earlier[i].BatchNumber < earlier[j].BatchNumber
	})
	for _, b := range earlier {
		// 现有 store 只有按单一 status 查询批次设备的接口；安装型灰度只认 installed/succeeded,
		// 不把纯下载终态 downloaded 计入“装成”。
		for _, status := range []string{"installed", "succeeded"} {
			installed, _, err := srv.store.GetReleaseBatchDevices(b.BatchID, status, 1, 1)
			if err != nil {
				return false, err
			}
			if len(installed) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

type pushBatchDeviceResult struct {
	success bool
	skipped bool
}

func windowsPackageExt(fileType, name string) string {
	if fileType != "windows_app" || strings.ContainsAny(name, "/\\:") || strings.ContainsFunc(name, unicode.IsControl) {
		return ""
	}
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".exe", ".msi", ".zip":
		return ext
	default:
		return ""
	}
}

func isWindowsZIP(fileType, name string) bool {
	return fileType == "windows_app" && strings.EqualFold(filepath.Ext(name), ".zip")
}

func (srv *Server) pushBatchDevice(r *http.Request, action, batchID string, task *store.ReleaseTask, file *store.File, dev *store.ReleaseBatchDevice, commander store.Commander) pushBatchDeviceResult {
	if srv.circuitBreaker != nil && !srv.circuitBreaker.AllowDevice(dev.DeviceID) {
		log.Printf("[PushBatch] 设备熔断 Open，跳过推送: device_id=%s batch_id=%s", dev.DeviceID, batchID)
		return pushBatchDeviceResult{skipped: true}
	}
	deviceFacts, err := srv.store.GetDevice(dev.DeviceID)
	if err != nil {
		log.Printf("[PushBatch] capability facts 查询失败，保留 pending: device=%s batch=%s err=%v", dev.DeviceID, batchID, err)
		return pushBatchDeviceResult{}
	}
	actions := []capability.Action{capability.ActionReleaseDownload}
	if strings.TrimSpace(task.InstallArgs) != "" {
		actions = append(actions, capability.ActionReleaseInstallSilent)
	}
	for _, action := range actions {
		decision, allowed, err := evaluateLifecycleAction(deviceFacts, action)
		if err != nil {
			log.Printf("[PushBatch] capability policy 失败，保留 pending: device=%s batch=%s action=%s err=%v", dev.DeviceID, batchID, action, err)
			return pushBatchDeviceResult{}
		}
		if !allowed {
			log.Printf("[PushBatch] capability 拒绝: device=%s batch=%s action=%s reason=%s", dev.DeviceID, batchID, action, decision.Reason)
			if err := terminalizeReleaseCapabilityDeny(srv.store, dev.DeviceID, action, fmt.Sprintf(`{"batch_id":%q}`, batchID), decision.Reason); err != nil {
				log.Printf("[PushBatch] capability deny 收口失败，保留原状态: device=%s batch=%s action=%s err=%v", dev.DeviceID, batchID, action, err)
				return pushBatchDeviceResult{}
			}
			return pushBatchDeviceResult{skipped: true}
		}
	}

	torrentURL := srv.ensureFileTorrent(file)

	// 构建 download_ready payload
	payload := map[string]interface{}{
		"batch_id":     batchID,
		"file_id":      file.FileID,
		"file_type":    task.FileType,
		"download_url": file.HTTPURL,
		"sha256":       file.SHA256,
		"file_size":    file.FileSize,
		"torrent_url":  torrentURL,
		"magnet_uri":   "",
	}
	if ext := windowsPackageExt(task.FileType, file.FileName); ext != "" {
		payload["package_ext"] = ext
	}
	// 安装型 release(如 Windows windows_app):带上静默安装参数,设备下载后续装。
	// install_args 空 ⇒ 不加这两个 key ⇒ 设备走纯下载(APK/system 现状不变)。
	if strings.TrimSpace(task.InstallArgs) != "" {
		payload["install_args"] = task.InstallArgs
		successCodes := strings.TrimSpace(task.InstallSuccessCodes)
		if successCodes == "" {
			successCodes = "0"
		}
		payload["install_success_codes"] = successCodes
	}
	// 装前官方卸载(E4b):command 非空才下发平铺键(键名逐字对齐 device 端 E4 解析)。
	// command 空 ⇒ 不加任何 pre_uninstall 键 ⇒ 设备走原样 fresh/试静默(现状不变)。
	if strings.TrimSpace(task.PreUninstallCommand) != "" {
		payload["pre_uninstall_command"] = task.PreUninstallCommand
		if key := strings.TrimSpace(task.PreUninstallWaitRegistryKeyGone); key != "" {
			payload["pre_uninstall_wait_registry_key_gone"] = key
		}
		if task.PreUninstallTimeoutSeconds > 0 {
			payload["pre_uninstall_timeout_seconds"] = task.PreUninstallTimeoutSeconds
		}
	}
	payloadJSON, _ := json.Marshal(payload)

	cmd := device.Command{
		ID:             fmt.Sprintf("CMD-%s", uuid.New().String()),
		CommandID:      uuid.New().String(),
		DeviceID:       dev.DeviceID,
		CommandType:    "download_ready",
		PayloadJSON:    string(payloadJSON),
		Status:         device.CommandStatusPending,
		TimeoutSeconds: 3600, // 1小时下载超时
		IssuedAt:       time.Now().UnixMilli(),
		CreatedBy:      "release-push",
	}

	if pg, ok := srv.store.(*store.PGStore); ok {
		if err := pg.QueueAuthorizedCommand(r.Context(), cmd, action, commandActor(r), evaluateAuthorizedCommand); err != nil {
			log.Printf("[PushBatch] 创建设备 %s 已授权指令失败: %v", dev.DeviceID, err)
			return pushBatchDeviceResult{}
		}
		// A queued command reaches the device only through a carrier that
		// can authenticate the connection and commit the dispatch claim.
		return pushBatchDeviceResult{success: true}
	}
	if err := srv.store.CreateCommand(cmd); err != nil {
		log.Printf("[PushBatch] 创建设备 %s 指令失败: %v", dev.DeviceID, err)
		return pushBatchDeviceResult{}
	}

	// 检查设备是否在线（gRPC CommandStream）
	if srv.connMgr != nil && srv.connMgr.IsDeviceOnline(dev.DeviceID) {
		delivery := commander.SendCommandResult(dev.DeviceID, cmd)
		switch delivery.Status {
		case store.CommandDeliverySent:
			if _, err := srv.store.MarkReleaseBatchDeviceReadyIfDeliverable(dev.DeviceID, batchID); err != nil {
				log.Printf("[PushBatch] 指令已发送但 READY CAS 失败: device=%s batch=%s err=%v", dev.DeviceID, batchID, err)
			}
			return pushBatchDeviceResult{success: true}
		case store.CommandDeliveryPolicyDenied:
			return pushBatchDeviceResult{skipped: true}
		case store.CommandDeliveryInternalError:
			log.Printf("[PushBatch] 投递内部错误，保留 pending: device=%s batch=%s err=%v", dev.DeviceID, batchID, delivery.Err)
			return pushBatchDeviceResult{}
		case store.CommandDeliveryTransportUnavailable:
			return pushBatchDeviceResult{}
		default:
			log.Printf("[PushBatch] 未知投递结果，保留 pending: device=%s batch=%s status=%s", dev.DeviceID, batchID, delivery.Status)
			return pushBatchDeviceResult{}
		}
	}

	// 新建 command/release 原本就是可重试状态；离线时不做无条件 pending 回写。
	return pushBatchDeviceResult{}
}

// handleAttendInstall - POST /api/v1/releases/{task_id}/batches/{batch_id}/devices/{device_id}/attend-install
// needs_attended 设备的正式人工接管入口:下发 install_attended,前端随后打开 VNC。
func (srv *Server) handleAttendInstall(w http.ResponseWriter, r *http.Request) {
	if _, ok := srv.store.(*store.PGStore); ok {
		srv.handleReviewedReleaseAttendance(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	if !requireWrite(w, principalFromRequest(r)) {
		return
	}

	taskID := r.PathValue("task_id")
	batchID := r.PathValue("batch_id")
	deviceID := r.PathValue("device_id")
	if taskID == "" || batchID == "" || deviceID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "缺少 task_id / batch_id / device_id")
		return
	}

	dashboard := dashboardManagementRoute(r) == managementAttend
	var req attendInstallRequest
	if r.Body != nil && r.Body != http.NoBody {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeError(w, http.StatusBadRequest, "JSON_ERROR", fmt.Sprintf("解析请求体失败: %v", err))
			return
		}
	}
	if req.AttendedTimeoutSeconds <= 0 {
		req.AttendedTimeoutSeconds = 3600
	}
	var expected *time.Time
	if dashboard && (json.Unmarshal(req.Revision, &expected) != nil || expected == nil || req.AttendedTimeoutSeconds != 3600) {
		writeError(w, http.StatusBadRequest, "INVALID_ATTEND_REQUEST", "需要当前设备批次修订及默认接管窗口")
		return
	}

	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil {
		writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", fmt.Sprintf("任务不存在: %s", taskID))
		return
	}
	batch, err := srv.store.GetReleaseBatchByID(batchID)
	if err != nil {
		writeError(w, http.StatusNotFound, "BATCH_NOT_FOUND", fmt.Sprintf("批次不存在: %s", batchID))
		return
	}
	if batch.TaskID != task.TaskID {
		writeError(w, http.StatusBadRequest, "BATCH_TASK_MISMATCH", "批次不属于该任务")
		return
	}
	dev, err := srv.store.GetReleaseBatchDevice(batchID, deviceID)
	if err != nil || dev == nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", fmt.Sprintf("批次设备不存在: %s", deviceID))
		return
	}
	reader, ok := srv.store.(store.ReleaseAttendanceReader)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "接管状态暂不可验证")
		return
	}
	current, err := reader.GetReleaseAttendance(r.Context(), batchID, deviceID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "接管状态暂不可验证")
		return
	}
	if current != nil && current.InFlight() {
		if current.State == store.ReleaseAttendanceDeliveryUnknown || time.Now().After(current.ExpiresAt) {
			writeAttendanceDeliveryUnknown(w, current)
		} else {
			writeError(w, http.StatusConflict, "ATTEND_BUSY", "该设备批次正在接管，请核对最新状态")
		}
		return
	}
	if dashboard && (!expected.Equal(dev.UpdatedAt) || dev.Status != store.ReleaseDeviceStatusNeedsAttended) {
		writeError(w, http.StatusConflict, "ATTEND_REVISION_CHANGED", "设备批次状态已变更，请刷新后重新核对")
		return
	}
	if dev.Status != store.ReleaseDeviceStatusNeedsAttended {
		writeError(w, http.StatusBadRequest, "INVALID_STATUS", fmt.Sprintf("设备状态不是需人工接管: %s", dev.Status))
		return
	}
	file, err := srv.store.GetFileByID(task.FileID)
	if err != nil || file == nil || file.Purpose == store.FilePurposeOTAFirmware {
		fileNotFound(w)
		return
	}
	var packageExt string
	if task.FileType == "windows_app" {
		if isWindowsZIP(task.FileType, file.FileName) {
			writeError(w, http.StatusBadRequest, "ZIP_INSTALL_UNSUPPORTED", "Windows ZIP 包仅支持下载")
			return
		}
		packageExt = windowsPackageExt(task.FileType, file.FileName)
	}
	if batch.IsSeedBatch || batch.Status != "pushing" || task.Status != "running" {
		writeError(w, http.StatusConflict, "ATTEND_INELIGIBLE", "当前发布批次不可接管")
		return
	}
	if srv.connMgr == nil || !srv.connMgr.IsDeviceOnline(deviceID) {
		writeError(w, http.StatusConflict, "DEVICE_OFFLINE", fmt.Sprintf("设备 %s 不在线", deviceID))
		return
	}
	deviceFacts, err := srv.store.GetDevice(deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "查询设备 capability 失败")
		return
	}
	decision, allowed, err := evaluateLifecycleAction(deviceFacts, capability.ActionReleaseInstallAttended)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "评估设备 capability 失败")
		return
	}
	if !allowed {
		if err := terminalizeReleaseCapabilityDeny(srv.store, deviceID, capability.ActionReleaseInstallAttended, fmt.Sprintf(`{"batch_id":%q}`, batchID), decision.Reason); err != nil {
			writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "收口设备 capability 拒绝失败")
			return
		}
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "COMMAND_UNSUPPORTED", "reason": decision.Reason,
			"device_id": deviceID, "action": decision.Action,
		})
		return
	}

	payload := map[string]interface{}{
		"batch_id":                 batchID,
		"file_id":                  task.FileID,
		"file_type":                task.FileType,
		"install_success_codes":    strings.TrimSpace(task.InstallSuccessCodes),
		"attended_timeout_seconds": req.AttendedTimeoutSeconds,
	}
	if packageExt != "" {
		payload["package_ext"] = packageExt
	}
	payloadJSON, _ := json.Marshal(payload)
	cmdID := "attend-install-" + uuid.NewString()
	now := time.Now()
	cmd := &v1.Command{
		DeviceId:       deviceID,
		CommandId:      cmdID,
		CommandType:    "install_attended",
		PayloadJson:    string(payloadJSON),
		IssuedAt:       now.UnixMilli(),
		TimeoutSeconds: int64(req.AttendedTimeoutSeconds),
	}
	actor := UserFromContext(r)
	attempt, err := srv.store.ReserveReleaseAttendance(r.Context(), store.ReleaseAttendanceReservation{
		TaskID: taskID, BatchID: batchID, DeviceID: deviceID, FileID: task.FileID, CommandID: cmdID,
		ActorID: actor.ID, ActorName: actor.Username, Revision: expected, RequestedAt: now,
		ExpiresAt: now.Add(time.Duration(req.AttendedTimeoutSeconds) * time.Second),
	})
	switch {
	case errors.Is(err, store.ErrReleaseAttendanceBusy):
		writeError(w, http.StatusConflict, "ATTEND_BUSY", "该设备批次正在接管，请核对最新状态")
		return
	case errors.Is(err, store.ErrReleaseAttendanceDeliveryUnknown):
		writeAttendanceDeliveryUnknown(w, attempt)
		return
	case errors.Is(err, store.ErrReleaseAttendanceRevision):
		writeError(w, http.StatusConflict, "ATTEND_REVISION_CHANGED", "设备批次状态已变更，请刷新后重新核对")
		return
	case errors.Is(err, store.ErrReleaseAttendanceIneligible):
		writeError(w, http.StatusConflict, "ATTEND_INELIGIBLE", "当前发布批次不可接管")
		return
	case err != nil:
		log.Printf("[AttendInstall] 保存接管申请失败: task=%s batch=%s device=%s err=%v", taskID, batchID, deviceID, err)
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "接管申请暂不可保存")
		return
	}

	delivery := deliverAttendedInstall(srv.store, srv.connMgr, cmd)
	state, resultCode := store.ReleaseAttendanceDispatchFailed, "CAPABILITY_RECHECK_FAILED"
	switch delivery.Status {
	case store.CommandDeliverySent:
		state, resultCode = store.ReleaseAttendanceAttending, ""
	case store.CommandDeliveryTransportUnknown:
		state, resultCode = store.ReleaseAttendanceDeliveryUnknown, "ATTEND_DELIVERY_UNKNOWN"
	case store.CommandDeliveryTransportUnavailable:
		resultCode = "PUSH_FAILED"
	case store.CommandDeliveryPolicyDenied:
		resultCode = "COMMAND_UNSUPPORTED"
	}
	finalCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	final, err := srv.store.FinalizeReleaseAttendance(finalCtx, attempt.AttemptID, state, resultCode)
	if err != nil {
		log.Printf("[AttendInstall] 保存投递结果失败: attempt=%s err=%v", attempt.AttemptID, err)
		// The commit outcome is uncertain. A second CAS can fence the pending
		// reservation while leaving any already committed transition intact.
		recovered, _ := srv.store.FinalizeReleaseAttendance(finalCtx, attempt.AttemptID, store.ReleaseAttendanceDeliveryUnknown, "ATTEND_DELIVERY_UNKNOWN")
		if recovered != nil {
			attempt = recovered
		}
		writeAttendanceDeliveryUnknown(w, attempt)
		return
	}
	if final.State == store.ReleaseAttendanceDeliveryUnknown {
		writeAttendanceDeliveryUnknown(w, final)
		return
	}
	if final.State == store.ReleaseAttendanceAttending || final.State == store.ReleaseAttendanceSucceeded || final.State == store.ReleaseAttendanceFailed {
		log.Printf("[AttendInstall] install_attended 已下发: task=%s batch=%s device=%s cmd=%s", taskID, batchID, deviceID, cmdID)
		result := map[string]any{
			"accepted": true, "command_id": cmdID, "message": "install_attended pushed",
		}
		if dashboard {
			result["attendance"] = attendanceProjection(final, time.Now())
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	switch delivery.Status {
	case store.CommandDeliveryPolicyDenied:
		writeJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "COMMAND_UNSUPPORTED", "reason": delivery.Reason,
			"device_id": deviceID, "action": capability.ActionReleaseInstallAttended,
		})
		return
	case store.CommandDeliveryInternalError:
		log.Printf("[AttendInstall] delivery recheck/收口失败: task=%s batch=%s device=%s err=%v", taskID, batchID, deviceID, delivery.Err)
		writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "最终 capability 复核失败")
		return
	case store.CommandDeliveryTransportUnavailable:
		writeError(w, http.StatusConflict, "PUSH_FAILED", "install_attended 指令发送失败")
		return
	default:
		writeError(w, http.StatusInternalServerError, "CAPABILITY_RECHECK_FAILED", "未知投递结果")
		return
	}
}

func writeAttendanceDeliveryUnknown(w http.ResponseWriter, attempt *store.ReleaseAttendedAttempt) {
	attendance := attendanceProjection(attempt, time.Now())
	if attendance != nil && attempt.InFlight() {
		attendance.State = store.ReleaseAttendanceDeliveryUnknown
		attendance.NeedsReconciliation = true
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error": "ATTEND_DELIVERY_UNKNOWN", "message": "接管指令待对账，请查看设备状态",
		"attendance": attendance,
	})
}

// handleBatchDevices - GET /api/v1/releases/{task_id}/batches/{batch_id}/devices
func (srv *Server) handleBatchDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 GET 方法")
		return
	}

	taskID := extractPathVar(r.URL.Path, 4)  // /api/v1/releases/{task_id}/batches/{batch_id}/devices
	batchID := extractPathVar(r.URL.Path, 6) // batch_id 在第6段
	if taskID == "" || batchID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "缺少 task_id 或 batch_id")
		return
	}

	status := r.URL.Query().Get("status")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 50
	}

	devices, total, err := srv.store.GetReleaseBatchDevices(batchID, status, page, pageSize)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询设备失败: %v", err))
		return
	}

	var devList []map[string]interface{}
	for _, d := range devices {
		devList = append(devList, map[string]interface{}{
			"device_id":        d.DeviceID,
			"status":           d.Status,
			"downloaded_bytes": d.DownloadedBytes,
			"retry_count":      d.RetryCount,
			"error_code":       d.ErrorCode,
			"error_message":    d.ErrorMessage,
			"ready_at":         d.ReadyAt,
			"downloaded_at":    d.DownloadedAt,
			"installed_at":     d.InstalledAt,
			"failed_at":        d.FailedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"batch_id":  batchID,
		"devices":   devList,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

// handleCompleteBatch - POST /api/v1/releases/{task_id}/batches/{batch_id}/complete-batch
func (srv *Server) handleCompleteBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "只支持 POST 方法")
		return
	}
	if !requireWrite(w, principalFromRequest(r)) { // RBAC(RV-20260605-26):operator+
		return
	}

	taskID := releaseLifecyclePathValue(r, "task_id", 4)
	batchID := releaseLifecyclePathValue(r, "batch_id", 6)
	if taskID == "" || batchID == "" {
		writeError(w, http.StatusBadRequest, "MISSING_ID", "缺少 task_id 或 batch_id")
		return
	}

	// 检查是否所有设备都有终态
	complete, err := srv.store.CheckBatchComplete(batchID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("检查批次状态失败: %v", err))
		return
	}

	if !complete {
		writeError(w, http.StatusBadRequest, "BATCH_NOT_COMPLETE", "批次内仍有设备未完成")
		return
	}

	// 更新批次状态为 completed
	batches, err := srv.store.GetReleaseBatches(taskID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询批次失败: %v", err))
		return
	}

	var targetBatch *store.ReleaseBatch
	for _, b := range batches {
		if b.BatchID == batchID {
			targetBatch = b
			break
		}
	}
	if targetBatch == nil {
		writeError(w, http.StatusNotFound, "BATCH_NOT_FOUND", "批次不存在")
		return
	}

	now := time.Now()
	targetBatch.Status = "completed"
	targetBatch.CompletedAt = &now
	if err := srv.store.UpdateReleaseBatch(targetBatch); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("更新批次失败: %v", err))
		return
	}

	// 检查是否所有批次都完成了，如果是则更新任务状态
	allComplete := true
	for _, b := range batches {
		if b.IsSeedBatch {
			continue
		}
		if b.BatchID != batchID && b.Status != "completed" {
			allComplete = false
			break
		}
	}

	if allComplete {
		task, _ := srv.store.GetReleaseTask(taskID)
		if task != nil {
			task.Status = "completed"
			task.CompletedAt = &now
			srv.store.UpdateReleaseTask(task)
		}
	}

	log.Printf("[CompleteBatch] 批次已完成: batch_id=%s", batchID)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"batch_id": batchID,
		"status":   "completed",
	})
}
