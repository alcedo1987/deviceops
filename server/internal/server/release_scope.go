package server

import (
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const scopePageSize = 100

func (srv *Server) releaseFileLinkAllowed(r *http.Request, p principal, f *store.File) (bool, error) {
	visible, err := srv.fileAllowed(r.Context(), p, f)
	if err != nil || !visible {
		return false, err
	}
	// Global visibility is retained for orphaned catalog rows, but attaching a
	// private artifact also requires its original partition to remain active.
	if p.global && f.CatalogMode() == store.FileRestricted {
		return srv.filePartitionValid(r.Context(), f.ScopeKey, f.ScopeValue)
	}
	return true, nil
}

func (srv *Server) releaseFileTargetAllowed(r *http.Request, p principal, f *store.File, id string) (bool, error) {
	if pg, ok := srv.store.(*store.PGStore); ok {
		if p.explicit == nil {
			return false, nil
		}
		for _, action := range []string{p.explicit.route.Action, "device.read"} {
			authority, err := pg.ReadScopedRBACAction(r.Context(), p.id, action, []string{id})
			if err != nil || !authority.Allowed {
				return false, err
			}
		}
		if f == nil || f.CatalogMode() != store.FileRestricted {
			return true, nil
		}
		labels, err := srv.store.ListDeviceLabels(r.Context(), id)
		if err != nil {
			return false, err
		}
		for _, label := range labels {
			if label.Key == f.ScopeKey && label.Value == f.ScopeValue {
				return true, nil
			}
		}
		return false, nil
	}
	d, err := srv.store.GetDevice(id)
	if err != nil || d == nil {
		return false, nil
	}
	if f == nil || f.CatalogMode() != store.FileRestricted {
		return srv.deviceAllowed(r.Context(), p, d)
	}
	// A private package requires a current authoritative device label.
	// Historical devices.region fallback never proves the file's partition.
	labels, err := srv.store.ListDeviceLabels(r.Context(), id)
	if err != nil {
		return false, err
	}
	for _, label := range labels {
		if label.Key == f.ScopeKey && label.Value == f.ScopeValue {
			return p.canAccessByLabels(labels), nil
		}
	}
	return false, nil
}

// A release and its aggregates can be shown only when the entire immutable
// membership is visible. This includes the separate seed batch.
func (srv *Server) releaseAllowed(r *http.Request, taskID string) (bool, error) {
	task, err := srv.scopedReleaseTask(r, taskID)
	return task != nil, err
}

func (srv *Server) scopedReleaseTask(r *http.Request, taskID string) (*store.ReleaseTask, error) {
	p := principalFromRequest(r)
	if !p.hasScope() {
		return nil, nil
	}
	task, err := srv.store.GetReleaseTask(taskID)
	if err != nil || task == nil {
		return nil, nil
	}
	var f *store.File
	if task.FileID != "" {
		f, err = srv.store.GetFileByID(task.FileID)
		if err != nil {
			return nil, nil
		}
		var visible bool
		if p.share {
			// The report projection evaluates the signed page's partition.
			visible = true
		} else {
			visible, err = srv.releaseFileLinkAllowed(r, p, f)
		}
		if err != nil || !visible {
			return nil, err
		}
	}
	if pg, ok := srv.store.(*store.PGStore); ok {
		scope, hasScope := requestNodeScope(r)
		if !hasScope {
			return nil, nil
		}
		visible, err := pg.ReleaseTaskVisibleInRBACScope(r.Context(), task.TaskID, scope)
		if err != nil || !visible {
			return nil, err
		}
		if p.explicit == nil || !p.explicit.route.Write {
			return task, nil
		}
	}
	if p.explicit == nil && !p.share && p.global && (f == nil || f.CatalogMode() != store.FileRestricted) {
		return task, nil
	}
	batches, err := srv.store.GetReleaseBatches(taskID)
	if err != nil {
		return nil, err
	}
	seen := false
	for _, batch := range batches {
		for page := 1; ; page++ {
			rows, total, err := srv.store.GetReleaseBatchDevices(batch.BatchID, "", page, scopePageSize)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				ok, err := srv.releaseFileTargetAllowed(r, p, f, row.DeviceID)
				if !ok || err != nil {
					return nil, err
				}
				seen = true
			}
			if page*scopePageSize >= total {
				break
			}
			if len(rows) != scopePageSize {
				return nil, nil
			}
		}
	}
	if !seen {
		return nil, nil
	}
	return task, nil
}

func (srv *Server) releaseRoute(next http.HandlerFunc, write bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if write && !requireWrite(w, principalFromRequest(r)) {
			return
		}
		taskID := r.PathValue("task_id")
		if batchID := r.PathValue("batch_id"); batchID != "" {
			b, err := srv.store.GetReleaseBatchByID(batchID)
			if err != nil || b == nil || (taskID != "" && taskID != b.TaskID) {
				writeError(w, http.StatusNotFound, "BATCH_NOT_FOUND", "批次不存在")
				return
			}
			taskID = b.TaskID
		}
		if taskID == "" {
			writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在")
			return
		}
		ok, err := srv.releaseAllowed(r, taskID)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "发布范围暂不可验证")
			return
		}
		if !ok {
			if r.PathValue("batch_id") != "" && dashboardManagementRoute(r) != managementNone {
				writeError(w, http.StatusNotFound, "BATCH_NOT_FOUND", "批次不存在")
				return
			}
			writeError(w, http.StatusNotFound, "TASK_NOT_FOUND", "任务不存在")
			return
		}
		next(w, r)
	}
}

func (srv *Server) scopedReleaseTasks(r *http.Request, status string, page, size int) ([]*store.ReleaseTask, int, error) {
	if pg, ok := srv.store.(*store.PGStore); ok {
		scope, admitted := requestNodeScope(r)
		if !admitted {
			return nil, 0, store.ErrRBACPolicyUnavailable
		}
		return pg.ListReleaseTasksInRBACScope(r.Context(), status, page, size, scope)
	}
	if principalFromRequest(r).global {
		return srv.store.ListReleaseTasks(status, page, size)
	}
	if !principalFromRequest(r).hasScope() {
		return nil, 0, nil
	}
	total, offset := 0, int64(page-1)*int64(size)
	var visible []*store.ReleaseTask
	for current := 1; ; current++ {
		rows, fullCount, err := srv.store.ListReleaseTasks(status, current, scopePageSize)
		if err != nil {
			return nil, 0, err
		}
		for _, row := range rows {
			ok, err := srv.releaseAllowed(r, row.TaskID)
			if err != nil {
				return nil, 0, err
			}
			if ok {
				if int64(total) >= offset && len(visible) < size {
					visible = append(visible, row)
				}
				total++
			}
		}
		if current*scopePageSize >= fullCount || len(rows) == 0 {
			break
		}
	}
	return visible, total, nil
}

func (srv *Server) scopedDeviceBatches(r *http.Request, deviceID string) ([]*store.ReleaseBatchDevice, error) {
	rows, err := srv.store.GetDeviceBatches(deviceID)
	if err != nil {
		return rows, err
	}
	if _, pg := srv.store.(*store.PGStore); !pg && principalFromRequest(r).global {
		return rows, nil
	}
	var visible []*store.ReleaseBatchDevice
	for _, row := range rows {
		batch, err := srv.store.GetReleaseBatchByID(row.BatchID)
		if err != nil || batch == nil {
			continue
		}
		ok, err := srv.releaseAllowed(r, batch.TaskID)
		if err != nil {
			return nil, err
		}
		if ok {
			visible = append(visible, row)
		}
	}
	return visible, nil
}
