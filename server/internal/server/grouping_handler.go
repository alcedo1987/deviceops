package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func groupingError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrOrgPolicyInUse):
		writeError(w, http.StatusConflict, "ORG_POLICY_IN_USE", "组织或字典仍绑定终端策略")
	case errors.Is(err, store.ErrControlledLabelValue):
		writeError(w, http.StatusBadRequest, "CONTROLLED_VALUE_REJECTED", err.Error())
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "NOT_FOUND", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
	}
}

func (srv *Server) handleListLabelKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := srv.store.ListLabelKeys(r.Context())
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"keys": keys, "total": len(keys)})
}

func (srv *Server) handleUpsertLabelKey(w http.ResponseWriter, r *http.Request) {
	var body store.LabelKey
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if err := srv.store.UpsertLabelKey(r.Context(), body); err != nil {
		if errors.Is(err, store.ErrOrgPolicyInUse) {
			groupingError(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"saved": true, "key": body.Key})
}

func (srv *Server) handleDeleteLabelKey(w http.ResponseWriter, r *http.Request) {
	if err := srv.store.DeleteLabelKey(r.Context(), r.PathValue("key")); err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func (srv *Server) handleListLabelValues(w http.ResponseWriter, r *http.Request) {
	values, err := srv.store.ListLabelValues(r.Context(), r.PathValue("key"))
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"key": r.PathValue("key"), "values": values, "total": len(values)})
}

func (srv *Server) handleUpsertLabelValue(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	var body struct {
		Value string `json:"value"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if err := srv.store.UpsertLabelValue(r.Context(), store.LabelValue{Key: key, Value: body.Value}); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"saved": true, "key": key, "value": body.Value})
}

func (srv *Server) handleDeleteLabelValue(w http.ResponseWriter, r *http.Request) {
	if err := srv.store.DeleteLabelValue(r.Context(), r.PathValue("key"), r.PathValue("value")); err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func (srv *Server) handleListDeviceLabels(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	labels, err := srv.store.ListDeviceLabels(r.Context(), deviceID)
	if err != nil {
		groupingError(w, err)
		return
	}
	tags, err := srv.store.ListDeviceTags(r.Context(), deviceID)
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"device_id": deviceID, "labels": labels, "tags": tags})
}

func (srv *Server) handleUpsertDeviceLabel(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	if r.Context().Value(managementCookieKey{}) == true {
		if _, ok := srv.scopedDevice(w, r, deviceID); !ok {
			return
		}
	}
	var body struct {
		Key    string `json:"key"`
		Value  string `json:"value"`
		Source string `json:"source"`
		Locked bool   `json:"locked"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	err := srv.store.UpsertDeviceLabel(r.Context(), store.DeviceLabel{
		DeviceID: deviceID,
		Key:      body.Key,
		Value:    body.Value,
		Source:   body.Source,
		Locked:   body.Locked,
	})
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"saved": true, "device_id": deviceID, "key": body.Key, "value": body.Value})
}

func (srv *Server) handleDeleteDeviceLabel(w http.ResponseWriter, r *http.Request) {
	if err := srv.store.DeleteDeviceLabel(r.Context(), r.PathValue("device_id"), r.PathValue("key")); err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func (srv *Server) handleAddDeviceTag(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("device_id")
	var body struct {
		Tag string `json:"tag"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if err := srv.store.AddDeviceTag(r.Context(), store.DeviceTag{DeviceID: deviceID, Tag: body.Tag}); err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"saved": true, "device_id": deviceID, "tag": body.Tag})
}

func (srv *Server) handleDeleteDeviceTag(w http.ResponseWriter, r *http.Request) {
	if err := srv.store.DeleteDeviceTag(r.Context(), r.PathValue("device_id"), r.PathValue("tag")); err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func (srv *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	projects, err := srv.store.ListProjects(r.Context())
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"projects": projects, "total": len(projects)})
}

func (srv *Server) handleUpsertProject(w http.ResponseWriter, r *http.Request) {
	var body store.Project
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if err := srv.store.UpsertProject(r.Context(), body); err != nil {
		if errors.Is(err, store.ErrOrgPolicyInUse) {
			groupingError(w, err)
			return
		}
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"saved": true, "id": body.ID})
}

func (srv *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	p, err := srv.store.GetProject(r.Context(), r.PathValue("project_id"))
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (srv *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	if err := srv.store.DeleteProject(r.Context(), r.PathValue("project_id")); err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
}

func (srv *Server) handleBatchLabel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceIDs []string             `json:"device_ids"`
		Filters   device.DeviceFilters `json:"filters"`
		Key       string               `json:"key"`
		Value     string               `json:"value"`
		Source    string               `json:"source"`
		Locked    bool                 `json:"locked"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	result, err := srv.store.BatchUpsertDeviceLabel(r.Context(), body.DeviceIDs, body.Filters, store.DeviceLabel{
		Key: body.Key, Value: body.Value, Source: body.Source, Locked: body.Locked,
	})
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (srv *Server) handleImportRegionLabels(w http.ResponseWriter, r *http.Request) {
	n, err := srv.store.ImportRegionLabels(r.Context())
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"imported": n})
}

func (srv *Server) handleClusterLANLabels(w http.ResponseWriter, r *http.Request) {
	result, err := srv.store.ClusterLANLabels(r.Context())
	if err != nil {
		groupingError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
