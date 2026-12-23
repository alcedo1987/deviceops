package server

import (
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const intelligenceSummaryPath = "/api/v1/ops/intelligence/summary"

func (srv *Server) handleIntelligenceSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "摘要入口不接受目标或字段参数")
		return
	}
	u, ok := srv.intelligenceTarget(w, r)
	if !ok {
		return
	}
	d, err := srv.store.GetDevice(u.ServiceTarget)
	if err != nil || d == nil {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
		return
	}
	summary := "unknown"
	switch d.Status {
	case device.StatusOnline, device.StatusOffline, device.StatusError, device.StatusMaintenance:
		summary = d.Status
	}
	writeJSON(w, http.StatusOK, struct {
		State string `json:"state"`
	}{summary})
}

// intelligenceTarget checks the provisioned identity against actual labels.
func (srv *Server) intelligenceTarget(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	u := UserFromContext(r)
	p := principalFromRequest(r)
	if u == nil || u.PrincipalKind != store.PrincipalService || u.ServiceTarget == "" || !p.hasScope() {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "需要具名服务授权")
		return nil, false
	}
	labels, err := srv.store.ListDeviceLabels(r.Context(), u.ServiceTarget)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "服务目标范围暂不可验证")
		return nil, false
	}
	if !p.canAccessByLabels(labels) {
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
		return nil, false
	}
	return u, true
}
