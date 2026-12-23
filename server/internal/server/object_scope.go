package server

import (
	"context"
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (srv *Server) globalRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !principalFromRequest(r).global {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "该入口需要显式全范围权限")
			return
		}
		next(w, r)
	}
}

func (srv *Server) globalHumanRead(next http.HandlerFunc) http.HandlerFunc {
	return srv.globalRead(func(w http.ResponseWriter, r *http.Request) {
		if isShare(r) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "该入口需要显式全范围人工账号")
			return
		}
		next(w, r)
	})
}

func (srv *Server) legacyArtifact(next http.HandlerFunc) http.HandlerFunc {
	return srv.legacyDistribution(func(w http.ResponseWriter, r *http.Request) {
		if srv.labEnrollment != nil {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	})
}

func (srv *Server) legacyDistribution(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if srv.recovery != nil {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

func (srv *Server) globalWrite(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalFromRequest(r)
		if !p.global || !p.canWrite() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "该操作需要显式全范围人工账号")
			return
		}
		next(w, r)
	}
}

func (srv *Server) realAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if requireAdmin(w, principalFromRequest(r)) {
			next(w, r)
		}
	}
}

func (srv *Server) deviceAllowed(ctx context.Context, p principal, d *device.Device) (bool, error) {
	if pg, ok := srv.store.(*store.PGStore); ok {
		if p.explicit == nil || d == nil {
			return false, nil
		}
		authority, err := pg.ReadScopedRBACAction(ctx, p.id, p.explicit.route.Action, []string{d.ID})
		return authority.Allowed, err
	}
	if p.global {
		return true, nil
	}
	if !p.hasScope() || d == nil {
		return false, nil
	}
	labels, err := srv.labelsForDeviceAuth(ctx, d)
	return err == nil && p.canAccessByLabels(labels), err
}

func (srv *Server) scopedDevice(w http.ResponseWriter, r *http.Request, id string) (*device.Device, bool) {
	d, err := srv.store.GetDevice(id)
	if err == nil && d != nil {
		allowed, err := srv.deviceAllowed(r.Context(), principalFromRequest(r), d)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备范围暂不可验证")
			return nil, false
		}
		if allowed {
			return d, true
		}
	}
	writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
	return nil, false
}

func (srv *Server) deviceRead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := srv.scopedDevice(w, r, r.PathValue("device_id")); ok {
			next(w, r)
		}
	}
}

func (srv *Server) deviceWrite(next http.HandlerFunc) http.HandlerFunc {
	scoped := srv.deviceRead(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if requireWrite(w, principalFromRequest(r)) {
			scoped(w, r)
		}
	}
}

func (srv *Server) scopedDevices(r *http.Request, f device.DeviceFilters) ([]device.Device, error) {
	p := principalFromRequest(r)
	if pg, ok := srv.store.(*store.PGStore); ok {
		if p.explicit == nil {
			return nil, store.ErrRBACPolicyUnavailable
		}
		return pg.ListDevicesInRBACScope(r.Context(), f, p.explicit.scope)
	}
	if !p.hasScope() {
		return nil, nil
	}
	rows, err := srv.store.ListDevices(f)
	if err != nil || p.global {
		return rows, err
	}
	var visible []device.Device
	for i := range rows {
		allowed, err := srv.deviceAllowed(r.Context(), p, &rows[i])
		if err != nil {
			return nil, err
		}
		if allowed {
			visible = append(visible, rows[i])
		}
	}
	return visible, nil
}

func (srv *Server) scopedLogs(w http.ResponseWriter, r *http.Request, f device.LogFilters) ([]device.FaultLog, bool) {
	if f.DeviceID != "" {
		if _, ok := srv.scopedDevice(w, r, f.DeviceID); !ok {
			return nil, false
		}
	} else if !principalFromRequest(r).global {
		ds, err := srv.scopedDevices(r, device.DeviceFilters{})
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "设备范围暂不可验证")
			return nil, false
		}
		f.AllowedDeviceIDs = make([]string, 0, len(ds))
		for _, d := range ds {
			f.AllowedDeviceIDs = append(f.AllowedDeviceIDs, d.ID)
		}
	}
	logs, err := srv.store.GetFaultLogs(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "查询日志失败")
	}
	return logs, err == nil
}
