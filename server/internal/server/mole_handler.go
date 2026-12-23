package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type moleHTTPKey struct{}
type moleAuthorizedRequestKey struct{}

type moleHTTPRequest struct {
	subpath string
	id      string
	write   bool
	update  store.MoleProcessProfileUpdate
}

func (srv *Server) EnableMoleManagement(policy store.MolePolicy) { srv.moleHTTP = &policy }

// Claim Mole before ServeMux can redirect or normalize a malformed path.
func moleManagementNamespace(raw string) bool {
	for _, p := range []string{raw, path.Clean(raw)} {
		if rest, ok := strings.CutPrefix(p, dashboardDevicesPath+"/"); ok {
			for _, part := range strings.Split(rest, "/")[1:] {
				if part == "mole" {
					return true
				}
			}
		}
	}
	return false
}

func parseMoleRoute(r *http.Request) (moleHTTPRequest, bool) {
	var request moleHTTPRequest
	if r.URL.Path != path.Clean(r.URL.Path) {
		return request, false
	}
	rest, ok := strings.CutPrefix(r.URL.Path, dashboardDevicesPath+"/")
	if !ok {
		return request, false
	}
	id, subpath, ok := strings.Cut(rest, "/")
	if !ok || !validManagementDeviceID(id) {
		return request, false
	}
	canonical := dashboardDevicesPath + "/" + url.PathEscape(id) + "/" + subpath
	// The browser's encodeURIComponent also escapes a colon in the identifier.
	browser := dashboardDevicesPath + "/" + strings.ReplaceAll(url.PathEscape(id), ":", "%3A") + "/" + subpath
	if escaped := r.URL.EscapedPath(); escaped != canonical && escaped != browser {
		return request, false
	}
	request.id, request.subpath = id, subpath
	request.write = r.Method == http.MethodPut
	switch subpath {
	case "mole", "mole/processes":
		return request, r.Method == http.MethodGet || r.Method == http.MethodHead
	case "mole/process-profile":
		return request, r.Method == http.MethodGet || r.Method == http.MethodHead || request.write
	}
	return request, false
}

func dispatchMoleManagement(w http.ResponseWriter, r *http.Request, next http.Handler, st store.Store) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	policy, enabled := r.Context().Value(moleHTTPKey{}).(*store.MolePolicy)
	request, known := parseMoleRoute(r)
	if !known || !enabled || policy == nil || request.subpath != "mole" && !policy.ProcessEnabled {
		http.NotFound(w, r)
		return
	}
	digest := accountCookieDigest(r)
	if digest == "" || len(r.Header.Values("X-Device-ID")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 {
		writeMoleHTTPError(w, store.ErrAuthTokenNotFound)
		return
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) || request.write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(request.write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Mole 操作需要同源请求")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeMoleHTTPError(w, store.ErrMoleInvalid)
		return
	}
	pg, ok := st.(*store.PGStore)
	if !ok {
		writeMoleHTTPError(w, errors.New("Mole storage unavailable"))
		return
	}
	u := dashboardAuthCookieUser(r, st)
	if u == nil {
		writeMoleHTTPError(w, store.ErrAuthTokenNotFound)
		return
	}
	if request.write {
		var raw json.RawMessage
		content := r.Header.Values("Content-Type")
		if len(content) != 1 || !jarvisAgentJSONContentType(content[0]) || len(r.Header.Values("Content-Encoding")) != 0 ||
			decodeJarvisAgent(w, r, 4096, &raw) != nil ||
			!exactJarvisAgentJSON(raw, "expected_revision", "mode", "alias_ids") || !configJSON(raw, &request.update) {
			writeMoleHTTPError(w, store.ErrMoleInvalid)
			return
		}
	}
	if err := pg.WithScopeAuthorityContext(r.Context(), request.write, func(held context.Context) {
		id, err := pg.ReadRBACManagementSession(held, digest)
		if err != nil {
			writeMoleHTTPError(w, err)
			return
		}
		if id != u.ID {
			writeMoleHTTPError(w, store.ErrAuthTokenNotFound)
			return
		}
		// Re-read the identity under the same lease used by the typed store gate.
		u = dashboardAuthCookieUser(r.WithContext(held), st)
		if u == nil || u.ID != id {
			writeMoleHTTPError(w, store.ErrAuthTokenNotFound)
			return
		}
		held = context.WithValue(held, managementCookieKey{}, true)
		held = context.WithValue(held, moleAuthorizedRequestKey{}, request)
		next.ServeHTTP(w, withCredential(r.WithContext(held), u, digest))
	}); err != nil {
		writeMoleHTTPError(w, err)
	}
}

func (srv *Server) registerMoleManagement(mux *http.ServeMux) {
	base := dashboardDevicesPath + "/{device_id}/mole"
	mux.HandleFunc("GET "+base, srv.handleMoleManagement)
	mux.HandleFunc("GET "+base+"/processes", srv.handleMoleManagement)
	mux.HandleFunc("GET "+base+"/process-profile", srv.handleMoleManagement)
	mux.HandleFunc("PUT "+base+"/process-profile", srv.handleMoleManagement)
}

func (srv *Server) handleMoleManagement(w http.ResponseWriter, r *http.Request) {
	request, authorized := r.Context().Value(moleAuthorizedRequestKey{}).(moleHTTPRequest)
	pg, pgOK := srv.store.(*store.PGStore)
	if !authorized || !pgOK || srv.moleHTTP == nil || r.PathValue("device_id") != request.id {
		http.NotFound(w, r)
		return
	}
	ctx, user, policy := r.Context(), UserFromContext(r).ID, *srv.moleHTTP
	var value any
	var err error
	switch request.subpath {
	case "mole":
		value, err = pg.ReadMole(ctx, user, request.id, policy)
	case "mole/processes":
		value, err = pg.ReadMoleProcesses(ctx, user, request.id, policy)
	case "mole/process-profile":
		if request.write {
			value, err = pg.UpdateMoleProcessProfile(ctx, user, request.id, request.update, policy)
		} else {
			value, err = pg.ReadMoleProcessProfile(ctx, user, request.id, policy)
		}
	}
	if err != nil {
		writeMoleHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, value)
}

func writeMoleHTTPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrAuthTokenNotFound), errors.Is(err, store.ErrMoleUnauthenticated):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "需要控制台人工登录会话")
	case errors.Is(err, store.ErrMoleForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "账号缺少 Mole 权限")
	case errors.Is(err, store.ErrMoleNotFound):
		writeError(w, http.StatusNotFound, "DEVICE_NOT_FOUND", "设备不存在")
	case errors.Is(err, store.ErrMoleInvalid):
		writeError(w, http.StatusBadRequest, "INVALID_MOLE_REQUEST", "Mole 请求格式无效")
	case errors.Is(err, store.ErrMoleConflict):
		writeError(w, http.StatusConflict, "MOLE_PROFILE_CONFLICT", "进程档案或装机状态已变化")
	default:
		writeError(w, http.StatusServiceUnavailable, "MOLE_UNAVAILABLE", "Mole 暂不可用")
	}
}
