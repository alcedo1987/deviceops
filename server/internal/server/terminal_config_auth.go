package server

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const terminalConfigPath = dashboardOpsCookiePath + "/config-deployments"

// Allow space for JSON string escaping of every byte in a 256 KiB document.
const terminalConfigRequestLimit = 6*TerminalConfigMaxContent + 32768

type terminalConfigHTTPKey struct{}
type terminalConfigHTTP struct {
	terminalConfigRoute
	credential string
	body       []byte
}

type terminalConfigRoute struct {
	methods   string
	taskID    string
	deviceID  string
	previewID string
}

func terminalConfigNamespace(raw string) bool {
	clean := path.Clean(raw)
	return clean == terminalConfigPath || strings.HasPrefix(clean, terminalConfigPath+"/")
}

func parseTerminalConfigHTTPRoute(p string) terminalConfigRoute {
	switch p {
	case terminalConfigPath:
		return terminalConfigRoute{methods: "GET, POST"}
	case terminalConfigPath + "/options":
		return terminalConfigRoute{methods: "GET"}
	case terminalConfigPath + "/previews":
		return terminalConfigRoute{methods: "POST"}
	}
	parts := strings.Split(strings.TrimPrefix(p, terminalConfigPath+"/"), "/")
	if len(parts) == 2 && parts[0] == "previews" && validTerminalFileUUID(parts[1]) {
		return terminalConfigRoute{methods: "GET", previewID: parts[1]}
	}
	if !validTerminalFileUUID(parts[0]) {
		return terminalConfigRoute{}
	}
	switch {
	case len(parts) == 1, len(parts) == 2 && (parts[1] == "targets" || parts[1] == "audit"):
		return terminalConfigRoute{methods: "GET", taskID: parts[0]}
	case len(parts) == 4 && parts[1] == "targets" && len(parts[2]) <= 100 &&
		validManagementDeviceID(parts[2]) && parts[3] == "rollback":
		return terminalConfigRoute{methods: "POST", taskID: parts[0], deviceID: parts[2]}
	}
	return terminalConfigRoute{}
}

func dispatchTerminalConfigManagement(w http.ResponseWriter, r *http.Request, next http.Handler, st store.Store) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	route := parseTerminalConfigHTTPRoute(r.URL.Path)
	if r.Context().Value(unifiedDashboardKey{}) != true || r.URL.RawPath != "" ||
		r.URL.Path != path.Clean(r.URL.Path) || route.methods == "" {
		http.NotFound(w, r)
		return
	}
	if !oneOfConsoleTabs(r.Method, strings.Split(route.methods, ", ")...) {
		w.Header().Set("Allow", route.methods)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "不支持此配置操作")
		return
	}
	input := terminalConfigHTTP{terminalConfigRoute: route, credential: accountCookieDigest(r)}
	if input.credential == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用控制台人工登录会话")
		return
	}
	write := r.Method == http.MethodPost
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) || write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "配置操作需要同源请求")
		return
	}
	if write {
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeError(w, http.StatusBadRequest, "INVALID_QUERY", "写操作不接受查询参数")
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" || r.Header.Get("Content-Encoding") != "" {
			writeError(w, http.StatusBadRequest, "CONFIG_INVALID", "需要 JSON 请求")
			return
		}
		input.body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, terminalConfigRequestLimit))
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			writeError(w, http.StatusRequestEntityTooLarge, "CONFIG_TOO_LARGE", "配置请求超过限制")
			return
		}
		if err != nil || !strictPolicyJSON(input.body) {
			writeError(w, http.StatusBadRequest, "CONFIG_INVALID", "配置请求无效")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 9*time.Second)
	defer cancel()
	r = r.WithContext(context.WithValue(ctx, terminalConfigHTTPKey{}, input))
	needsDeviceRead := write && (r.URL.Path == terminalConfigPath+"/previews" || r.URL.Path == terminalConfigPath)
	var ready *http.Request
	err := withRequestScope(r.Context(), st, false, func(held context.Context) {
		u, err := st.GetUserByToken(input.credential)
		if err != nil && !errors.Is(err, store.ErrAuthTokenNotFound) {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "授权服务不可用")
			return
		}
		if u == nil || err != nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用控制台人工登录会话")
			return
		}
		authenticated := withCredential(r.WithContext(held), u, input.credential)
		authenticated, allowed := authorizeRBACRuntimeRequest(w, authenticated, st)
		if !allowed {
			return
		}
		if needsDeviceRead {
			ready = authenticated
			return
		}
		next.ServeHTTP(w, authenticated)
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "授权服务不可用")
		return
	}
	if ready != nil {
		// No scope lease is held while a device answers an inspect. The
		// handler takes fresh leases to recheck authority before its transaction.
		next.ServeHTTP(w, ready)
	}
}
