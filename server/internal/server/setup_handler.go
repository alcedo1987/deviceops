package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/webui"
	"github.com/google/uuid"
)

const setupManagementPath = "/api/v1/ops/setup"

// SetupHTTPConfig describes the trusted endpoints published in installation
// handoffs. Configure it before building the HTTP router.
type SetupHTTPConfig struct {
	Origin, ArtifactRoot                   string
	GRPCAddress, GRPCServerName, GRPCCAPEM string
	TrustPrivateProxyIP                    bool
	TrustedKitSigner                       ed25519.PublicKey
}

type setupHTTP struct {
	store   *store.SetupStore
	config  SetupHTTPConfig
	attempt setupAttemptGate
}

type setupAttemptGate struct {
	mu     sync.Mutex
	window time.Time
	used   int
}

func (g *setupAttemptGate) allow(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.window) >= time.Second {
		g.window = now
		g.used = 0
	}
	if g.used >= 100 {
		return false
	}
	g.used++
	return true
}

func (srv *Server) EnableSetup(st *store.SetupStore, cfg SetupHTTPConfig) error {
	origin, err := url.Parse(cfg.Origin)
	if st == nil || err != nil || origin.Scheme != "https" || origin.Host == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || cfg.Origin != "https://"+origin.Host ||
		!filepath.IsAbs(cfg.ArtifactRoot) || !validSetupServerName(cfg.GRPCServerName) {
		return errors.New("setup requires a configured HTTPS origin, TLS endpoint and local artifact root")
	}
	grpcHost, grpcPort, err := net.SplitHostPort(cfg.GRPCAddress)
	port, portErr := strconv.ParseUint(grpcPort, 10, 16)
	if err != nil || portErr != nil || port == 0 || !validSetupServerName(grpcHost) {
		return errors.New("invalid advertised setup gRPC TLS endpoint")
	}
	if len(cfg.TrustedKitSigner) != ed25519.PublicKeySize {
		return errors.New("setup requires a trusted installer kit signer")
	}
	cfg.TrustedKitSigner = bytes.Clone(cfg.TrustedKitSigner)
	srv.setup = &setupHTTP{store: st, config: cfg}
	return nil
}

func validSetupServerName(name string) bool {
	if ip, err := netip.ParseAddr(name); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified()
	}
	if name == "" || len(name) > 253 {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func setupNamespace(p string) bool {
	for _, candidate := range []string{p, path.Clean(p)} {
		if candidate == "/setup" || strings.HasPrefix(candidate, "/setup/") ||
			candidate == setupManagementPath || strings.HasPrefix(candidate, setupManagementPath+"/") {
			return true
		}
	}
	return false
}

func setupHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'")
}

func setupUUID(v string) bool {
	parsed, err := uuid.Parse(v)
	return err == nil && parsed != uuid.Nil && parsed.String() == v
}

func setupJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	body, err := readTerminalPolicyBody(w, r)
	if errors.Is(err, errTerminalPolicyBodyTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "SETUP_INVALID", "请求过大")
		return false
	}
	body = bytes.TrimSpace(body)
	if err == nil && len(body) != 0 && body[0] == '{' && strictPolicyJSON(body) {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(dest) == nil {
			return true
		}
	}
	writeError(w, http.StatusBadRequest, "SETUP_INVALID", "装机请求格式无效")
	return false
}

func setupBearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || !setupValidToken(token) {
		return ""
	}
	return token
}

func setupValidToken(token string) bool {
	if len(token) < 43 || len(token) > 64 {
		return false
	}
	for _, c := range token {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func setupMethod(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, method := range allowed {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "不支持此装机请求方法")
	return false
}

func setupQuery(r *http.Request, allowed ...string) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery || len(r.URL.RawQuery) > 2048 {
		return nil, false
	}
	for key, values := range q {
		found := false
		for _, name := range allowed {
			found = found || key == name
		}
		if !found || len(values) != 1 || len(values[0]) > 300 {
			return nil, false
		}
	}
	return q, true
}

func setupAfter(q url.Values) (int64, bool) {
	if !q.Has("after") {
		return 0, true
	}
	v, err := strconv.ParseInt(q.Get("after"), 10, 64)
	return v, err == nil && v >= 0
}

func setupPage(q url.Values, key string, fallback int) (int, bool) {
	if !q.Has(key) {
		return fallback, true
	}
	v, err := strconv.Atoi(q.Get(key))
	return v, err == nil && v >= 1 && v <= 10000
}

func setupError(w http.ResponseWriter, err error, public bool) {
	var limit *store.SetupLimitError
	switch {
	case errors.As(err, &limit):
		seconds := max(time.Second, limit.RetryAfter+time.Second-1)
		w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds/time.Second), 10))
		writeError(w, http.StatusTooManyRequests, "SETUP_UNAVAILABLE", "请稍后再试")
	case errors.Is(err, store.ErrSetupLimit):
		w.Header().Set("Retry-After", "30")
		writeError(w, http.StatusTooManyRequests, "SETUP_UNAVAILABLE", "请稍后再试")
	case errors.Is(err, store.ErrSetupInvalid) && !public:
		writeError(w, http.StatusBadRequest, "SETUP_INVALID", "装机请求无效")
	case errors.Is(err, store.ErrSetupForbidden) && !public:
		writeError(w, http.StatusForbidden, "FORBIDDEN", "装机操作未经授权")
	case errors.Is(err, store.ErrSetupConflict) && !public:
		writeError(w, http.StatusConflict, "SETUP_CONFLICT", "装机状态已更新，请刷新重试")
	case errors.Is(err, store.ErrSetupUnavailable), errors.Is(err, store.ErrSetupForbidden),
		errors.Is(err, store.ErrSetupConflict), errors.Is(err, store.ErrSetupInvalid):
		writeError(w, http.StatusNotFound, "SETUP_UNAVAILABLE", "装机请求不可用")
	default:
		writeError(w, http.StatusServiceUnavailable, "SETUP_UNAVAILABLE", "装机服务暂不可用")
	}
}

func setupResponse(w http.ResponseWriter, status int, payload any, err error, public bool) {
	if err != nil {
		setupError(w, err, public)
		return
	}
	writeJSON(w, status, payload)
}

// Setup routes opt out of the compatibility authenticator. The public route
// never examines cookies. The management route requires a browser credential.
func (srv *Server) registerSetupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/setup", srv.handleSetupPublic)
	mux.HandleFunc("/setup/", srv.handleSetupPublic)
	mux.HandleFunc(setupManagementPath, srv.handleSetupManagement)
	mux.HandleFunc(setupManagementPath+"/", srv.handleSetupManagement)
}

func setupManagementUser(w http.ResponseWriter, r *http.Request, st store.Store) (*http.Request, string, bool) {
	digest := accountCookieDigest(r)
	if digest == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return r, "", false
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	write := r.Method == http.MethodPost
	if !sameDashboardFetchSite(r) || write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || r.Header.Get("Origin") != "") && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "装机管理只接受同源请求")
		return r, "", false
	}
	u, err := st.GetUserByToken(digest)
	if err != nil && !errors.Is(err, store.ErrAuthTokenNotFound) {
		setupError(w, err, false)
		return r, "", false
	}
	if err != nil || u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return r, "", false
	}
	r = withCredential(r, u, digest)
	r, allowed := authorizeRBACRuntimeRequest(w, r, st)
	if !allowed {
		return r, "", false
	}
	if setupManagementCanWrite(r, st) {
		w.Header().Set(managementWriteHeader, "1")
	}
	ctx := context.WithValue(r.Context(), managementCookieKey{}, true)
	return r.WithContext(store.WithSetupCredential(ctx, digest)), u.ID, true
}

func setupManagementCanWrite(r *http.Request, st store.Store) bool {
	if _, pg := st.(*store.PGStore); !pg {
		return principalFromRequest(r).canWrite()
	}
	tail := strings.TrimPrefix(r.URL.Path, setupManagementPath+"/")
	resource, _, _ := strings.Cut(tail, "/")
	switch resource {
	case "codes":
		return managementWriteCapability(r, st, false, "setup.issue")
	case "kits":
		return managementWriteCapability(r, st, false, "setup.kit.upload")
	case "sessions":
		return managementWriteCapability(r, st, false, "setup.approve")
	}
	return false
}

func (srv *Server) handleSetupManagement(w http.ResponseWriter, r *http.Request) {
	setupHeaders(w)
	if srv.setup == nil || !srv.unifiedDashboard {
		http.NotFound(w, r)
		return
	}
	if !dashboardRequestSecure(r) {
		writeError(w, http.StatusForbidden, "SETUP_UNAVAILABLE", "装机管理需要 HTTPS")
		return
	}
	tail := strings.TrimPrefix(r.URL.Path, setupManagementPath+"/")
	parts := strings.Split(tail, "/")
	methods := []string{http.MethodGet}
	switch {
	case tail == "codes" || tail == "kits":
		methods = append(methods, http.MethodPost)
	case tail == "sessions":
	case tail == "sessions/approve":
		methods = []string{http.MethodPost}
	case len(parts) == 2 && parts[0] == "sessions" && setupUUID(parts[1]):
	case len(parts) == 3 && parts[0] == "codes" && setupUUID(parts[1]) && parts[2] == "revoke":
		methods = []string{http.MethodPost}
	default:
		http.NotFound(w, r)
		return
	}
	if !setupMethod(w, r, methods...) {
		return
	}
	req, actor, ok := setupManagementUser(w, r, srv.store)
	if !ok {
		return
	}
	srv.setupManagementAction(w, req, actor, parts)
}

func (s *setupHTTP) secureRequest(r *http.Request) bool {
	origin := strings.TrimPrefix(s.config.Origin, "https://")
	return dashboardRequestSecure(r) && strings.EqualFold(r.Host, origin)
}

func (s *setupHTTP) peerIP(r *http.Request) (string, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.config.TrustPrivateProxyIP && r.Context().Value(dashboardProxyTLSKey{}) == true {
		forwarded := r.Header.Values("X-Forwarded-For")
		if len(forwarded) != 1 {
			return "", false
		}
		host = forwarded[0]
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() {
		return "", false
	}
	return ip.Unmap().String(), true
}

func (srv *Server) handleSetupPublic(w http.ResponseWriter, r *http.Request) {
	setupHeaders(w)
	if srv.setup == nil {
		http.NotFound(w, r)
		return
	}
	if !srv.setup.secureRequest(r) {
		writeError(w, http.StatusForbidden, "SETUP_UNAVAILABLE", "请使用配置的 HTTPS 装机地址")
		return
	}
	var asset, mime string
	switch r.URL.Path {
	case "/setup":
		asset, mime = "setup_static/index.html", "text/html; charset=utf-8"
	case "/setup/assets/setup.js":
		asset, mime = "setup_static/setup.js", "text/javascript; charset=utf-8"
	case "/setup/assets/setup.css":
		asset, mime = "setup_static/setup.css", "text/css; charset=utf-8"
	case "/setup/assets/favicon.svg":
		asset, mime = "portal/favicon.svg", "image/svg+xml"
	default:
		srv.setup.publicAction(w, r)
		return
	}
	if !setupMethod(w, r, http.MethodGet) {
		return
	}
	if _, ok := setupQuery(r); !ok {
		http.NotFound(w, r)
		return
	}
	data, err := webui.ReadFile(asset)
	if err != nil {
		setupError(w, err, true)
		return
	}
	w.Header().Set("Content-Type", mime)
	_, _ = w.Write(data)
}

func setupValidSHA(v string) bool {
	if len(v) != 64 || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
