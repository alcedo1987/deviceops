package server

import (
	"context"
	"crypto/subtle"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

// ─── 请求上下文里的当前用户（token 校验通过后注入）───
type ctxKey int

const (
	userCtxKey ctxKey = iota
	shareCtxKey
	credentialCtxKey
)

func isShare(r *http.Request) bool {
	v, _ := r.Context().Value(shareCtxKey).(bool)
	return v
}

func withShare(ctx context.Context, u *store.User) context.Context {
	return withUser(context.WithValue(ctx, shareCtxKey, true), downgradeToViewer(u))
}

func withCredential(r *http.Request, u *store.User, digest string) *http.Request {
	return r.WithContext(context.WithValue(withUser(r.Context(), u), credentialCtxKey, digest))
}
func credentialDigest(r *http.Request) string {
	v, _ := r.Context().Value(credentialCtxKey).(string)
	return v
}

func withUser(ctx context.Context, u *store.User) context.Context {
	return context.WithValue(ctx, userCtxKey, u)
}

// UserFromContext：取当前请求的已认证用户（无则 nil，如走 IP 白名单/Basic）。
func UserFromContext(r *http.Request) *store.User {
	u, _ := r.Context().Value(userCtxKey).(*store.User)
	return u
}

const (
	authIPWhitelistEnv      = "AUTH_IP_WHITELIST"
	authBasicCredentialsEnv = "AUTH_BASIC_CREDENTIALS"
)

// AuthMiddleware protects operational read surfaces while leaving device/CLI APIs unchanged.
// 可选传入 store（真实鉴权 · ADR-20260604-01）：传了则启用 Bearer token 校验路径
// —— 有效 token 放行并把 user 注入 context;不传则只走 IP 白名单 / Basic（向后兼容现有测试）。
func AuthMiddleware(inner http.Handler, stores ...store.Store) http.Handler {
	cfg := loadAuthConfigFromEnv()
	var st store.Store
	if len(stores) > 0 {
		st = stores[0]
	}
	serveAuthenticated := func(w http.ResponseWriter, r *http.Request) {
		r, ok := authorizeRBACRuntimeRequest(w, r, st)
		if !ok {
			return
		}
		if r.Context().Value(managementCookieKey{}) == true &&
			r.Context().Value(unifiedDashboardKey{}) == true && isDashboardAdministrationRoute(r) &&
			dashboardAdministrationCanWrite(r, st) {
			w.Header().Set(managementWriteHeader, "1")
		}
		touchAuthenticatedAccountSession(r, st)
		inner.ServeHTTP(w, r)
	}
	authenticate := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isTerminalPolicyNamespace(r.URL.Path) {
			if authorized, ok := authorizeTerminalPolicy(w, r, st); ok {
				serveAuthenticated(w, authorized)
			}
			return
		}
		if isDashboardWhoami(r) && len(r.Header.Values("Authorization")) == 0 {
			u := dashboardAuthCookieUser(r, st)
			if u == nil {
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
				return
			}
			if !sameDashboardFetchSite(r) ||
				len(r.Header.Values("Origin")) != 0 && !sameOriginDashboardWrite(r) {
				writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Dashboard 操作需要同源请求")
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), managementCookieKey{}, true))
			c, _ := r.Cookie(dashboardAuthCookieName)
			serveAuthenticated(w, withCredential(r, u, hashDashboardAuthToken(c.Value)))
			return
		}
		if jarvisAgentNamespace(r.URL.Path) {
			if !jarvisAgentSameOrigin(r) {
				writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Agent requires a same-origin browser request")
				return
			}
			u, actor, err := jarvisAgentBrowserIdentity(r, st)
			if err != nil {
				writeJarvisAgentError(w, err)
				return
			}
			serveAuthenticated(w, withCredential(r, u, actor.SessionSHA))
			return
		}
		if isBusinessJarvisPath(r.URL.Path) {
			if !isBusinessJarvisRoute(r) {
				http.NotFound(w, r)
				return
			}
			if len(r.Header.Values("Authorization")) == 0 {
				u := dashboardAuthCookieUser(r, st)
				if u == nil {
					writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
					return
				}
				write := r.Method != http.MethodGet && r.Method != http.MethodHead
				if !sameDashboardFetchSite(r) ||
					write && r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
					(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
					writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Dashboard 操作需要同源请求")
					return
				}
				c, _ := r.Cookie(dashboardAuthCookieName)
				r = withCredential(r, u, hashDashboardAuthToken(c.Value))
				serveAuthenticated(w, r)
				return
			}
		}
		dashboardRelease := isDashboardReleaseCreate(r)
		management := dashboardManagementRoute(r)
		managementEnabled := r.Context().Value(recoveryPreviewNavKey{}) == true
		administration := isDashboardAdministrationRoute(r)
		unified := r.Context().Value(unifiedDashboardKey{}) == true
		if dashboardRelease && len(r.Header.Values("Authorization")) != 0 {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 登录会话")
			return
		}
		if !dashboardRelease && isManagementNamespace(r.URL.Path) && (management == managementNone || !managementEnabled) {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "该请求未接入 Dashboard 会话")
			return
		}
		if managementEnabled && management != managementNone &&
			!(management.usesLegacyAuth() && (bearerToken(r) != "" || cfg.allowsBasicAuth(r))) {
			if len(r.Header.Values("Authorization")) != 0 {
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 登录会话")
				return
			}
			u := dashboardAuthCookieUser(r, st)
			if u == nil {
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
				return
			}
			write := r.Method != http.MethodGet && r.Method != http.MethodHead
			if !sameDashboardFetchSite(r) ||
				write && r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
				(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
				writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Dashboard 操作需要同源请求")
				return
			}
			c, _ := r.Cookie(dashboardAuthCookieName)
			r = withCredential(r, u, hashDashboardAuthToken(c.Value))
			r = r.WithContext(context.WithValue(r.Context(), managementCookieKey{}, true))
			serveAuthenticated(w, r)
			return
		}
		if isReleaseReviewPath(r.URL.Path) || isShadowOncallPath(r.URL.Path) || r.URL.Path == multiEntryAPI {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method != http.MethodGet || st == nil || len(r.Header.Values("Authorization")) != 0 {
				http.NotFound(w, r)
				return
			}
			u := dashboardAuthCookieUser(r, st)
			if u == nil || u.PrincipalKind != store.PrincipalHuman {
				http.NotFound(w, r)
				return
			}
			c, _ := r.Cookie(dashboardAuthCookieName)
			serveAuthenticated(w, withCredential(r, u, hashDashboardAuthToken(c.Value)))
			return
		}

		// 0) 大屏一次性 nonce 交接(S3a · ADR-20260614-01 D3):/dashboard/...?grant=<nonce>
		//    → 校验作废 nonce → 写 HttpOnly cookie → 302 干净 URL。命中即终止本次处理。
		if tryDashboardNonceExchange(w, r, st) {
			return
		}
		// A signed page keeps its viewer projection even in a browser with a separate login.
		if unified && len(r.Header.Values("Authorization")) == 0 && !(r.Method == http.MethodPost && r.URL.Path == dashboardLogoutPath) {
			if serveDashboardShareCookie(w, r, st, inner) {
				return
			}
		}
		catalog := isDashboardAdministrationNamespace(r.URL.Path)
		sharedAdministration := isSharedDashboardAdministrationNamespace(r.URL.Path)
		if len(r.Header.Values("Authorization")) == 0 && (catalog || sharedAdministration) &&
			(!administration || sharedAdministration && r.Method == http.MethodGet && !unified) {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "该请求未接入 Dashboard 会话")
			return
		}
		if unified && administration && len(r.Header.Values("Authorization")) == 0 {
			u := dashboardAuthCookieUser(r, st)
			if u == nil {
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
				return
			}
			write := r.Method != http.MethodGet && r.Method != http.MethodHead
			if !sameDashboardFetchSite(r) ||
				write && r.Header.Get("Sec-Fetch-Site") != "same-origin" ||
				(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
				writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Dashboard 操作需要同源请求")
				return
			}
			c, _ := r.Cookie(dashboardAuthCookieName)
			r = withCredential(r, u, hashDashboardAuthToken(c.Value))
			r = r.WithContext(context.WithValue(r.Context(), managementCookieKey{}, true))
			serveAuthenticated(w, r)
			return
		}
		// Logout always validates the browser origin in its own handler.
		if r.Method == http.MethodPost && path.Clean(r.URL.Path) == dashboardLogoutPath {
			inner.ServeHTTP(w, r)
			return
		}
		if st != nil {
			if raw := bearerToken(r); raw != "" {
				if strings.HasPrefix(raw, serviceTokenPrefix) {
					u, err := st.GetUserByToken(hashServiceToken(raw))
					if err != nil || u == nil || u.PrincipalKind != store.PrincipalService {
						writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "无有效服务凭据")
						return
					}
					if !isIntelligenceRead(r) || !principalFromRequest(r.WithContext(withUser(r.Context(), u))).hasScope() {
						writeError(w, http.StatusForbidden, "FORBIDDEN", "服务用途或范围未授权")
						return
					}
					inner.ServeHTTP(w, withCredential(r, u, hashServiceToken(raw)))
					return
				}
				if strings.HasPrefix(raw, dashboardShareTokenPrefix) {
					serveDashboardShare(w, r, st, raw, inner)
					return
				}
				if u, err := st.GetUserByToken(hashBearerToken(raw)); err == nil && u != nil && u.PrincipalKind == store.PrincipalHuman {
					r = withCredential(r, u, hashBearerToken(raw))
					serveAuthenticated(w, r)
					return
				}
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "无有效 Bearer 凭据")
				return
			}
		}
		// Dashboard 写入口需要真实用户。Cookie 认证额外校验浏览器同源。
		route, _, registered := matchRBACRuntimeRoute(r)
		reboot := registered && route.Action == "device.reboot"
		if isDashboardOpsWrite(r) || reboot || r.Method == http.MethodPost && r.URL.Path == "/api/v1/dashboard/share" {
			u := dashboardAuthCookieUser(r, st)
			if u == nil {
				if dashboardRelease && hasDashboardShareCookie(r, st) {
					writeError(w, http.StatusForbidden, "FORBIDDEN", "分享会话只读")
					return
				}
				writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
				return
			}
			if !sameOriginDashboardWrite(r) || ((dashboardRelease || reboot) && r.Header.Get("Sec-Fetch-Site") != "same-origin") {
				writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Dashboard 操作需要同源请求")
				return
			}
			c, _ := r.Cookie(dashboardAuthCookieName)
			r = withCredential(r, u, hashDashboardAuthToken(c.Value))
			serveAuthenticated(w, r)
			return
		}
		if st != nil {
			// 真实登录优先于只读分享，保留登录用户原有角色。
			if isDashboardPath(r.URL.Path) || isRecoveryRead(r) {
				if u := dashboardAuthCookieUser(r, st); u != nil {
					c, _ := r.Cookie(dashboardAuthCookieName)
					r = withCredential(r, u, hashDashboardAuthToken(c.Value))
					serveAuthenticated(w, r)
					return
				}
			}
			// A valid share cookie may identify the caller, but cannot authorize any
			// file management or release creation request.
			if isFileCatalogManagement(r) && hasDashboardShareCookie(r, st) {
				writeError(w, http.StatusForbidden, "FORBIDDEN", "分享会话不能访问文件管理")
				return
			}
			//     cookie 命中只能得 viewer,绝不作用于 /api/v1/ops/* 等写端点。
			if serveDashboardShareCookie(w, r, st, inner) {
				return
			}
		}
		// 2) 非受保护请求 → 放行（method-aware:设备文件通道例外仅限 GET 单段)
		if r.URL.Path == "/dashboard/recovery" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			writeDashboardLoginRequired(w, r)
			return
		}
		if isRecoveryRead(r) {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard 或打开有效分享链接")
			return
		}
		if !isProtectedAuthRequest(r) {
			inner.ServeHTTP(w, r)
			return
		}
		// 3) 受保护路径 → IP 白名单 / Basic（dev 本机 / 兼容）
		if _, mock := st.(*store.MockStore); (st == nil || mock) && (cfg.allowsIP(clientIP(r)) || cfg.allowsBasicAuth(r)) {
			inner.ServeHTTP(w, r)
			return
		}
		if isDashboardPath(r.URL.Path) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			writeDashboardLoginRequired(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="DeviceOps"`)
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "认证失败")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isDashboardPath(r.URL.Path) && r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
			r.Header.Get("Sec-Fetch-Dest") == "document" && strings.Contains(r.Header.Get("Accept"), "text/html") {
			w = &dashboardDocument{ResponseWriter: w, request: r}
		}
		// Browser login cookies are intentionally limited to /dashboard and /api/v1/ops.
		// Resolve the browser alias before the existing auth, RBAC and audit pipeline.
		if r.Method == http.MethodPost && r.URL.Path == boardRequest && r.URL.RawPath == "" && r.URL.RawQuery == "" {
			r = r.Clone(r.Context())
			r.URL.Path = dashboardSharePath
			r.RequestURI = dashboardSharePath
		}
		if disabledReleaseForwardRequest(r) {
			w.Header().Set("Cache-Control", "no-store")
			writeError(w, http.StatusForbidden, "OPERATION_LEGACY_DISABLED", "旧发布写入口已停用，请使用控制台复核")
			return
		}
		if operationReviewNamespace(r.URL.Path) || nativeRebootOperationRequest(r) {
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
				http.NotFound(w, r)
				return
			}
			inner.ServeHTTP(w, r)
			return
		}
		if authorityEventsRequest(r) {
			// A notification subscription uses a short cookie lookup and must
			// never hold an authorization lease while serving the stream.
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.Path != authorityEventsPath || r.URL.RawPath != "" {
				http.NotFound(w, r)
				return
			}
			inner.ServeHTTP(w, r)
			return
		}
		if otaManagementNamespace(r.URL.Path) {
			dispatchOTAManagement(w, r, inner, st)
			return
		}
		if moleManagementNamespace(r.URL.Path) {
			dispatchMoleManagement(w, r, inner, st)
			return
		}
		if isRBACManagementNamespace(r.URL.Path) {
			dispatchRBACManagement(w, r, inner, st)
			return
		}
		if setupNamespace(r.URL.Path) {
			setupHeaders(w)
			if r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path {
				http.NotFound(w, r)
				return
			}
			inner.ServeHTTP(w, r)
			return
		}
		if isTerminalFilePullNamespace(r.URL.Path) {
			dispatchTerminalFileManagement(w, r, inner, st)
			return
		}
		if terminalConfigNamespace(r.URL.Path) {
			dispatchTerminalConfigManagement(w, r, inner, st)
			return
		}
		if jarvisAgentNamespace(r.URL.Path) {
			w.Header().Set("Cache-Control", "no-store")
			route, valid := parseJarvisAgentRoute(r)
			if !valid || r.Context().Value(unifiedDashboardKey{}) != true {
				http.NotFound(w, r)
				return
			}
			if route.draft.action != "" || route.action == "stream" || route.action == "query" ||
				route.action == "query-history" || route.action == "query-turn" || route.action == "stats" || route.action == "feedback" {
				// These handlers authenticate in short phases. Streaming,
				// tool planning and dataset reads do not hold the outer lease.
				inner.ServeHTTP(w, r)
				return
			}
		}
		if r.URL.Path == jarvisBuddyPath && r.URL.RawPath == "" {
			// Buddy takes a shared authorization lease after reading its bounded body.
			inner.ServeHTTP(w, r)
			return
		}
		if isJarvisAISettingsPath(r.URL.Path) && r.URL.RawPath == "" {
			// AI settings authenticates in short phases so external LLM probes never hold an outer lease.
			inner.ServeHTTP(w, r)
			return
		}
		if isAccountSecurityNamespace(r.URL.Path) {
			dispatchAccountSecurity(w, r, inner)
			return
		}
		// Login checks bcrypt without a global Scope lease. Issuance takes the
		// short write lease and checks that the verified password is still current.
		cleanPath := path.Clean(r.URL.Path)
		if r.Method == http.MethodPost && (cleanPath == "/login" || cleanPath == "/api/v1/auth/login") {
			if r.URL.RawPath != "" || r.URL.Path != cleanPath {
				http.NotFound(w, r)
				return
			}
			inner.ServeHTTP(w, r)
			return
		}
		policy := isTerminalPolicyNamespace(r.URL.Path)
		administration := isDashboardAdministrationNamespace(r.URL.Path)
		if administration || policy {
			w.Header().Set("Cache-Control", "no-store")
			if r.Context().Value(unifiedDashboardKey{}) != true {
				http.NotFound(w, r)
				return
			}
		}
		if policy {
			prepared, ok := prepareTerminalPolicyRequest(w, r)
			if !ok {
				return
			}
			r = prepared
		}
		if isBusinessJarvisPath(r.URL.Path) || isManagementNamespace(r.URL.Path) || isSharedDashboardAdministrationNamespace(r.URL.Path) ||
			dashboardManagementRoute(r) != managementNone || isRecoveryPreviewPath(r.URL.Path) || isDashboardWhoami(r) {
			w.Header().Set("Cache-Control", "no-store")
		}
		if !policy && !isProtectedAuthRequest(r) && cleanPath != "/login" &&
			cleanPath != "/api/v1/auth/login" && bearerToken(r) == "" {
			authenticate.ServeHTTP(w, r)
			return
		}
		_, ok := st.(store.ScopeAuthority)
		if !ok {
			if st != nil {
				writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "授权服务不可用")
				return
			}
			authenticate.ServeHTTP(w, r)
			return
		}
		ctx := r.Context()
		write := r.Method != http.MethodGet && r.Method != http.MethodHead
		if err := withRequestScope(ctx, st, write, func(held context.Context) {
			authenticate.ServeHTTP(w, r.WithContext(held))
		}); err != nil {
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "授权服务不可用")
		}
	})
}

type authConfig struct {
	whitelist []*net.IPNet
	username  string
	password  string
}

func loadAuthConfigFromEnv() authConfig {
	var cfg authConfig
	for _, entry := range strings.Split(os.Getenv(authIPWhitelistEnv), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		_, network, err := net.ParseCIDR(entry)
		if err != nil {
			log.Printf("invalid %s entry %q: %v", authIPWhitelistEnv, entry, err)
			continue
		}
		cfg.whitelist = append(cfg.whitelist, network)
	}

	credentials := os.Getenv(authBasicCredentialsEnv)
	user, password, ok := strings.Cut(credentials, ":")
	if ok {
		cfg.username = user
		cfg.password = password
	} else if strings.TrimSpace(credentials) != "" {
		log.Printf("invalid %s format: expected user:pass", authBasicCredentialsEnv)
	}
	return cfg
}

// isProtectedAuthRequest:method + path 感知的保护判断(RV-20260605-30)。
// 设备通道例外仅放行 GET /api/v1/files/{file_id}/download|torrent(单段 file_id);
// 同路径的 POST/PUT/PATCH/DELETE、多段路径,均按受保护处理。
func isProtectedAuthRequest(r *http.Request) bool {
	if isDeviceFileException(r.Method, r.URL.Path) {
		return false
	}
	return isProtectedAuthPath(r.URL.Path)
}

func isDeviceFileException(method, p string) bool {
	return isFileDownloadException(method, p) || isFileTorrentException(method, p) ||
		isTrackerAnnounceException(method, p) || isBootstrapPullException(method, p)
}

// isBootstrapPullException:引导链接拉取的免鉴权例外(token 即凭据)。
// 加固与 files download 同强度:仅 GET + 恰好 /bootstrap/<单段 token>,
// token 段经 isPlainFileID 白名单(拒空、`.`、`..`、`%`、`/` 等逃逸)。
// 同路径的 POST/其它方法、多段路径,均落回受保护处理 → 401。
func isBootstrapPullException(method, p string) bool {
	if method != http.MethodGet {
		return false
	}
	const pre = "/bootstrap/"
	if !strings.HasPrefix(p, pre) {
		return false
	}
	return isPlainFileID(strings.TrimPrefix(p, pre))
}

// isTrackerAnnounceException:设备无 token announce 例外(ADR-20260613-01 D5 + Human 批准谱系
// 同 /torrent:device 通道本就可下该文件,info_hash 非保密项)。固定精确路径,无路径段拼接、
// 无遍历面 —— 仅 GET + 恰好 /api/v1/tracker/announce(query 参数不影响 path 匹配)。
func isTrackerAnnounceException(method, p string) bool {
	return method == http.MethodGet && p == "/api/v1/tracker/announce"
}

// isFileDownloadException:是否命中"设备无 token 拉升级包"例外。
// 仅 GET + 恰好 /api/v1/files/<单段>/download。防多段后缀逃逸(如 .../a/b/download)。
func isFileDownloadException(method, p string) bool {
	return isFileEndpointException(method, p, "/download")
}

// isFileTorrentException:是否命中"设备无 token 拉 torrent 元数据"例外。
// ADR-20260610-01 D5 + Human 批准 2026-06-10: torrent 元数据敏感度不高于已放行的 download 文件本体;
// 加固策略必须与 download 同强度,仅 GET + 恰好 /api/v1/files/<单段>/torrent。
func isFileTorrentException(method, p string) bool {
	return isFileEndpointException(method, p, "/torrent")
}

func isFileEndpointException(method, p, suffix string) bool {
	if method != http.MethodGet {
		return false
	}
	const pre = "/api/v1/files/"
	if !strings.HasPrefix(p, pre) || !strings.HasSuffix(p, suffix) {
		return false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(p, pre), suffix)
	return isPlainFileID(mid)
}

// isPlainFileID:file_id 是否为"合法普通段",用于 download 无凭据例外的收紧白名单。
//   - 拒绝空、`.`、`..`(dot-segment 路径穿越,RV-20260605-31)
//   - 仅允许 [A-Za-z0-9._-];任何 `%`(double-encoding,如 %252e%252e 解一层后字面 %2e%2e)、
//     `/`(分隔符)、其它字符一律拒绝(RV-20260605-32)。
//     白名单式校验比逐一黑名单更稳:杜绝"需再次 URL decode 才能解释"的逃逸。
func isPlainFileID(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

func isProtectedAuthPath(rawPath string) bool {
	if hasProtectedAuthPrefix(rawPath) {
		return true
	}
	cleaned := path.Clean("/" + strings.TrimPrefix(rawPath, "/"))
	return hasProtectedAuthPrefix(cleaned)
}

func hasProtectedAuthPrefix(p string) bool {
	return p == "/api/v1/reports" ||
		strings.HasPrefix(p, "/api/v1/reports/") ||
		p == "/api/v1/ops" ||
		strings.HasPrefix(p, "/api/v1/ops/") ||
		p == "/api/v1/auth/whoami" ||
		p == "/api/v1/auth/logout" ||
		// 文件/发布管理面(RV-20260605-26):上传/列表/详情 + 发布创建/启停/推送/完成 均需认证。
		p == "/api/v1/files" ||
		strings.HasPrefix(p, "/api/v1/files/") ||
		p == "/api/v1/releases" ||
		strings.HasPrefix(p, "/api/v1/releases/") ||
		p == "/dashboard" ||
		strings.HasPrefix(p, "/dashboard/") ||
		// 大屏分享端点(S3a):纳入受保护前缀,使 POST /api/v1/dashboard/share 须先认证。
		p == "/api/v1/dashboard" ||
		strings.HasPrefix(p, "/api/v1/dashboard/") ||
		// 自建 tracker(ADR-20260613-01):纳入受保护前缀,使 GET 例外只开 GET、其它方法 401。
		p == "/api/v1/tracker" ||
		strings.HasPrefix(p, "/api/v1/tracker/") ||
		// 远程桌面会话写端点(ADR-20260614-03 S1):发起/confirm/end/extend 须先认证(operator+ 二次确认)。
		// 注意:仅保护 /api/v1/remote-desktop/*;cookie 交接 /remote-desktop/connect 走 nonce 自校验,不在此。
		p == "/api/v1/remote-desktop" ||
		strings.HasPrefix(p, "/api/v1/remote-desktop/") ||
		// 引导链接拉取(D2):纳入受保护前缀,使 GET 单段 token 例外只开 GET、其它方法/多段 401。
		p == "/bootstrap" ||
		strings.HasPrefix(p, "/bootstrap/")
}

func (cfg authConfig) allowsIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, network := range cfg.whitelist {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (cfg authConfig) allowsBasicAuth(r *http.Request) bool {
	if cfg.username == "" && cfg.password == "" {
		return false
	}
	user, password, ok := r.BasicAuth()
	if !ok {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.username))
	passwordOK := subtle.ConstantTimeCompare([]byte(password), []byte(cfg.password))
	return userOK&passwordOK == 1
}

func clientIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}
