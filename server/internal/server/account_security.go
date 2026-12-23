package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	accountPasswordPath      = dashboardOpsCookiePath + "/auth/password"
	accountSessionsPath      = dashboardOpsCookiePath + "/auth/sessions"
	accountPasswordBodyLimit = 4 << 10
	accountPasswordReadLimit = 5 * time.Second
	accountSessionIPEnv      = "DEVICEOPS_ACCOUNT_SESSION_IP_PREFIX"
)

var (
	errAccountAuthority         = errors.New("account security authority unavailable")
	errAccountPasswordBody      = errors.New("invalid account password body")
	failedAccountSessionTouches atomic.Uint64
)

func isAccountSecurityNamespace(p string) bool {
	for _, candidate := range []string{p, path.Clean(p)} {
		if candidate == accountPasswordPath || candidate == accountSessionsPath ||
			strings.HasPrefix(candidate, accountPasswordPath+"/") || strings.HasPrefix(candidate, accountSessionsPath+"/") {
			return true
		}
	}
	return false
}

// This dispatcher runs before the general authenticator takes its request-wide
// Scope lease. The exact handlers acquire short leases only around store calls.
func dispatchAccountSecurity(w http.ResponseWriter, r *http.Request, next http.Handler) {
	w.Header().Set("Cache-Control", "no-store")
	p := r.URL.Path
	switch {
	case r.URL.RawPath != "" || path.Clean(p) != p:
		http.NotFound(w, r)
	case p == accountPasswordPath, p == accountSessionsPath:
		next.ServeHTTP(w, r)
	case strings.HasPrefix(p, accountSessionsPath+"/") &&
		!strings.Contains(strings.TrimPrefix(p, accountSessionsPath+"/"), "/"):
		next.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func accountCookieDigest(r *http.Request) string {
	if len(r.Header.Values("Authorization")) != 0 {
		return ""
	}
	count := 0
	for _, header := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(header, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			switch strings.TrimSpace(name) {
			case dashboardAuthCookieName:
				count++
			case dashboardCookieName:
				return ""
			}
		}
	}
	cookies := r.CookiesNamed(dashboardAuthCookieName)
	if count != 1 || len(cookies) != 1 {
		return ""
	}
	raw := cookies[0].Value
	if len(raw) != 64 || strings.ToLower(raw) != raw {
		return ""
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return ""
	}
	return hashDashboardAuthToken(raw)
}

func (srv *Server) accountRequest(w http.ResponseWriter, r *http.Request, method, canonicalPath string) string {
	w.Header().Set("Cache-Control", "no-store")
	if !srv.unifiedDashboard || r.URL.RawPath != "" || r.URL.Path != canonicalPath {
		http.NotFound(w, r)
		return ""
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "不支持此请求方法")
		return ""
	}
	digest := accountCookieDigest(r)
	if digest == "" {
		writeAccountSecurityError(w, store.ErrAuthTokenNotFound)
		return ""
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	write := method != http.MethodGet
	if !sameDashboardFetchSite(r) ||
		write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "账号安全操作需要同源请求")
		return ""
	}
	return digest
}

func (srv *Server) withAccountScope(ctx context.Context, write bool, run func() error) error {
	authority, ok := srv.store.(store.ScopeAuthority)
	if !ok {
		return errAccountAuthority
	}
	var result error
	if err := authority.WithScopeAuthority(ctx, write, func() { result = run() }); err != nil {
		return errAccountAuthority
	}
	return result
}

func writeAccountSecurityError(w http.ResponseWriter, err error) {
	var limited *store.PasswordRateLimitError
	switch {
	case errors.Is(err, errAccountAuthority):
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "授权服务不可用，请稍后重试")
	case errors.Is(err, store.ErrAuthTokenNotFound):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
	case errors.Is(err, store.ErrSessionNotFound):
		writeError(w, http.StatusNotFound, "SESSION_NOT_FOUND", "会话已不可用")
	case errors.Is(err, store.ErrCurrentSession):
		writeError(w, http.StatusConflict, "CURRENT_SESSION_LOGOUT_REQUIRED", "请通过退出登录关闭当前会话")
	case errors.Is(err, store.ErrPasswordStateChanged):
		writeError(w, http.StatusConflict, "PASSWORD_STATE_CHANGED", "口令状态已变更，请刷新后重试")
	case errors.As(err, &limited):
		seconds := (limited.RetryAfter + time.Second - 1) / time.Second
		w.Header().Set("Retry-After", strconv.FormatInt(int64(max(1, seconds)), 10))
		writeError(w, http.StatusTooManyRequests, "PASSWORD_RATE_LIMITED", "尝试次数过多，请稍后重试")
	default:
		writeError(w, http.StatusServiceUnavailable, "ACCOUNT_SECURITY_UNAVAILABLE", "账号安全服务不可用，请稍后重试")
	}
}

func (srv *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	digest := srv.accountRequest(w, r, http.MethodPost, accountPasswordPath)
	if digest == "" {
		return
	}
	contentTypes := r.Header.Values("Content-Type")
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(contentTypes) != 1 || err != nil || media != "application/json" ||
		len(params) > 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "请求须使用 UTF-8 JSON")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, http.StatusBadRequest, "INVALID_BODY", "口令请求格式无效")
		return
	}
	body, err := readAccountPasswordBody(w, r)
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "请求体超过 4 KiB")
		} else {
			writeError(w, http.StatusBadRequest, "INVALID_BODY", "口令请求格式无效")
		}
		return
	}
	payload, err := parseAccountPasswords(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_BODY", "口令请求格式无效")
		return
	}
	if len(payload["current_password"]) == 0 || len(payload["current_password"]) > 72 ||
		len(payload["new_password"]) < 8 || len(payload["new_password"]) > 72 ||
		payload["new_password"] != payload["confirm_password"] {
		writeError(w, http.StatusBadRequest, "INVALID_PASSWORD", "请确认新口令一致，长度为 8–72 个 UTF-8 字节")
		return
	}

	ctx := r.Context()
	var snapshot store.PasswordChangeSnapshot
	err = srv.withAccountScope(ctx, false, func() error {
		var reserveErr error
		snapshot, reserveErr = srv.store.ReservePasswordChange(ctx, digest)
		return reserveErr
	})
	if err != nil {
		writeAccountSecurityError(w, err)
		return
	}
	if err := bcryptCompare([]byte(snapshot.PasswordHash), []byte(payload["current_password"])); err != nil {
		if !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			writeAccountSecurityError(w, err)
			return
		}
		err = srv.withAccountScope(ctx, false, func() error {
			return srv.store.RecordPasswordRejection(ctx, digest, snapshot, uuid.NewString())
		})
		if err != nil {
			writeAccountSecurityError(w, err)
			return
		}
		writeError(w, http.StatusUnprocessableEntity, "CURRENT_PASSWORD_INVALID", "当前口令不正确")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(payload["new_password"]), bcrypt.DefaultCost)
	if err != nil {
		writeAccountSecurityError(w, err)
		return
	}
	raw, err := generateRawToken()
	if err != nil {
		writeAccountSecurityError(w, err)
		return
	}
	replacement := humanLoginToken(r, snapshot.UserID, raw, true, time.Now().Add(tokenTTL))
	var revoked int
	err = srv.withAccountScope(ctx, true, func() error {
		var changeErr error
		revoked, changeErr = srv.store.ChangeOwnPassword(ctx, digest, snapshot, string(hash), replacement, uuid.NewString())
		return changeErr
	})
	if err != nil {
		writeAccountSecurityError(w, err)
		return
	}
	setDashboardAuthCookie(w, r, raw)
	writeJSON(w, http.StatusOK, map[string]any{"changed": true, "revoked_sessions": revoked, "session_rotated": true})
}

func readAccountPasswordBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(accountPasswordReadLimit)) == nil {
		defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	}
	return io.ReadAll(http.MaxBytesReader(w, r.Body, accountPasswordBodyLimit))
}

func parseAccountPasswords(body []byte) (map[string]string, error) {
	if !utf8.Valid(body) {
		return nil, errAccountPasswordBody
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return nil, errAccountPasswordBody
	}
	values := make(map[string]string, 3)
	for dec.More() {
		name, err := dec.Token()
		if err != nil || (name != "current_password" && name != "new_password" && name != "confirm_password") {
			return nil, errAccountPasswordBody
		}
		key := name.(string)
		if _, exists := values[key]; exists {
			return nil, errAccountPasswordBody
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil || len(raw) < 2 || raw[0] != '"' || !validJSONPasswordEscapes(raw) {
			return nil, errAccountPasswordBody
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, errAccountPasswordBody
		}
		values[key] = value
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') || len(values) != 3 {
		return nil, errAccountPasswordBody
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errAccountPasswordBody
	}
	return values, nil
}

// encoding/json replaces lone UTF-16 surrogates with U+FFFD. Reject those
// escapes so the bytes compared and hashed represent the requested password.
func validJSONPasswordEscapes(raw []byte) bool {
	for i := 1; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		unit, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		i += 4
		switch {
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return false
		case unit >= 0xD800 && unit <= 0xDBFF:
			if i+7 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		}
	}
	return true
}

func (srv *Server) handleAccountSessions(w http.ResponseWriter, r *http.Request) {
	digest := srv.accountRequest(w, r, http.MethodGet, accountSessionsPath)
	if digest == "" {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	page, size, valid := accountSessionPage(query)
	if err != nil || !valid {
		writeError(w, http.StatusBadRequest, "INVALID_PAGINATION", "分页参数无效")
		return
	}
	var result store.AccountSessionPage
	err = srv.withAccountScope(r.Context(), false, func() error {
		var listErr error
		result, listErr = srv.store.ListOwnSessions(r.Context(), digest, page, size)
		if listErr == nil {
			for _, session := range result.Sessions {
				if session.Current {
					touchAccountSession(r.Context(), srv.store, digest, session.LastSeenAt)
					break
				}
			}
		}
		return listErr
	})
	if err != nil {
		writeAccountSecurityError(w, err)
		return
	}
	if os.Getenv(accountSessionIPEnv) == "0" {
		for i := range result.Sessions {
			result.Sessions[i].ClientIPPrefix = nil
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func accountSessionPage(query url.Values) (page, size int, valid bool) {
	page, size = 1, 10
	for key, values := range query {
		if len(values) != 1 {
			return 0, 0, false
		}
		n, err := strconv.Atoi(values[0])
		if err != nil || n < 1 || strconv.Itoa(n) != values[0] {
			return 0, 0, false
		}
		switch key {
		case "page":
			page = n
		case "page_size":
			if n != 10 && n != 20 && n != 50 {
				return 0, 0, false
			}
			size = n
		default:
			return 0, 0, false
		}
	}
	return page, size, page <= 1+10000/size
}

func (srv *Server) handleRevokeAccountSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("session_id")
	digest := srv.accountRequest(w, r, http.MethodDelete, accountSessionsPath+"/"+id)
	if digest == "" {
		return
	}
	sessionID, err := uuid.Parse(id)
	if err != nil || sessionID.String() != id || sessionID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "INVALID_SESSION_ID", "会话标识无效")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		writeError(w, http.StatusBadRequest, "INVALID_BODY", "下线请求不接受额外参数")
		return
	}
	err = srv.withAccountScope(r.Context(), true, func() error {
		return srv.store.RevokeOwnSession(r.Context(), digest, id, uuid.NewString())
	})
	if err != nil {
		writeAccountSecurityError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (srv *Server) issueHumanLoginToken(ctx context.Context, token store.AuthToken, verifiedHash string) error {
	return srv.withAccountScope(ctx, true, func() error {
		return srv.store.CreateHumanLoginToken(ctx, token, verifiedHash)
	})
}

func humanLoginToken(r *http.Request, userID, raw string, browser bool, expires time.Time) store.AuthToken {
	token := store.AuthToken{UserID: userID, ExpiresAt: expires, TokenHash: hashBearerToken(raw), SessionKind: store.AuthSessionCLI, ClientSummary: "CLI"}
	if browser {
		token.TokenHash = hashDashboardAuthToken(raw)
		token.SessionKind = store.AuthSessionBrowser
		token.ClientSummary = accountBrowserSummary(r.UserAgent())
	}
	if ip, ok := netip.AddrFromSlice(clientIP(r)); ok && os.Getenv(accountSessionIPEnv) != "0" {
		ip = ip.Unmap()
		bits := 48
		if ip.Is4() {
			bits = 24
		}
		token.ClientIPPrefix = netip.PrefixFrom(ip, bits).Masked().String()
	}
	return token
}

func accountBrowserSummary(agent string) string {
	family := "Browser"
	switch {
	case strings.Contains(agent, "Edg/"), strings.Contains(agent, "EdgA/"), strings.Contains(agent, "EdgiOS/"):
		family = "Edge"
	case strings.Contains(agent, "Firefox/"), strings.Contains(agent, "FxiOS/"):
		family = "Firefox"
	case strings.Contains(agent, "Chrome/"), strings.Contains(agent, "CriOS/"), strings.Contains(agent, "Chromium/"):
		family = "Chrome"
	case strings.Contains(agent, "Safari/"):
		family = "Safari"
	}
	for _, osFamily := range []struct{ fragment, label string }{
		{"Windows", "Windows"}, {"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iOS"}, {"Macintosh", "macOS"}, {"Linux", "Linux"},
	} {
		if strings.Contains(agent, osFamily.fragment) {
			return family + " / " + osFamily.label
		}
	}
	return family
}

func touchAuthenticatedAccountSession(r *http.Request, st store.Store) {
	digest, user := credentialDigest(r), UserFromContext(r)
	if digest == "" || st == nil || user == nil || user.PrincipalKind != store.PrincipalHuman ||
		user.ShareScope != nil || isShare(r) {
		return
	}
	touchAccountSession(r.Context(), st, digest, user.SessionLastSeenAt)
}

func touchAccountSession(parent context.Context, st store.Store, digest string, lastSeen *time.Time) {
	if lastSeen != nil && time.Since(*lastSeen) < 5*time.Minute {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 100*time.Millisecond)
	defer cancel()
	if err := st.TouchAccountSession(ctx, digest); err != nil {
		failedAccountSessionTouches.Add(1)
	}
}
