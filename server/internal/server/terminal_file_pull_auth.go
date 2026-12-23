package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	terminalFilePullManagementPath = "/api/v1/ops/terminal-file-pulls"
	terminalFileListingsResource   = "terminal-file-listings"
	terminalFilePullsResource      = "terminal-file-pulls"
)

type terminalFileOperation uint8

const (
	filePullNoOperation terminalFileOperation = iota
	filePullCreateListing
	filePullReadListing
	filePullCreate
	filePullList
	filePullDetail
	filePullAudit
	filePullPreview
	filePullDownload
	filePullDelete
)

type terminalFileHTTPKey struct{}
type terminalFileHTTP struct {
	op     terminalFileOperation
	digest string
	body   []byte
}

func dispatchTerminalFileManagement(w http.ResponseWriter, r *http.Request, next http.Handler, st store.Store) {
	w.Header().Set("Cache-Control", "no-store")
	op, allow := terminalFileManagementOperation(r)
	if op == filePullNoOperation || r.Context().Value(unifiedDashboardKey{}) != true {
		http.NotFound(w, r)
		return
	}
	if !oneOfConsoleTabs(r.Method, strings.Split(allow, ", ")...) {
		w.Header().Set("Allow", allow)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "不支持此终端文件操作方法")
		return
	}
	input := terminalFileHTTP{op: op, digest: accountCookieDigest(r)}
	if input.digest == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return
	}
	write := r.Method != http.MethodGet
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) || write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "终端文件操作需要同源请求")
		return
	}
	if op != filePullList && op != filePullAudit && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		writeError(w, http.StatusBadRequest, "INVALID_TARGET", "不支持此查询参数")
		return
	}
	if r.Method == http.MethodPost {
		body, err := readTerminalPolicyBody(w, r)
		if errors.Is(err, errTerminalPolicyBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "终端文件请求超过 64 KiB")
			return
		}
		if err != nil || !strictPolicyJSON(body) {
			writeError(w, http.StatusBadRequest, "INVALID_TARGET", "终端文件请求无效")
			return
		}
		input.body = body
	}
	r = r.WithContext(context.WithValue(r.Context(), terminalFileHTTPKey{}, input))
	if op == filePullDownload {
		// The handler authenticates and opens the object inside its short
		// shared guard, then releases that guard before the attachment stream.
		next.ServeHTTP(w, r)
		return
	}
	if err := withRequestScope(r.Context(), st, write, func(held context.Context) {
		if authenticated, ok := authorizeTerminalFileHuman(w, r.WithContext(held), st, input); ok {
			next.ServeHTTP(w, authenticated)
		}
	}); err != nil {
		terminalFileAuthorityUnavailable(w)
	}
}

func authorizeTerminalFileHuman(w http.ResponseWriter, r *http.Request, st store.Store, input terminalFileHTTP) (*http.Request, bool) {
	if st == nil {
		terminalFileAuthorityUnavailable(w)
		return nil, false
	}
	u, err := st.GetUserByToken(input.digest)
	if err != nil && !errors.Is(err, store.ErrAuthTokenNotFound) {
		terminalFileAuthorityUnavailable(w)
		return nil, false
	}
	if err != nil || u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return nil, false
	}
	r = withCredential(r, u, input.digest)
	if fixture, ok := st.(interface{ IsMockStore() bool }); ok && fixture.IsMockStore() {
		p := principalFromRequest(r)
		if (r.Method != http.MethodGet && r.Method != http.MethodHead || input.op == filePullPreview || input.op == filePullDownload) &&
			!requireWrite(w, p) {
			return nil, false
		}
	}
	r, allowed := authorizeRBACRuntimeRequest(w, r, st)
	if !allowed {
		return nil, false
	}
	r = r.WithContext(context.WithValue(r.Context(), managementCookieKey{}, true))
	touchAuthenticatedAccountSession(r, st)
	return r, true
}

func terminalFileAuthorityUnavailable(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "终端文件授权服务暂不可用")
}
