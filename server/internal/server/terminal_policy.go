package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const terminalPolicyProjection = "terminal-file-pull-policies"
const terminalPolicyAudit = "terminal-policy-audit"

var errTerminalPolicyBodyTooLarge = errors.New("terminal policy request exceeds its size limit")

var terminalPolicyResources = []struct {
	name   string
	module store.TerminalPolicyModule
	fields string
}{
	{terminalPolicyProjection, store.TerminalPolicyPull, "name platform org_node_id path extensions max_mb retention_hours enabled"},
	{"terminal-app-config-profiles", store.TerminalPolicyApps, "name platform org_node_id root paths services enabled"},
	{"terminal-parameter-definitions", store.TerminalPolicyParams, "key name control_type default_value min_value max_value options platforms min_agent_version enabled"},
	{"terminal-parameter-templates", store.TerminalPolicyTemplates, "name values enabled"},
}

func terminalPolicyCatalogResource(name string) (store.TerminalPolicyModule, string) {
	for _, resource := range terminalPolicyResources {
		if resource.name == name {
			return resource.module, resource.fields
		}
	}
	return "", ""
}

func terminalPolicyCatalogMethod(method, name string) bool {
	module, _ := terminalPolicyCatalogResource(name)
	if module != "" {
		return method == http.MethodGet || method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete
	}
	return name == terminalPolicyAudit && method == http.MethodGet
}

func isTerminalPolicyNamespace(raw string) bool {
	for _, p := range []string{raw, path.Clean(raw)} {
		if strings.HasPrefix(p, consoleCatalogPrefix+"terminal-") {
			return true
		}
		if rest, ok := strings.CutPrefix(p, dashboardDevicesPath+"/"); ok {
			for _, part := range strings.Split(rest, "/")[1:] {
				if part == terminalPolicyProjection {
					return true
				}
			}
		}
	}
	return false
}

func prepareTerminalPolicyRequest(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	p := r.URL.Path
	if r.URL.RawPath != "" || path.Clean(p) != p {
		http.NotFound(w, r)
		return nil, false
	}
	allowed := "GET"
	if name, ok := strings.CutPrefix(p, consoleCatalogPrefix); ok {
		if module, _ := terminalPolicyCatalogResource(name); module != "" {
			allowed = "GET, POST, PUT, DELETE"
		} else if name != terminalPolicyAudit {
			http.NotFound(w, r)
			return nil, false
		}
	} else {
		rest, _ := strings.CutPrefix(p, dashboardDevicesPath+"/")
		deviceID, resource, found := strings.Cut(rest, "/")
		if !found || resource != terminalPolicyProjection || !validManagementDeviceID(deviceID) {
			http.NotFound(w, r)
			return nil, false
		}
	}
	allowedMethod := false
	for _, method := range strings.Split(allowed, ", ") {
		allowedMethod = allowedMethod || r.Method == method
	}
	if !allowedMethod {
		w.Header().Set("Allow", allowed)
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "不支持此策略方法")
		return nil, false
	}
	digest := accountCookieDigest(r)
	if digest == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return nil, false
	}
	write := r.Method != http.MethodGet
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) ||
		write && (len(sites) != 1 || sites[0] != "same-origin") ||
		(write || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "终端策略操作需要同源请求")
		return nil, false
	}

	input := terminalPolicyHTTPInput{digest: digest}
	if write {
		// Only read from the connection before AuthMiddleware acquires ScopeAuthority.
		input.body, input.bodyErr = readTerminalPolicyBody(w, r)
	}
	return r.WithContext(context.WithValue(r.Context(), terminalPolicyHTTPKey{}, input)), true
}

type terminalPolicyHTTPKey struct{}

type terminalPolicyHTTPInput struct {
	digest  string
	body    []byte
	bodyErr error
}

func readTerminalPolicyBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	contentTypes := r.Header.Values("Content-Type")
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(contentTypes) != 1 || err != nil || media != "application/json" ||
		len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8")) {
		return nil, store.ErrInvalidTerminalPolicy
	}
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(time.Now().Add(5*time.Second)) == nil {
		defer func() { _ = controller.SetReadDeadline(time.Time{}) }()
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err == nil {
		return body, nil
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, errTerminalPolicyBodyTooLarge
	}
	return nil, store.ErrInvalidTerminalPolicy
}

func authorizeTerminalPolicy(w http.ResponseWriter, r *http.Request, st store.Store) (*http.Request, bool) {
	input, ok := r.Context().Value(terminalPolicyHTTPKey{}).(terminalPolicyHTTPInput)
	if !ok || st == nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "策略授权暂不可用")
		return nil, false
	}
	user, err := st.GetUserByToken(input.digest)
	switch {
	case errors.Is(err, store.ErrAuthTokenNotFound):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "策略授权暂不可用")
	case user == nil || user.PrincipalKind != store.PrincipalHuman || user.ShareScope != nil:
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
	default:
		r = withCredential(r, user, input.digest)
		return r.WithContext(context.WithValue(r.Context(), managementCookieKey{}, true)), true
	}
	return nil, false
}

func (srv *Server) terminalPolicyBackend(w http.ResponseWriter, r *http.Request, global bool) (store.TerminalPolicyStore, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if !srv.unifiedDashboard {
		http.NotFound(w, r)
		return nil, false
	}
	p := principalFromRequest(r)
	input, prepared := r.Context().Value(terminalPolicyHTTPKey{}).(terminalPolicyHTTPInput)
	if !prepared || input.digest == "" || input.digest != credentialDigest(r) ||
		r.Context().Value(managementCookieKey{}) != true || !p.human || p.share {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用 Dashboard 人工登录会话")
		return nil, false
	}
	if !p.hasScope() || global && !p.global {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "该入口需要当前策略读取权限")
		return nil, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !requireAdmin(w, p) {
		return nil, false
	}
	backend, ok := srv.store.(store.TerminalPolicyStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "终端策略暂不可用")
		return nil, false
	}
	if global {
		_, pg := srv.store.(*store.PGStore)
		if pg && managementWriteCapability(r, srv.store, false, "terminal_policy.write") ||
			!pg && p.global && p.role == "admin" {
			w.Header().Set(managementWriteHeader, "1")
		}
	}
	return backend, true
}

func (srv *Server) handleTerminalPolicy(module store.TerminalPolicyModule, fields string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		backend, ok := srv.terminalPolicyBackend(w, r, true)
		if !ok {
			return
		}
		ctx := r.Context()
		q, key, _, ok := parseTerminalPolicyQuery(r, module, policyCatalogQuery)
		if !ok {
			invalidPolicyTarget(w)
			return
		}
		if r.Method == http.MethodGet {
			if key != "" {
				item, err := backend.GetTerminalPolicy(ctx, module, key)
				writeTerminalPolicyResult(w, http.StatusOK, item, err)
			} else {
				page, err := backend.ListTerminalPolicies(ctx, module, q)
				writeTerminalPolicyResult(w, http.StatusOK, page, err)
			}
			return
		}

		mutation, err := terminalPolicyMutation(r, module, fields, key)
		if err != nil {
			writeTerminalPolicyError(w, err)
			return
		}
		item, err := backend.MutateTerminalPolicy(ctx, UserFromContext(r).ID, module, mutation)
		status := http.StatusOK
		switch r.Method {
		case http.MethodPost:
			status = http.StatusCreated
		case http.MethodDelete:
			status = http.StatusNoContent
		}
		writeTerminalPolicyResult(w, status, item, err)
	}
}

func (srv *Server) handleTerminalPolicyAudit(w http.ResponseWriter, r *http.Request) {
	backend, ok := srv.terminalPolicyBackend(w, r, true)
	if !ok {
		return
	}
	q, _, module, ok := parseTerminalPolicyQuery(r, "", policyAuditQuery)
	if !ok {
		invalidPolicyTarget(w)
		return
	}
	page, err := backend.ListTerminalPolicyAudit(r.Context(), module, q)
	writeTerminalPolicyResult(w, http.StatusOK, page, err)
}

func (srv *Server) handleApplicableTerminalPolicies(w http.ResponseWriter, r *http.Request) {
	backend, ok := srv.terminalPolicyBackend(w, r, false)
	if !ok {
		return
	}
	q, _, _, ok := parseTerminalPolicyQuery(r, "", policyDeviceQuery)
	if !ok {
		invalidPolicyTarget(w)
		return
	}
	rows, err := backend.ListApplicableFilePullPolicies(r.Context(), UserFromContext(r).ID, r.PathValue("device_id"), q)
	writeTerminalPolicyResult(w, http.StatusOK, rows, err)
}

type terminalPolicyQueryKind uint8

const (
	policyCatalogQuery terminalPolicyQueryKind = iota
	policyAuditQuery
	policyDeviceQuery
)

func parseTerminalPolicyQuery(r *http.Request, module store.TerminalPolicyModule, kind terminalPolicyQueryKind) (store.TerminalPolicyQuery, string, store.TerminalPolicyModule, bool) {
	q := store.TerminalPolicyQuery{Page: 1, PageSize: 10}
	raw, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || r.URL.ForceQuery {
		return q, "", "", false
	}
	target := "id"
	if module == store.TerminalPolicyParams {
		target = "key"
	}
	if len(raw) == 1 && (r.Method == http.MethodPut || r.Method == http.MethodDelete || kind == policyCatalogQuery && raw.Has(target)) {
		values := raw[target]
		if len(values) == 1 && validTerminalPolicyTarget(module, values[0]) {
			return q, values[0], "", true
		}
		return q, "", "", false
	}
	if r.Method != http.MethodGet {
		return q, "", "", r.Method == http.MethodPost && len(raw) == 0
	}
	for key, values := range raw {
		if len(values) != 1 {
			return q, "", "", false
		}
		value := values[0]
		switch key {
		case "page", "page_size":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || strconv.Itoa(n) != value {
				return q, "", "", false
			}
			if key == "page" {
				q.Page = n
			} else {
				if n != 10 && n != 20 && n != 50 {
					return q, "", "", false
				}
				q.PageSize = n
			}
		case "q":
			if kind != policyCatalogQuery || !validOrganizationSearch(value) {
				return q, "", "", false
			}
			q.Search = strings.TrimSpace(value)
		case "enabled":
			if kind != policyCatalogQuery || module != store.TerminalPolicyParams || value != "true" {
				return q, "", "", false
			}
			q.EnabledOnly = true
		case "module":
			if kind != policyAuditQuery || !isTerminalPolicyModule(value) {
				return q, "", "", false
			}
			module = store.TerminalPolicyModule(value)
		default:
			return q, "", "", false
		}
	}
	return q, "", module, q.Page <= 1+10000/q.PageSize
}

func isTerminalPolicyModule(name string) bool {
	for _, resource := range terminalPolicyResources {
		if string(resource.module) == name {
			return true
		}
	}
	return false
}

func validTerminalPolicyTarget(module store.TerminalPolicyModule, raw string) bool {
	if module == store.TerminalPolicyParams {
		return store.ValidTerminalParameterKey(raw)
	}
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func terminalPolicyMutation(r *http.Request, module store.TerminalPolicyModule, fields, key string) (store.TerminalPolicyMutation, error) {
	change := store.TerminalPolicyMutation{Key: key}
	input, _ := r.Context().Value(terminalPolicyHTTPKey{}).(terminalPolicyHTTPInput)
	if input.bodyErr != nil {
		return change, input.bodyErr
	}
	if !strictPolicyJSON(input.body) {
		return change, store.ErrInvalidTerminalPolicy
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(input.body, &envelope); err != nil || envelope == nil {
		return change, store.ErrInvalidTerminalPolicy
	}
	for name := range envelope {
		if name != "reason" && !(name == "item" && r.Method != http.MethodDelete) &&
			!(name == "revision" && r.Method != http.MethodPost) {
			return change, store.ErrInvalidTerminalPolicy
		}
	}
	if err := json.Unmarshal(envelope["reason"], &change.Reason); err != nil || strings.TrimSpace(change.Reason) == "" {
		return change, store.ErrTerminalPolicyReasonRequired
	}
	if r.Method != http.MethodPost {
		var raw string
		if err := json.Unmarshal(envelope["revision"], &raw); err != nil {
			return change, store.ErrInvalidTerminalPolicy
		}
		revision, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != raw {
			return change, store.ErrInvalidTerminalPolicy
		}
		change.Revision = revision
	}
	if r.Method != http.MethodDelete {
		var attributes map[string]json.RawMessage
		item := envelope["item"]
		if err := json.Unmarshal(item, &attributes); err != nil || attributes == nil {
			return change, store.ErrInvalidTerminalPolicy
		}
		for name := range attributes {
			if !strings.Contains(" "+fields+" ", " "+name+" ") || strings.Contains(name, " ") {
				return change, store.ErrInvalidTerminalPolicy
			}
		}
		change.Item = store.NewTerminalPolicyInput(module)
		decoder := json.NewDecoder(bytes.NewReader(item))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(change.Item); err != nil {
			return change, store.ErrInvalidTerminalPolicy
		}
	}
	return change, nil
}

func strictPolicyJSON(body []byte) bool {
	if !utf8.Valid(body) || !json.Valid(body) {
		return false
	}
	for start := 0; start < len(body); start++ {
		if body[start] != '"' {
			continue
		}
		end := start + 1
		for body[end] != '"' {
			if body[end] == '\\' {
				end++
			}
			end++
		}
		if !validJSONPasswordEscapes(body[start : end+1]) {
			return false
		}
		start = end
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	return uniquePolicyJSONKeys(decoder, 0)
}

func uniquePolicyJSONKeys(decoder *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	t, err := decoder.Token()
	if err != nil {
		return false
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			raw, err := decoder.Token()
			key, ok := raw.(string)
			if err != nil || !ok || seen[key] || !uniquePolicyJSONKeys(decoder, depth+1) {
				return false
			}
			seen[key] = true
		}
		_, err = decoder.Token()
	case json.Delim('['):
		for decoder.More() {
			if !uniquePolicyJSONKeys(decoder, depth+1) {
				return false
			}
		}
		_, err = decoder.Token()
	}
	return err == nil
}

func invalidPolicyTarget(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "INVALID_TARGET", "策略目标或分页参数无效")
}

func writeTerminalPolicyResult(w http.ResponseWriter, status int, result any, err error) {
	if err != nil {
		writeTerminalPolicyError(w, err)
	} else if status == http.StatusNoContent {
		w.WriteHeader(status)
	} else {
		writeJSON(w, status, result)
	}
}

func writeTerminalPolicyError(w http.ResponseWriter, err error) {
	for _, entry := range []struct {
		err     error
		status  int
		code    string
		message string
	}{
		{store.ErrInvalidTerminalPolicy, 400, "INVALID_TERMINAL_POLICY", "终端策略格式或内容无效"},
		{store.ErrTerminalPolicyReasonRequired, 400, "TERMINAL_POLICY_REASON_REQUIRED", "请填写 1–280 字符的变更原因"},
		{store.ErrTerminalPolicyForbidden, 403, "FORBIDDEN", "当前账号无权访问此策略"},
		{store.ErrTerminalPolicyNotFound, 404, "TERMINAL_POLICY_NOT_FOUND", "终端策略不存在"},
		{store.ErrTerminalPolicyDeviceNotFound, 404, "DEVICE_NOT_FOUND", "设备不存在"},
		{store.ErrTerminalPolicyConflict, 409, "TERMINAL_POLICY_CONFLICT", "终端策略与现有记录冲突"},
		{store.ErrTerminalPolicyRevisionConflict, 409, "TERMINAL_POLICY_REVISION_CONFLICT", "策略已更新，请重读后再操作"},
		{store.ErrTerminalPolicyOrgChanged, 409, "TERMINAL_POLICY_ORG_CHANGED", "组织节点已变更，请重新选择"},
		{store.ErrOrgPolicyInUse, 409, "ORG_POLICY_IN_USE", "组织节点仍绑定终端策略"},
		{store.ErrTerminalParameterInUse, 409, "TERMINAL_PARAMETER_IN_USE", "参数定义仍被模板引用"},
		{store.ErrNoPolicyChange, 409, "NO_POLICY_CHANGE", "策略没有实际变更"},
		{errTerminalPolicyBodyTooLarge, 413, "REQUEST_TOO_LARGE", "策略请求超过 64 KiB"},
	} {
		if errors.Is(err, entry.err) {
			writeError(w, entry.status, entry.code, entry.message)
			return
		}
	}
	writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "终端策略暂不可用")
}
