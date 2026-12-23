package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const rbacManagementPath = dashboardOpsCookiePath + "/rbac"

type rbacManagementEnabledKey struct{}
type rbacManagementRequestKey struct{}

type rbacManagementRoute struct {
	method, pattern, op string
	paged, parentFilter bool
}

var rbacManagementRoutes = []rbacManagementRoute{
	{"PUT", "/emergency-read-only", "authority.emergency", false, false},
	{"GET", "/org-units", "org.list", true, true},
	{"POST", "/org-units", "org.create", false, false},
	{"PATCH", "/org-units/{id}", "org.patch", false, false},
	{"DELETE", "/org-units/{id}", "org.delete", false, false},
	{"GET", "/org-units/{id}/members", "member.scoped", true, false},
	{"GET", "/members", "member.list", true, false},
	{"GET", "/members/{id}/effective-access", "member.effective", false, false},
	{"PUT", "/members/{id}", "member.put", false, false},
	{"DELETE", "/members/{id}", "member.delete", false, false},
	{"PUT", "/members/{id}/assignment", "binding.replace", false, false},
	{"POST", "/members/{id}/assignment/preview", "binding.preview", false, false},
	{"PATCH", "/members/{id}/status", "member.status", false, false},
	{"GET", "/actions", "action.list", true, false},
	{"GET", "/roles", "role.list", true, false},
	{"POST", "/roles", "role.create", false, false},
	{"GET", "/roles/{id}", "role.detail", false, false},
	{"PATCH", "/roles/{id}", "role.patch", false, false},
	{"DELETE", "/roles/{id}", "role.delete", false, false},
	{"GET", "/org-units/{id}/defaults", "defaults.list", true, false},
	{"PUT", "/org-units/{id}/defaults", "defaults.put", false, false},
	{"GET", "/members/{id}/bindings", "binding.list", true, false},
	{"POST", "/members/{id}/bindings", "binding.create", false, false},
	{"DELETE", "/members/{id}/bindings/{binding}", "binding.delete", false, false},
	{"GET", "/audit", "audit.list", true, false},
}

func rbacManagementPathMatches(pattern string, parts []string) (string, bool) {
	segments := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	if len(parts) != len(segments) {
		return "", false
	}
	var memberID string
	for i, segment := range segments {
		if strings.HasPrefix(segment, "{") {
			if segments[0] == "members" && segment == "{id}" {
				var ok bool
				memberID, ok = store.ParseRBACMemberRouteID(parts[i])
				if !ok {
					return "", false
				}
			} else if !validTerminalFileUUID(parts[i]) {
				return "", false
			}
		} else if parts[i] != segment {
			return "", false
		}
	}
	return memberID, true
}

type rbacManagementRequest struct {
	route    rbacManagementRoute
	actor    store.RBACManagementActor
	mutation store.RBACMutationRequest
	query    store.RBACManagementListQuery
	parent   string
	memberID string
	body     []byte
}

func parseRBACQuery(r *http.Request, route rbacManagementRoute) (store.RBACManagementListQuery, string, bool) {
	q := store.RBACManagementListQuery{Page: 1, PageSize: 20}
	if !route.paged {
		return q, "", r.URL.RawQuery == "" && !r.URL.ForceQuery
	}
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return q, "", false
	}
	for k, vs := range params {
		if len(vs) != 1 || (k != "q" && k != "page" && k != "page_size" && (k != "parent_id" || !route.parentFilter)) {
			return q, "", false
		}
	}
	for key, out := range map[string]*int{"page": &q.Page, "page_size": &q.PageSize} {
		if values, present := params[key]; present {
			n, err := strconv.Atoi(values[0])
			if err != nil || n <= 0 || n > 1000000 || strconv.Itoa(n) != values[0] {
				return q, "", false
			}
			*out = n
		}
	}
	q.Search = params.Get("q")
	parent := params.Get("parent_id")
	valid := q.PageSize <= 100 && len(q.Search) <= 128 && (parent == "" || validTerminalFileUUID(parent))
	return q, parent, valid
}

func parseRBACMutation(w http.ResponseWriter, r *http.Request, input *rbacManagementRequest, write bool) bool {
	if write {
		keys := r.Header.Values("Idempotency-Key")
		if len(keys) != 1 || !validTerminalFileUUID(keys[0]) {
			writeRBACManagementError(w, store.ErrRBACMutationInvalid)
			return false
		}
		input.mutation.RequestID = keys[0]
	}
	body, err := readTerminalPolicyBody(w, r)
	if errors.Is(err, errTerminalPolicyBodyTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "权限请求超过 64 KiB")
		return false
	}
	if err != nil || !strictPolicyJSON(body) {
		writeRBACManagementError(w, store.ErrRBACMutationInvalid)
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil || !validRBACJSONFields(body) {
		writeRBACManagementError(w, store.ErrRBACMutationInvalid)
		return false
	}
	n, valid := positiveRBACWireVersion(fields["expected_authz_version"])
	if raw, present := fields["expected_revision"]; present {
		_, revisionValid := positiveRBACWireVersion(raw)
		valid = valid && revisionValid
	}
	if !valid {
		writeRBACManagementError(w, store.ErrRBACMutationInvalid)
		return false
	}
	delete(fields, "expected_authz_version")
	input.body, _ = json.Marshal(fields)
	input.mutation.ExpectedAuthzVersion = n
	return true
}

func positiveRBACWireVersion(raw json.RawMessage) (int64, bool) {
	var version string
	if err := json.Unmarshal(raw, &version); err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(version, 10, 64)
	return n, err == nil && n > 0 && strconv.FormatInt(n, 10) == version
}

// Go's JSON decoder accepts alternate casing for known keys. The wire
// contract allows only snake-case keys and does not use null as a default.
func validRBACJSONFields(body []byte) bool {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return false
	}
	var walk func(any) bool
	walk = func(value any) bool {
		switch v := value.(type) {
		case nil:
			return false
		case []any:
			for _, item := range v {
				if !walk(item) {
					return false
				}
			}
		case map[string]any:
			for key, item := range v {
				if key != strings.ToLower(key) || !walk(item) {
					return false
				}
			}
		}
		return true
	}
	return walk(value)
}

func dispatchRBACManagement(w http.ResponseWriter, r *http.Request, next http.Handler, st store.Store) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	route, memberID, known := dashboardRBACManagementRoute(r)
	if !known || r.Context().Value(unifiedDashboardKey{}) != true || r.Context().Value(rbacManagementEnabledKey{}) != true {
		http.NotFound(w, r)
		return
	}
	digest := accountCookieDigest(r)
	if digest == "" || len(r.Header.Values("X-Device-ID")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 {
		writeRBACManagementError(w, store.ErrAuthTokenNotFound)
		return
	}
	withBody := route.method != http.MethodGet
	write := withBody && route.op != "binding.preview"
	sites := r.Header.Values("Sec-Fetch-Site")
	if !sameDashboardFetchSite(r) || withBody && (len(sites) != 1 || sites[0] != "same-origin") ||
		(withBody || len(r.Header.Values("Origin")) != 0) && !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "权限操作需要同源请求")
		return
	}
	query, parent, valid := parseRBACQuery(r, route)
	if !valid {
		writeRBACManagementError(w, store.ErrRBACMutationInvalid)
		return
	}
	input := rbacManagementRequest{route: route, query: query, parent: parent, memberID: memberID}
	if withBody && !parseRBACMutation(w, r, &input, write) {
		return
	}
	pg, ok := st.(*store.PGStore)
	if !ok {
		writeRBACManagementError(w, store.ErrRBACPolicyUnavailable)
		return
	}
	// Parse bounded request bodies before locking and transmit the same lease
	// to every authorized mutation. The store opens its transaction on it.
	if err := pg.WithScopeAuthorityContext(r.Context(), write, func(held context.Context) {
		id, err := pg.ReadRBACManagementSession(held, digest)
		if err != nil {
			writeRBACManagementError(w, err)
			return
		}
		input.actor.ActorUserID = id
		raw, _ := hex.DecodeString(digest)
		copy(input.actor.SessionDigest[:], raw)
		input.mutation.ActorUserID, input.mutation.SessionDigest = id, input.actor.SessionDigest
		next.ServeHTTP(w, r.WithContext(context.WithValue(held, rbacManagementRequestKey{}, input)))
	}); err != nil {
		writeRBACManagementError(w, err)
	}
}

func writeRBACManagementError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrAuthTokenNotFound):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请使用控制台人工登录会话")
	case errors.Is(err, store.ErrRBACSelfAssignment):
		writeError(w, http.StatusForbidden, "RBAC_SELF_LOCKOUT", "不能修改本人的角色绑定")
	case errors.Is(err, store.ErrRBACMutationForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "账号缺少该权限")
	case errors.Is(err, store.ErrRBACMutationNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "权限对象不存在")
	case errors.Is(err, store.ErrRBACMutationInvalid):
		writeError(w, http.StatusBadRequest, "INVALID_RBAC_REQUEST", "权限请求格式无效")
	case errors.Is(err, store.ErrRBACRoleSoDConflict):
		writeError(w, http.StatusConflict, "RBAC_SOD_CONFLICT", "同一角色不能兼有同阶段的申请与审批权限")
	case errors.Is(err, store.ErrRBACEmergencyReadOnly):
		writeError(w, http.StatusServiceUnavailable, "RBAC_EMERGENCY_READ_ONLY", "紧急只读保护已开启")
	case errors.Is(err, store.ErrRBACLastAdmin):
		writeError(w, http.StatusConflict, "RBAC_LAST_ADMIN", "系统必须保留唯一受保护的全局超级管理员")
	case errors.Is(err, store.ErrRBACMutationConflict):
		writeError(w, http.StatusConflict, "RBAC_CONFLICT", "权限数据或版本已变化")
	default:
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "授权服务不可用")
	}
}

func (srv *Server) EnableRBACManagement() { srv.rbacManagement = true }

func (srv *Server) registerRBACManagement(mux *http.ServeMux) {
	for _, route := range rbacManagementRoutes {
		mux.HandleFunc(route.method+" "+rbacManagementPath+route.pattern, srv.handleRBACManagement)
	}
}

func (srv *Server) handleRBACManagement(w http.ResponseWriter, r *http.Request) {
	input, ok := r.Context().Value(rbacManagementRequestKey{}).(rbacManagementRequest)
	pg, available := srv.store.(*store.PGStore)
	if !ok || !available {
		http.NotFound(w, r)
		return
	}
	if input.route.method != http.MethodGet && input.route.op != "binding.preview" {
		receipt, err := runRBACManagementWrite(r, pg, input)
		if err != nil {
			writeRBACManagementError(w, err)
			return
		}
		writeJSON(w, receipt.Status, receipt)
		return
	}
	result, err := srv.runRBACManagementRead(r, pg, input)
	if err != nil {
		writeRBACManagementError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (srv *Server) runRBACManagementRead(r *http.Request, pg *store.PGStore, in rbacManagementRequest) (any, error) {
	ctx, id := r.Context(), r.PathValue("id")
	switch in.route.op {
	case "org.list":
		return pg.ListRBACOrgUnits(ctx, in.actor, in.parent, in.query)
	case "member.list", "member.scoped":
		return pg.ListRBACMembers(ctx, in.actor, id, in.query)
	case "member.effective":
		return pg.ReadRBACEffectiveAccess(ctx, in.actor, in.memberID, srv.consoleAuthorityOptions(r))
	case "binding.preview":
		body, err := decodeRBACManagementBody[store.RBACBindingsReplaceInput](in, "expected_revision", "bindings")
		if err != nil {
			return nil, err
		}
		return pg.PreviewRBACAssignment(ctx, in.actor, in.mutation.ExpectedAuthzVersion, in.memberID, body)
	case "action.list":
		return pg.ListRBACActions(ctx, in.actor, in.query)
	case "role.list":
		return pg.ListRBACRoles(ctx, in.actor, in.query)
	case "role.detail":
		return pg.GetRBACRole(ctx, in.actor, id)
	case "defaults.list":
		return pg.ListRBACOrgDefaults(ctx, in.actor, id, in.query)
	case "binding.list":
		return pg.ListRBACBindings(ctx, in.actor, in.memberID, in.query)
	case "audit.list":
		return pg.ListRBACAudit(ctx, in.actor, in.query)
	}
	return nil, store.ErrRBACMutationNotFound
}

func decodeRBACManagementBody[T any](in rbacManagementRequest, required ...string) (T, error) {
	var decoded T
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(in.body, &fields); err != nil {
		return decoded, store.ErrRBACMutationInvalid
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return decoded, store.ErrRBACMutationInvalid
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(in.body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return decoded, store.ErrRBACMutationInvalid
	}
	return decoded, nil
}

type rbacRevisionBody struct {
	ExpectedRevision int64 `json:"expected_revision,string"`
}

func rbacWrite[T any](in rbacManagementRequest, execute func(T) (store.RBACMutationReceipt, error), required ...string) (store.RBACMutationReceipt, error) {
	body, err := decodeRBACManagementBody[T](in, required...)
	if err != nil {
		return store.RBACMutationReceipt{}, err
	}
	return execute(body)
}

func runRBACManagementWrite(r *http.Request, pg *store.PGStore, in rbacManagementRequest) (store.RBACMutationReceipt, error) {
	ctx, id, req := r.Context(), r.PathValue("id"), in.mutation
	switch in.route.op {
	case "authority.emergency":
		return rbacWrite(in, func(body struct {
			Enabled bool `json:"enabled"`
		}) (store.RBACMutationReceipt, error) {
			return pg.SetRBACEmergencyReadOnly(ctx, req, body.Enabled)
		}, "enabled")
	case "org.create":
		return rbacWrite(in, func(b store.RBACOrgUnitInput) (store.RBACMutationReceipt, error) {
			return pg.CreateRBACOrgUnit(ctx, req, b)
		}, "name", "parent_id")
	case "org.patch":
		return rbacWrite(in, func(b store.RBACOrgUnitUpdate) (store.RBACMutationReceipt, error) {
			return pg.UpdateRBACOrgUnit(ctx, req, id, b)
		}, "name", "parent_id", "expected_revision")
	case "org.delete":
		return rbacWrite(in, func(b rbacRevisionBody) (store.RBACMutationReceipt, error) {
			return pg.RetireRBACOrgUnit(ctx, req, id, b.ExpectedRevision)
		}, "expected_revision")
	case "member.put":
		return rbacWrite(in, func(b store.RBACMembershipInput) (store.RBACMutationReceipt, error) {
			return pg.PutRBACMembership(ctx, req, in.memberID, b)
		}, "org_unit_id", "expected_org_unit_id")
	case "member.delete":
		return rbacWrite(in, func(b struct {
			ExpectedOrgUnitID string `json:"expected_org_unit_id"`
		}) (store.RBACMutationReceipt, error) {
			return pg.DeleteRBACMembership(ctx, req, in.memberID, b.ExpectedOrgUnitID)
		}, "expected_org_unit_id")
	case "member.status":
		return rbacWrite(in, func(b store.RBACMemberStatusInput) (store.RBACMutationReceipt, error) {
			return pg.SetRBACMemberDisabled(ctx, req, in.memberID, b)
		}, "expected_revision", "disabled")
	case "binding.replace":
		return rbacWrite(in, func(b store.RBACBindingsReplaceInput) (store.RBACMutationReceipt, error) {
			if len(b.InputSHA256) != 64 {
				return store.RBACMutationReceipt{}, store.ErrRBACMutationInvalid
			}
			return pg.ReplaceRBACBindings(ctx, req, in.memberID, b)
		}, "expected_revision", "bindings", "input_sha256")
	case "role.create":
		return rbacWrite(in, func(b store.RBACRoleInput) (store.RBACMutationReceipt, error) { return pg.CreateRBACRole(ctx, req, b) }, "name", "actions")
	case "role.patch":
		return rbacWrite(in, func(b store.RBACRoleUpdate) (store.RBACMutationReceipt, error) {
			return pg.UpdateRBACRole(ctx, req, id, b)
		}, "name", "actions", "expected_revision")
	case "role.delete":
		return rbacWrite(in, func(b rbacRevisionBody) (store.RBACMutationReceipt, error) {
			return pg.RetireRBACRole(ctx, req, id, b.ExpectedRevision)
		}, "expected_revision")
	case "defaults.put":
		return rbacWrite(in, func(b store.RBACOrgDefaultsInput) (store.RBACMutationReceipt, error) {
			return pg.ReplaceRBACOrgDefaults(ctx, req, id, b)
		}, "expected_revision", "defaults")
	case "binding.create":
		return rbacWrite(in, func(b store.RBACBindingInput) (store.RBACMutationReceipt, error) {
			return pg.CreateRBACBinding(ctx, req, in.memberID, b)
		}, "role_id", "selector", "project_id", "node_id", "descendants")
	case "binding.delete":
		return rbacWrite(in, func(_ struct{}) (store.RBACMutationReceipt, error) {
			return pg.DeleteRBACBinding(ctx, req, in.memberID, r.PathValue("binding"))
		})
	}
	return store.RBACMutationReceipt{}, store.ErrRBACMutationNotFound
}
