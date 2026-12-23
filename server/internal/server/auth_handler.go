// ============================================================
// auth_handler.go - 运维授权管理 HTTP API
// ============================================================
// whoami（Slice 1 真实化）+ grant/revoke（Slice 3 真实落库）+ 用户 CRUD（Slice 3）。
// grant/revoke/用户管理均 admin-only。区域级 RBAC;设备级 ACL 仍未做(device 参数仅记录不强制)。
// ============================================================

package server

import (
	"context"
	"fmt"
	"net/http"

	"golang.org/x/crypto/bcrypt"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

var validRoles = map[string]bool{"viewer": true, "operator": true, "admin": true}

// ─── GET /api/v1/ops/auth/whoami ──────────────────────────
func (srv *Server) handleWhoamiAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u := UserFromContext(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "需要已登录的管理身份")
		return
	}
	grants := append([]store.UserLabelGrant{}, u.LabelGrants...)
	if r.Context().Value(managementCookieKey{}) == true {
		for i := range grants {
			grants[i] = store.UserLabelGrant{Key: grants[i].Key, Value: grants[i].Value}
		}
	}
	response := map[string]any{
		"user_id": u.ID, "username": u.Username, "role": u.Role, "scope_mode": u.ScopeMode,
		"regions": append([]string{}, u.Regions...), "label_grants": grants,
	}
	options := srv.consoleAuthorityOptions(r)
	if pg, ok := srv.store.(*store.PGStore); ok && u.PrincipalKind == store.PrincipalHuman && u.ShareScope == nil && !isShare(r) {
		var view store.RBACAuthorityView
		var err error
		if r.Context().Value(managementCookieKey{}) == true {
			options.OperationVersions = srv.unifiedDashboard
			view, err = pg.ReadRBACAuthorityView(r.Context(), u.ID, accountCookieDigest(r), options)
		} else {
			view, err = pg.ReadRBACHumanAuthorityView(r.Context(), u.ID, credentialDigest(r), options)
		}
		if err != nil {
			writeRBACManagementError(w, err)
			return
		}
		addConsoleAuthorityFields(response, view)
		response["capabilities"] = view.Capabilities
		response["authority_events"] = srv.rbacEvents.snapshot().changed != nil
	} else if mock, ok := srv.store.(interface {
		ConsoleFixtureAuthority(*store.User, store.RBACAuthorityOptions) store.RBACAuthorityView
	}); ok && r.Context().Value(managementCookieKey{}) == true {
		view := mock.ConsoleFixtureAuthority(u, options)
		addConsoleAuthorityFields(response, view)
		response["capabilities"] = view.Capabilities
		response["authority_events"] = false
	}
	writeJSON(w, http.StatusOK, response)
}

// ─── POST /api/v1/ops/auth/users ──────────────────────────
// body {username, password, role?, regions?[], label_grants?[]}：创建用户。admin-only。
func (srv *Server) handleCreateUserAPI(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, principalFromRequest(r)) {
		return
	}
	var body struct {
		Username    string                 `json:"username"`
		Password    string                 `json:"password"`
		Role        string                 `json:"role"`
		ScopeMode   string                 `json:"scope_mode"`
		Regions     []string               `json:"regions"`
		LabelGrants []store.UserLabelGrant `json:"label_grants"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if body.Username == "" || body.Password == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "username 和 password 必填")
		return
	}
	role := body.Role
	if role == "" {
		role = "viewer"
	}
	if !validRoles[role] {
		writeError(w, http.StatusBadRequest, "INVALID_ROLE", "role 必须是 viewer/operator/admin")
		return
	}
	if body.ScopeMode != "" && body.ScopeMode != store.ScopeRestricted && body.ScopeMode != store.ScopeGlobal {
		writeError(w, http.StatusBadRequest, "INVALID_SCOPE_MODE", "scope_mode 必须为 restricted 或 global")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "HASH_ERROR", "口令处理失败")
		return
	}
	regions := body.Regions
	if regions == nil {
		regions = []string{}
	}
	u := store.User{ID: "user-" + body.Username, Username: body.Username, PasswordHash: string(hash), Role: role, Regions: regions, ScopeMode: body.ScopeMode}
	if contextual, ok := srv.store.(interface {
		CreateUserContext(context.Context, store.User, []store.UserLabelGrant) error
	}); ok {
		if err := contextual.CreateUserContext(r.Context(), u, body.LabelGrants); err != nil {
			writeError(w, http.StatusConflict, "USER_EXISTS", "无法创建账号或保存初始授权")
			return
		}
	} else {
		if err := srv.store.CreateUser(u); err != nil {
			writeError(w, http.StatusConflict, "USER_EXISTS", fmt.Sprintf("创建用户失败: %v", err))
			return
		}
		for _, grant := range body.LabelGrants {
			grant.UserID = u.ID
			if err := srv.store.UpsertUserLabelGrant(grant); err != nil {
				writeError(w, http.StatusInternalServerError, "DB_ERROR", "写入标签授权失败")
				return
			}
		}
	}
	u2, err := srv.store.GetUserByUsername(u.Username)
	if err != nil || u2 == nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "账号创建后读取失败")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]interface{}{"created": true, "username": u2.Username, "role": u2.Role, "scope_mode": u2.ScopeMode, "regions": u2.Regions, "label_grants": u2.LabelGrants})
}

// ─── GET /api/v1/ops/auth/users ───────────────────────────
// 列出所有用户(不含口令)。admin-only。
func (srv *Server) handleListUsersAPI(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, principalFromRequest(r)) {
		return
	}
	users, err := srv.store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("查询用户失败: %v", err))
		return
	}
	list := make([]map[string]interface{}, 0, len(users))
	for _, u := range users {
		list = append(list, map[string]interface{}{
			"username": u.Username, "role": u.Role, "scope_mode": u.ScopeMode, "regions": u.Regions, "label_grants": u.LabelGrants, "created_at": u.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"users": list, "total": len(list)})
}
