package server

import (
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const authTrustChannelsAsAdminEnv = "AUTH_TRUST_CHANNELS_AS_ADMIN"

type principal struct {
	id          string
	explicit    *rbacRouteScope
	role        string
	labelGrants []store.UserLabelGrant
	global      bool
	human       bool
	share       bool
}

func principalFromRequest(r *http.Request) principal {
	u := UserFromContext(r)
	if u == nil {
		return principal{}
	}
	human := u.PrincipalKind == store.PrincipalHuman
	share := isShare(r)
	if scope, ok := requestRBACScope(r); ok {
		return principal{id: u.ID, human: human, share: share, explicit: &scope, global: scope.scope.Global}
	}
	if share && u.ShareScope != nil {
		scope := store.RBACNodeProjection{Global: u.ShareScope.Global, Nodes: u.ShareScope.Nodes}
		return principal{id: u.ID, human: human, share: true, global: scope.Global, explicit: &rbacRouteScope{scope: scope}}
	}
	return principal{id: u.ID,
		role: u.Role, labelGrants: u.LabelGrants, human: human, share: share,
		global: human && u.ScopeMode == store.ScopeGlobal,
	}
}

func (p principal) hasScope() bool {
	if p.explicit != nil {
		return p.explicit.scope.Allowed()
	}
	return p.global || len(p.labelGrants) > 0
}

func (p principal) canWrite() bool {
	if p.explicit != nil {
		return p.human && !p.share && p.explicit.route.Write
	}
	return p.human && !p.share && p.hasScope() && (p.role == "operator" || p.role == "admin")
}

// Read responses advertise what the caller can do through a separate write
// action. Require the corresponding live scope even when this route is read-only.
func managementWriteCapability(r *http.Request, st store.Store, legacy bool, actions ...string) bool {
	pg, ok := st.(*store.PGStore)
	if !ok {
		return legacy
	}
	u := UserFromContext(r)
	if u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil || isShare(r) || len(actions) == 0 {
		return false
	}
	projections, err := pg.ReadRBACNodeProjections(r.Context(), u.ID, actions...)
	if err != nil {
		return false
	}
	for _, action := range actions {
		if projections[action].Allowed() {
			return true
		}
	}
	return false
}

// Only explicitly global human accounts are unrestricted.
func (p principal) canAccessByLabels(labels []store.DeviceLabel) bool {
	if p.global {
		return true
	}
	for _, grant := range p.labelGrants {
		for _, label := range labels {
			if grant.Key != label.Key {
				continue
			}
			if grant.Value == "" || grant.Value == label.Value {
				return true
			}
		}
	}
	return false
}

func (p principal) canAccessLabel(key, value string) bool {
	return p.canAccessByLabels([]store.DeviceLabel{{Key: key, Value: value}})
}

// requireAdmin：admin 守卫(用户/授权管理);不足则写 403 并返回 false。
func requireAdmin(w http.ResponseWriter, p principal) bool {
	if p.explicit != nil && p.human && !p.share && p.global {
		return true
	}
	if p.role != "admin" || !p.canWrite() || !p.global {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "需 admin 角色")
		return false
	}
	return true
}

// requireWrite：写权限守卫;不足则写 403 并返回 false。
func requireWrite(w http.ResponseWriter, p principal) bool {
	if !p.canWrite() {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无写操作权限（需 operator 或 admin 角色）")
		return false
	}
	return true
}

// requireLabels：标签权限守卫;不足则写 403 并返回 false。
func requireLabels(w http.ResponseWriter, p principal, labels []store.DeviceLabel) bool {
	if !p.canAccessByLabels(labels) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无匹配标签授权")
		return false
	}
	return true
}

func requireLabel(w http.ResponseWriter, p principal, key, value string) bool {
	if !p.canAccessLabel(key, value) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无该标签权限: "+key+"="+value)
		return false
	}
	return true
}
