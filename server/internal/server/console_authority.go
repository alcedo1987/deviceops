package server

import (
	"net/http"
	"strconv"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func (srv *Server) consoleAuthorityOptions(r *http.Request) store.RBACAuthorityOptions {
	mole, _ := r.Context().Value(moleHTTPKey{}).(*store.MolePolicy)
	return store.RBACAuthorityOptions{
		Management:     r.Context().Value(rbacManagementEnabledKey{}) == true,
		Mole:           mole != nil,
		MoleProcess:    mole != nil && mole.ProcessEnabled,
		OTARead:        srv.ota != nil && srv.ota.read,
		OTAWrite:       srv.ota != nil && srv.ota.accept,
		Draft:          srv.jarvisActionDraft != nil && srv.jarvisAgentStore() != nil,
		OperationDraft: srv.jarvisAgentStore() != nil,
	}
}

func addConsoleAuthorityFields(body map[string]any, view store.RBACAuthorityView) {
	body["actions"] = view.Capabilities
	body["scopes"] = view.Scopes
	body["authz_version"] = strconv.FormatInt(view.Version, 10)
	if view.OperationEventVersion > 0 {
		body["operation_event_version"] = strconv.FormatInt(view.OperationEventVersion, 10)
	}
	body["capabilities_sha256"] = view.Digest
	body["rbac_management_enabled"] = view.ManagementEnabled
	body["rbac_emergency_control"] = view.EmergencyControl
	body["rbac_role_catalog_read"] = view.RoleCatalogRead
	body["emergency_read_only"] = view.EmergencyReadOnly
}

func (srv *Server) readConsoleAuthority(r *http.Request) (store.RBACAuthorityView, error) {
	u := UserFromContext(r)
	if u == nil {
		return store.RBACAuthorityView{}, store.ErrAuthTokenNotFound
	}
	options := srv.consoleAuthorityOptions(r)
	if pg, ok := srv.store.(*store.PGStore); ok {
		return pg.ReadRBACAuthorityView(r.Context(), u.ID, credentialDigest(r), options)
	}
	if mock, ok := srv.store.(interface {
		ConsoleFixtureAuthority(*store.User, store.RBACAuthorityOptions) store.RBACAuthorityView
	}); ok {
		return mock.ConsoleFixtureAuthority(u, options), nil
	}
	return store.RBACAuthorityView{}, store.ErrRBACPolicyUnavailable
}
