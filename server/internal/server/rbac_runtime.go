package server

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type rbacRouteScopeKey struct{}

type rbacRouteScope struct {
	route store.RBACRoute
	scope store.RBACNodeProjection
}

func requestRBACScope(r *http.Request) (rbacRouteScope, bool) {
	scope, ok := r.Context().Value(rbacRouteScopeKey{}).(rbacRouteScope)
	return scope, ok
}

func requestNodeScope(r *http.Request) (store.RBACNodeProjection, bool) {
	if access, ok := requestRBACScope(r); ok {
		return access.scope, true
	}
	u := UserFromContext(r)
	if isShare(r) && u != nil && u.ShareScope != nil {
		return store.RBACNodeProjection{Global: u.ShareScope.Global, Nodes: u.ShareScope.Nodes}, true
	}
	return store.RBACNodeProjection{}, false
}

type rbacRuntimeRouteMatch struct {
	route store.RBACRoute
	parts []string
}

var rbacRuntimeRoutes = func() []rbacRuntimeRouteMatch {
	var routes []rbacRuntimeRouteMatch
	for _, route := range store.RBACRoutes() {
		routes = append(routes, rbacRuntimeRouteMatch{route, strings.Split(route.Key.Pattern, "/")})
	}
	// A literal wins over an object ID at the same path depth.
	slices.SortStableFunc(routes, func(a, b rbacRuntimeRouteMatch) int {
		return strings.Count(a.route.Key.Pattern, "{") - strings.Count(b.route.Key.Pattern, "{")
	})
	return routes
}()

func matchRBACRuntimeRoute(r *http.Request) (store.RBACRoute, []string, bool) {
	parts := strings.Split(r.URL.Path, "/")
	method := r.Method
	if method == http.MethodHead {
		// ServeMux dispatches HEAD through the registered GET handler.
		method = http.MethodGet
	}
	for _, candidate := range rbacRuntimeRoutes {
		if method != candidate.route.Key.Method || len(parts) != len(candidate.parts) {
			continue
		}
		matched := true
		var devices []string
		for i, part := range candidate.parts {
			if strings.HasPrefix(part, "{") {
				if parts[i] == "" {
					matched = false
					break
				}
				if part == "{device_id}" {
					devices = append(devices, parts[i])
				}
			} else if part != parts[i] {
				matched = false
				break
			}
		}
		if matched {
			return candidate.route, devices, true
		}
	}
	return store.RBACRoute{}, nil, false
}

// The registered policy admits authenticated human requests. Each domain checks
// objects that require resolution in the owning snapshot.
func authorizeRBACRuntimeRequest(w http.ResponseWriter, r *http.Request, st store.Store) (*http.Request, bool) {
	r, status, err := checkRBACRuntimeRequest(r, st)
	if err != nil {
		writeRBACManagementError(w, err)
		return nil, false
	}
	if status == http.StatusNotFound {
		http.NotFound(w, r)
		return nil, false
	}
	if status != 0 {
		writeError(w, status, "FORBIDDEN", "该资源或操作超出当前授权")
		return nil, false
	}
	return r, true
}

// checkRBACRuntimeRequest also lets history readers apply a denial as a
// disclosure mask while preserving access to the rest of the conversation.
func checkRBACRuntimeRequest(r *http.Request, st store.Store) (*http.Request, int, error) {
	u := UserFromContext(r)
	if u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil || isShare(r) {
		return r, 0, nil
	}
	pg, ok := st.(*store.PGStore)
	if !ok {
		// In-memory fixtures may exercise handlers directly. The production
		// server requires PostgreSQL and never interprets these fixtures.
		if fixture, ok := st.(interface{ IsMockStore() bool }); ok && fixture.IsMockStore() {
			route, _, known := matchRBACRuntimeRoute(r)
			if isProtectedAuthRequest(r) && !isDashboardShellResource(r) &&
				(!known || route.Resolver != store.RBACResolveSelf) && !principalFromRequest(r).hasScope() {
				return r, http.StatusForbidden, nil
			}
			return r, 0, nil
		}
		return r, 0, store.ErrRBACPolicyUnavailable
	}
	// The authenticated dashboard landing only redirects to the console.
	if r.URL.Path == "/dashboard/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		r.Context().Value(unifiedDashboardKey{}) == true && recoveryPreviewBrowserSession(r) &&
		r.URL.RawPath == "" && !r.URL.Query().Has("grant") {
		return r, 0, nil
	}
	route, devices, known := matchRBACRuntimeRoute(r)
	if !known {
		if isProtectedAuthRequest(r) && !isDashboardShellResource(r) {
			return r, http.StatusNotFound, nil
		}
		return r, 0, nil
	}
	if route.Resolver == store.RBACResolveCarrier || route.Resolver == store.RBACResolveTyped {
		return r, 0, nil // The dedicated handler verifies the typed credential.
	}
	if route.Resolver == store.RBACResolveDashboardShare {
		return r, 0, nil // The requested share page selects the action in the handler.
	}
	if route.Family == store.RBACFamilyEnrollment || route.Family == store.RBACFamilySetup {
		devices = nil // These IDs can name pending enrollment, before a device exists.
	}
	req := store.RBACPolicyRequest{Family: route.Family, Route: route.Key}
	decision, err := pg.ReadRBACRoutePolicy(r.Context(), req, u.ID, devices)
	if err != nil || decision.Status >= 500 {
		return r, 0, store.ErrRBACPolicyUnavailable
	}
	if !decision.Allowed {
		return r, decision.Status, nil
	}
	scope := store.RBACNodeProjection{}
	if route.Resolver != store.RBACResolveSelf {
		scope, err = pg.ReadRBACNodeProjection(r.Context(), u.ID, route.Action)
		if err != nil {
			return r, 0, err
		}
	}
	ctx := store.WithRBACRequestAction(r.Context(), route.Action)
	return r.WithContext(context.WithValue(ctx, rbacRouteScopeKey{}, rbacRouteScope{route, scope})), 0, nil
}

func withRequestScope(ctx context.Context, st store.Store, write bool, run func(context.Context)) error {
	if authority, ok := st.(store.ContextScopeAuthority); ok {
		return authority.WithScopeAuthorityContext(ctx, write, run)
	}
	if authority, ok := st.(store.ScopeAuthority); ok {
		return authority.WithScopeAuthority(ctx, write, func() { run(ctx) })
	}
	return store.ErrRBACPolicyUnavailable
}
