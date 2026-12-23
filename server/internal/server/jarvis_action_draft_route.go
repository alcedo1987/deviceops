package server

import (
	"net/http"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type jarvisDraftRoute struct {
	action, thread, id, pattern string
	resolver                    store.RBACResourceResolver
	operation                   string
	review                      bool
}

const draftThreadPattern = jarvisAgentRoot + "/threads/{thread_id}/action-drafts"
const draftReviewPattern = jarvisAgentRoot + "/action-draft-reviews"

func jarvisDraftMethod(method string) string {
	if method == http.MethodHead {
		return http.MethodGet
	}
	return method
}

func parseJarvisDraftRoute(r *http.Request) (jarvisDraftRoute, bool) {
	method := jarvisDraftMethod(r.Method)
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, jarvisAgentRoot+"/"), "/")
	if parts[0] == "action-draft-reviews" {
		return parseJarvisDraftReview(method, parts), true
	}
	if len(parts) < 3 || parts[0] != "threads" || parts[2] != "action-drafts" {
		return jarvisDraftRoute{}, false
	}
	if !jarvisUUID(parts[1]) {
		return jarvisDraftRoute{}, true
	}
	route := jarvisDraftRoute{thread: parts[1], pattern: draftThreadPattern, resolver: store.RBACResolveObject}
	switch {
	case len(parts) == 3 && method == http.MethodPost:
		route.action, route.operation = store.RBACActionDraftCreate, "create"
	case len(parts) == 3 && method == http.MethodGet:
		route.action, route.operation, route.resolver = store.RBACActionDraftRead, "list", store.RBACResolveCollection
	case (len(parts) == 4 || len(parts) == 5) && jarvisUUID(parts[3]):
		route.id = parts[3]
		route.pattern += "/{draft_id}"
		switch {
		case len(parts) == 4 && method == http.MethodGet:
			route.action, route.operation = store.RBACActionDraftRead, "get"
		case len(parts) == 5:
			switch {
			case method == http.MethodGet && parts[4] == "preview":
				route.action, route.operation = store.RBACActionDraftRead, "preview"
			case method == http.MethodPost && parts[4] == "confirm":
				route.action, route.operation = store.RBACActionDraftConfirm, "confirm"
			case method == http.MethodPost && parts[4] == "cancel":
				route.action, route.operation = store.RBACActionDraftCancel, "cancel"
			}
			route.pattern += "/" + parts[4]
		}
	}
	return route, true
}

func parseJarvisDraftReview(method string, parts []string) jarvisDraftRoute {
	route := jarvisDraftRoute{review: true, pattern: draftReviewPattern, resolver: store.RBACResolveObject}
	switch {
	case len(parts) == 1 && method == http.MethodGet:
		route.resolver, route.operation = store.RBACResolveCollection, "list"
	case len(parts) == 3 && jarvisUUID(parts[1]) &&
		(method == http.MethodGet && parts[2] == "preview" || method == http.MethodPost && parts[2] == "decision"):
		route.id = parts[1]
		route.pattern += "/{request_id}/" + parts[2]
		route.operation = parts[2]
	default:
		return jarvisDraftRoute{}
	}
	route.action = store.RBACActionDraftApprove
	return route
}

// The typed Draft parser and the policy map must agree on the canonical route.
func jarvisDraftRouteRegistered(r *http.Request, route jarvisDraftRoute) bool {
	registered, _, ok := matchRBACRuntimeRoute(r)
	family := store.RBACFamilyActionDraft
	if route.review {
		family = store.RBACFamilyDraftReview
	}
	return route.action != "" && ok && registered.Key.Method == jarvisDraftMethod(r.Method) && registered.Key.Pattern == route.pattern &&
		registered.Family == family && registered.Resource == store.RBACResourceAgent &&
		registered.Action == route.action && registered.Resolver == route.resolver &&
		registered.Write == (r.Method == http.MethodPost) && registered.CustomAssignable != route.review && !registered.AllowDelegatedRead
}
