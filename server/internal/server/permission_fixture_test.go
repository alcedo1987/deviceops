package server

import (
	"net/http"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func asGlobalAdminRequest(r *http.Request) *http.Request {
	u := &store.User{ID: "fixture-admin", Username: "fixture-admin", Role: "admin",
		PrincipalKind: store.PrincipalHuman, ScopeMode: store.ScopeGlobal}
	return r.WithContext(withUser(r.Context(), u))
}

func asGlobalAdmin(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, asGlobalAdminRequest(r))
	})
}
