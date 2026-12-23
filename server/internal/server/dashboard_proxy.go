package server

import (
	"context"
	"net/http"
	"strings"
)

type dashboardProxyTLSKey struct{}

func dashboardRequestSecure(r *http.Request) bool {
	return r.TLS != nil || r.Context().Value(dashboardProxyTLSKey{}) == true
}

// DashboardTLSProxyHandler is only served on the dedicated private Unix
// socket. Its proxy must serve HTTPS and preserve the configured public Host.
func DashboardTLSProxyHandler(publicHost string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Host, publicHost) {
			writeError(w, http.StatusMisdirectedRequest, "HOST_MISMATCH", "Dashboard Host 与配置不符")
			return
		}
		ctx := context.WithValue(r.Context(), dashboardProxyTLSKey{}, true)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
