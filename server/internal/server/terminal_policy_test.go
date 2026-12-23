package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const browserMatchingTerminalPolicy = "Chrome 匹配拉取白名单"
const browserOtherTerminalPolicy = "Chrome 不适用拉取白名单"

func seedBrowserTerminalPolicies(t *testing.T, st store.TerminalPolicyStore, admin, matched, other string) {
	t.Helper()
	for _, row := range []struct{ name, node, directory string }{
		{browserMatchingTerminalPolicy, matched, `C:\DeviceOpsFixture\MatchedLogs`},
		{browserOtherTerminalPolicy, other, `C:\DeviceOpsFixture\HiddenLogs`},
	} {
		body, err := json.Marshal(map[string]any{"name": row.name, "org_node_id": row.node, "platform": "windows",
			"path": row.directory, "max_mb": 12, "retention_hours": 24, "extensions": []string{"*.log"}, "enabled": true})
		if err != nil {
			t.Fatal(err)
		}
		parsed := store.NewTerminalPolicyInput(store.TerminalPolicyPull)
		if err := json.Unmarshal(body, parsed); err != nil {
			t.Fatal(err)
		}
		if _, err := st.MutateTerminalPolicy(t.Context(), admin, store.TerminalPolicyPull,
			store.TerminalPolicyMutation{Item: parsed, Reason: "合成浏览器规则夹具"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTerminalPolicyNonUnifiedRejectsAllAdministrationMethods(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "127.0.0.1/32")
	t.Setenv(authBasicCredentialsEnv, "fixture:fixture")
	st := store.NewMockStore()
	srv := NewServer(st, nil, "")
	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("non-unified administration reached underlying handler")
	})
	h := srv.WithRecoveryNavigation(AuthMiddleware(inner, st))
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		for _, path := range []string{consoleCatalogPrefix + terminalPolicyProjection, consoleCatalogPrefix + "label-keys",
			consoleCatalogPrefix + "p2p-policies", consoleCatalogPrefix + "terminal-unknown",
			dashboardDevicesPath + "/fixture/" + terminalPolicyProjection} {
			t.Run(method+" "+path, func(t *testing.T) {
				r := httptest.NewRequest(method, path, nil)
				r.RemoteAddr = "127.0.0.1:5678"
				for _, authorization := range []string{"", "Basic Zml4dHVyZTpmaXh0dXJl", "Bearer fixture"} {
					if authorization != "" {
						r.Header.Set("Authorization", authorization)
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != 404 || w.Header().Get("Cache-Control") != "no-store" {
						t.Fatalf("status=%d cache=%q", w.Code, w.Header().Get("Cache-Control"))
					}
				}
			})
		}
	}
}

func TestTerminalPolicyHTTPAuthorityAndLifecycle(t *testing.T) {
	st := store.NewMockStore()
	srv := NewServer(st, nil, "")
	srv.EnableUnifiedDashboard()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	cookies := make(map[string]*http.Cookie)
	for i, a := range []struct{ id, role, mode, grant string }{
		{"global-admin", "admin", "global", ""}, {"global-operator", "operator", "global", ""}, {"global-viewer", "viewer", "global", ""},
		{"scoped-admin", "admin", "restricted", "A"}, {"scoped-operator", "operator", "restricted", "A"},
		{"scoped-viewer", "viewer", "restricted", "A"}, {"no-scope", "viewer", "restricted", ""},
	} {
		dashboardReleaseTestUser(t, st, store.User{Username: a.id, Role: a.role, ScopeMode: a.mode}, a.grant)
		raw := fmt.Sprintf("%064x", i+1)
		cookies[a.id] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
		if err := st.CreateToken(store.AuthToken{UserID: a.id, TokenHash: hashDashboardAuthToken(raw), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	dashboardReleaseTestUser(t, st, store.User{
		Username: "fixture-service", Role: "viewer", ScopeMode: store.ScopeRestricted,
		PrincipalKind: store.PrincipalService, ServiceTarget: "synthetic-intelligence",
	}, "A")
	for _, fixture := range []struct {
		cookie, owner string
		share         *store.ShareScope
	}{
		{"renamed-share", "global-admin", &store.ShareScope{Path: "/dashboard/", Global: true}},
		{"renamed-service", "fixture-service", nil},
	} {
		raw := fmt.Sprintf("%064x", len(fixture.cookie)+100)
		cookies[fixture.cookie] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
		if err := st.CreateToken(store.AuthToken{UserID: fixture.owner, TokenHash: hashDashboardAuthToken(raw),
			ShareScope: fixture.share, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	request := func(t *testing.T, actor, method, target, body string, want int, code string, change ...func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://dashboard.test"+target, strings.NewReader(body))
		if c := cookies[actor]; c != nil {
			r.AddCookie(c)
		}
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Origin", "http://dashboard.test")
		r.Header.Set("Content-Type", "application/json")
		for _, edit := range change {
			edit(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), code) {
			t.Fatalf("%s %s actor=%s: status=%d want=%d body=%s (expected %s)", method, target, actor, w.Code, want, w.Body, code)
		}
		return w
	}
	catalog := consoleCatalogPrefix + terminalPolicyProjection
	const admin = "global-admin"
	pull := `{"name":"HTTP fixture","platform":"windows","org_node_id":null,"path":"C:\\FixtureSuite\\Logs","extensions":["*.log"],"max_mb":24,"enabled":true}`
	for _, actor := range []string{admin, "global-operator", "global-viewer"} {
		for _, resource := range terminalPolicyResources {
			request(t, actor, "GET", consoleCatalogPrefix+resource.name, "", 200, `"items":`)
		}
		request(t, actor, "GET", consoleCatalogPrefix+terminalPolicyAudit, "", 200, `"items":`)
	}
	for _, actor := range []string{"global-operator", "global-viewer", "scoped-admin", "scoped-operator", "scoped-viewer", "no-scope"} {
		request(t, actor, "POST", catalog, `{"item":`+pull+`,"reason":"fixture"}`, 403, "FORBIDDEN")
		if strings.HasPrefix(actor, "scoped-") || actor == "no-scope" {
			request(t, actor, "GET", catalog, "", 403, "FORBIDDEN")
		}
	}
	for _, actor := range []string{"", "renamed-share", "renamed-service"} {
		request(t, actor, "GET", catalog, "", 401, "UNAUTHORIZED")
	}
	request(t, admin, "GET", catalog, "", 401, "UNAUTHORIZED", func(r *http.Request) { r.SetBasicAuth("fixture", "fixture") })
	request(t, admin, "GET", catalog, "", 401, "UNAUTHORIZED", func(r *http.Request) {
		r.AddCookie(cookies[admin])
	})
	request(t, admin, "POST", catalog, "{}", 403, "CROSS_ORIGIN", func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") })
	request(t, admin, "PUT", catalog, "{}", 403, "CROSS_ORIGIN", func(r *http.Request) { r.Header.Set("Origin", "http://other.test") })
	request(t, admin, "PATCH", catalog, "{}", 405, "METHOD_NOT_ALLOWED")
	request(t, admin, "GET", consoleCatalogPrefix+"terminal-file-pull-polic%69es", "", 404, "")
	request(t, admin, "GET", catalog+"?page=1&page=2", "", 400, "INVALID_TARGET")
	request(t, admin, "GET", catalog+"?page=01", "", 400, "INVALID_TARGET")
	request(t, admin, "POST", catalog, strings.Repeat(" ", 65537), 413, "REQUEST_TOO_LARGE")
	request(t, admin, "POST", catalog, `{"item":`+pull+`,"reason":" "}`, 400, "TERMINAL_POLICY_REASON_REQUIRED")
	for name, body := range map[string]string{
		"trailing":                 `{"item":` + pull + `,"reason":"fixture"}{}`,
		"duplicate envelope field": `{"item":` + pull + `,"reason":"fixture","reason":"duplicate"}`,
		"duplicate item field":     `{"item":` + strings.Replace(pull, `"name":`, `"name":"duplicate","name":`, 1) + `,"reason":"fixture"}`,
		"unknown item field":       `{"item":` + strings.Replace(pull, `"name":`, `"NAME":`, 1) + `,"reason":"fixture"}`,
		"unknown envelope field":   `{"item":` + pull + `,"reason":"fixture","actor":"fake"}`,
	} {
		t.Run(name, func(t *testing.T) { request(t, admin, "POST", catalog, body, 400, "INVALID_TERMINAL_POLICY") })
	}
	create := request(t, admin, "POST", catalog, `{"item":`+pull+`,"reason":"创建测试规则"}`, 201, `"revision":"1"`)
	var item struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &item); err != nil || !validTerminalPolicyTarget(store.TerminalPolicyPull, item.ID) {
		t.Fatalf("invalid created reference: %v", err)
	}
	detail := catalog + "?id=" + item.ID
	request(t, "global-viewer", "GET", detail, "", 200, `"retention_hours":24`)
	request(t, admin, "PUT", detail, `{"item":`+pull+`,"reason":"同内容","revision":"1"}`, 409, "NO_POLICY_CHANGE")
	request(t, admin, "PUT", detail, `{"item":`+pull+`,"reason":"版本格式","revision":1}`, 400, "INVALID_TERMINAL_POLICY")
	updated := strings.Replace(pull, `"enabled":true`, `"enabled":false`, 1)
	request(t, admin, "PUT", detail, `{"item":`+updated+`,"reason":"停用规则","revision":"1"}`, 200, `"revision":"2"`)
	request(t, admin, "DELETE", detail, `{"reason":"版本过时","revision":"1"}`, 409, "TERMINAL_POLICY_REVISION_CONFLICT")
	request(t, admin, "DELETE", detail, `{"reason":"删除规则","revision":"2"}`, 204, "")
	request(t, "global-operator", "GET", detail, "", 404, "TERMINAL_POLICY_NOT_FOUND")
	audit := request(t, "global-viewer", "GET", consoleCatalogPrefix+terminalPolicyAudit+"?module=pull", "", 200, `"total":3`)
	if strings.Contains(audit.Body.String(), "before_state") || strings.Contains(audit.Body.String(), "after_state") ||
		strings.Contains(audit.Body.String(), "FixtureSuite") {
		t.Fatal("management audit leaked internal snapshot fields")
	}
	projection := dashboardDevicesPath + "/fixture-unknown/" + terminalPolicyProjection
	request(t, "no-scope", "GET", projection, "", 403, "FORBIDDEN")
	request(t, "scoped-viewer", "GET", projection, "", 404, "DEVICE_NOT_FOUND")
	request(t, "scoped-viewer", "GET", projection+"?org_node_id=forbidden", "", 400, "INVALID_TARGET")
}
