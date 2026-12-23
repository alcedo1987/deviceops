//go:build integration

package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func step4HTTPFixture(t *testing.T) (*sql.DB, http.Handler, map[string]*http.Cookie) {
	t.Helper()
	db := pgtest.Open(t)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-step4b-bootstrap-fixture")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	pg := store.NewPGStore(db)
	const project = "step4b-test-project"
	w1aPGExec(t, db, `INSERT INTO fleet.label_keys(key,kind,controlled) VALUES('test_site','dimension',true);
		INSERT INTO fleet.label_values(key,value) VALUES ('test_site','east'),('test_site','west');
		INSERT INTO fleet.projects(id,display_name,dimensions) VALUES ('step4b-test-project','Offline test project',ARRAY['test_site']);
		INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
		VALUES ('step4b-east','East fixture','synthetic','','online',now(),'fixture','{}',now(),'{}','linux'),
		       ('step4b-west','West fixture','synthetic','','online',now(),'fixture','{}',now(),'{}','linux');
		INSERT INTO fleet.device_labels(device_id,key,value)
		VALUES ('step4b-east','test_site','east'), ('step4b-west','test_site','west');`)
	for _, value := range []string{"east", "west"} {
		path := []store.LabelValue{{Key: "test_site", Value: value}}
		raw, err := json.Marshal(path)
		if err != nil {
			t.Fatal(err)
		}
		w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path) VALUES($1,$2,$3)`,
			project, store.OrganizationNodeID(project, path), string(raw))
	}
	sessions := make(map[string]*http.Cookie)
	for i, actor := range []struct {
		id, site string
		actions  []string
	}{
		{"east", "east", []string{"device.read", "device.organization.read", "governance.read"}},
		{"west", "west", []string{"device.read", "device.monitor.read"}},
		{"monitor", "east", []string{"device.monitor.read"}},
		{"zero", "", nil},
		{"global", "", []string{"device.read", "device.monitor.read", "device.organization.read"}},
	} {
		id := "step4b-actor-" + actor.id
		w1aPGExec(t, db, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode)
			VALUES($1,$1,'synthetic-step4b-password-fixture','viewer','restricted')`, id)
		if len(actor.actions) > 0 {
			w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(name) VALUES($1)`, id)
			for _, action := range actor.actions {
				w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
					SELECT id,$2 FROM iam.rbac_roles WHERE name=$1::varchar`, id, action)
			}
			if actor.site == "" {
				w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
					SELECT $1,id,'global' FROM iam.rbac_roles WHERE name=$1::varchar`, id)
			} else {
				node := store.OrganizationNodeID(project, []store.LabelValue{{Key: "test_site", Value: actor.site}})
				w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
					SELECT $1,id,'device_node',$2,$3,false FROM iam.rbac_roles WHERE name=$1::varchar`, id, project, node)
			}
		}
		raw := strings.Repeat(string(rune('a'+i)), 64)
		if err := pg.CreateHumanLoginToken(t.Context(), store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: id,
			ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, "synthetic-step4b-password-fixture"); err != nil {
			t.Fatal(err)
		}
		sessions[actor.id] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	srv.EnableRBACManagement()
	return db, srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg)), sessions
}

func step4HTTP(t *testing.T, h http.Handler, method, path string, cookie *http.Cookie, status int) string {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if method != http.MethodGet && method != http.MethodHead {
		w1dSetSequenceOrigin(r)
	}
	w := w1aPGServe(h, r)
	if w.Code != status {
		t.Fatalf("%s %s: expected HTTP %d, got %d: %s", method, path, status, w.Code, w.Body.String())
	}
	return w.Body.String()
}

func TestW3BPhase1ScopeHTTPPG(t *testing.T) {
	db, h, sessions := step4HTTPFixture(t)
	for _, tc := range []struct{ actor, visible, hidden string }{
		{"east", "step4b-east", "step4b-west"}, {"west", "step4b-west", "step4b-east"},
	} {
		raw := step4HTTP(t, h, http.MethodGet, dashboardDevicesPath+"?page=1&page_size=10", sessions[tc.actor], http.StatusOK)
		if !strings.Contains(raw, tc.visible) || strings.Contains(raw, tc.hidden) || !strings.Contains(raw, `"total":1`) {
			t.Fatalf("wrong device scope for %s: %s", tc.actor, raw)
		}
		step4HTTP(t, h, http.MethodGet, dashboardDevicesPath+"/"+tc.visible, sessions[tc.actor], http.StatusOK)
		step4HTTP(t, h, http.MethodGet, dashboardDevicesPath+"/"+tc.hidden, sessions[tc.actor], http.StatusNotFound)
	}
	step4HTTP(t, h, http.MethodGet, dashboardDevicesPath, sessions["zero"], http.StatusForbidden)
	step4HTTP(t, h, http.MethodGet, accountSessionsPath, sessions["zero"], http.StatusOK)
	step4HTTP(t, h, http.MethodGet, rbacManagementPath+"/roles", sessions["east"], http.StatusForbidden)
	w1aPGExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id='step4b-actor-east'`)
	step4HTTP(t, h, http.MethodGet, dashboardDevicesPath, sessions["east"], http.StatusForbidden)
}

func TestRBACStep4EnforceCoveragePG(t *testing.T) {
	db, h, sessions := step4HTTPFixture(t)
	east := dashboardDevicesPath + "/step4b-east"
	west := dashboardDevicesPath + "/step4b-west"
	step4HTTP(t, h, http.MethodGet, east, nil, http.StatusUnauthorized)
	step4HTTP(t, h, http.MethodGet, east+"/stats", sessions["east"], http.StatusForbidden)
	step4HTTP(t, h, http.MethodGet, east, sessions["monitor"], http.StatusForbidden)
	step4HTTP(t, h, http.MethodGet, east+"/stats", sessions["monitor"], http.StatusOK)
	step4HTTP(t, h, http.MethodHead, west+"/stats", sessions["monitor"], http.StatusNotFound)
	step4HTTP(t, h, http.MethodHead, east+"/stats", sessions["global"], http.StatusOK)
	step4HTTP(t, h, http.MethodGet, east+"/terminal/network", sessions["east"], http.StatusOK)
	for actor, expected := range map[string]bool{"east": true, "zero": false} {
		raw := step4HTTP(t, h, http.MethodGet, "/api/v1/ops/jarvis/capabilities", sessions[actor], http.StatusOK)
		var capabilities struct {
			Actions         []string                            `json:"actions"`
			Scopes          map[string]store.RBACAuthorityScope `json:"scopes"`
			Recovery        bool                                `json:"recovery"`
			GovernanceWrite bool                                `json:"governance_write"`
		}
		if err := json.Unmarshal([]byte(raw), &capabilities); err != nil ||
			capabilities.Recovery != expected || capabilities.GovernanceWrite ||
			slices.Contains(capabilities.Actions, "governance.read") != expected ||
			capabilities.Scopes["governance.read"].Global ||
			(len(capabilities.Scopes["governance.read"].Nodes) != 0) != expected {
			t.Fatalf("wrong Jarvis capabilities for %s: %s (decode: %v)", actor, raw, err)
		}
	}
	for _, url := range []string{east, east + "/terminal"} {
		raw := step4HTTP(t, h, http.MethodGet, url, sessions["east"], http.StatusOK)
		for _, field := range []string{`"telemetry"`, `"stats"`} {
			if strings.Contains(raw, field) {
				t.Fatalf("inventory disclosed %s at %s: %s", field, url, raw)
			}
		}
	}
	for _, path := range []string{"/api/v1/ops/batch/reboot", east + "/firmware/upgrade",
		"/api/v1/ops/auth/grant", "/api/v1/ops/auth/revoke",
		"/api/v1/ops/catalog/user-grants", "/api/v1/ops/catalog/user-revoke",
		"/api/v1/ops/jarvis/console/queries"} {
		_, pattern := SetupRouter(NewServer(store.NewPGStore(db), NewConnectionManager(), "")).
			Handler(httptest.NewRequest(http.MethodPost, path, nil))
		if pattern != "" {
			t.Errorf("retired route still registered: %s (%s)", path, pattern)
		}
	}
	step4HTTP(t, h, http.MethodPost, east+"/reboot", sessions["east"], http.StatusForbidden)
	var commands int
	if err := db.QueryRow(`SELECT count(*) FROM ops.commands`).Scan(&commands); err != nil || commands != 0 {
		t.Fatalf("denied reboot wrote %d commands: %v", commands, err)
	}
}
