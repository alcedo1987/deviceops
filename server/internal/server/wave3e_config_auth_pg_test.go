//go:build integration

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func TestWave3eTerminalConfigPGRequestContext(t *testing.T) {
	db := pgtest.Open(t)
	pg := store.NewPGStore(db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	const (
		name     = "wave3e-c2-auth-operator"
		password = "Synthetic-W3e-C2-Only"
		visible  = "wave3e-c2-visible"
		hidden   = "wave3e-c2-hidden"
	)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-fixture-administrator")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateUser(store.User{ID: name, Username: name, Role: "operator", ScopeMode: store.ScopeRestricted,
		PasswordHash: string(hash)}); err != nil {
		t.Fatal(err)
	}
	const project = "wave3e-c2-config"
	east := store.OrganizationNodeID(project, []store.LabelValue{{Key: "region", Value: "east"}})
	configurationRole := uuid.NewString()
	w1aPGExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES('region','east'),('region','west') ON CONFLICT DO NOTHING`)
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'C2 synthetic sites',ARRAY['region'])`, project)
	w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,'[{"key":"region","value":"east"}]')`, project, east)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic C2 operator')`, configurationRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		VALUES($1,'device.read'),($1,'config.preview.read'),($1,'config.preview'),($1,'config.confirm')`, configurationRole)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
		VALUES($1,$2,'device_node',$3,$4)`, name, configurationRole, project, east)

	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
		VALUES ($1,$1,'synthetic','','online',now(),'fixture','{}',now(),'{}','linux'),
		       ($2,$2,'synthetic','','online',now(),'fixture','{}',now(),'{}','linux')`, visible, hidden)
	w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,'region','east'),($2,'region','west')`, visible, hidden)
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	carrier, err := srv.NewManagedTerminalConfigCarrier(true)
	if err != nil {
		t.Fatal(err)
	}
	srv.BindTerminalConfigManagement(carrier, true)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	cookie := w1aPGLogin(t, handler, name, password)
	options := terminalConfigPath + "/options"
	preview := terminalConfigPath + "/previews"
	body := `{"kind":"runtime_parameters","device_ids":["` + hidden + `"],"selected_keys":["agent_log_level"],"parameters":{"agent_log_level":"warn"}}`

	t.Run("invalid cookie and cross origin remain rejected", func(t *testing.T) {
		w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, options, "", &http.Cookie{
			Name: dashboardAuthCookieName, Value: strings.Repeat("0", 64),
		}), http.StatusUnauthorized)
		cross := w1aPGRequest(http.MethodPost, preview, body, cookie)
		cross.Header.Set("Origin", "https://cross-origin.invalid")
		w1aPGExpect(t, handler, cross, http.StatusForbidden)
	})
	t.Run("authenticated options keeps the scoped request", func(t *testing.T) {
		response := w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, options, "", cookie), http.StatusOK)
		var view struct {
			Devices []struct {
				ID string `json:"device_id"`
			} `json:"devices"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil || len(view.Devices) != 1 ||
			view.Devices[0].ID != visible || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected scoped options: %s (%v)", response.Body.Bytes(), err)
		}
	})
	t.Run("authenticated preview keeps the parsed body", func(t *testing.T) {
		// Reaching the out-of-scope check (404) proves the valid JSON
		// stayed with the cookie after switching to the locked context.
		response := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, preview, body, cookie), http.StatusNotFound)
		if strings.Contains(response.Body.String(), hidden) || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("rejected preview disclosed its hidden target or missed no-store")
		}
		w1aPGAssert(t, db, "denied preview has no effect", `SELECT NOT EXISTS(SELECT 1 FROM ops.terminal_config_previews)
			AND NOT EXISTS(SELECT 1 FROM ops.commands)`)
	})
}
