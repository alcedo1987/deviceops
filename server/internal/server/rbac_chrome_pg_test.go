//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
)

func TestW3BPeopleChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated W3b Chrome with DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER=1")
	}
	db := pgtest.Open(t)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	const password = "Synthetic-W3b-Chrome-Only-29"
	const admin = store.RBACProtectedUserID
	const peer = "fixture-w3b-chrome-peer"
	const member = "fixture-w3b-chrome-member-中文 空格/% "
	const memberName = "fixture-w3b-chrome-member"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	pg := store.NewPGStore(db)
	// Use the production RBAC bootstrap on the private schema. The lone
	// synthetic catalog row keeps unrelated sample-device seeding disabled.
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES ('fixture-w3b-chrome-device','Isolated Fixture','synthetic','','offline',now(),'fixture','{}',now(),'{}')`)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", password)
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []struct{ id, username string }{{peer, peer}, {member, memberName}} {
		if err := pg.CreateUser(store.User{ID: actor.id, Username: actor.username, Role: "viewer",
			PasswordHash: string(hash)}); err != nil {
			t.Fatal(err)
		}
	}

	runChrome := func(t *testing.T, moleOnly bool) {
		t.Helper()
		srv := NewServer(pg, NewConnectionManager(), "")
		srv.EnableUnifiedDashboard()
		srv.EnableMoleManagement(store.MolePolicy{})
		srv.StartRBACAuthorityEvents(t.Context())
		if !moleOnly {
			srv.EnableRBACManagement()
		}
		httpServer := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg)))
		t.Cleanup(httpServer.Close)

		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/people-rbac-pg.mjs")
		for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY", "DEVICEOPS_RBAC_NODE_MODULES"} {
			if value, ok := os.LookupEnv(name); ok {
				cmd.Env = append(cmd.Env, name+"="+value)
			}
		}
		cmd.Env = append(cmd.Env,
			"DEVICEOPS_W3B_CHROME_ORIGIN="+httpServer.URL,
			"DEVICEOPS_W3B_CHROME_PASSWORD="+password,
			"DEVICEOPS_W3B_CHROME_ADMIN=admin",
			"DEVICEOPS_W3B_CHROME_PEER="+peer,
			"DEVICEOPS_W3B_CHROME_MEMBER="+member,
			"DEVICEOPS_W3B_CHROME_MEMBER_NAME="+memberName,
		)
		if moleOnly {
			cmd.Env = append(cmd.Env, "DEVICEOPS_W3B_CHROME_MOLE_ONLY=1")
		}
		output, browserErr := cmd.CombinedOutput()
		t.Logf("%s", bytes.ReplaceAll(output, []byte(password), []byte("[redacted]")))
		if browserErr != nil {
			t.Fatal(browserErr)
		}
	}
	t.Run("Mole-only keeps inventory and hides disabled RBAC management", func(t *testing.T) { runChrome(t, true) })
	t.Run("Mole and RBAC enabled preserve live management", func(t *testing.T) { runChrome(t, false) })
	w1aPGAssert(t, db, "real Chrome writes exactly one role and membership plus no forbidden side effects", `SELECT
		(SELECT count(*) FROM iam.rbac_roles r JOIN iam.rbac_role_actions a ON a.role_id=r.id
			WHERE r.name='浏览器合成审查角色' AND a.action='device.read')=1
		AND (SELECT count(*) FROM iam.org_unit_members m JOIN iam.org_units o ON o.id=m.org_unit_id
			WHERE o.name='浏览器合成人员部门' AND m.user_id=$1)=1
		AND (SELECT count(*) FROM iam.rbac_audit WHERE operation IN ('rbac.role.create','rbac.org_unit.create','rbac.membership.put'))=3
		AND (SELECT role FROM iam.users WHERE id=$2)='viewer'
		AND (SELECT role FROM iam.users WHERE id=$3)='admin'
		AND NOT (SELECT emergency_read_only FROM iam.rbac_authority WHERE id=1)
		AND NOT EXISTS (SELECT 1 FROM ops.commands)`, member, peer, admin)
	if !t.Failed() {
		t.Log("RBAC_W3B_PEOPLE_CHROME_PASS external_requests=0 mole_feature_isolation=1 encoded_member=1 department_no_implicit_grant=1 open_editor_revoked=1")
	}
}

func TestRBACStep4PeopleChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated Step 4 Chrome with DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER=1")
	}
	db := pgtest.Open(t)
	app, _ := jarvisBuddyTestPools(t, db)
	w1aPGAssert(t, app, "Chrome uses socket-only PostgreSQL 18.3 with the application role", `SELECT
		current_user='deviceops_app' AND current_setting('server_version_num')='180003'
		AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''`)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", "4141414141414141414141414141414141414141414141414141414141414141")
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	const password = "Synthetic-Step4-People-Chrome-43"
	const member = "step4-browser-member"
	pg := store.NewPGStore(app)
	base := seedPhase1Browser(t, db, pg, password, os.Getenv("FILE_STORAGE_DIR"))
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateUser(store.User{ID: member, Username: member, Role: "viewer", PasswordHash: string(hash)}); err != nil {
		t.Fatal(err)
	}
	path := []store.LabelValue{{Key: base.OrganizationKey, Value: "东区"}, {Key: base.LabelKey, Value: "A"}}
	node := store.OrganizationNodeID(base.ProjectID, path)
	newInstance := func() string {
		srv := NewServer(pg, NewConnectionManager(), "")
		srv.EnableUnifiedDashboard()
		srv.EnableJarvisAgentChat()
		srv.EnableRBACManagement()
		srv.StartRBACAuthorityEvents(t.Context())
		web := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg)))
		t.Cleanup(web.Close)
		return web.URL
	}
	manifest, err := json.Marshal(map[string]string{
		"adminOrigin": newInstance(), "memberOrigin": newInstance(), "admin": base.Users["admin"], "member": member,
		"allowedDevice": base.DeviceID, "hiddenDevice": base.OtherDeviceID, "node": node,
		"projectRoot": store.OrganizationNodeID(base.ProjectID, nil), "parentNode": store.OrganizationNodeID(base.ProjectID, path[:1]),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/people-step4.spec.mjs")
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "DEVICEOPS_STEP4_CHROME_FIXTURE="+string(manifest), "DEVICEOPS_STEP4_CHROME_PASSWORD="+password)
	output, browserErr := cmd.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(output, []byte(password), []byte("[redacted]")))
	if browserErr != nil {
		t.Fatal(browserErr)
	}
	w1aPGAssert(t, db, "real Chrome created and revoked one scoped role without device side effects", `SELECT
		(SELECT count(*) FROM iam.rbac_roles WHERE name='Step 4 合成设备岗位')=1
		AND NOT EXISTS (SELECT FROM iam.rbac_bindings WHERE user_id=$1)
		AND (SELECT role FROM iam.users WHERE id=$1)='viewer'
		AND (SELECT count(*) FROM iam.rbac_audit WHERE operation='rbac.emergency_read_only.set')=2
		AND NOT (SELECT emergency_read_only FROM iam.rbac_authority WHERE id=1)
		AND NOT EXISTS (SELECT FROM ops.commands)`, member)
}
