//go:build integration

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/lib/pq"
)

func TestRBACStep4ManagementWriteHeadersPG(t *testing.T) {
	db, _, _ := step4HTTPFixture(t)
	pg := store.NewPGStore(db)
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	artifactDir := t.TempDir()
	setup, err := store.NewSetupStore(pg, store.SetupStoreConfig{
		PepperID: "review-fixture", Pepper: bytes.Repeat([]byte{1}, 32), SessionKey: bytes.Repeat([]byte{2}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.EnableSetup(setup, SetupHTTPConfig{
		Origin: "https://review.fixture.invalid", ArtifactRoot: artifactDir,
		GRPCAddress: "127.0.0.1:9443", GRPCServerName: "127.0.0.1", TrustedKitSigner: bytes.Repeat([]byte{3}, 32),
	}); err != nil {
		t.Fatal(err)
	}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))

	east := store.OrganizationNodeID("step4b-test-project", []store.LabelValue{{Key: "test_site", Value: "east"}})
	kits := setupManagementPath + "/kits?org_node_id=" + east
	session := func(id, passwordHash string) *http.Cookie {
		t.Helper()
		sum := sha256.Sum256([]byte("synthetic-management-headers-browser-" + id))
		raw := hex.EncodeToString(sum[:])
		if err := pg.CreateHumanLoginToken(t.Context(), store.AuthToken{
			TokenHash: hashDashboardAuthToken(raw), UserID: id,
			ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser,
		}, passwordHash); err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	addActor := func(id, role string) *http.Cookie {
		t.Helper()
		const passwordHash = "synthetic-header-fixture"
		w1aPGExec(t, db, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode)
			VALUES($1,$1,$2,$3,'global')`, id, passwordHash, role)
		return session(id, passwordHash)
	}
	grant := func(id, name, node string, actions ...string) {
		t.Helper()
		w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(name) VALUES($1)`, name)
		for _, action := range actions {
			w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
				SELECT id,$2 FROM iam.rbac_roles WHERE name=$1::varchar`, name, action)
		}
		if node == "" {
			w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
				SELECT $1,id,'global' FROM iam.rbac_roles WHERE name=$2::varchar`, id, name)
			return
		}
		w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
			SELECT $1,id,'device_node','step4b-test-project',$3 FROM iam.rbac_roles WHERE name=$2::varchar`, id, name, node)
	}
	check := func(cookie *http.Cookie, path string, status int, writable bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://review.fixture.invalid"+path, nil)
		req.AddCookie(cookie)
		w := w1aPGServe(h, req)
		wantHeader := ""
		if writable {
			wantHeader = "1"
		}
		if got := w.Header().Get(managementWriteHeader); w.Code != status || got != wantHeader {
			t.Fatalf("%s: got status=%d write=%q, want status=%d write=%q: %s",
				path, w.Code, got, status, wantHeader, w.Body.String())
		}
	}

	const custom, former, scoped = "header-custom", "header-former", "header-scoped"
	customCookie, formerCookie := addActor(custom, "viewer"), addActor(former, "admin")
	scopedCookie := addActor(scoped, "viewer")
	var adminHash string
	if err := db.QueryRowContext(t.Context(), `SELECT password_hash FROM iam.users WHERE id=$1`, store.RBACProtectedUserID).
		Scan(&adminHash); err != nil {
		t.Fatal(err)
	}
	adminCookie := session(store.RBACProtectedUserID, adminHash)
	reads := []string{"file.read", "enrollment.read", "setup.read", "release.read", "device.label.read"}
	writes := []string{"file.upload", "enrollment.approve", "setup.issue", "setup.approve", "setup.kit.upload", "release.create"}
	grant(custom, "header-custom-read", "", reads...)
	grant(custom, "header-custom-write", "", writes...)
	grant(former, "header-former-read", "", reads...)
	grant(former, "header-former-write", "", writes...)
	grant(scoped, "header-scoped-node", east, "setup.read", "setup.approve", "release.read", "release.create")

	t.Run("protected_global_actions_stay_non_delegable", func(t *testing.T) {
		for _, action := range []string{"catalog.write", "membership.manage", "terminal_policy.write"} {
			_, err := db.ExecContext(t.Context(), `INSERT INTO iam.rbac_role_actions(role_id,action)
				SELECT id,$1 FROM iam.rbac_roles WHERE name='header-custom-write'`, action)
			var violation *pq.Error
			if !errors.As(err, &violation) || violation.Constraint != "rbac_role_actions_assignable" {
				t.Fatalf("frozen catalog unexpectedly accepted custom %s: %v", action, err)
			}
		}
		for _, path := range []string{consoleCatalogPrefix + "label-keys", consoleCatalogPrefix + "users",
			consoleCatalogPrefix + "terminal-parameter-definitions", dashboardOpsCookiePath + "/enrollment-keys"} {
			check(adminCookie, path, http.StatusOK, true)
			check(customCookie, path, http.StatusForbidden, false)
			check(formerCookie, path, http.StatusForbidden, false)
		}
		grouping := dashboardGroupingDevicesPath + "/step4b-east"
		check(adminCookie, grouping, http.StatusOK, true)
		check(formerCookie, grouping, http.StatusOK, false)
	})

	t.Run("global_explicit_writes_and_revoked_legacy_admin", func(t *testing.T) {
		paths := []string{
			consoleCatalogPrefix + "files", dashboardOpsCookiePath + "/enrollments",
			dashboardReleaseCreatePath, setupManagementPath + "/codes", setupManagementPath + "/sessions",
			kits,
		}
		for _, path := range paths {
			check(customCookie, path, http.StatusOK, true)
			check(formerCookie, path, http.StatusOK, true)
		}
		w1aPGExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1
			AND role_id=(SELECT id FROM iam.rbac_roles WHERE name='header-former-write')`, former)
		for _, path := range paths {
			check(formerCookie, path, http.StatusOK, false)
		}
	})

	t.Run("scoped_setup_and_release_independent_of_legacy_role", func(t *testing.T) {
		check(scopedCookie, setupManagementPath+"/sessions", http.StatusOK, true)
		check(scopedCookie, kits, http.StatusOK, false)
		check(scopedCookie, setupManagementPath+"/codes", http.StatusOK, false)
		check(scopedCookie, dashboardReleaseCreatePath, http.StatusOK, true)
	})

	t.Run("emergency_read_only_suppresses_write_headers", func(t *testing.T) {
		w1aPGExec(t, db, `UPDATE iam.rbac_authority SET emergency_read_only=true, authz_version=authz_version+1 WHERE id=1`)
		for _, path := range []string{consoleCatalogPrefix + "users", consoleCatalogPrefix + "terminal-parameter-definitions",
			dashboardReleaseCreatePath, setupManagementPath + "/sessions"} {
			check(adminCookie, path, http.StatusOK, false)
		}
	})
}
