//go:build integration

package server

import (
	"net/http"
	"slices"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestRBACStep4ConsoleProjectionPG(t *testing.T) {
	db, pg, _, srv, fixture, _, _ := step4ReportingFixture(t)
	const name = "step4c-projection-member"
	w1aPGAddUser(t, db, name, store.ScopeRestricted)
	node := store.OrganizationNodeID(fixture.ProjectID, []store.LabelValue{
		{Key: fixture.OrganizationKey, Value: "东区"}, {Key: fixture.LabelKey, Value: "A"},
	})
	grantJarvisFixtureRole(t, db, name, fixture.ProjectID, node,
		"device.read", "device.reboot", "operation.reboot.draft.create", "ota.read", "ota.stop", "config.rollback", "agent.thread.read")
	srv.EnableRBACManagement()
	srv.ota = &otaFeature{read: true}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	cookie := w1aPGLogin(t, h, name, w1aPGOldPassword)
	admin := w1aPGLogin(t, h, fixture.Users["admin"], step4ReportingFixturePassword)
	request := func(method, target string, expected int) {
		t.Helper()
		w1aPGExpect(t, h, w1aPGRequest(method, target, "", cookie), expected)
	}

	request(http.MethodGet, recoveryPreviewPath+"?view=devices", 200)
	request(http.MethodGet, recoveryPreviewPath+"?view=agent", 200)
	request(http.MethodGet, recoveryPreviewPath+"?view=release", 200)
	request(http.MethodHead, recoveryPreviewPath+"?view=release&tab=ota", 200)
	request(http.MethodGet, recoveryPreviewPath+"?view=release&tab=software", 403)
	request(http.MethodGet, recoveryPreviewPath+"?view=people", 403)
	request(http.MethodGet, recoveryPreviewPath+"?view=alerts", 403)
	request(http.MethodGet, recoveryPreviewPath+"?view=profile", 200)

	type readback struct {
		Role        string                              `json:"role"`
		Actions     []string                            `json:"actions"`
		Scopes      map[string]store.RBACAuthorityScope `json:"scopes"`
		Digest      string                              `json:"capabilities_sha256"`
		ReadOnly    bool                                `json:"emergency_read_only"`
		CanRecover  bool                                `json:"rbac_emergency_control"`
		CanReadRole bool                                `json:"rbac_role_catalog_read"`
	}
	read := func(path string, c *http.Cookie) readback {
		t.Helper()
		var view readback
		jarvisTestRead(t, w1aPGExpect(t, h, w1aPGRequest(http.MethodGet, path, "", c), 200), &view)
		return view
	}
	checkProjection := func(readOnly bool) {
		t.Helper()
		who := read(dashboardWhoamiPath, cookie)
		jarvis := read("/api/v1/ops/jarvis/capabilities", cookie)
		want := []string{"account.password.change", "account.session.read", "account.session.revoke",
			"agent.thread.read", "device.read", "ota.read"}
		if !readOnly {
			want = []string{"account.password.change", "account.session.read", "account.session.revoke",
				"agent.thread.read", "config.rollback", "device.read", "device.reboot", "operation.reboot.draft.create", "ota.read", "ota.stop"}
		}
		if who.Role != "viewer" || !slices.Equal(who.Actions, want) || !slices.Equal(jarvis.Actions, want) ||
			len(who.Digest) != 64 || who.Digest != jarvis.Digest || who.ReadOnly != readOnly || jarvis.ReadOnly != readOnly {
			t.Fatalf("console projections diverged: whoami=%+v jarvis=%+v", who, jarvis)
		}
		wantNode := store.RBACAuthorityNode{ProjectID: fixture.ProjectID, NodeID: node}
		for _, candidate := range []readback{who, jarvis} {
			for _, action := range []string{"ota.stop", "config.rollback"} {
				if _, projected := candidate.Scopes[action]; projected == readOnly {
					t.Fatalf("unexpected stop-action scope for %s (emergency read-only=%t): %+v", action, readOnly, candidate)
				}
			}
			scope := candidate.Scopes["device.read"]
			if scope.Global || !slices.Equal(scope.Nodes, []store.RBACAuthorityNode{wantNode}) ||
				!slices.ContainsFunc(scope.Partitions, func(grant store.UserLabelGrant) bool {
					return grant.Key == fixture.LabelKey && grant.Value == "A"
				}) || candidate.CanRecover || candidate.CanReadRole {
				t.Fatalf("projection escaped its node: %+v", candidate)
			}
		}
	}

	checkProjection(false)
	w1aPGExec(t, db, "UPDATE iam.rbac_authority SET emergency_read_only=true, authz_version=authz_version+1 WHERE id=1")
	checkProjection(true)
	protected := read(dashboardWhoamiPath, admin)
	if !protected.ReadOnly || !protected.CanRecover || !protected.CanReadRole || slices.Contains(protected.Actions, "role.manage") {
		t.Fatalf("protected emergency recovery projection: %+v", protected)
	}
	reboot := w1aPGRequest(http.MethodPost, "/api/v1/ops/devices/"+fixture.DeviceID+"/reboot", `{"force":false}`, cookie)
	reboot.Header.Set("Idempotency-Key", uuid.NewString())
	w1aPGExpect(t, h, reboot, http.StatusForbidden)
	request(http.MethodGet, recoveryPreviewPath+"?view=devices", 200)
	w1aPGExec(t, db, "UPDATE iam.rbac_authority SET emergency_read_only=false, authz_version=authz_version+1 WHERE id=1")
	checkProjection(false)

	t.Run("object actions cannot combine grants from different nodes", func(t *testing.T) {
		grantJarvisFixtureRole(t, db, name, fixture.ProjectID, node, "remote_desktop.session.manage")
		west := store.OrganizationNodeID(fixture.ProjectID, []store.LabelValue{
			{Key: fixture.OrganizationKey, Value: "西区"}, {Key: fixture.LabelKey, Value: "B"},
		})
		grantJarvisFixtureRole(t, db, name, fixture.ProjectID, west, "device.read")
		type deviceRow struct {
			ID      string   `json:"id"`
			Actions []string `json:"allowed_actions"`
		}
		assertActions := func(row deviceRow) {
			t.Helper()
			if row.Actions == nil || slices.Contains(row.Actions, "remote_desktop.session.manage") != (row.ID == fixture.DeviceID) {
				t.Fatalf("incorrect exact action projection %+v", row)
			}
		}
		for _, id := range []string{fixture.DeviceID, fixture.OtherDeviceID} {
			var row deviceRow
			jarvisTestRead(t, w1aPGExpect(t, h, w1aPGRequest("GET", dashboardDevicesPath+"/"+id, "", cookie), 200), &row)
			assertActions(row)
		}
		var list struct {
			Rows []deviceRow `json:"devices"`
		}
		jarvisTestRead(t, w1aPGExpect(t, h, w1aPGRequest("GET", dashboardDevicesPath+"?page=1&page_size=10", "", cookie), 200), &list)
		if len(list.Rows) != 2 {
			t.Fatalf("expected both readable rows, got %+v", list.Rows)
		}
		for _, row := range list.Rows {
			assertActions(row)
		}
	})
}
