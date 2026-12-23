//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const step4ReportingFixturePassword = "Synthetic-Step4B-Reporting-Only"

func step4ReportingFixture(t *testing.T) (*sql.DB, *store.PGStore, *store.JarvisQueryReader, *Server, phase1BrowserFixture, http.Handler, *http.Cookie) {
	t.Helper()
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	files := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", files)
	pg := store.NewPGStore(app)
	fixture := seedPhase1Browser(t, db, pg, step4ReportingFixturePassword, files)
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	return db, pg, reader, srv, fixture, handler, w1aPGLogin(t, handler, fixture.Users["operator"], step4ReportingFixturePassword)
}

func TestRBACStep4ReportingScopePG(t *testing.T) {
	db, pg, reader, _, f, handler, cookie := step4ReportingFixture(t)
	ctx := t.Context()
	user := f.Users["operator"]
	second := f.ProjectID + "-alternate"
	key := f.OrganizationKey + "-alternate"
	if err := pg.UpsertLabelKey(ctx, store.LabelKey{Key: key, Kind: store.LabelKindDimension, Controlled: true}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertProject(ctx, store.Project{ID: second, DisplayName: "Second synthetic project", Dimensions: []string{key, f.LabelKey}}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertLabelValue(ctx, store.LabelValue{Key: key, Value: "东区"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pg.RegisterOrganizationPath(ctx, second, []store.LabelValue{{Key: key, Value: "东区"}, {Key: f.LabelKey, Value: "A"}}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: f.OtherDeviceID, Key: key, Value: "东区"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: f.OtherDeviceID, Key: f.LabelKey, Value: "A"}); err != nil {
		t.Fatal(err)
	}

	ro, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_ro"))
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	for _, statement := range []string{`SELECT id FROM fleet.devices LIMIT 1`, `SELECT id FROM iam.users LIMIT 1`} {
		if _, err := ro.ExecContext(ctx, statement); err == nil {
			t.Fatalf("read-only reporting role gained access: %s", statement)
		}
	}

	err = pg.WithJarvisReportingScope(ctx, user, []string{"device.read", "release.read"}, func(snapshot context.Context, actions map[string]store.RBACNodeProjection) error {
		scope := jarvisDeviceQueryScope(actions["device.read"])
		release := jarvisExtraQueryScope(actions["release.read"])
		scope.Release = &release
		plan, err := jarvisquery.NewPlan(jarvisquery.Query{DatasetID: jarvisquery.DatasetDeliveryOutcomes, DatasetVersion: 1,
			Action: jarvisquery.List, Filters: []jarvisquery.Filter{{Field: "task_id", Op: "eq", Value: f.TaskID}}}, scope)
		if err != nil {
			return err
		}
		value, err := reader.Execute(snapshot, plan, uuid.NewString())
		if err == nil && (len(value.Rows) != 1 || value.Rows[0]["device_id"] != f.DeviceID) {
			t.Errorf("release task escaped its full-member projection: %+v", value)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	var thread store.JarvisAgentThread
	const threads = jarvisAgentRoot + "/threads"
	jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, threads,
		`{"request_id":"`+uuid.NewString()+`","title":"Synthetic Step 4B"}`, cookie), http.StatusCreated), &thread)
	base := threads + "/" + thread.ID
	query := `{"request_id":"` + uuid.NewString() + `","intent":"query","text":"有多少台设备在线"}`
	var turn store.JarvisConsoleTurn
	jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, base+"/queries", query, cookie), http.StatusOK), &turn)
	var payload jarvisquery.Result
	if err := json.Unmarshal(turn.Result, &payload); err != nil || turn.Masked || turn.Status != "completed" || payload.Totals["device_count"] != 1 {
		t.Fatalf("cross-project device affected aggregate: %+v result=%s", turn, turn.Result)
	}

	before, err := pg.ReadRBACNodeProjection(ctx, user, "device.read")
	if err != nil {
		t.Fatal(err)
	}
	actor := store.JarvisAgentActor{UserID: user, SessionSHA: hashDashboardAuthToken(cookie.Value)}
	contextBefore, err := pg.JarvisConsoleContext(ctx, actor, thread.ID, turn.Ordinal+1)
	if err != nil || len(contextBefore.Window) != 1 {
		t.Fatalf("proven result available to S1: %+v %v", contextBefore, err)
	}
	if err := pg.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: f.DeviceID, Key: f.OrganizationKey, Value: "西区"}); err != nil {
		t.Fatal(err)
	}
	after, err := pg.ReadRBACNodeProjection(ctx, user, "device.read")
	if err != nil || before.Version >= after.Version || before.Digest != after.Digest {
		t.Fatalf("test did not exercise a device move with unchanged bindings: %v", err)
	}
	var history store.JarvisConsoleTurnPage
	jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, base+"/turns", "", cookie), http.StatusOK), &history)
	if len(history.Items) != 1 || !history.Items[0].Masked || history.Items[0].Result != nil || history.Items[0].Display != nil || history.Items[0].UserInput != "" {
		t.Fatalf("history did not mask after the contributor moved: %+v", history)
	}
	contextAfter, err := pg.JarvisConsoleContext(ctx, actor, thread.ID, turn.Ordinal+1)
	if err != nil || len(contextAfter.Window) != 0 || contextAfter.BlockedContextOrdinal != turn.Ordinal {
		t.Fatalf("S1 kept authorization from a prior device membership: %+v %v", contextAfter, err)
	}
}

func TestRBACStep4ShareRevocationPG(t *testing.T) {
	db, pg, _, _, f, handler, cookie := step4ReportingFixture(t)
	ctx := t.Context()
	const page = "/dashboard/"
	sign := func(code int, name string) (string, string) {
		t.Helper()
		w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, dashboardSharePath, `{"page":"`+name+`"}`, cookie), code)
		if code != http.StatusOK {
			return "", ""
		}
		var out struct {
			URL string `json:"url"`
		}
		jarvisTestRead(t, w, &out)
		if !strings.HasPrefix(out.URL, page+"?grant=") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected link contract %s", out.URL)
		}
		return out.URL, w.Body.String()
	}
	cookieAt := func(link string) *http.Cookie {
		t.Helper()
		w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, link, "", nil), http.StatusFound)
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != dashboardCookieName || !cookies[0].HttpOnly ||
			cookies[0].SameSite != http.SameSiteStrictMode || w.Header().Get("Location") != page ||
			strings.Contains(w.Body.String(), cookies[0].Value) {
			t.Fatal("share exchange did not isolate the token in its HttpOnly cookie")
		}
		return cookies[0]
	}
	hit := func(method, path string, credential *http.Cookie, bearer bool, want int) {
		t.Helper()
		req := w1aPGRequest(method, path, "", credential)
		if bearer {
			req = w1aPGRequest(method, path, "", nil)
			req.Header.Set("Authorization", "Bearer "+credential.Value)
		}
		w := w1aPGExpect(t, handler, req, want)
		if want == http.StatusOK && method == http.MethodGet && !strings.Contains(w.Body.String(), "Phase 1 合成升级") {
			t.Fatal("visible scoped task missing from share")
		}
	}
	sign(http.StatusForbidden, "enrollments")
	sign(http.StatusBadRequest, "../tasks")
	wrongOrigin := w1aPGRequest(http.MethodPost, dashboardSharePath, `{"page":"tasks"}`, cookie)
	wrongOrigin.Header.Set("Origin", "https://cross-origin.invalid")
	w1aPGExpect(t, handler, wrongOrigin, http.StatusForbidden)
	link, body := sign(http.StatusOK, "tasks")
	shared := cookieAt(link)
	if strings.Contains(body, shared.Value) {
		t.Fatal("share issuance exposed its authentication token")
	}
	w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, link, "", nil), http.StatusUnauthorized)
	hit(http.MethodGet, page, shared, false, http.StatusOK)
	hit(http.MethodHead, page, shared, true, http.StatusOK)
	hit(http.MethodGet, "/dashboard/p2p", shared, true, http.StatusForbidden)
	hit(http.MethodPost, "/api/v1/ops/devices/"+f.DeviceID+"/reboot", shared, true, http.StatusForbidden)
	waiting, _ := sign(http.StatusOK, "tasks")
	unread, _ := sign(http.StatusOK, "tasks")
	var role string
	if err := db.QueryRowContext(ctx, `SELECT b.role_id::text FROM iam.rbac_bindings b
		JOIN iam.rbac_role_actions ra ON ra.role_id=b.role_id WHERE b.user_id=$1 AND ra.action='release.read'`, f.Users["operator"]).Scan(&role); err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, db, `DELETE FROM iam.rbac_role_actions WHERE role_id=$1 AND action='release.read'`, role)
	w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, waiting, "", nil), http.StatusUnauthorized)
	hit(http.MethodGet, page, shared, false, http.StatusUnauthorized)
	w1aPGAssert(t, db, "revoked share proof is durably fenced", `SELECT revoked_at IS NOT NULL FROM iam.dashboard_share_authority WHERE token_hash=$1`, hashDashboardShareToken(shared.Value))
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'release.read')`, role)
	w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	hit(http.MethodGet, page, shared, true, http.StatusUnauthorized)
	w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, unread, "", nil), http.StatusUnauthorized)
	link, _ = sign(http.StatusOK, "tasks")
	fresh := cookieAt(link)
	hit(http.MethodGet, page, fresh, true, http.StatusOK)
	u, err := pg.ReadDashboardShareContext(ctx, hashDashboardShareToken(fresh.Value))
	if err != nil || u == nil || u.ShareScope == nil || u.ShareScope.Global || len(u.ShareScope.Nodes) == 0 {
		t.Fatalf("share was widened beyond its issuer's original node: %v", err)
	}
	w1aPGExec(t, db, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()-interval '1 second' WHERE token_hash=$1`, hashDashboardShareToken(fresh.Value))
	hit(http.MethodGet, page, fresh, false, http.StatusUnauthorized)
	hit(http.MethodHead, page, fresh, true, http.StatusUnauthorized)

	link, _ = sign(http.StatusOK, "tasks")
	beforeDisable := cookieAt(link)
	admin := w1aPGLogin(t, handler, f.Users["admin"], "Synthetic-Step4B-Reporting-Only")
	digest, err := hex.DecodeString(hashDashboardAuthToken(admin.Value))
	if err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{true, false} {
		var revision int64
		if err := db.QueryRowContext(ctx, `SELECT rbac_revision FROM iam.users WHERE id=$1`, f.Users["operator"]).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		version, err := pg.RBACAuthorityVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req := store.RBACMutationRequest{ActorUserID: f.Users["admin"], RequestID: uuid.NewString(), ExpectedAuthzVersion: version}
		copy(req.SessionDigest[:], digest)
		if _, err := pg.SetRBACMemberDisabled(ctx, req, f.Users["operator"], store.RBACMemberStatusInput{ExpectedRevision: revision, Disabled: disabled}); err != nil {
			t.Fatal(err)
		}
		hit(http.MethodGet, page, beforeDisable, false, http.StatusUnauthorized)
	}

}
