//go:build integration

package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

func TestJarvisActionDraftHTTPPostgres(t *testing.T) {
	testJarvisActionDraftHTTPPostgres(t, false)
}

func TestJarvisActionDraftHandoffPG(t *testing.T) {
	testJarvisActionDraftHTTPPostgres(t, true)
}

func testJarvisActionDraftHTTPPostgres(t *testing.T, handoff bool) {
	db := pgtest.Open(t)
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")

	pg := store.NewPGStore(app)

	const password = "synthetic-draft-http-fixture"
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", password)
	const admin = store.RBACProtectedUserID
	const operator = "draft-qa-operator"
	const unlisted = "draft-qa-unlisted"
	const viewer = "draft-qa-viewer"
	const globalOperator = "draft-qa-global-op"
	const custom = "draft-qa-custom"
	const first = "draft-qa-desktop-east"
	const second = "draft-qa-desktop-west"
	const targetName = "合成草稿终端"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.SeedData(app))
	for _, principal := range []struct{ id, role, scope string }{
		{operator, "operator", store.ScopeRestricted},
		{unlisted, "operator", store.ScopeRestricted},
		{viewer, "viewer", store.ScopeGlobal},
		{globalOperator, "operator", store.ScopeGlobal},
		{custom, "viewer", store.ScopeGlobal},
	} {
		must(pg.CreateUser(store.User{ID: principal.id, Username: principal.id, Role: principal.role,
			ScopeMode: principal.scope, PasswordHash: string(hash)}))

	}
	w1aPGExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES('region','draft-east'),('region','draft-west')`)
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions)
		VALUES ('draft-qa-project','Draft QA fixture',ARRAY['region'])`)
	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash)
		VALUES ('draft-qa-installer','synthetic-fixture-hash')`)
	for _, fixture := range []struct{ id, region, token string }{
		{first, "draft-east", "draft-qa-east-token"},
		{second, "draft-west", "draft-qa-west-token"},
	} {
		labels := []store.LabelValue{{Key: "region", Value: fixture.region}}
		path := string(jarvisTestJSON(t, labels))
		w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
			VALUES ('draft-qa-project',$1,$2)`, store.OrganizationNodeID("draft-qa-project", labels), path)
		w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,
			stats,token,platform,capabilities,capabilities_received_at)
			VALUES ($1,$2,'fixture','','online',clock_timestamp(),'synthetic','{}',clock_timestamp(),
			'{}',$3,'windows','{"supportedFeatures":["capability_manifest_v1","command_reboot"]}',clock_timestamp())`, fixture.id, targetName, fixture.token)
		w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,'region',$2)`, fixture.id, fixture.region)
		w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,
			short_code,device_token,platform,approved_at,target_org_project_id,target_org_labels)
			VALUES ($1,$1,'draft-qa-installer','active','503011',$2,'windows',clock_timestamp(),'draft-qa-project',$3)`,
			fixture.id, fixture.token, path)
	}
	drafts := []string{"device.read", "device.reboot", "agent.thread.read", "agent.thread.write",
		store.RBACActionDraftCreate, store.RBACActionDraftRead, store.RBACActionDraftConfirm, store.RBACActionDraftCancel}
	node := store.OrganizationNodeID("draft-qa-project", []store.LabelValue{{Key: "region", Value: "draft-east"}})
	if handoff {
		drafts = append(drafts, "operation.reboot.draft.create")
		grantJarvisFixtureRole(t, db, store.RBACProtectedUserID, "", "", "operation.reboot.draft.create")
	}
	grantJarvisFixtureRole(t, db, operator, "draft-qa-project", node, drafts...)
	grantJarvisFixtureRole(t, db, unlisted, "", "", "agent.thread.read", "agent.thread.write")
	grantJarvisFixtureRole(t, db, custom, "", "", "device.read")
	w1aPGAssert(t, app, "application role on isolated PG 18.3", `SELECT current_user='deviceops_app'
		AND current_setting('server_version_num')='180003' AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''`)

	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	modelCalls := 0
	planner := jarvisquery.NewDraftPlanner(jarvisquery.ToolCallerFunc(func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
		modelCalls++
		var user struct {
			Handle string `json:"candidate_handle"`
		}
		if err := json.Unmarshal([]byte(messages[len(messages)-1].Content), &user); err != nil {
			return jarvisquery.ToolReply{}, err
		}
		return jarvisquery.ToolReply{Call: jarvisquery.ToolCall{
			ID: "synthetic-draft-plan", Type: "function", Function: jarvisquery.ToolFunction{
				Name: jarvisquery.DraftProposeAction, Arguments: fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q}`, user.Handle),
			},
		}}, nil
	}))
	key := [32]byte{3, 29}
	must(srv.EnableJarvisActionDraftPreview(planner, key))
	w1aPGExec(t, db, `SELECT jarvis.set_action_draft_gate(true,false)`)
	lease := uuid.NewString()
	refreshLease := func(t *testing.T) {
		t.Helper()
		opened, err := pg.OpenJarvisRebootStream(t.Context(), first, "draft-qa-east-token", lease)
		if err != nil || !opened {
			t.Fatalf("authenticated test stream lease: %v %v", opened, err)
		}
	}
	refreshLease(t)
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	adminSession := w1aPGLogin(t, h, "admin", password)
	otherSession := w1aPGLogin(t, h, "admin", password)
	operatorSession := w1aPGLogin(t, h, operator, password)
	unlistedSession := w1aPGLogin(t, h, unlisted, password)
	viewerSession := w1aPGLogin(t, h, viewer, password)
	cliToken := strings.Repeat("c", 64)
	w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '1 hour',1,gen_random_uuid(),'cli')`, hashDashboardAuthToken(cliToken), admin)

	request := func(t *testing.T, method, path string, body any, cookie *http.Cookie, key string, status int, code string) *httptest.ResponseRecorder {
		t.Helper()
		raw := ""
		if body != nil {
			raw = string(jarvisTestJSON(t, body))
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		r := w1aPGRequest(method, path, raw, cookie).WithContext(ctx)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := w1aPGServe(h, r)
		var response struct {
			Error string `json:"error"`
		}
		if w.Code != status {
			_ = json.Unmarshal(w.Body.Bytes(), &response)
			t.Fatalf("%s %s: status=%d response=%s, want status=%d code=%q", method, path, w.Code, w.Body.String(), status, code)
		}
		if code != "" {
			jarvisTestRead(t, w, &response)
			if response.Error != code {
				t.Fatalf("%s %s: error=%q, want %q", method, path, response.Error, code)
			}
		}
		return w
	}
	thread := func(cookie *http.Cookie) string {
		t.Helper()
		base := jarvisAgentRoot + "/threads"
		digest := hashDashboardAuthToken(cookie.Value)
		user, err := pg.GetUserByToken(digest)
		if err != nil {
			t.Fatal(err)
		}
		result, err := pg.CreateJarvisAgentThread(t.Context(), store.JarvisAgentActor{UserID: user.ID, SessionSHA: digest},
			uuid.NewString(), "Synthetic draft HTTP fixture")
		if err != nil {
			t.Fatalf("create fixture thread for %s: %v", user.ID, err)
		}
		return base + "/" + result.ID + "/action-drafts"
	}
	adminDrafts, operatorDrafts, unlistedDrafts := thread(adminSession), thread(operatorSession), thread(unlistedSession)
	// Scope, browser revalidation and draft persistence must fit on a single
	// connection. Legacy login and thread setup run before this restriction.
	var globalOperatorSession, customSession *http.Cookie
	if handoff {
		globalOperatorSession = w1aPGLogin(t, h, globalOperator, password)
		customSession = w1aPGLogin(t, h, custom, password)
	}
	app.SetMaxOpenConns(1)
	makeDraft := func(id string) jarvisActionDraftCreateBody {
		return jarvisActionDraftCreateBody{RequestID: uuid.NewString(), Input: "起草一次受控重启", TargetID: id}
	}

	if handoff {
		testJarvisDraftHandoff(t, db, planner, key, &h, request, refreshLease, thread,
			adminDrafts, operatorDrafts, unlistedDrafts, adminSession, otherSession, operatorSession, unlistedSession, viewerSession, globalOperatorSession, customSession, first, targetName)
		return
	}

	t.Run("ambiguous_name_and_browser_principals", func(t *testing.T) {
		startCalls := modelCalls
		body := jarvisActionDraftCreateBody{RequestID: uuid.NewString(), Input: "重启设备" + targetName, TargetName: targetName}
		request(t, "POST", adminDrafts, body, adminSession, "", http.StatusBadRequest, "INVALID_DRAFT_REQUEST")
		request(t, "POST", unlistedDrafts, makeDraft(first), unlistedSession, "", http.StatusForbidden, "DRAFT_FORBIDDEN")
		request(t, "GET", adminDrafts, nil, &http.Cookie{Name: dashboardAuthCookieName, Value: cliToken}, "", http.StatusUnauthorized, "DRAFT_SESSION_REQUIRED")
		if modelCalls != startCalls {
			t.Fatal("ambiguous or unauthorized request used the planner")
		}

		var scoped jarvisActionDraftView
		jarvisTestRead(t, request(t, "POST", operatorDrafts, body, operatorSession, "", http.StatusCreated, ""), &scoped)
		if scoped.Target == nil || scoped.Target.DeviceID != first || scoped.State != "DRAFTED" || modelCalls != startCalls+1 {
			t.Fatalf("scoped Draft role did not resolve one visible device: %#v", scoped)
		}
		request(t, "GET", operatorDrafts+"/"+scoped.DraftID, nil, adminSession, "", http.StatusNotFound, "DRAFT_NOT_FOUND")
	})

	t.Run("unready_target_is_rejected_without_originals", func(t *testing.T) {
		body := makeDraft(second)
		request(t, "POST", adminDrafts, body, adminSession, "", http.StatusConflict, "DEVICE_NOT_READY")
		request(t, "POST", adminDrafts, body, adminSession, "", http.StatusConflict, "DEVICE_NOT_READY")
		var rejectedID string
		if err := db.QueryRowContext(t.Context(), `SELECT id::text FROM jarvis.action_drafts WHERE request_id=$1`, body.RequestID).Scan(&rejectedID); err != nil {
			t.Fatal(err)
		}
		var rejected jarvisActionDraftView
		jarvisTestRead(t, request(t, "GET", adminDrafts+"/"+rejectedID, nil, adminSession, "", http.StatusOK, ""), &rejected)
		if rejected.State != "REJECTED" || rejected.ReasonCode != "DEVICE_NOT_READY" || rejected.SnapshotSHA256 != "" || rejected.ProposalSHA256 != "" {
			t.Fatalf("unready draft retained originals: %#v", rejected)
		}
		w := request(t, "GET", adminDrafts+"/"+rejectedID+"/preview", nil, adminSession, "", http.StatusConflict, "DEVICE_NOT_READY")
		if w.Header().Get("X-Jarvis-Preview-Proof") != "" {
			t.Fatal("unready draft produced a preview proof")
		}
	})

	t.Run("frozen_bytes_same_session_confirm_and_cancel", func(t *testing.T) {
		body := makeDraft(first)
		startCalls := modelCalls
		var draft, replay jarvisActionDraftView
		jarvisTestRead(t, request(t, "POST", adminDrafts, body, adminSession, "", http.StatusCreated, ""), &draft)
		jarvisTestRead(t, request(t, "POST", adminDrafts, body, adminSession, "", http.StatusOK, ""), &replay)
		if replay.DraftID != draft.DraftID || draft.State != "DRAFTED" || draft.ExpiresAt == nil || modelCalls != startCalls+1 {
			t.Fatalf("draft replay changed result or replanned: draft=%#v replay=%#v calls=%d", draft, replay, modelCalls-startCalls)
		}
		body.Input = "重启"
		request(t, "POST", adminDrafts, body, adminSession, "", http.StatusConflict, "IDEMPOTENCY_CONFLICT")

		path := adminDrafts + "/" + draft.DraftID
		w := request(t, "GET", path+"/preview", nil, adminSession, "", http.StatusOK, "")
		proof := w.Header().Get("X-Jarvis-Preview-Proof")
		if proof == "" || w.Header().Get("X-Jarvis-Snapshot-SHA256") != draft.SnapshotSHA256 ||
			w.Header().Get("X-Jarvis-Proposal-SHA256") != draft.ProposalSHA256 ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("preview headers do not match the frozen view")
		}
		var preview struct {
			FrozenAt          time.Time `json:"frozen_at"`
			ExpiresAt         time.Time `json:"expires_at"`
			ProposalExpiresAt time.Time `json:"proposal_expires_at"`
			Proposal          []byte    `json:"proposal_base64"`
			Parameters        struct {
				Force *bool `json:"force"`
			} `json:"parameters"`
		}
		jarvisTestRead(t, w, &preview)
		var proposal store.JarvisRecoveryProposal
		if err := json.Unmarshal(preview.Proposal, &proposal); err != nil {
			t.Fatal(err)
		}
		if preview.Parameters.Force == nil || *preview.Parameters.Force ||
			preview.ExpiresAt.Sub(preview.FrozenAt) != 5*time.Minute ||
			proposal.Expires.Sub(preview.FrozenAt) != 7*time.Minute || !proposal.Expires.Equal(preview.ProposalExpiresAt) ||
			!draft.ExpiresAt.Equal(preview.ExpiresAt) || proposal.DeviceID != first || proposal.Action != store.JarvisRecoveryReboot ||
			fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())) != draft.SnapshotSHA256 ||
			fmt.Sprintf("%x", sha256.Sum256(preview.Proposal)) != draft.ProposalSHA256 {
			t.Fatalf("frozen originals or deadlines differ: draft=%#v proposal=%#v", draft, proposal)
		}
		request(t, "GET", path+"/preview", nil, otherSession, "", http.StatusUnauthorized, "DRAFT_SESSION_REQUIRED")

		confirmation := jarvisActionDraftConfirmBody{DraftID: draft.DraftID, SnapshotSHA256: draft.SnapshotSHA256,
			ProposalSHA256: draft.ProposalSHA256, PreviewProof: proof, Reason: "synthetic offline review", Confirmed: true}
		request(t, "POST", path+"/confirm", confirmation, otherSession, "draft-confirm", http.StatusUnauthorized, "DRAFT_SESSION_REQUIRED")
		wrongProof := confirmation
		wrongProof.PreviewProof = "invalid"
		request(t, "POST", path+"/confirm", wrongProof, adminSession, "draft-confirm", http.StatusForbidden, "DRAFT_FORBIDDEN")
		wrongDigest := confirmation
		wrongDigest.ProposalSHA256 = strings.Repeat("0", 64)
		request(t, "POST", path+"/confirm", wrongDigest, adminSession, "draft-confirm", http.StatusConflict, "DRAFT_STALE")
		request(t, "POST", path+"/confirm", confirmation, adminSession, "draft-confirm", http.StatusServiceUnavailable, "DRAFT_DISABLED")

		t.Run("explicit_gate_and_reserved_review", func(t *testing.T) {
			request(t, "GET", adminDrafts, nil, viewerSession, "", http.StatusForbidden, "DRAFT_FORBIDDEN")
			review := jarvisAgentRoot + "/action-draft-reviews"
			request(t, "GET", review, nil, adminSession, "", http.StatusServiceUnavailable, "DRAFT_DISABLED")
			request(t, "GET", review+"/"+draft.DraftID+"/preview", nil, adminSession, "", http.StatusServiceUnavailable, "DRAFT_DISABLED")
			request(t, "POST", review+"/"+draft.DraftID+"/decision", nil, adminSession, "", http.StatusServiceUnavailable, "DRAFT_DISABLED")
			request(t, "POST", path+"/confirm/", confirmation, adminSession, "draft-confirm", http.StatusNotFound, "")
		})

		w1aPGAssert(t, db, "confirmation must not enter any execution ledger", `SELECT
			NOT EXISTS (SELECT FROM jarvis.recovery_jobs) AND NOT EXISTS (SELECT FROM jarvis.recovery_dispatches)
			AND NOT EXISTS (SELECT FROM ops.commands) AND NOT EXISTS (SELECT FROM jarvis.action_draft_receipts)`)

		cancel := jarvisActionDraftCancelBody{ExpectedRevision: draft.Revision}
		var canceled, cancelReplay jarvisActionDraftView
		jarvisTestRead(t, request(t, "POST", path+"/cancel", cancel, adminSession, "draft-cancel", http.StatusOK, ""), &canceled)
		jarvisTestRead(t, request(t, "POST", path+"/cancel", cancel, adminSession, "draft-cancel", http.StatusOK, ""), &cancelReplay)
		if canceled.State != "CANCELLED" || cancelReplay.Revision != canceled.Revision || canceled.Revision != draft.Revision+1 {
			t.Fatalf("cancel did not perform one transition: %#v, replay=%#v", canceled, cancelReplay)
		}
		request(t, "GET", path+"/preview", nil, adminSession, "", http.StatusConflict, "DRAFT_STALE")
	})
}

// grantJarvisFixtureRole installs explicit grants in this test's isolated database.
func grantJarvisFixtureRole(t *testing.T, db *sql.DB, user, project, node string, actions ...string) string {
	t.Helper()
	role := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, "Fixture role "+role)
	for _, action := range actions {
		w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
	}
	selector := "global"
	if project != "" {
		selector = "device_node"
	}
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
		VALUES($1,$2,$3,$4,$5)`, user, role, selector, project, node)
	return role
}
