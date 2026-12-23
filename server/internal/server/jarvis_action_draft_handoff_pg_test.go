//go:build integration

package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func testJarvisDraftHandoff(t *testing.T, db *sql.DB,
	planner *jarvisquery.DraftPlanner, key [32]byte, h *http.Handler,
	request func(*testing.T, string, string, any, *http.Cookie, string, int, string) *httptest.ResponseRecorder,
	refreshLease func(*testing.T), thread func(*http.Cookie) string,
	adminDrafts, operatorDrafts, unlistedDrafts string,
	admin, otherAdmin, operator, unlisted, viewer, globalOperator, custom *http.Cookie, deviceID, targetName string,
) {
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	app.SetMaxOpenConns(1)
	secondPG := store.NewPGStore(app)
	second := NewServer(secondPG, NewConnectionManager(), w1aPGOrigin)
	second.EnableUnifiedDashboard()
	second.EnableJarvisAgentChat()
	if err := second.EnableJarvisActionDraftPreview(planner, key); err != nil {
		t.Fatal(err)
	}
	firstHandler := *h
	secondHandler := second.WithRecoveryNavigation(AuthMiddleware(SetupRouter(second), secondPG))
	createBody := func() jarvisActionDraftCreateBody {
		return jarvisActionDraftCreateBody{RequestID: uuid.NewString(), TargetID: deviceID, Input: "重启设备" + targetName}
	}
	createDraft := func(t *testing.T, collection string, cookie *http.Cookie) (string, jarvisActionDraftConfirmBody) {
		t.Helper()
		refreshLease(t)
		var view jarvisActionDraftView
		jarvisTestRead(t, request(t, "POST", collection, createBody(), cookie, "", http.StatusCreated, ""), &view)
		path := collection + "/" + view.DraftID
		w := request(t, "GET", path+"/preview", nil, cookie, "", http.StatusOK, "")
		return path, jarvisActionDraftConfirmBody{DraftID: view.DraftID, SnapshotSHA256: view.SnapshotSHA256,
			ProposalSHA256: view.ProposalSHA256, PreviewProof: w.Header().Get("X-Jarvis-Preview-Proof"),
			Reason: "  合成离线验收  ", Confirmed: true}
	}
	assertCaps := func(t *testing.T, path string, cookie *http.Cookie, create, cancel, confirm bool) {
		t.Helper()
		var view struct {
			Capabilities map[string]bool `json:"capabilities"`
		}
		jarvisTestRead(t, request(t, "GET", path, nil, cookie, "", http.StatusOK, ""), &view)
		if c := view.Capabilities; !c["read"] || c["create"] != create || c["cancel"] != cancel || c["confirm"] != confirm {
			t.Fatalf("capabilities = %#v", c)
		}
	}
	t.Run("explicit_multi_instance_idempotency", func(t *testing.T) {
		path, body := createDraft(t, adminDrafts, admin)
		assertCaps(t, adminDrafts, admin, true, true, false)
		request(t, "POST", path+"/confirm", body, admin, "first", http.StatusServiceUnavailable, "DRAFT_DISABLED")
		w1aPGExec(t, db, `SELECT jarvis.set_action_draft_gate(true,true)`)
		assertCaps(t, adminDrafts, admin, true, true, true)
		w1aPGExec(t, db, `CREATE TABLE public.jarvis_confirm_fixture_tx (
			pid int, xid text, isolation text, action_table text);
			GRANT INSERT ON public.jarvis_confirm_fixture_tx TO deviceops_app, deviceops_migrator;
			CREATE FUNCTION public.jarvis_confirm_fixture_log() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				INSERT INTO public.jarvis_confirm_fixture_tx VALUES (
					pg_backend_pid(),pg_current_xact_id()::text,current_setting('transaction_isolation'),TG_TABLE_NAME);
				RETURN NEW;
			END $$;
			CREATE TRIGGER fixture_confirm_tx AFTER UPDATE ON jarvis.action_drafts
				FOR EACH ROW EXECUTE FUNCTION public.jarvis_confirm_fixture_log();
			CREATE TRIGGER fixture_job_tx AFTER INSERT ON jarvis.recovery_jobs
				FOR EACH ROW EXECUTE FUNCTION public.jarvis_confirm_fixture_log();
			CREATE TRIGGER fixture_queue_tx AFTER INSERT ON jarvis.recovery_dispatches
				FOR EACH ROW EXECUTE FUNCTION public.jarvis_confirm_fixture_log();
			CREATE TRIGGER fixture_receipt_tx AFTER INSERT ON jarvis.action_draft_receipts
				FOR EACH ROW EXECUTE FUNCTION public.jarvis_confirm_fixture_log();
			CREATE TRIGGER fixture_event_tx AFTER INSERT ON jarvis.action_draft_events
				FOR EACH ROW EXECUTE FUNCTION public.jarvis_confirm_fixture_log()`)
		*h = secondHandler
		w := request(t, "POST", path+"/confirm", body, admin, "first", http.StatusAccepted, "")
		w1aPGAssert(t, db, "confirm uses one PID and one READ COMMITTED transaction", `SELECT
			count(DISTINCT pid)=1 AND count(DISTINCT xid)=1 AND count(DISTINCT action_table)=5
			AND bool_and(isolation='read committed') FROM public.jarvis_confirm_fixture_tx`)
		var receipt store.JarvisDraftReceipt
		jarvisTestRead(t, w, &receipt)
		if receipt.DraftID != body.DraftID || receipt.State != "DISPATCHED" || receipt.GateGeneration <= 1 ||
			receipt.DispatchExpiresAt.Sub(receipt.QueuedAt) != 120*time.Second {
			t.Fatalf("invalid receipt: %+v", receipt)
		}
		w1aPGAssert(t, db, "same Q and original committed in all ledgers", `SELECT
			a.used_at=r.queued_at AND j.approved_at=r.queued_at AND a.proposal_expires_at=j.expires_at
			AND j.proposal=a.proposal AND d.expires_at=r.dispatch_expires_at AND e.created_at=r.queued_at
			AND e.recovery_job_id=j.id AND e.command_id=d.command_id
			FROM jarvis.action_drafts a JOIN jarvis.action_draft_receipts r ON r.draft_id=a.id
			JOIN jarvis.recovery_jobs j ON j.id=r.recovery_job_id
			JOIN jarvis.recovery_dispatches d ON d.command_id=r.command_id
			JOIN jarvis.action_draft_events e ON e.draft_id=a.id AND e.reason_code='HANDOFF_COMMITTED'
			WHERE a.id=$1`, body.DraftID)
		w1aPGExec(t, db, `SELECT jarvis.set_action_draft_gate(true,false)`)
		// The legacy HTTP wrapper has its own connection contract. Verify its
		// Draft bypass fence without opening a recovery listener.
		app.SetMaxOpenConns(3)
		second.jarvisRebootEnabled = true
		native := "/api/v1/ops/jarvis/recovery/" + receipt.RecoveryJobID
		approval := map[string]string{"proposal_sha256": body.ProposalSHA256}
		request(t, "POST", native+"/approve", approval, admin, "", http.StatusConflict, "CONFLICT")
		request(t, "POST", native+"/dispatch", approval, admin, "", http.StatusForbidden, "OPERATION_FORBIDDEN")
		app.SetMaxOpenConns(1)
		*h = firstHandler
		body.PreviewProof = ""
		replay := request(t, "POST", path+"/confirm", body, admin, "first", http.StatusAccepted, "")
		if replay.Body.String() != w.Body.String() {
			t.Fatalf("receipt changed on replay: %s vs %s", replay.Body, w.Body)
		}
		request(t, "POST", path+"/confirm", body, admin, "other", http.StatusConflict, "DRAFT_USED")
		request(t, "POST", path+"/confirm", body, otherAdmin, "first", http.StatusUnauthorized, "DRAFT_SESSION_REQUIRED")
		w1aPGExec(t, db, `DELETE FROM iam.auth_tokens WHERE token_hash=$1`, hashDashboardAuthToken(otherAdmin.Value))
		denied := request(t, "POST", path+"/confirm", body, otherAdmin, "first", http.StatusUnauthorized, "DRAFT_SESSION_REQUIRED")
		if strings.Contains(denied.Body.String(), receipt.RecoveryJobID) || strings.Contains(denied.Body.String(), receipt.CommandID) {
			t.Fatal("revoked browser session received the previous receipt")
		}
		body.Reason = "changed"
		request(t, "POST", path+"/confirm", body, admin, "first", http.StatusConflict, "IDEMPOTENCY_CONFLICT")
		var view jarvisActionDraftView
		jarvisTestRead(t, request(t, "GET", path, nil, admin, "", http.StatusOK, ""), &view)
		if view.RecoveryJobID != receipt.RecoveryJobID || view.CommandID != receipt.CommandID ||
			view.DispatchState != "QUEUED" || view.DispatchExpiresAt == nil || !view.DispatchExpiresAt.Equal(receipt.DispatchExpiresAt) {
			t.Fatalf("GET metadata differs from dispatch: %+v", view)
		}
		w1aPGExec(t, db, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED' WHERE job_id=$1`, receipt.RecoveryJobID)
	})
	t.Run("role_and_archived_capabilities", func(t *testing.T) {
		w1aPGExec(t, db, `SELECT jarvis.set_action_draft_gate(true,true)`)
		assertCaps(t, operatorDrafts, operator, true, true, true)
		path, body := createDraft(t, operatorDrafts, operator)
		request(t, "POST", path+"/confirm", body, operator, "scoped-role", http.StatusAccepted, "")
		w1aPGExec(t, db, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED' WHERE job_id IN
			(SELECT recovery_job_id FROM jarvis.action_draft_receipts WHERE draft_id=$1)`, body.DraftID)
		request(t, "POST", unlistedDrafts, createBody(), unlisted, "", http.StatusForbidden, "DRAFT_FORBIDDEN")
		request(t, "POST", adminDrafts, createBody(), globalOperator, "", http.StatusForbidden, "DRAFT_FORBIDDEN")
		request(t, "POST", adminDrafts, createBody(), custom, "", http.StatusForbidden, "DRAFT_FORBIDDEN")
		request(t, "GET", operatorDrafts, nil, viewer, "", http.StatusForbidden, "DRAFT_FORBIDDEN")
		archived := thread(admin)
		w1aPGExec(t, db, `UPDATE jarvis.threads SET archived_at=clock_timestamp() WHERE id=$1`,
			strings.TrimSuffix(strings.TrimPrefix(archived, jarvisAgentRoot+"/threads/"), "/action-drafts"))
		assertCaps(t, archived, admin, false, false, false)
	})
	t.Run("confirm_honors_busy_device_and_concurrent_keys", func(t *testing.T) {
		// Legacy work pending on the same device prevents any Draft consumption.
		path, body := createDraft(t, adminDrafts, admin)
		blocker := uuid.NewString()
		w1aPGExec(t, db, `INSERT INTO ops.commands(id,command_id,device_id,command_type,issued_at)
			VALUES($1,$2,$3,'reboot',clock_timestamp())`, blocker, blocker, deviceID)
		request(t, "POST", path+"/confirm", body, admin, "busy", http.StatusConflict, "DEVICE_EFFECT_BUSY")
		w1aPGAssert(t, db, "busy keeps the draft usable", `SELECT state='DRAFTED' AND used_at IS NULL
			FROM jarvis.action_drafts WHERE id=$1`, body.DraftID)
		w1aPGExec(t, db, `DELETE FROM ops.commands WHERE command_id=$1`, blocker)

		for _, same := range []bool{true, false} {
			path, body = createDraft(t, adminDrafts, admin)
			responses := make(chan *httptest.ResponseRecorder, 2)
			start := make(chan struct{})
			for i, handler := range []http.Handler{firstHandler, secondHandler} {
				k := "concurrent"
				if !same && i == 1 {
					k = "other"
				}
				raw := string(jarvisTestJSON(t, body))
				go func() {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					r := w1aPGRequest("POST", path+"/confirm", raw, admin).WithContext(ctx)
					r.Header.Set("Idempotency-Key", k)
					<-start
					responses <- w1aPGServe(handler, r)
				}()
			}
			close(start)
			a, b := <-responses, <-responses
			if a.Code != http.StatusAccepted {
				a, b = b, a
			}
			if a.Code != http.StatusAccepted ||
				same && (b.Code != http.StatusAccepted || a.Body.String() != b.Body.String()) ||
				!same && (b.Code != http.StatusConflict || !strings.Contains(b.Body.String(), "DRAFT_USED")) {
				t.Fatalf("same key %v, observed %d %s and %d %s", same, a.Code, a.Body, b.Code, b.Body)
			}
			w1aPGAssert(t, db, "exactly one domain receipt", `SELECT count(*)=1 FROM jarvis.action_draft_receipts
				WHERE draft_id=$1 AND operation='confirm'`, body.DraftID)
			w1aPGExec(t, db, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED'
				WHERE job_id=(SELECT recovery_job_id FROM jarvis.action_draft_receipts WHERE draft_id=$1)`, body.DraftID)
		}
	})

	t.Run("thread_changes_while_confirm_waits_for_device", func(t *testing.T) {
		for _, op := range []string{"cancel", "supersede", "archive"} {
			t.Run(op, func(t *testing.T) {
				collection := thread(admin)
				path, body := createDraft(t, collection, admin)
				lock, err := db.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Rollback()
				var blocker int
				err = lock.QueryRowContext(t.Context(), `SELECT pg_backend_pid() FROM fleet.device_enrollments
					WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&blocker)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
				defer cancel()
				r := w1aPGRequest("POST", path+"/confirm", string(jarvisTestJSON(t, body)), admin).WithContext(ctx)
				r.Header.Set("Idempotency-Key", "blocked-confirm")
				response := make(chan *httptest.ResponseRecorder, 1)
				go func() { response <- w1aPGServe(firstHandler, r) }()
				waitForDraftTestLock(t, db, `SELECT EXISTS(SELECT FROM pg_stat_activity
					WHERE datname=current_database() AND usename='deviceops_app' AND $1=ANY(pg_blocking_pids(pid))
					AND query LIKE 'SELECT device_id FROM fleet.device_enrollments WHERE device_id=ANY%')`, blocker)
				var archiveResponse chan *httptest.ResponseRecorder
				*h = secondHandler
				defer func() { *h = firstHandler }()
				switch op {
				case "cancel":
					var revision int64
					if err := db.QueryRowContext(t.Context(), `SELECT revision FROM jarvis.action_drafts WHERE id=$1`, body.DraftID).Scan(&revision); err != nil {
						t.Fatal(err)
					}
					request(t, "POST", path+"/cancel", jarvisActionDraftCancelBody{ExpectedRevision: revision},
						admin, "cancel-during-confirm", http.StatusOK, "")
				case "supersede":
					replacement := createBody()
					replacement.SupersedesDraftID = body.DraftID
					request(t, "POST", collection, replacement, admin, "", http.StatusCreated, "")
				case "archive":
					threadPath := strings.TrimSuffix(collection, "/action-drafts")
					var revision int64
					if err := db.QueryRowContext(t.Context(), `SELECT revision FROM jarvis.threads WHERE id=$1`,
						strings.TrimPrefix(threadPath, jarvisAgentRoot+"/threads/")).Scan(&revision); err != nil {
						t.Fatal(err)
					}
					archiveBody := string(jarvisTestJSON(t, map[string]int64{"expected_revision": revision}))
					r := w1aPGRequest("POST", threadPath+"/archive", archiveBody, admin).WithContext(ctx)
					archiveResponse = make(chan *httptest.ResponseRecorder, 1)
					go func() { archiveResponse <- w1aPGServe(secondHandler, r) }()
					waitForDraftTestLock(t, db, `SELECT EXISTS(SELECT FROM pg_stat_activity
						WHERE datname=current_database() AND usename='deviceops_app' AND wait_event='advisory'
						AND query='SELECT pg_advisory_lock($1)')`)
				}
				if err := lock.Commit(); err != nil {
					t.Fatal(err)
				}
				w := <-response
				if op == "archive" {
					archive := <-archiveResponse
					if archive.Code != http.StatusConflict || !strings.Contains(archive.Body.String(), "CONFLICT") {
						t.Fatalf("archive after confirm: %d %s", archive.Code, archive.Body)
					}
					if w.Code != http.StatusAccepted {
						t.Fatalf("confirm after archive conflict: %d %s", w.Code, w.Body)
					}
					w1aPGExec(t, db, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED' WHERE job_id IN
						(SELECT recovery_job_id FROM jarvis.action_draft_receipts WHERE draft_id=$1)`, body.DraftID)
				} else if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "DRAFT_STALE") {
					t.Fatalf("confirm after %s: %d %s", op, w.Code, w.Body)
				}
			})
		}
	})

	t.Run("unrelated_version_change_preserves_handoff", func(t *testing.T) {
		path, body := createDraft(t, operatorDrafts, operator)
		w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
		assertCaps(t, operatorDrafts, operator, true, true, true)
		request(t, "POST", path+"/confirm", body, operator, "unrelated-version", http.StatusAccepted, "")
		w1aPGExec(t, db, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED' WHERE job_id IN
			(SELECT recovery_job_id FROM jarvis.action_draft_receipts WHERE draft_id=$1)`, body.DraftID)
	})

	t.Run("related_regrant_does_not_resume_frozen_draft", func(t *testing.T) {
		path, body := createDraft(t, operatorDrafts, operator)
		var role string
		if err := db.QueryRowContext(t.Context(), `SELECT b.role_id::text FROM iam.rbac_bindings b
			JOIN iam.auth_tokens a ON a.user_id=b.user_id WHERE a.token_hash=$1`,
			hashDashboardAuthToken(operator.Value)).Scan(&role); err != nil {
			t.Fatal(err)
		}
		w1aPGExec(t, db, `DELETE FROM iam.rbac_role_actions WHERE role_id=$1 AND action='device.reboot'`, role)
		assertCaps(t, operatorDrafts, operator, true, true, false)
		w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'device.reboot')`, role)
		w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
		request(t, "POST", path+"/confirm", body, operator, "revoked-regranted", http.StatusConflict, "DRAFT_STALE")
		w1aPGAssert(t, db, "stale grant generation produced no dispatch", `SELECT state='REJECTED' AND used_at IS NULL
			AND NOT EXISTS (SELECT FROM jarvis.action_draft_receipts WHERE draft_id=$1)
			FROM jarvis.action_drafts WHERE id=$1`, body.DraftID)
	})

}

func waitForDraftTestLock(t *testing.T, db *sql.DB, statement string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		err := db.QueryRowContext(ctx, statement, args...).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("concurrent request did not reach the expected lock")
		case <-tick.C:
		}
	}
}
