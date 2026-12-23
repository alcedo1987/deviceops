//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func testOperationRetirementFixups(t *testing.T) {
	t.Run("retired_dual_target_requires_current_review_scope", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		const project = "review-retirement-site"
		migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Fixture retirement site',ARRAY['region'])`, project)
		child := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: "fixture-retiring"}})
		migrationExec(t, f.db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
			VALUES($1,$2,'[{"key":"region","value":"fixture-retiring"}]')`, project, child)
		for _, id := range f.devices {
			migrationExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'region','fixture-retiring')`, id)
		}
		root := OrganizationNodeID(project, nil)
		makeScoped := func(id string, descendants bool) RBACManagementActor {
			actor := f.actor(id)
			role := uuid.NewString()
			migrationExec(t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, id+" scoped")
			migrationExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'operation.reboot.review.decide')`, role)
			migrationExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
				VALUES($1,$2,'device_node',$3,$4,$5)`, id, role, project, root, descendants)
			return actor
		}
		exact := makeScoped("review-exact-ancestor", false)
		descendant := makeScoped("review-frozen-descendants", true)
		noReview := f.actor("review-without-action", "device.read")
		pending := f.submit(f.preview(OperationRebootBatch, f.devices...))
		another := f.submit(f.preview(OperationRebootBatch, f.devices...))
		replaced := f.submit(f.preview(OperationRebootBatch, f.devices...))
		if pending.State != operationAwaitReview || another.State != operationAwaitReview {
			t.Fatalf("fixtures are not dual review: %+v %+v", pending, another)
		}
		migrationExec(t, f.db, `DELETE FROM fleet.devices WHERE id=$1`, f.devices[0])
		for _, caller := range []RBACManagementActor{exact, noReview} {
			if _, err := f.review.decide(ctx, caller, pending.ID, true, operationTestDecision(pending)); !errors.Is(err, ErrOperationDenied) {
				t.Fatalf("retired target leaked or closed without full scope for %s: %v", caller.ActorUserID, err)
			}
		}
		migrationAssert(t, f.db, "unauthorized decision leaves state and evidence unchanged", `SELECT
			(SELECT state FROM ops.operation_requests WHERE id=$1)='awaiting_review'
			AND (SELECT count(*) FROM ops.operation_audit WHERE request_id=$1)=1
			AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)
			AND NOT EXISTS(SELECT FROM ops.operation_receipts WHERE request_id=$1 AND verb IN ('approve','reject'))`, pending.ID)
		mutation := operationTestDecision(pending)
		closed, err := f.review.decide(ctx, descendant, pending.ID, true, mutation)
		if err != nil || closed.State != operationInvalidated || closed.ReasonCode != "TARGET_RETIRED" {
			t.Fatalf("scoped reviewer could not close retired target: %+v %v", closed, err)
		}
		replay, err := f.review.decide(ctx, descendant, pending.ID, true, mutation)
		if err != nil || replay.Revision != closed.Revision || replay.State != closed.State || replay.ReasonCode != closed.ReasonCode {
			t.Fatalf("retired-target approval did not replay terminal receipt: %+v %v", replay, err)
		}
		closed, err = f.review.decide(ctx, f.checker, another.ID, false, operationTestDecision(another))
		if err != nil || closed.State != operationInvalidated || closed.ReasonCode != "TARGET_RETIRED" {
			t.Fatalf("global reviewer could not close retired target via reject: %+v %v", closed, err)
		}
		migrationExec(t, f.db, `DELETE FROM fleet.device_enrollments WHERE device_id=$1`, f.devices[0])
		// The replacement has no placement in the old project.
		seedOperationDevice(t, f.db, f.devices[0])
		closed, err = f.review.decide(ctx, descendant, replaced.ID, true, operationTestDecision(replaced))
		if err != nil || closed.State != operationInvalidated || closed.ReasonCode != "TARGET_RETIRED" {
			t.Fatalf("original scope could not close a request for a replaced ID: %+v %v", closed, err)
		}
		for _, id := range []string{pending.ID, another.ID, replaced.ID} {
			migrationAssert(t, f.db, "retired-target terminal state, audit and receipt committed together without approval or effect", `SELECT
				(SELECT state='invalidated' AND reason_code='TARGET_RETIRED' FROM ops.operation_requests WHERE id=$1)
				AND (SELECT count(*) FROM ops.operation_audit WHERE request_id=$1 AND to_state='invalidated' AND reason='TARGET_RETIRED')=1
				AND (SELECT count(*) FROM ops.operation_receipts WHERE request_id=$1 AND verb IN ('approve','reject'))=1
				AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)
				AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)`, id)
		}
	})

	t.Run("retired_dual_target_review_expiry_takes_precedence", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		migrationExec(t, f.db, `UPDATE iam.auth_tokens SET expires_at=statement_timestamp()+interval '2 seconds' WHERE user_id=$1`, f.maker.ActorUserID)
		pending := f.submit(f.preview(OperationRebootBatch, f.devices...))
		migrationExec(t, f.db, `DELETE FROM fleet.devices WHERE id=$1`, f.devices[0])
		<-time.After(time.Until(pending.ReviewExpiresAt) + 25*time.Millisecond)
		out, err := f.review.decide(ctx, f.checker, pending.ID, true, operationTestDecision(pending))
		if err != nil || out.State != operationExpired || out.ReasonCode != "REVIEW_EXPIRED" {
			t.Fatalf("expected review expiry before retired target handling: %+v %v", out, err)
		}
		migrationAssert(t, f.db, "expiry audit and receipt without a decision", `SELECT
			(SELECT count(*) FROM ops.operation_audit WHERE request_id=$1 AND to_state='expired' AND reason='REVIEW_EXPIRED')=1
			AND (SELECT count(*) FROM ops.operation_receipts WHERE request_id=$1 AND verb='approve')=1
			AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)`, pending.ID)
	})

	t.Run("withdraw_and_terminal_confirm_replay_after_retirement", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		willWithdraw := f.submit(f.preview(OperationReleaseStart, f.devices[0]))
		terminalConfirm := f.submit(f.preview(OperationReleaseStart, f.devices[1]))
		liveConfirm := f.submit(f.preview(OperationReleaseStart, f.devices[2]))
		withdraw := operationTestDecision(willWithdraw)
		removed, err := f.review.withdraw(ctx, f.maker, willWithdraw.ID, withdraw)
		if err != nil || removed.State != operationWithdrawn {
			t.Fatalf("initial withdraw: %+v %v", removed, err)
		}
		liveMutation := operationTestDecision(liveConfirm)
		if queued, err := f.review.confirm(ctx, f.maker, liveConfirm.ID, liveMutation); err != nil || queued.State != operationQueued {
			t.Fatalf("initial successful confirm: %+v %v", queued, err)
		}
		for _, device := range f.devices[:3] {
			migrationExec(t, f.db, `DELETE FROM fleet.devices WHERE id=$1`, device)
		}
		confirm := operationTestDecision(terminalConfirm)
		terminal, err := f.review.confirm(ctx, f.maker, terminalConfirm.ID, confirm)
		if err != nil || terminal.State != operationInvalidated || terminal.ReasonCode != "TARGET_RETIRED" {
			t.Fatalf("initial terminal confirm: %+v %v", terminal, err)
		}
		migrationExec(t, f.db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1`, f.maker.ActorUserID)
		replay, err := f.review.withdraw(ctx, f.maker, willWithdraw.ID, withdraw)
		if err != nil || replay.ID != removed.ID || replay.Revision != removed.Revision || replay.State != removed.State {
			t.Fatalf("withdraw replay after retirement and revocation: %+v %v", replay, err)
		}
		replay, err = f.review.confirm(ctx, f.maker, terminalConfirm.ID, confirm)
		if err != nil || replay.ID != terminal.ID || replay.Revision != terminal.Revision || replay.State != terminal.State ||
			replay.ReasonCode != terminal.ReasonCode {
			t.Fatalf("terminal confirm replay after retirement and revocation: %+v %v", replay, err)
		}
		if _, err := f.review.confirm(ctx, f.maker, liveConfirm.ID, liveMutation); !errors.Is(err, ErrOperationTarget) {
			t.Fatalf("successful confirm must not replay through retired-target bypass: %v", err)
		}
		if _, err := f.review.withdraw(ctx, f.checker, willWithdraw.ID, withdraw); !errors.Is(err, ErrOperationDenied) {
			t.Fatalf("another actor cannot replay a withdrawal: %v", err)
		}
	})
}
