//go:build integration

package store

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func testOperationReviewDraftR2(t *testing.T) {
	ctx := t.Context()
	db := pgtest.Open(t)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	const initiator, reviewer = "operation-r2-initiator", "operation-r2-reviewer"
	owner := jarvisAgentPGActor(t, db, initiator, "operator", ScopeGlobal)
	other := seedConfigActor(t, db, reviewer, "viewer", ScopeGlobal)
	grantJarvisPGRole(t, db, initiator, "", "", false, "operation.reboot.draft.create", RBACActionDraftCreate)
	grantJarvisPGRole(t, db, reviewer, "", "", false, "operation.reboot.review.decide", RBACActionDraftApprove)
	migrationExec(t, db, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()+interval '1 hour'
		WHERE session_kind='browser' AND user_id IN ($1,$2)`, initiator, reviewer)
	thread, err := NewPGStore(app).CreateJarvisAgentThread(ctx, owner, uuid.NewString(), "Synthetic R2 review")
	if err != nil {
		t.Fatal(err)
	}
	readIdentity := func(id, digest string) operationActor {
		t.Helper()
		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		actor, err := readOperationActor(ctx, tx, id, digest, "")
		if err != nil {
			t.Fatal(err)
		}
		return actor
	}
	original := readIdentity(initiator, owner.SessionSHA)
	checker := readIdentity(reviewer, hex.EncodeToString(other.SessionDigest))
	device, token := seedJarvisHandoffDevice(t, db)
	var gate int64
	if err := db.QueryRowContext(ctx, `SELECT jarvis.set_action_draft_gate(true,true)`).Scan(&gate); err != nil {
		t.Fatal(err)
	}
	stream := uuid.NewString()
	migrationAssert(t, app, "R2 fixture holds a live recovery lease", `SELECT jarvis.open_action_draft_online_lease($1,$2,$3)`, device, stream, token)

	draftID, requestID := uuid.NewString(), uuid.NewString()
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	txExec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	txCheck := func(want bool, query string, args ...any) {
		t.Helper()
		var got bool
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&got); err != nil || got != want {
			t.Fatalf("R2 check: got %v, want %v, error %v", got, want, err)
		}
	}
	missingReceipt := func() {
		t.Helper()
		txExec("SAVEPOINT assert_missing_receipt")
		_, err := tx.ExecContext(ctx, "SET CONSTRAINTS jarvis.action_draft_operation_receipts IMMEDIATE")
		txExec("ROLLBACK TO SAVEPOINT assert_missing_receipt")
		txExec("RELEASE SAVEPOINT assert_missing_receipt")
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("R2 transition accepted without its receipt: %v", err)
		}
	}
	txExec(`WITH tick AS (SELECT clock_timestamp() AS now)
		INSERT INTO jarvis.action_drafts(id,thread_id,after_ordinal,creator_id,creator_generation,session_id,request_id,
			request_sha256,requested_target_id,action,risk,schema_version,state,created_at,planning_expires_at)
		SELECT $1,$2,0,$3,$4,$5,$6,sha256('draft input'),$7,'controlled_reboot','R2',1,'PLANNING',now,now+interval '30 seconds'
		FROM tick`, draftID, thread.ID, initiator, original.generation, original.session, uuid.NewString(), device)
	txExec(`INSERT INTO jarvis.action_draft_targets(draft_id,ordinal,device_id,display_name,platform,project_id,org_node_id,
			enrollment_id,enrollment_generation)
		SELECT $1,1,device_id,'Synthetic device','linux','fixture',repeat('a',64),id,approved_at
		FROM fleet.device_enrollments WHERE device_id=$2`, draftID, device)
	var targetSnapshot []byte
	if err := tx.QueryRowContext(ctx, `SELECT convert_to(jsonb_build_object('Policy',jsonb_build_object(
		'DeviceID',id,'InstanceID',instance_id::text),'ProtectionGeneration',0)::text,'UTF8')
		FROM fleet.devices WHERE id=$1`, device).Scan(&targetSnapshot); err != nil {
		t.Fatal(err)
	}
	var expires time.Time
	if err := tx.QueryRowContext(ctx, `WITH tick AS (SELECT clock_timestamp() AS now)
		INSERT INTO ops.operation_requests(id,source,kind,verb,initiator_user_id,initiator_session_id,initiator_generation,
			initiator_authority_sha256,policy_version,policy_mode,effective_mode,emergency_generation,target_count,
			targets_sha256,snapshot,snapshot_sha256,review_expires_at,dispatch_expires_at,state,thread_id,created_at)
		SELECT $1,'agent_draft','reboot','reboot.controlled',$2,$3,$4,sha256('initiator fixture'),1,'dual_review','dual_review',
			0,1,sha256(convert_to(encode(sha256($5),'hex'),'UTF8')),'bound request',sha256('bound request'),
			now+interval '30 minutes',now+interval '32 minutes','awaiting_review',$6,now FROM tick
		RETURNING review_expires_at`, requestID, initiator, original.session, original.generation, targetSnapshot, thread.ID).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	txExec(`INSERT INTO ops.operation_targets(request_id,device_id,instance_id,protection_generation,snapshot)
		SELECT $1,id,instance_id,0,$3 FROM fleet.devices WHERE id=$2`, requestID, device, targetSnapshot)

	const freeze = `SELECT jarvis.freeze_action_draft_for_review($1,$2,$3,'draft snapshot','draft proposal',
		sha256('draft authority'),$4,$5,$6)`
	txCheck(false, freeze, draftID, checker.session, requestID, gate, stream, expires.Add(time.Minute))
	txCheck(true, freeze, draftID, original.session, requestID, gate, stream, expires.Add(time.Minute))
	txCheck(true, `SELECT state='AWAITING_APPROVAL' AND revision=3 AND expires_at=frozen_at+interval '30 minutes'
		AND operation_request_id=$2 AND used_at IS NULL FROM jarvis.action_drafts WHERE id=$1`, draftID, requestID)
	missingReceipt()
	txExec(`INSERT INTO jarvis.action_draft_receipts(draft_id,operation,actor_generation,idempotency_key,request_sha256,
			result_revision,code,action,operation_request_id)
		SELECT id,'submit_review',creator_generation,$2,request_sha256,revision,'AWAITING_APPROVAL',action,operation_request_id
		FROM jarvis.action_drafts WHERE id=$1`, draftID, uuid.NewString())
	txCheck(false, `SELECT jarvis.consume_action_draft($1,$2,clock_timestamp())`, draftID, original.session)

	const consume = `SELECT jarvis.consume_approved_action_draft($1,$2,$3,sha256('bound request'),sha256($4),clock_timestamp())`
	txCheck(false, consume, draftID, requestID, checker.session, "draft snapshot")
	txExec(`INSERT INTO ops.operation_decisions(request_id,initiator_user_id,effective_mode,snapshot_sha256,decider_user_id,
			decider_session_id,decider_generation,authority_sha256,decision,reason,policy_version)
		SELECT id,initiator_user_id,effective_mode,snapshot_sha256,$2,$3,$4,sha256('checker fixture'),'approve','review fixture',1
		FROM ops.operation_requests WHERE id=$1`, requestID, reviewer, checker.session, checker.generation)
	txExec(`UPDATE ops.operation_requests SET state='authorized',revision=revision+1 WHERE id=$1`, requestID)
	txCheck(false, consume, draftID, requestID, original.session, "draft snapshot")
	txCheck(false, consume, draftID, requestID, checker.session, "different snapshot")
	txCheck(true, consume, draftID, requestID, checker.session, "draft snapshot")
	txCheck(false, consume, draftID, requestID, checker.session, "draft snapshot")
	missingReceipt()
	recoveryID, commandID := uuid.NewString(), uuid.NewString()
	txExec(`INSERT INTO jarvis.recovery_jobs(id,device_id,proposal,proposal_sha,action,created_by,expires_at,approved_by,approved_at)
		SELECT $2,requested_target_id,proposal,encode(proposal_sha256,'hex'),'reboot',creator_id,proposal_expires_at,$3,used_at
		FROM jarvis.action_drafts WHERE id=$1`, draftID, recoveryID, reviewer)
	txExec(`INSERT INTO jarvis.recovery_dispatches(job_id,device_id,command_id,proposal_sha,enrollment_token_sha,
			dispatcher_id,dispatcher_credential_sha,state,queued_at,expires_at)
		SELECT $2,requested_target_id,$3,encode(proposal_sha256,'hex'),encode(sha256($4),'hex'),
			creator_id,$5,'QUEUED',used_at,used_at+interval '1 minute' FROM jarvis.action_drafts WHERE id=$1`,
		draftID, recoveryID, commandID, token, owner.SessionSHA)
	txExec(`INSERT INTO ops.operation_domain_bindings(request_id,kind,recovery_command_id) VALUES($1,'reboot',$2)`, requestID, commandID)
	txExec(`INSERT INTO jarvis.action_draft_receipts(draft_id,operation,actor_generation,idempotency_key,request_sha256,
			result_revision,code,action,operation_request_id,recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at)
		SELECT d.id,'approve',$2,$3,a.snapshot_sha256,d.revision,'DISPATCHED',d.action,d.operation_request_id,
			h.job_id,h.command_id,d.operation_gate_generation,h.queued_at,h.expires_at
		FROM jarvis.action_drafts d JOIN ops.operation_decisions a ON a.request_id=d.operation_request_id
		JOIN jarvis.recovery_dispatches h ON h.command_id=$4 WHERE d.id=$1`, draftID, checker.generation, uuid.NewString(), commandID)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, app, "R2 consumption and its two receipts are bound to a single synthetic recovery record", `SELECT
		d.state='DISPATCHED' AND d.revision=5 AND d.used_at IS NOT NULL AND d.creator_id=$2 AND a.decider_user_id=$3
		AND (SELECT count(*) FROM jarvis.action_draft_receipts WHERE draft_id=$1 AND operation_request_id=d.operation_request_id)=2
		AND (SELECT count(*) FROM jarvis.recovery_dispatches WHERE command_id=$4 AND state='QUEUED')=1
		AND NOT EXISTS(SELECT FROM ops.commands)
		FROM jarvis.action_drafts d JOIN ops.operation_decisions a ON a.request_id=d.operation_request_id WHERE d.id=$1`,
		draftID, initiator, reviewer, commandID)
}
