//go:build integration

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/google/uuid"
)

func TestOperationReviewReleasePlanPG(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	f := newOperationLifecycleFixture(t)
	f.grant(f.maker.ActorUserID, "software artifact access", "file.read")
	s := f.review.pg
	fileID, taskID := uuid.NewString(), uuid.NewString()
	seed, first, second := uuid.NewString(), uuid.NewString(), uuid.NewString()
	migrationExec(t, f.db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,http_url)
		VALUES($1,'fixture.apk',64,'apk',repeat('a',64),'/fixture','http://127.0.0.1:18777/fixture/download')`, fileID)
	migrationExec(t, f.db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,total_batches,total_devices)
		VALUES($1,'synthetic operation release',$2,'apk',2,2)`, taskID, fileID)
	for index, batch := range []string{seed, first, second} {
		migrationExec(t, f.db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,is_seed_batch)
			VALUES($1,$2,$3,$4)`, taskID, batch, index, index == 0)
		migrationExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id)
			VALUES($1,$2,$3)`, batch, f.devices[index], fileID)
	}
	migrationExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'role','super_seed') ON CONFLICT DO NOTHING`, f.devices[0])
	migrationAssert(t, f.db, "draft zero commands", `SELECT NOT EXISTS(SELECT FROM ops.commands)`)
	ctx := t.Context()
	preview, err := s.PreviewOperation(ctx, f.maker, OperationInput{Verb: OperationReleaseStart, ObjectID: taskID})
	if err != nil || preview.Policy.TargetCount != 3 || preview.Policy.EffectiveMode != OperationSelfConfirm {
		t.Fatalf("start preview = %+v, %v", preview, err)
	}
	request, err := s.SubmitOperation(ctx, f.maker, preview.Proof.Input, preview.Proof, uuid.NewString())
	if err != nil || request.State != operationAwaitConfirm {
		t.Fatalf("start submit = %+v, %v", request, err)
	}
	migrationAssert(t, f.db, "unapproved zero dispatch", `SELECT NOT EXISTS(SELECT FROM ops.commands)
		AND NOT EXISTS(SELECT FROM ops.operation_permits)`)
	if _, err := s.PushReleaseOperationBatch(ctx, f.maker, taskID, ReleasePlanPush{BatchID: first}); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("pre-confirm push = %v", err)
	}
	queued, err := s.MutateOperation(ctx, f.maker, request.ID, "confirm", OperationMutation{
		ExpectedRevision: request.Revision, SnapshotSHA256: request.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "reviewed synthetic release",
	})
	if err != nil || queued.State != operationQueued {
		t.Fatalf("confirm = %+v, %v", queued, err)
	}
	migrationAssert(t, f.db, "approval queues only the seed", `SELECT
		(SELECT count(*) FROM ops.commands)=1
		AND EXISTS(SELECT FROM ops.commands WHERE payload_json::jsonb ->> 'batch_id'=$1::text)
		AND (SELECT count(*) FROM ops.operation_permits WHERE request_id=$2 AND state='queued')=3`, seed, request.ID)
	if _, err := s.PushReleaseOperationBatch(ctx, f.maker, taskID, ReleasePlanPush{BatchID: second}); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("out of order push = %v", err)
	}
	otherDB, err := sql.Open("postgres", pgtest.RoleDSN(t, f.db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = otherDB.Close() })
	other := NewPGStore(otherDB)
	type outcome struct {
		result ReleasePlanPushResult
		err    error
	}
	start := make(chan struct{})
	responses := make(chan outcome, 2)
	for _, instance := range []*PGStore{s, other} {
		go func() {
			<-start
			result, err := instance.PushReleaseOperationBatch(ctx, f.maker, taskID, ReleasePlanPush{BatchID: first})
			responses <- outcome{result, err}
		}()
	}
	close(start)
	firstPush, replay := <-responses, <-responses
	if firstPush.result.Replayed {
		firstPush, replay = replay, firstPush
	}
	if firstPush.err != nil || replay.err != nil || firstPush.result.Queued != 1 || firstPush.result.Replayed ||
		!replay.result.Replayed || replay.result.Queued != 0 {
		t.Fatalf("cross-instance push = %+v / %+v", firstPush, replay)
	}

	var commandID, token string
	if err := f.db.QueryRowContext(ctx, `SELECT c.command_id::text,e.device_token FROM ops.commands c
		JOIN fleet.device_enrollments e USING(device_id) WHERE c.payload_json::jsonb ->> 'batch_id'=$1`, first).Scan(&commandID, &token); err != nil {
		t.Fatal(err)
	}
	if cmd, err := s.InspectCommandDelivery(ctx, f.devices[1], token, commandID, true, evaluateReleasePlanCommand); err != nil || cmd == nil {
		t.Fatalf("bound carrier claim: %+v, %v", cmd, err)
	}
	if cmd, err := s.InspectCommandDelivery(ctx, f.devices[1], token, commandID, true, evaluateReleasePlanCommand); err != nil || cmd != nil {
		t.Fatalf("duplicate carrier claim: %+v, %v", cmd, err)
	}
	legacyCommand := uuid.NewString()
	migrationExec(t, f.db, `INSERT INTO ops.commands(id,command_id,device_id,command_type,payload_json,status,issued_at)
		VALUES('legacy-'||$1::text,$1::uuid,$2,'download_ready',jsonb_build_object('batch_id',$3::text,'file_id',$4::text)::text,
		'pending',clock_timestamp())`, legacyCommand, f.devices[2], second, fileID)
	if err := s.PauseReleaseOperation(ctx, taskID, f.maker.ActorUserID); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, f.db, "pause fences unclaimed work and keeps prior claim", `SELECT
		EXISTS(SELECT FROM delivery.release_tasks WHERE task_id=$1 AND dispatch_generation=1 AND status='paused')
		AND (SELECT count(*) FROM ops.operation_permits WHERE request_id=$2 AND state='claimed')=1
		AND (SELECT count(*) FROM ops.operation_permits WHERE request_id=$2 AND state='cancelled')=2
		AND NOT EXISTS(SELECT FROM ops.commands WHERE status='pending')
		AND EXISTS(SELECT FROM ops.commands WHERE command_id=$3 AND status='rejected' AND result_message='RELEASE_PAUSED')`,
		taskID, request.ID, legacyCommand)
	resume, err := s.PreviewOperation(ctx, f.maker, OperationInput{Verb: OperationReleaseResume, ObjectID: taskID})
	if err != nil || resume.Policy.TargetCount != 3 {
		t.Fatalf("resume must use full original N: %+v, %v", resume, err)
	}
	resumeReq, err := s.SubmitOperation(ctx, f.maker, resume.Proof.Input, resume.Proof, uuid.NewString())
	if err != nil || resumeReq.State != operationAwaitConfirm {
		t.Fatalf("resume request: %+v, %v", resumeReq, err)
	}
	_, err = s.MutateOperation(ctx, f.maker, resumeReq.ID, "confirm", OperationMutation{
		ExpectedRevision: resumeReq.Revision, SnapshotSHA256: resumeReq.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "reviewed synthetic resume",
	})
	if err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, f.db, "no requeue after possible prior effect", `SELECT NOT EXISTS(SELECT FROM ops.operation_permits
		WHERE request_id=$1 AND device_id=$2)`, resumeReq.ID, f.devices[1])

	// A device cannot report a released batch into a forward state before the
	// carrier has actually reserved its permit.
	if _, err := s.ApplyReleaseStatusReport(ctx, &ReleaseBatchDevice{BatchID: second, DeviceID: f.devices[2], Status: "installed"}, ReleaseAttendanceEvidence{FileID: fileID}); !errors.Is(err, ErrReleaseAttendanceEvidence) {
		t.Fatalf("unclaimed report = %v", err)
	}
	// The dedicated catalog role survives as a role, but replacing its binding
	// changes its grant generation. Device and release lifecycle roles stay put.
	migrationExec(t, f.db, `DELETE FROM iam.rbac_bindings b USING iam.rbac_roles role
		WHERE b.role_id=role.id AND b.user_id=$1 AND role.name='software artifact access'`, f.maker.ActorUserID)
	migrationExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
		SELECT $1,id,'global' FROM iam.rbac_roles WHERE name='software artifact access'`, f.maker.ActorUserID)
	if scope, err := s.ReadRBACNodeProjection(ctx, f.maker.ActorUserID, "file.read"); err != nil || !scope.Allowed() {
		t.Fatalf("the replaced catalog grant should still read the file: %+v, %v", scope, err)
	}
	if out, err := s.PushReleaseOperationBatch(ctx, f.maker, taskID, ReleasePlanPush{BatchID: second}); !errors.Is(err, ErrOperationConflict) || out.Queued != 0 {
		t.Fatalf("catalog revoke/regrant resurrected the old plan: %+v, %v", out, err)
	}
	migrationAssert(t, f.db, "catalog grant generation invalidates unclaimed plan", `SELECT r.state='invalidated'
		AND r.reason_code='ACTOR_AUTHORITY_CHANGED'
		AND NOT EXISTS(SELECT FROM ops.commands c JOIN ops.operation_domain_bindings b USING(command_id)
			WHERE b.request_id=r.id AND c.payload_json::jsonb->>'batch_id'=$2)
		AND NOT EXISTS(SELECT FROM ops.operation_permits p WHERE p.request_id=r.id AND p.state='queued')
		FROM ops.operation_requests r WHERE r.id=$1`, resumeReq.ID, second)
	if err := s.QueueAuthorizedCommand(ctx, device.Command{CommandType: "download_ready"}, "release.lifecycle", CommandActor{}, evaluateReleasePlanCommand); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("legacy direct store command = %v", err)
	}
}

func TestOperationReviewReleaseAttendancePG(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	f := newOperationLifecycleFixture(t)
	f.grant(f.maker.ActorUserID, "software artifact access", "file.read")
	s := f.review.pg
	fileID, taskID, batchID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	migrationExec(t, f.db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path)
		VALUES($1,'fixture.exe',64,'windows_app',repeat('a',64),'/fixture')`, fileID)
	migrationExec(t, f.db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,install_args,status)
		VALUES($1,'attendance fixture',$2,'windows_app','/quiet','running')`, taskID, fileID)
	migrationExec(t, f.db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,status) VALUES($1,$2,1,'pushing')`, taskID, batchID)
	id := f.devices[0]
	for _, dev := range f.devices {
		migrationExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status)
			VALUES($1,$2,$3,'needs_attended')`, batchID, dev, fileID)
	}
	ctx := t.Context()
	var revision time.Time
	if err := f.db.QueryRowContext(ctx, `SELECT updated_at FROM delivery.release_batch_devices WHERE batch_id=$1 AND device_id=$2`, batchID, id).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(ReleaseOperationInput{BatchID: batchID, DeviceID: id, Revision: &revision})
	reservedID := device.TaskLabDevicePrefix + "review-attendance"
	seedOperationDevice(t, f.db, reservedID)
	migrationExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status,updated_at)
		VALUES($1,$2,$3,'needs_attended',$4)`, batchID, reservedID, fileID, revision)
	reservedInput, _ := json.Marshal(ReleaseOperationInput{BatchID: batchID, DeviceID: reservedID, Revision: &revision})
	if _, err := s.PreviewOperation(ctx, f.maker, OperationInput{Verb: OperationReleaseAttend, ObjectID: taskID, Input: reservedInput}); !errors.Is(err, ErrOperationTarget) {
		t.Fatalf("task-only identity reached Release attendance admission: %v", err)
	}
	var reservedToken string
	if err := f.db.QueryRowContext(ctx, `SELECT device_token FROM fleet.device_enrollments WHERE device_id=$1`, reservedID).Scan(&reservedToken); err != nil {
		t.Fatal(err)
	}
	if cmd, err := s.ClaimReleaseAttendanceForStream(ctx, reservedID, reservedToken); cmd != nil || !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("task-only identity reached Release claim: %v", err)
	}
	preview, err := s.PreviewOperation(ctx, f.maker, OperationInput{Verb: OperationReleaseAttend, ObjectID: taskID, Input: input})
	if err != nil || preview.Policy.TargetCount != 1 || preview.Policy.EffectiveMode != OperationSelfConfirm {
		t.Fatalf("attendance preview = %+v, %v", preview, err)
	}
	r, err := s.SubmitOperation(ctx, f.maker, preview.Proof.Input, preview.Proof, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, f.db, "attendance submit zero effect", `SELECT NOT EXISTS(SELECT FROM delivery.release_attended_attempts)
		AND NOT EXISTS(SELECT FROM ops.commands)`)
	if _, err := s.ReserveReleaseAttendance(ctx, ReleaseAttendanceReservation{}); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("direct attendance = %v", err)
	}
	queued, err := s.MutateOperation(ctx, f.maker, r.ID, "confirm", OperationMutation{
		ExpectedRevision: r.Revision, SnapshotSHA256: r.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "reviewed synthetic attendance",
	})
	if err != nil || queued.State != operationQueued {
		t.Fatalf("attendance confirm = %+v, %v", queued, err)
	}
	expiredID := f.devices[1]
	var expiredRevision time.Time
	var expiredToken string
	if err := f.db.QueryRowContext(ctx, `SELECT d.updated_at,e.device_token FROM delivery.release_batch_devices d
		JOIN fleet.device_enrollments e USING(device_id) WHERE d.batch_id=$1 AND d.device_id=$2`, batchID, expiredID).
		Scan(&expiredRevision, &expiredToken); err != nil {
		t.Fatal(err)
	}
	expiredInput, _ := json.Marshal(ReleaseOperationInput{BatchID: batchID, DeviceID: expiredID, Revision: &expiredRevision})
	expiredPreview, err := s.PreviewOperation(ctx, f.maker, OperationInput{Verb: OperationReleaseAttend, ObjectID: taskID, Input: expiredInput})
	if err != nil {
		t.Fatal(err)
	}
	expired, err := s.SubmitOperation(ctx, f.maker, expiredPreview.Proof.Input, expiredPreview.Proof, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	expired, err = s.MutateOperation(ctx, f.maker, expired.ID, "confirm", OperationMutation{
		ExpectedRevision: expired.Revision, SnapshotSHA256: expired.SnapshotSHA256, IdempotencyKey: uuid.NewString(),
		Reason: "synthetic attendance deadline fixture",
	})
	if err != nil || expired.State != operationQueued {
		t.Fatalf("expiry fixture did not queue: %+v %v", expired, err)
	}
	migrationExec(t, f.db, `UPDATE delivery.release_attended_attempts
		SET requested_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour'
		WHERE attempt_id=$1`, expired.ID)
	migrationAssert(t, f.db, "domain dispatch window is shorter than the unified deadline", `SELECT
		a.expires_at<clock_timestamp() AND r.dispatch_expires_at>clock_timestamp()
		FROM delivery.release_attended_attempts a JOIN ops.operation_requests r ON r.id=a.attempt_id
		WHERE a.attempt_id=$1`, expired.ID)
	if cmd, err := s.ClaimReleaseAttendanceForStream(ctx, expiredID, expiredToken); err != nil || cmd != nil {
		t.Fatalf("expired attendance must not be claimed: %v, %v", cmd, err)
	}
	migrationAssert(t, f.db, "expired attendance closed without delivery", `SELECT r.state='expired'
		AND r.reason_code='ATTEND_DISPATCH_EXPIRED' AND p.state='cancelled'
		AND a.state='dispatch_failed' AND a.dispatched_at IS NULL
		FROM ops.operation_requests r JOIN ops.operation_permits p ON p.request_id=r.id
		JOIN delivery.release_attended_attempts a ON a.attempt_id=r.id WHERE r.id=$1`, expired.ID)
	if cmds, err := s.GetPendingCommands(id); err != nil || len(cmds) != 0 {
		t.Fatalf("ordinary poll queue = %+v, %v", cmds, err)
	}
	if _, err := s.ClaimReleaseAttendanceForStream(ctx, id, "wrong-fixture-token"); !errors.Is(err, ErrStrictEnrollmentInactive) {
		t.Fatalf("attendance wrong token = %v", err)
	}
	var token string
	if err := f.db.QueryRowContext(ctx, `SELECT device_token FROM fleet.device_enrollments WHERE device_id=$1`, id).Scan(&token); err != nil {
		t.Fatal(err)
	}
	deliver, err := s.ClaimReleaseAttendanceForStream(ctx, id, token)
	if err != nil || deliver == nil || deliver.AttemptID != r.ID || deliver.Command.CommandType != "install_attended" {
		t.Fatalf("attendance stream claim = %+v,%v", deliver, err)
	}
	if replay, err := s.ClaimReleaseAttendanceForStream(ctx, id, token); err != nil || replay != nil {
		t.Fatalf("duplicate attendance claim = %+v, %v", replay, err)
	}
	if err := s.PauseReleaseOperation(ctx, taskID, f.maker.ActorUserID); err != nil {
		t.Fatal(err)
	}
	if attempt, err := s.GetReleaseAttendance(ctx, batchID, id); err != nil || !attempt.InFlight() {
		t.Fatalf("claimed attendance did not survive pause: %+v, %v", attempt, err)
	}
	if _, err := s.ApplyReleaseStatusReport(ctx, &ReleaseBatchDevice{BatchID: batchID, DeviceID: id, Status: "installed"},
		ReleaseAttendanceEvidence{FileID: fileID, DeviceIDs: []string{id}, Tokens: []string{token}}); err != nil {
		t.Fatal(err)
	}
	var settled string
	err = f.db.QueryRowContext(ctx, `SELECT state FROM ops.operation_permits WHERE request_id=$1`, r.ID).Scan(&settled)
	if err != nil || settled != "succeeded" {
		t.Fatalf("attendance terminal settlement = %q, %v", settled, err)
	}
	if _, err := s.GetReleaseAttendance(ctx, batchID, f.devices[2]); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other target unexpectedly reserved: %v", err)
	}
}

func TestOperationReviewReleaseEntryMatrixPG(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	f := newOperationLifecycleFixture(t)
	f.grant(f.maker.ActorUserID, "fixtures release file and Draft", "file.read", RBACActionDraftCreate, RBACActionDraftConfirm)
	f.grant(f.checker.ActorUserID, "fixtures release Draft reviewer", RBACActionDraftApprove)
	migrationExec(t, f.db, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()+interval '3 hours' WHERE user_id=$1`, f.maker.ActorUserID)
	s := f.review.pg
	fileID := uuid.NewString()
	migrationExec(t, f.db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path)
		VALUES($1,'fixture.apk',64,'apk',repeat('a',64),'/fixture')`, fileID)
	for _, mode := range []OperationMode{OperationDirect, OperationSelfConfirm, OperationDualReview} {
		policy := f.policy()
		for index, d := range policy.Defaults {
			if d.Kind == OperationRelease {
				policy.Defaults[index].Mode = mode
			}
		}
		f.publish(policy)
		for _, source := range []string{"native", "agent_draft"} {
			t.Run(string(mode)+"/"+source, func(t *testing.T) {
				ctx := t.Context()
				taskID, batchID := uuid.NewString(), uuid.NewString()
				migrationExec(t, f.db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,total_devices) VALUES($1,'fixture',$2,'apk',2)`, taskID, fileID)
				migrationExec(t, f.db, `INSERT INTO delivery.release_batches(task_id,batch_id,batch_number) VALUES($1,$2,1)`, taskID, batchID)
				for _, id := range f.devices[:2] {
					migrationExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id) VALUES($1,$2,$3)`, batchID, id, fileID)
				}
				input := OperationInput{Verb: OperationReleaseStart, ObjectID: taskID, Source: source, Input: json.RawMessage("{}")}
				if source == "agent_draft" {
					input.ThreadID = uuid.NewString()
					input.SourceOrdinal = 1
					migrationExec(t, f.db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
						SELECT $1,id,created_at,gen_random_uuid(),sha256('fixture'::bytea),2 FROM iam.users WHERE id=$2`,
						input.ThreadID, f.maker.ActorUserID)
					candidate, _ := json.Marshal(map[string]any{"operation_candidate": OperationInput{
						Verb: input.Verb, ObjectID: input.ObjectID, Input: input.Input, DeviceIDs: f.devices[:2],
					}})
					migrationExec(t, f.db, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,
						status,result_payload,actor_authz_version,completed_at) VALUES(gen_random_uuid(),$1,1,gen_random_uuid(),
						sha256('fixture'::bytea),'ops_run','completed',$2::jsonb,1,clock_timestamp())`, input.ThreadID, string(candidate))
					wrong := input
					wrong.SourceOrdinal = 2
					if _, err := s.PreviewOperation(ctx, f.maker, wrong); !errors.Is(err, ErrOperationDenied) {
						t.Fatalf("agent wrong ordinal = %v", err)
					}
				}
				p, err := s.PreviewOperation(ctx, f.maker, input)
				if err != nil || p.Policy.TargetCount != 2 || p.Policy.EffectiveMode != mode {
					t.Fatalf("release preview = %+v, %v", p, err)
				}
				r, err := s.SubmitOperation(ctx, f.maker, p.Proof.Input, p.Proof, uuid.NewString())
				if err != nil {
					t.Fatal(err)
				}
				wantWindow := 5 * time.Minute
				if mode == OperationDualReview {
					wantWindow = 2 * time.Hour
				}
				var created time.Time
				if err := f.db.QueryRowContext(ctx, `SELECT created_at FROM ops.operation_requests WHERE id=$1`, r.ID).Scan(&created); err != nil {
					t.Fatal(err)
				}
				if got := r.ReviewExpiresAt.Sub(created); got != wantWindow {
					t.Fatalf("release review window = %v, want %v", got, wantWindow)
				}
				if mode != OperationDirect {
					record := operationRecord{operationReceipt: r}
					if got := operationExpiry(record, r.ReviewExpiresAt.Add(-time.Microsecond)); got != "" {
						t.Fatalf("pre-deadline release policy = %q", got)
					}
					if got := operationExpiry(record, r.ReviewExpiresAt); got != "REVIEW_EXPIRED" {
						t.Fatalf("exact release policy deadline = %q", got)
					}
				}
				if mode != OperationDirect {
					migrationAssert(t, f.db, "pending release has no permits", `SELECT NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)`, r.ID)
					in := OperationMutation{ExpectedRevision: r.Revision, SnapshotSHA256: r.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "synthetic decision"}
					if mode == OperationSelfConfirm {
						if r.State != operationAwaitConfirm {
							t.Fatalf("submit state: %+v", r)
						}
						r, err = s.MutateOperation(ctx, f.maker, r.ID, "confirm", in)
					} else {
						if r.State != operationAwaitReview {
							t.Fatalf("submit state: %+v", r)
						}
						wrong := in
						wrong.ExpectedRevision += 9
						if _, err := s.MutateOperation(ctx, f.maker, r.ID, "approve", wrong); !errors.Is(err, ErrOperationSelfApproval) {
							t.Fatalf("self approve before revision check = %v", err)
						}
						r, err = s.MutateOperation(ctx, f.checker, r.ID, "approve", in)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				if r.State != operationQueued {
					t.Fatalf("approval state: %+v", r)
				}
				out, err := s.PushReleaseOperationBatch(ctx, f.maker, taskID, ReleasePlanPush{BatchID: batchID})
				if err != nil || out.Queued != 2 {
					t.Fatalf("approved push = %+v, %v", out, err)
				}
				migrationAssert(t, f.db, "one command per bound release target", `SELECT
					(SELECT count(*) FROM ops.operation_domain_bindings WHERE request_id=$1 AND command_id IS NOT NULL)=2`, r.ID)
			})
		}
	}
}
