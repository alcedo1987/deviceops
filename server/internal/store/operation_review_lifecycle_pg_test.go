//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

var errOperationEffectFixture = errors.New("synthetic queue failure")

type operationEffectFixture struct {
	deadline time.Time
	baseline [32]byte
	fail     bool
}

func (f *operationEffectFixture) evidence(_ context.Context, _ *sql.Tx, _ operationActor, spec operationSpec) (operationDomainEvidence, error) {
	e := operationDomainEvidence{ObjectSHA256: sha256.Sum256([]byte(spec.ObjectID)),
		BaselineSHA256: f.baseline, DispatchEnd: f.deadline}
	for _, id := range spec.DeviceIDs {
		e.Slots = append(e.Slots, operationEffectSlot{id, "fixture"})
	}
	return e, nil
}

func (f *operationEffectFixture) enqueue(_ context.Context, _ *sql.Tx, _ operationEnvelope) error {
	if f.fail {
		return errOperationEffectFixture
	}
	return nil
}

type operationLifecycleFixture struct {
	t       *testing.T
	db      *sql.DB
	review  operationReview
	effect  *operationEffectFixture
	manager RBACManagementActor
	maker   RBACManagementActor
	checker RBACManagementActor
	devices []string
}

func newOperationLifecycleFixture(t *testing.T) operationLifecycleFixture {
	t.Helper()
	db := pgtest.Open(t)
	migrationAssert(t, db, "private PostgreSQL 18.3", `SELECT current_setting('server_version_num')='180003' AND inet_client_addr() IS NULL`)
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	effect := &operationEffectFixture{}
	manager := seedStep4ManagementAdmin(t, db)
	f := operationLifecycleFixture{t: t, db: db, effect: effect, review: operationReview{NewPGStore(app), effect},
		manager: RBACManagementActor{manager.UserID, [32]byte(manager.SessionDigest)}}
	f.maker = f.actor("review-maker", "device.read", "device.reboot", "operation.reboot.draft.create", "release.lifecycle",
		"operation.software_release.draft.create")
	f.checker = f.actor("review-checker", "operation.reboot.review.decide", "operation.software_release.review.decide")
	// Distinct roles really are combined for the same account.
	f.grant(f.maker.ActorUserID, "separate review grant", "operation.reboot.review.decide")
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("review-device-%d", i)
		seedOperationDevice(t, db, id)
		f.devices = append(f.devices, id)
	}
	return f
}

func seedOperationDevice(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	seedConfigDevice(t, db, id)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET approved_at=clock_timestamp(),device_token=$2 WHERE device_id=$1`, id, uuid.NewString())
}

func (f operationLifecycleFixture) actor(id string, actions ...string) RBACManagementActor {
	f.t.Helper()
	a := seedConfigActor(f.t, f.db, id, "viewer", ScopeRestricted)
	f.grant(id, id+" grants", actions...)
	return RBACManagementActor{a.UserID, [32]byte(a.SessionDigest)}
}

func (f operationLifecycleFixture) grant(id, name string, actions ...string) {
	f.t.Helper()
	role := uuid.NewString()
	migrationExec(f.t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, name)
	for _, action := range actions {
		migrationExec(f.t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
	}
	migrationExec(f.t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, id, role)
}

func (f operationLifecycleFixture) preview(verb OperationVerb, ids ...string) operationPreview {
	f.t.Helper()
	p, err := f.review.preview(f.t.Context(), f.maker, operationSpec{Verb: verb, DeviceIDs: ids, Source: "native"})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f operationLifecycleFixture) submit(p operationPreview) operationReceipt {
	f.t.Helper()
	out, err := f.review.submit(f.t.Context(), f.maker, p, uuid.NewString())
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f operationLifecycleFixture) policy() OperationPolicy {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.t.Context(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	p, err := readOperationPolicy(f.t.Context(), tx)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f operationLifecycleFixture) publish(p OperationPolicy) int64 {
	f.t.Helper()
	next, err := f.review.pg.PublishOperationPolicy(f.t.Context(), f.manager, OperationPolicyUpdate{
		ExpectedVersion: p.Version, IdempotencyKey: uuid.NewString(), Reason: "synthetic policy update",
		Defaults: p.Defaults, Rules: p.Rules, Sets: p.Sets,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return next
}

func (f operationLifecycleFixture) claim(r operationReceipt, id string, claimed bool, reason string) operationClaim {
	f.t.Helper()
	out, err := f.review.claim(f.t.Context(), r.ID, id, "fixture")
	if err != nil || out.Claimed != claimed || out.Receipt.ReasonCode != reason {
		f.t.Fatalf("claim %s: %+v, %v; want %t %s", id, out, err, claimed, reason)
	}
	return out
}

func operationTestDecision(r operationReceipt) operationDecisionInput {
	return operationDecisionInput{ExpectedRevision: r.Revision, SnapshotSHA256: r.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "synthetic decision"}
}

func TestOperationReviewLifecyclePG(t *testing.T) {
	testOperationPolicyFixups(t)
	testOperationRetirementFixups(t)
	t.Run("factory_modes_authority_idempotency_and_seal", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		p := f.policy()
		want, err := canonicalOperationPolicy(factoryOperationPolicyForTest())
		if err != nil || !slices.Equal(p.Defaults, want.Defaults) || len(p.Rules) != 4 {
			t.Fatalf("factory revision: %+v %v", p, err)
		}
		for _, rule := range p.Rules {
			if rule.Threshold != 5 || rule.Scope != OperationGlobal || rule.Mode != OperationDualReview {
				t.Fatalf("factory threshold %+v", rule)
			}
		}
		direct := f.preview(OperationRebootBatch, f.devices[1], f.devices[0], f.devices[0], f.devices[2], f.devices[3])
		migrationAssert(t, f.db, "preview has no durable effects", `SELECT NOT EXISTS(SELECT FROM ops.operation_requests)
			AND NOT EXISTS(SELECT FROM ops.operation_permits)`)
		key := uuid.NewString()
		first, err := f.review.submit(ctx, f.maker, direct, key)
		same, repeated := f.review.submit(ctx, f.maker, direct, key)
		if err != nil || repeated != nil || first.State != operationQueued || same.ID != first.ID || same.Revision != first.Revision {
			t.Fatalf("direct/replay: %+v %+v %v %v", first, same, err, repeated)
		}
		other := f.preview(OperationRebootBatch, f.devices[:3]...)
		if _, err = f.review.submit(ctx, f.maker, other, key); !errors.Is(err, ErrOperationConflict) {
			t.Fatalf("key reused for different frozen input: %v", err)
		}
		migrationAssert(t, f.db, "freeze includes exactly four proper targets and permits", `SELECT
			(SELECT target_count FROM ops.operation_requests WHERE id=$1)=4
			AND (SELECT count(*) FROM ops.operation_targets WHERE request_id=$1)=4
			AND (SELECT count(*) FROM ops.operation_permits WHERE request_id=$1)=4
			AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)`, first.ID)
		_, err = f.review.pg.db.ExecContext(ctx, `INSERT INTO ops.operation_permits(request_id,verb,device_id,effect_slot,state)
			VALUES($1,'reboot.batch',$2,'unreviewed-effect','queued')`, first.ID, f.devices[0])
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || pgErr.Constraint != "operation_permit_frozen_slot" {
			t.Fatalf("DB accepted unreviewed effect slot: %v", err)
		}
		if _, err = f.review.claim(ctx, first.ID, f.devices[0], "unreviewed-effect"); !errors.Is(err, ErrOperationTarget) {
			t.Fatalf("claim of unreviewed effect slot: %v", err)
		}
		in := OperationPolicyUpdate{ExpectedVersion: p.Version, IdempotencyKey: uuid.NewString(), Reason: "same settings", Defaults: p.Defaults, Rules: p.Rules}
		firstVersion, err := f.review.pg.PublishOperationPolicy(ctx, f.manager, in)
		replayVersion, replayErr := f.review.pg.PublishOperationPolicy(ctx, f.manager, in)
		if err != nil || replayErr != nil || firstVersion != p.Version+1 || replayVersion != firstVersion {
			t.Fatalf("publication replay %d/%d %v/%v", firstVersion, replayVersion, err, replayErr)
		}
		in.IdempotencyKey = uuid.NewString()
		if _, err := f.review.pg.PublishOperationPolicy(ctx, f.manager, in); !errors.Is(err, ErrOperationConflict) {
			t.Fatalf("policy CAS: %v", err)
		}

		self := f.submit(f.preview(OperationReleaseStart, f.devices[0]))
		if self.State != operationAwaitConfirm {
			t.Fatalf("expected self_confirm, got %+v", self)
		}
		inDecision := operationTestDecision(self)
		f.effect.fail = true
		if _, err := f.review.confirm(ctx, f.maker, self.ID, inDecision); !errors.Is(err, errOperationEffectFixture) {
			t.Fatalf("synthetic enqueue error: %v", err)
		}
		migrationAssert(t, f.db, "enqueue failure rolls back decision, permit and state", `SELECT
			(SELECT state FROM ops.operation_requests WHERE id=$1)='awaiting_confirmation'
			AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)
			AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)`, self.ID)
		f.effect.fail = false
		out, err := f.review.confirm(ctx, f.maker, self.ID, inDecision)
		if err != nil || out.State != operationQueued {
			t.Fatalf("confirm retry: %+v %v", out, err)
		}
		dual := f.submit(f.preview(OperationRebootBatch, f.devices...))
		bad := operationTestDecision(dual)
		bad.ExpectedRevision = 99
		if _, err := f.review.decide(ctx, f.maker, dual.ID, true, bad); !errors.Is(err, ErrOperationSelfApproval) {
			t.Fatalf("two-role self approval must precede stale revision: %v", err)
		}
		_, err = f.review.pg.db.ExecContext(ctx, `INSERT INTO ops.operation_decisions(request_id,initiator_user_id,effective_mode,snapshot_sha256,
			decider_user_id,decider_session_id,decider_generation,authority_sha256,decision,reason,policy_version)
			SELECT id,initiator_user_id,effective_mode,snapshot_sha256,initiator_user_id,initiator_session_id,
			initiator_generation,initiator_authority_sha256,'approve','fixture',policy_version
			FROM ops.operation_requests WHERE id=$1`, dual.ID)
		pgErr = nil
		if !errors.As(err, &pgErr) || pgErr.Constraint != "operation_decision_sod" {
			t.Fatalf("DB self-approval escaped: %v", err)
		}
	})

	t.Run("precise_policy_protection_and_retirement", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		first := f.submit(f.preview(OperationRebootBatch, f.devices[:2]...))
		migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES('other-site','Other',ARRAY['region'])`)
		p := f.policy()
		p.Rules = append(p.Rules, OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationDualReview,
			Threshold: 1, Scope: OperationDeviceNode, NodeID: OrganizationNodeID("other-site", nil), IncludeDescendants: true})
		for i := range p.Defaults {
			if p.Defaults[i].Kind == OperationRelease {
				p.Defaults[i].Mode = OperationDualReview
			}
			if p.Defaults[i].Kind == OperationConfig {
				p.Defaults[i].Mode = OperationDirect
			}
		}
		f.publish(p)
		f.claim(first, f.devices[0], true, "")
		f.claim(first, f.devices[1], true, "")

		protected := f.submit(f.preview(OperationRebootBatch, f.devices[2:4]...))
		p = f.policy()
		set := OperationProtectionSet{ID: uuid.NewString(), Name: "fixture priority"}
		var instance string
		if err := f.db.QueryRowContext(ctx, `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, f.devices[2]).Scan(&instance); err != nil {
			t.Fatal(err)
		}
		set.Members = []OperationProtectionMember{{f.devices[2], instance}}
		p.Sets = append(p.Sets, set)
		p.Rules = append(p.Rules, OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationDualReview,
			Threshold: 1, Scope: OperationProtectedSet, ProtectionSetID: set.ID})
		f.publish(p)
		mixed := f.preview(OperationRebootBatch, f.devices[2:4]...)
		if mixed.result.EffectiveMode != OperationDualReview || mixed.result.TargetCount != 2 {
			t.Fatalf("protected mixed batch: %+v", mixed.result)
		}
		p = f.policy()
		p.Sets[0].Members = nil
		f.publish(p)
		f.claim(protected, f.devices[3], false, "PROTECTION_CHANGED")
		migrationAssert(t, f.db, "membership ABA closed both frozen permits", `SELECT count(*)=2 AND bool_and(state='cancelled')
			FROM ops.operation_permits WHERE request_id=$1`, protected.ID)
		migrationAssert(t, f.db, "protection invalidation records observed generations", `SELECT
			detail->'protection_changes'->($2::text)='[0,2]'::jsonb AND detail->'permits'->>'cancelled'='2'
			FROM ops.operation_audit WHERE request_id=$1 AND reason='PROTECTION_CHANGED'`, protected.ID, f.devices[2])

		tightened := f.submit(f.preview(OperationRebootBatch, f.devices[2:4]...))
		p = f.policy()
		p.Rules = append(p.Rules, OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationSelfConfirm,
			Threshold: 2, Scope: OperationGlobal})
		f.publish(p)
		f.claim(tightened, f.devices[2], false, "POLICY_TIGHTENED")

		kept := f.submit(f.preview(OperationRebootBatch, f.devices[2:4]...))
		if kept.State != operationAwaitConfirm {
			t.Fatalf("tightened mode for a new request: %+v", kept)
		}
		p = f.policy()
		f.publish(p)
		p = f.policy()
		p.Rules = slices.DeleteFunc(p.Rules, func(r OperationPolicyRule) bool {
			return r.Kind == OperationReboot && r.Scope == OperationGlobal && r.Threshold == 2
		})
		f.publish(p)
		kept, err := f.review.confirm(ctx, f.maker, kept.ID, operationTestDecision(kept))
		if err != nil || kept.State != operationQueued {
			t.Fatalf("same-level and relaxed revisions must keep original confirmation: %+v %v", kept, err)
		}
		f.claim(kept, f.devices[2], true, "")

		retired := f.submit(f.preview(OperationRebootDevice, f.devices[4]))
		migrationExec(t, f.db, `DELETE FROM fleet.devices WHERE id=$1`, f.devices[4])
		migrationExec(t, f.db, `DELETE FROM fleet.device_enrollments WHERE device_id=$1`, f.devices[4])
		seedOperationDevice(t, f.db, f.devices[4])
		f.claim(retired, f.devices[4], false, "TARGET_RETIRED")
		migrationAssert(t, f.db, "retired target retains audit identity and cannot claim", `SELECT EXISTS(
			SELECT FROM ops.operation_targets t JOIN fleet.devices d ON d.id=t.device_id
			WHERE request_id=$1 AND t.instance_id<>d.instance_id)`, retired.ID)
	})

	t.Run("authority_baseline_and_emergency_fences", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		partial := f.submit(f.preview(OperationRebootBatch, f.devices[:2]...))
		f.claim(partial, f.devices[0], true, "")
		f.effect.baseline = sha256.Sum256([]byte("changed synthetic baseline"))
		f.claim(partial, f.devices[1], false, "BASELINE_STALE")
		out, err := f.review.settle(ctx, partial.ID, f.devices[0], "fixture", "succeeded")
		if err != nil || out.State != "partially_completed" {
			t.Fatalf("pre-drift claim settlement: %+v %v", out, err)
		}
		settledFirst := f.submit(f.preview(OperationRebootBatch, f.devices[:2]...))
		f.claim(settledFirst, f.devices[0], true, "")
		out, err = f.review.settle(ctx, settledFirst.ID, f.devices[0], "fixture", "succeeded")
		if err != nil || out.State != operationInProgress {
			t.Fatalf("receipt while another permit is queued: %+v %v", out, err)
		}
		f.effect.baseline = sha256.Sum256([]byte("changed after the first receipt"))
		closed := f.claim(settledFirst, f.devices[1], false, "BASELINE_STALE")
		if closed.Receipt.State != "partially_completed" {
			t.Fatalf("closed remaining permit after all reserved work settled: %+v", closed.Receipt)
		}
		reviewed := f.submit(f.preview(OperationRebootBatch, f.devices...))
		reviewed, err = f.review.decide(ctx, f.checker, reviewed.ID, true, operationTestDecision(reviewed))
		if err != nil || reviewed.State != operationQueued {
			t.Fatalf("approve: %+v %v", reviewed, err)
		}
		migrationExec(t, f.db, `UPDATE iam.auth_tokens SET revoked_at=statement_timestamp(),
			expires_at=LEAST(expires_at,statement_timestamp()) WHERE user_id=$1`, f.checker.ActorUserID)
		f.claim(reviewed, f.devices[0], false, "REVIEWER_AUTHORITY_CHANGED")
		bounced := f.submit(f.preview(OperationRebootDevice, f.devices[4]))
		for _, enabled := range []bool{true, false} {
			var authz int64
			if err := f.db.QueryRowContext(ctx, `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&authz); err != nil {
				t.Fatal(err)
			}
			_, err := f.review.pg.SetRBACEmergencyReadOnly(ctx, RBACMutationRequest{ActorUserID: f.manager.ActorUserID,
				SessionDigest: f.manager.SessionDigest, RequestID: uuid.NewString(), ExpectedAuthzVersion: authz}, enabled)
			if err != nil {
				t.Fatal(err)
			}
			if enabled {
				if _, err := f.review.preview(ctx, f.maker, operationSpec{Verb: OperationRebootDevice,
					DeviceIDs: f.devices[4:], Source: "native"}); !errors.Is(err, ErrOperationDenied) {
					t.Fatalf("emergency blocks admission: %v", err)
				}
			}
		}
		f.claim(bounced, f.devices[4], false, "EMERGENCY_READ_ONLY")
	})

	t.Run("serialized_decisions_claims_and_expiry", func(t *testing.T) {
		f := newOperationLifecycleFixture(t)
		ctx := t.Context()
		pending := f.submit(f.preview(OperationRebootBatch, f.devices...))
		secondDB, err := sql.Open("postgres", pgtest.RoleDSN(t, f.db, "deviceops_app"))
		if err != nil {
			t.Fatal(err)
		}
		defer secondDB.Close()
		peer := operationReview{NewPGStore(secondDB), f.effect}
		policy := f.policy()
		start := make(chan struct{})
		results := make(chan error, 4)
		var workers sync.WaitGroup
		jobs := []func() error{
			func() error {
				_, err := f.review.decide(ctx, f.checker, pending.ID, true, operationTestDecision(pending))
				return err
			},
			func() error {
				_, err := peer.decide(ctx, f.checker, pending.ID, false, operationTestDecision(pending))
				return err
			},
			func() error {
				_, err := peer.withdraw(ctx, f.maker, pending.ID, operationTestDecision(pending))
				return err
			},
			func() error {
				_, err := peer.pg.PublishOperationPolicy(ctx, f.manager, OperationPolicyUpdate{policy.Version, uuid.NewString(),
					"concurrent no-op policy revision", policy.Defaults, policy.Rules, policy.Sets})
				return err
			},
		}
		for _, job := range jobs {
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				results <- job()
			}()
		}
		close(start)
		workers.Wait()
		close(results)
		success := 0
		for err := range results {
			if err == nil {
				success++
			} else if !errors.Is(err, ErrOperationConflict) {
				t.Fatal(err)
			}
		}
		if success != 2 {
			t.Fatalf("expected one decision/cancel and one publication, got %d", success)
		}
		migrationAssert(t, f.db, "one recorded terminal decision or withdrawal", `SELECT
			(SELECT count(*) FROM ops.operation_decisions WHERE request_id=$1)
			+(SELECT count(*) FROM ops.operation_audit WHERE request_id=$1 AND to_state='withdrawn')=1`, pending.ID)

		work := f.submit(f.preview(OperationRebootDevice, f.devices[0]))
		claims := make(chan operationClaim, 2)
		errs := make(chan error, 2)
		for _, store := range []operationReview{f.review, peer} {
			go func() {
				claim, err := store.claim(ctx, work.ID, f.devices[0], "fixture")
				claims <- claim
				errs <- err
			}()
		}
		c1, c2 := <-claims, <-claims
		if e1, e2 := <-errs, <-errs; e1 != nil || e2 != nil || c1.Claimed == c2.Claimed {
			t.Fatalf("one claim only: %+v %+v %v %v", c1, c2, e1, e2)
		}
		out, err := f.review.settle(ctx, work.ID, f.devices[0], "fixture", "unknown")
		if err != nil || out.State != "outcome_unknown" {
			t.Fatalf("uncertain effect: %+v %v", out, err)
		}
		f.claim(work, f.devices[0], false, "")
		out, err = f.review.settle(ctx, work.ID, f.devices[0], "fixture", "succeeded")
		if err != nil || out.State != "completed" {
			t.Fatalf("receipt recovery: %+v %v", out, err)
		}

		f.effect.deadline = time.Now().UTC().Add(2 * time.Second).Truncate(time.Microsecond)
		expired := f.submit(f.preview(OperationReleaseStart, f.devices...))
		<-time.After(time.Until(f.effect.deadline) + 25*time.Millisecond)
		expirations := make(chan error, 2)
		go func() {
			_, err := f.review.expire(ctx, expired.ID)
			expirations <- err
		}()
		go func() {
			_, err := peer.decide(ctx, f.checker, expired.ID, true, operationTestDecision(expired))
			expirations <- err
		}()
		for range 2 {
			if err := <-expirations; err != nil && !errors.Is(err, ErrOperationConflict) {
				t.Fatal(err)
			}
		}
		migrationAssert(t, f.db, "expiry race has one durable terminal and no effects", `SELECT
			(SELECT count(*) FROM ops.operation_audit WHERE request_id=$1 AND to_state='expired')=1
			AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)
			AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)`, expired.ID)
	})
}
