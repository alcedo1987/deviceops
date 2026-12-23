//go:build integration

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func seedAgentInterruptedDispatch(t *testing.T, db *sql.DB) (thread, run string, attempt JarvisReboot) {
	t.Helper()
	ctx := t.Context()
	st := NewPGStore(db)
	deviceID := "w2d-health-fixture"
	seedConfigDevice(t, db, deviceID)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET device_token='health-fixture-token',approved_at=clock_timestamp() WHERE device_id=$1`, deviceID)
	migrationExec(t, db, `UPDATE fleet.devices SET capabilities='{"supportedFeatures":["capability_manifest_v1","command_reboot"]}'
		WHERE id=$1`, deviceID)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-health-fixture")
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	const dispatcherDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := st.CreateToken(AuthToken{TokenHash: dispatcherDigest, UserID: RBACProtectedUserID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	actor := seedConfigActor(t, db, "w2d-health-actor", "admin", "global")
	grantJarvisPGRole(t, db, actor.UserID, "", "", false, "agent.thread.read", "agent.thread.write",
		"agent.tool.read", "device.read", "governance.read")
	job, err := st.CreateJarvisRecovery(ctx, deviceID, JarvisRecoveryReboot, "synthetic investigation", actor.UserID, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApproveJarvisRecovery(ctx, job.ID, job.SHA256, actor.UserID); err != nil {
		t.Fatal(err)
	}
	attempt, err = st.QueueJarvisReboot(ctx, job.ID, job.SHA256, RBACProtectedUserID, dispatcherDigest)
	if err != nil {
		t.Fatal(err)
	}
	thread, run = uuid.NewString(), uuid.NewString()
	migrationExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha)
		SELECT $1,id,created_at,$2,sha256('thread'::bytea) FROM iam.users WHERE id=$3`, thread, uuid.NewString(), actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.thread_targets(thread_id,device_id) VALUES($1,$2)`, thread, deviceID)
	migrationExec(t, db, `INSERT INTO jarvis.runs(id,thread_id,request_id,request_sha,intent,target_device_id,
		initiating_session_sha,initiating_session_expires_at,stage,state,deadline)
		VALUES($1,$2,$3,sha256('run'::bytea),'draft_recovery',$4,$5,now()+interval '20 minutes',3,'INTERRUPTED',now()+interval '3 minutes')`,
		run, thread, uuid.NewString(), deviceID, actor.SessionDigest)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	current, err := jarvisAgentAuthorityTx(ctx, tx, JarvisAgentActor{
		UserID: actor.UserID, SessionSHA: hex.EncodeToString(actor.SessionDigest),
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := freezeJarvisAgentRunAuthority(ctx, tx, current, thread, run, deviceID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	count := 0
	node, err := json.Marshal(jarvisAgentNode{Version: 1, Node: "awaiting_review", Graph: &jarvisAgentGraphState{
		CheckpointID: uuid.NewString(), CheckpointTS: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		TaskID: uuid.NewString(), InterruptID: strings.Repeat("a", 32), Alerts: &count, Logs: &count,
		Governance: &count, Recommendation: "NO_RECOMMENDATION",
	}})
	if err != nil {
		t.Fatal(err)
	}
	nodeSHA := sha256.Sum256(node)
	migrationExec(t, db, `INSERT INTO jarvis.checkpoints(run_id,revision,stage,schema_version,state,state_sha,request_sha)
		VALUES($1,1,3,1,$2::jsonb,$3,sha256('request'::bytea))`, run, string(node), nodeSHA[:])
	migrationExec(t, db, `INSERT INTO jarvis.governance_links(run_id,recovery_id,interrupt_revision) VALUES($1,$2,1)`, run, job.ID)
	migrationExec(t, db, `UPDATE jarvis.recovery_dispatches SET state='EFFECT_UNKNOWN',
		reserved_at=clock_timestamp()-interval '5 seconds' WHERE job_id=$1`, job.ID)
	if err := st.RecordJarvisRebootReceipt(ctx, deviceID, "health-fixture-token", attempt.CommandID, "scheduled"); err != nil {
		t.Fatal(err)
	}
	attempt, err = st.GetJarvisReboot(ctx, job.ID)
	if err != nil || attempt.State != "SCHEDULED" || attempt.ReservedAt == nil {
		t.Fatalf("device receipt fixture: %+v, %v", attempt, err)
	}
	return thread, run, attempt
}

func TestJarvisAgentSignedHealthOutboxPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	ctx := t.Context()
	st := NewPGStore(db)
	thread, run, attempt := seedAgentInterruptedDispatch(t, db)
	job := attempt.JobID
	assertNoResume := func() {
		t.Helper()
		migrationAssert(t, db, "receipt or invalid proof cannot schedule Agent resume", `SELECT
			NOT EXISTS(SELECT 1 FROM jarvis.resume_outbox WHERE job_id=$1) AND
			NOT EXISTS(SELECT 1 FROM jarvis.work WHERE run_id=$2 AND generation=2)`, job, run)
	}
	assertNoResume()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, otherPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	migrationExec(t, db, "INSERT INTO jarvis.catalog_tracks(track) VALUES($1)", JarvisRecoveryObserverTrack)
	for _, signer := range []struct {
		id, purpose string
		key         ed25519.PublicKey
		expired     bool
	}{
		{"w2d-observer", "observer", public, false},
		{"w2d-publisher", "publisher", otherPublic, false},
		{"w2d-expired", "observer", public, true},
	} {
		until := time.Now().Add(time.Hour)
		if signer.expired {
			until = time.Now().Add(-time.Minute)
		}
		migrationExec(t, db, `INSERT INTO jarvis.catalog_signers(track,key_id,public_key,purpose,valid_from,valid_until,created_by)
			VALUES($1,$2,$3,$4,now()-interval '1 hour',$5,'synthetic-operator')`,
			JarvisRecoveryObserverTrack, signer.id, []byte(signer.key), signer.purpose, until)
	}
	reservation := attempt.ReservedAt.Unix()
	health := JarvisRebootHealth{JobID: job, DeviceID: attempt.DeviceID, CommandID: attempt.CommandID, ProposalSHA: attempt.ProposalSHA,
		KeyID: "w2d-observer", Verdict: "HEALTHY", ObservedAt: time.Now().Unix(), BootBefore: reservation - 90,
		BootAfter: reservation + 1, EvidenceSHA: strings.Repeat("a", 64)}
	sign := func(proof JarvisRebootHealth) ([]byte, []byte) {
		t.Helper()
		raw, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		key := private
		if proof.KeyID == "w2d-publisher" {
			key = otherPrivate
		}
		return raw, ed25519.Sign(key, append([]byte(JarvisRecoveryHealthDomain), raw...))
	}
	for _, tc := range []struct {
		name  string
		patch func(*JarvisRebootHealth, []byte)
	}{
		{"wrong_signature", func(_ *JarvisRebootHealth, sig []byte) { sig[0] ^= 1 }},
		{"wrong_purpose", func(o *JarvisRebootHealth, _ []byte) { o.KeyID = "w2d-publisher" }},
		{"expired_signer", func(o *JarvisRebootHealth, _ []byte) { o.KeyID = "w2d-expired" }},
		{"old_boot", func(o *JarvisRebootHealth, _ []byte) { o.BootAfter = reservation }},
		{"wrong_device", func(o *JarvisRebootHealth, _ []byte) { o.DeviceID = "other-fixture" }},
		{"wrong_command", func(o *JarvisRebootHealth, _ []byte) { o.CommandID = uuid.NewString() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := health
			tc.patch(&proof, make([]byte, 64))
			raw, sig := sign(proof)
			if tc.name == "wrong_signature" {
				tc.patch(&proof, sig)
			}
			if _, err := st.VerifyJarvisRebootHealth(ctx, job, raw, sig, "synthetic-observer"); !errors.Is(err, ErrJarvisConflict) {
				t.Fatalf("expected health rejection, got %v", err)
			}
			assertNoResume()
		})
	}

	raw, signature := sign(health)
	migrationExec(t, db, `CREATE FUNCTION w2d_fail_health() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'synthetic outbox insert interruption'; END $$;
		CREATE TRIGGER w2d_fail_health BEFORE INSERT ON jarvis.resume_outbox
		FOR EACH ROW EXECUTE FUNCTION w2d_fail_health()`)
	if _, err := st.VerifyJarvisRebootHealth(ctx, job, raw, signature, "synthetic-observer"); err == nil {
		t.Fatal("health committed without its outbox")
	}
	migrationAssert(t, db, "outbox failure rolls back the signed dispatch transition",
		`SELECT state='SCHEDULED' AND health_original IS NULL FROM jarvis.recovery_dispatches WHERE job_id=$1`, job)
	assertNoResume()
	migrationExec(t, db, `DROP TRIGGER w2d_fail_health ON jarvis.resume_outbox`)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT id FROM jarvis.threads WHERE id=$1 FOR UPDATE`, thread); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT id FROM jarvis.runs WHERE id=$1 FOR UPDATE`, run); err != nil {
		t.Fatal(err)
	}
	healthCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	verified, err := st.VerifyJarvisRebootHealth(healthCtx, job, raw, signature, "synthetic-observer")
	cancel()
	if err != nil || verified.State != "VERIFIED" {
		t.Fatalf("health did not commit while Agent rows were locked: %s, %v", verified.State, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	migrationAssert(t, db, "outbox is bound to exact health bytes and not yet consumed", `SELECT
		verified_evidence_sha=$2 AND processed_at IS NULL FROM jarvis.resume_outbox WHERE job_id=$1`, job, digest[:])
	migrationExec(t, db, `UPDATE jarvis.resume_outbox SET verified_evidence_sha=sha256('wrong'::bytea) WHERE job_id=$1`, job)
	if made, err := st.ConsumeJarvisAgentResume(ctx, job); made || !errors.Is(err, ErrJarvisConflict) {
		t.Fatalf("digest substitution materialized work: %v %v", made, err)
	}
	migrationExec(t, db, `UPDATE jarvis.resume_outbox SET verified_evidence_sha=$2 WHERE job_id=$1`, job, digest[:])
	migrationExec(t, db, `CREATE FUNCTION w2d_fail_processed() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'synthetic consumer interruption'; END $$;
		CREATE TRIGGER w2d_fail_processed BEFORE UPDATE OF processed_at ON jarvis.resume_outbox
		FOR EACH ROW EXECUTE FUNCTION w2d_fail_processed()`)
	if made, err := st.ConsumeJarvisAgentResume(ctx, job); made || err == nil {
		t.Fatalf("consumer committed without processed CAS: %v %v", made, err)
	}
	migrationAssert(t, db, "failed consumer rolls back work and state",
		`SELECT NOT EXISTS(SELECT 1 FROM jarvis.work WHERE run_id=$1)
		 AND (SELECT state='INTERRUPTED' FROM jarvis.runs WHERE id=$1)`, run)
	migrationExec(t, db, `DROP TRIGGER w2d_fail_processed ON jarvis.resume_outbox`)

	var wg sync.WaitGroup
	type outcome struct {
		made bool
		err  error
	}
	results := make(chan outcome, 2)
	for range 2 {
		wg.Go(func() {
			made, err := st.ConsumeJarvisAgentResume(ctx, job)
			results <- outcome{made, err}
		})
	}
	wg.Wait()
	close(results)
	created := 0
	for item := range results {
		if item.err != nil {
			t.Fatal(item.err)
		}
		if item.made {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("competing consumers materialized %d items", created)
	}
	migrationAssert(t, db, "one fenced resume and one processed marker", `SELECT
		(SELECT count(*)=1 FROM jarvis.work WHERE run_id=$1 AND generation=2 AND kind='resume'
		   AND resume_job_id=$2 AND verified_evidence_sha=$3 AND interrupt_revision=1)
		AND (SELECT state='RESUME_READY' FROM jarvis.runs WHERE id=$1)
		AND (SELECT processed_at IS NOT NULL FROM jarvis.resume_outbox WHERE job_id=$2)`, run, job, digest[:])
	if made, err := st.ConsumeJarvisAgentResume(ctx, job); made || err != nil {
		t.Fatalf("processed replay: %v %v", made, err)
	}
	migrationExec(t, db, `DELETE FROM jarvis.resume_outbox WHERE job_id=$1`, job)
	if err := st.BackfillJarvisAgentResumeOutbox(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if made, err := st.ConsumeJarvisAgentResume(ctx, job); !made || err != nil {
		t.Fatalf("old binary verification backfill: %v %v", made, err)
	}
	migrationAssert(t, db, "backfill never duplicates resume work or the verified event", `SELECT
		(SELECT count(*)=1 FROM jarvis.work WHERE run_id=$1) AND (SELECT count(*)=1
		FROM jarvis.stream_events WHERE run_id=$1 AND payload->>'state'='RESUME_READY')`, run)

	first, err := st.PullJarvisAgentWork(ctx, "resume-one", 1, 15*time.Second)
	if err != nil || len(first) != 1 || first[0].Lease.Generation != 2 || first[0].Lease.Fence != 1 {
		t.Fatalf("initial resume claim: count=%d error=%v", len(first), err)
	}
	migrationExec(t, db, `UPDATE jarvis.work SET lease_until=clock_timestamp()-interval '1 second',
		available_at=clock_timestamp()-interval '1 second' WHERE run_id=$1 AND generation=2`, run)
	type claim struct {
		worker string
		items  []JarvisAgentWorkerItem
		err    error
	}
	claims := make(chan claim, 2)
	for _, worker := range []string{"resume-two", "resume-three"} {
		wg.Go(func() {
			items, err := st.PullJarvisAgentWork(ctx, worker, 1, 15*time.Second)
			claims <- claim{worker: worker, items: items, err: err}
		})
	}
	wg.Wait()
	close(claims)
	var newOwner string
	var active JarvisAgentLease
	for result := range claims {
		if result.err != nil || len(result.items) > 1 {
			t.Fatalf("competing resume re-claim: %v", result.err)
		}
		if len(result.items) == 1 {
			if newOwner != "" {
				t.Fatal("two workers re-claimed one resume")
			}
			newOwner, active = result.worker, result.items[0].Lease
		}
	}
	old := first[0].Lease
	if newOwner == "" || active.Generation != 2 || active.Fence != old.Fence+1 || active.EventSHA != old.EventSHA || active.Epoch == old.Epoch {
		t.Fatal("re-claim did not preserve the resume identity and advance its fence")
	}
	input := JarvisAgentCheckpointInput{
		Lease: old, ExpectedRevision: 1, Kind: "checkpoint", NodeState: json.RawMessage(`{"version":1,"node":"reviewing"}`),
	}
	if _, err := st.RenewJarvisAgentWork(ctx, "resume-one", old, 15*time.Second); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("old resume renew was not fenced: %v", err)
	}
	if _, err := st.CheckpointJarvisAgentWork(ctx, "resume-one", input, nil); !errors.Is(err, ErrJarvisAgentFenced) {
		t.Fatalf("late resume checkpoint was not fenced: %v", err)
	}
	if state, err := st.ReadbackJarvisAgentWork(ctx, newOwner, active); err != nil || state.State != "RESUME_READY" {
		t.Fatalf("new resume owner cannot read back: state=%s error=%v", state.State, err)
	}
	migrationAssert(t, db, "resume re-claim kept the single unfinished logical work row",
		`SELECT count(*)=1 AND bool_and(fence=2 AND completed_at IS NULL)
		  FROM jarvis.work WHERE run_id=$1 AND generation=2`, run)
}
