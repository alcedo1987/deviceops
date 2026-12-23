//go:build integration

package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func openOTAPostgresFixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("OTA_TEST_DSN")
	if dsn == "" {
		t.Skip("set OTA_TEST_DSN to the isolated PostgreSQL 18.3 fixture")
	}
	db, dsn := openIsolatedMigrationFixture(t, dsn, "deviceops_ota_test", "")
	migrationAssert(t, db, "PostgreSQL 18.3", `SELECT current_setting('server_version_num')='180003'`)
	return db, dsn
}

func TestOTASchemaMigrationPG(t *testing.T) {
	base, dsn := openOTAPostgresFixture(t)
	for _, name := range []string{"fresh", "upgrade"} {
		t.Run(name, func(t *testing.T) {
			db := migrationNamespace(t, base, dsn, "ota_pg_"+name)
			if name == "upgrade" {
				migrationExec(t, db, schemaSQL+jarvisSchemaSQL+accountSecuritySchemaSQL+terminalPolicySchemaSQL+terminalFilePullSchemaSQL+
					setupSchemaSQL+terminalConfigSchemaSQL+jarvisAgentSchemaSQL+rbacSchemaSQL+moleSchemaSQL)
				seedConfigDevice(t, db, "ota-w3c-existing")
				migrationAssert(t, db, "OTA did not exist", `SELECT to_regclass('terminal_ota_jobs') IS NULL`)
			}
			applyPreBatch0Fixture(t, db)
			shape := migrationSchemaFingerprint(t, db)
			applyPreBatch0Fixture(t, db)
			if migrationSchemaFingerprint(t, db) != shape {
				t.Fatal("second initializer changed durable schema")
			}
			migrationAssert(t, db, "twelve core tables and fixture sidecar", `SELECT count(*)=13 FROM pg_class
				WHERE relnamespace=current_schema()::regnamespace AND relkind='r' AND relname LIKE 'terminal_ota_%'`)
			migrationAssert(t, db, "no default trust or fixtures", `SELECT NOT EXISTS(SELECT FROM terminal_ota_signers)
				AND NOT EXISTS(SELECT FROM terminal_ota_profiles) AND NOT EXISTS(SELECT FROM terminal_ota_fixture_devices)`)
			if name == "upgrade" {
				migrationAssert(t, db, "preserved W3c row", `SELECT EXISTS(SELECT FROM devices WHERE id='ota-w3c-existing')`)
			}
		})
	}
	t.Run("predicate_drift_rolls_back", func(t *testing.T) {
		db := migrationNamespace(t, base, dsn, "ota_pg_drift")
		applyPreBatch0Fixture(t, db)
		migrationExec(t, db, `DROP INDEX terminal_ota_one_live_device;
			CREATE UNIQUE INDEX terminal_ota_one_live_device ON terminal_ota_attempts(device_id) WHERE status='STAGING';
			DELETE FROM rbac_authority WHERE id=1`)
		var pg *pq.Error
		if err := initPreBatch0Schema(db); !errors.As(err, &pg) || pg.Code != "42P16" || !strings.Contains(pg.Message, "OTA index") {
			t.Fatalf("expected exact index drift rejection, got %v", err)
		}
		migrationAssert(t, db, "whole migration rollback", `SELECT NOT EXISTS(SELECT FROM rbac_authority)`)
	})
}

type otaTestActor struct {
	id  string
	ctx context.Context
}

func otaActorPG(t *testing.T, db *sql.DB, id string, actions ...string) otaTestActor {
	return otaActorWithRolePG(t, db, id, "admin", actions...)
}

func otaActorWithRolePG(t *testing.T, db *sql.DB, id, builtin string, actions ...string) otaTestActor {
	t.Helper()
	source := seedConfigActor(t, db, id, builtin, ScopeGlobal)
	// The test actor's legacy display role grants no permissions. Put
	// potentially conflicting workflow actions in separate explicit roles so
	// the same-subject fence is exercised independently of role-level SoD.
	var maker, checker bool
	for _, action := range actions {
		switch action {
		case otaActionCreate, "ota.apply.request", "ota.reboot.request", "ota.recover.request":
			maker = true
		case "ota.apply.approve", "ota.reboot.approve", "ota.recover.approve":
			checker = true
		}
	}
	if maker {
		grantFixtureGlobalActions(t, db, id, "operation.ota_upgrade.draft.create")
	}
	if checker {
		grantFixtureGlobalActions(t, db, id, "operation.ota_upgrade.review.decide")
	}
	actions = append(actions, "device.read")
	for i, action := range actions {
		var role string
		if err := db.QueryRowContext(t.Context(), `INSERT INTO iam.rbac_roles(name) VALUES($1) RETURNING id::text`,
			fmt.Sprintf("role-%s-%d", id, i)).Scan(&role); err != nil {
			t.Fatal(err)
		}
		migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
		migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, id, role)
	}

	return otaTestActor{id, WithOTADashboardSession(t.Context(), hex.EncodeToString(source.SessionDigest))}
}

func grantFixtureGlobalActions(t *testing.T, db *sql.DB, actor string, actions ...string) {
	t.Helper()
	role := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, "fixture-"+role)
	for _, action := range actions {
		migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
	}
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, actor, role)
}

func otaBindPGDevice(t *testing.T, db *sql.DB, id, profile string, cert [32]byte) OTADevicePeer {
	t.Helper()
	seedConfigDevice(t, db, id)
	raw := strings.Repeat("a", 64)
	digest := sha256.Sum256([]byte(raw))
	before := sha256.Sum256([]byte("before-" + id))
	migrationExec(t, db, `UPDATE fleet.devices SET token=$2,os_arch='amd64',capabilities='{"supportedFeatures":["ota_v1"]}'::jsonb WHERE id=$1`, id, raw)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET approved_at=clock_timestamp(),device_token=$2 WHERE device_id=$1`, id, raw)
	migrationExec(t, db, `INSERT INTO delivery.terminal_ota_fixture_devices(device_id,profile_id,profile_revision,enrollment_id,
		enrollment_approved_at,enrollment_token_sha256,installed_version,boot_ref,observed_at,free_bytes,
		externally_powered,is_idle,certificate_sha256)
		SELECT device_id,$2,1,id,approved_at,$3,'fixture-old',$4,clock_timestamp(),100000,true,true,$5
		FROM fleet.device_enrollments WHERE device_id=$1`, id, profile, digest[:], before[:], cert[:])
	return OTADevicePeer{DeviceID: id, TokenSHA256: digest, CertificateSHA256: cert, LeaseEpoch: 101,
		StreamSHA256: sha256.Sum256([]byte("stream-" + id)), Fixture: true}
}

func otaArtifactPG(t *testing.T, st *PGStore, db *sql.DB, actor otaTestActor) OTAArtifact {
	t.Helper()
	return otaArtifactPGLifetime(t, st, db, actor, 5*time.Minute)
}

func otaArtifactPGLifetime(t *testing.T, st *PGStore, db *sql.DB, actor otaTestActor, lifetime time.Duration) OTAArtifact {
	t.Helper()
	return otaArtifactPGProfile(t, st, db, actor, lifetime, false)
}

func otaArtifactPGProfile(t *testing.T, st *PGStore, db *sql.DB, actor otaTestActor, lifetime time.Duration, requiresReboot bool) OTAArtifact {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile, id, object := uuid.NewString(), uuid.NewString(), uuid.NewString()
	const keyID = "isolated-ota-test-key"
	migrationExec(t, db, `INSERT INTO delivery.terminal_ota_signers(environment,key_id,public_key,valid_from,valid_until)
		VALUES('fixture',$1,$2,clock_timestamp()-interval '5 minutes',$3)`, keyID, []byte(pub), time.Now().Add(lifetime+5*time.Minute))
	migrationExec(t, db, `INSERT INTO delivery.terminal_ota_profiles(profile_id,revision,platform,arch,model_code,hw_revision,adapter_code,
		native_recovery,required_free_bytes,requires_external_power,requires_reboot,min_release_seq,policy_digest)
		VALUES($1,1,'linux','amd64','fixture-model','fixture-hw','fixture-linux','NONE',1,true,$2,1,decode(repeat('cc',32),'hex'))`, profile, requiresReboot)
	sha := sha256.Sum256([]byte("fixture artificial blob"))
	start := time.Now().Add(-time.Minute).UnixMilli()
	m := otaManifest{Arch: "amd64", ArtifactID: id, Category: "os", Environment: OTAEnvironmentFixture, Format: "deviceops_fixture_v1",
		HardwareRev: "fixture-hw", Model: "fixture-model", Platform: "linux", ProfileID: profile, ProfileRev: 1, RecoveryPolicy: "NONE",
		ReleaseSeq: 1, SchemaVersion: 1, ScopeMode: FileGlobalShared, SHA: hex.EncodeToString(sha[:]), SigningKeyID: keyID, Size: 23,
		SourceVersions: []string{"fixture-old"}, TargetVersion: "fixture-new", ValidFrom: start, ValidUntil: time.Now().Add(lifetime).UnixMilli()}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, append([]byte(otaManifestDomain), manifest...))
	in := OTAArtifactPublish{
		IdempotencyKey: uuid.NewString(),
		File: File{FileID: id, FileName: "fixture.bin", FileSize: m.Size, FileType: "system", SHA256: m.SHA, StorageMode: "local", StoragePath: "ota:" + object,
			UploadMode: "single", ScopeMode: FileGlobalShared, FileMetadata: FileMetadata{Purpose: FilePurposeOTAFirmware, Platform: m.Platform, TargetModels: []string{m.Model},
				ArtifactVersion: m.TargetVersion}},
		Artifact: OTAArtifact{ID: id, Environment: OTAEnvironmentFixture, KeyID: keyID, ObjectID: object, TargetVersion: m.TargetVersion,
			Category: m.Category, Profile: OTAProfile{ID: profile, Revision: 1}, Manifest: manifest, Signature: signature,
			ManifestSHA256: sha256.Sum256(manifest), BlobSHA256: sha, SizeBytes: m.Size, ReleaseSequence: 1, VerifierRevision: 1},
	}
	out, err := st.PublishOTAArtifact(actor.ctx, actor.id, in)
	if err != nil {
		t.Fatalf("publish fixture: %v", err)
	}
	replay, err := st.PublishOTAArtifact(actor.ctx, actor.id, in)
	if err != nil || replay.ID != out.ID {
		t.Fatalf("artifact replay %+v %v", replay, err)
	}
	return out
}

func TestOTAStateMachinePG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	operator := otaActorPG(t, db, "ota-fixture-requester", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate,
		otaActionStop, otaActionFor(OTAApply, "request"), otaActionFor(OTAApply, "approve"))
	reviewer := otaActorPG(t, db, "ota-fixture-reviewer", otaActionRead, otaActionFor(OTAApply, "approve"))
	viewer := otaActorWithRolePG(t, db, "ota-fixture-viewer", "viewer", otaActionRead)
	st := NewPGStore(db)
	inventory, err := otaTx(ctx, st, true, func(ctx context.Context, tx *sql.Tx) (RBACActionAuthority, error) {
		return ReadRBACActionAuthorityTx(ctx, tx, operator.id, "device.read", nil)
	})
	if err != nil || !inventory.Allowed {
		t.Fatalf("explicit inventory grant is unavailable: %+v %v", inventory, err)
	}
	a := otaArtifactPG(t, st, db, operator)
	if _, err := st.ReadOTAArtifact(viewer.ctx, viewer.id, a.ID); err != nil {
		t.Fatalf("explicitly granted viewer read: %v", err)
	}
	if err := st.AuthorizeOTAPublish(viewer.ctx, viewer.id, OTAPublishPreflight{
		ScopeMode: FileGlobalShared, SizeBytes: 1, IdempotencyKey: uuid.NewString(),
	}); !errors.Is(err, ErrOTAForbidden) {
		t.Fatalf("viewer reached publication despite the write fence: %v", err)
	}
	peer := otaBindPGDevice(t, db, "ota-fixture-device", a.Profile.ID, sha256.Sum256([]byte("synthetic-cert")))
	if err := st.AuthorizeOTAFixturePeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	cross := peer
	cross.CertificateSHA256 = sha256.Sum256([]byte("other-cert"))
	if err := st.AuthorizeOTAFixturePeer(ctx, cross); !errors.Is(err, ErrOTAUnauthenticated) {
		t.Fatalf("cert pin %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	input := OTAJobInput{ArtifactID: a.ID, DeviceIDs: []string{peer.DeviceID}, WindowStart: now.Add(-4 * time.Second), WindowEnd: now.Add(3 * time.Minute),
		IANATimeZone: "UTC", BatchSize: 1}
	preview, err := st.PreviewOTAJob(operator.ctx, operator.id, input)
	if err != nil || len(preview.Targets) != 1 {
		t.Fatalf("preview %+v %v", preview, err)
	}
	job, err := createReviewedOTAJob(st, operator.ctx, operator.id, input, preview.PreviewDigest, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	stage, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || stage.Action != OTAStage {
		t.Fatalf("stage %+v %v", stage, err)
	}
	if _, err := st.AuthorizeOTADownload(ctx, peer, a.ID, stage.AttemptID); err != nil {
		t.Fatal(err)
	}
	r := OTAReceipt{Command: stage, Sequence: 1, Outcome: "STAGED", Reason: "OK", ObservedAt: time.Now().UTC()}
	if dup, err := st.RecordOTAReceipt(ctx, peer, r); err != nil || dup {
		t.Fatalf("stage receipt: %v %v", dup, err)
	}
	if dup, err := st.RecordOTAReceipt(ctx, peer, r); err != nil || !dup {
		t.Fatalf("stage receipt replay: %v %v", dup, err)
	}
	j, err := st.ReadOTAJob(operator.ctx, operator.id, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	request, err := requestReviewedOTAPhase(st, operator.ctx, operator.id, j.ID, OTAPhaseRequest{ExpectedJobVersion: j.RowVersion,
		AttemptID: stage.AttemptID, Phase: OTAApply, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	// A pending approval cannot satisfy the composite FK even for the
	// correct command action and a distinct approver.
	expectOTAGrantRejectionPG(t, db, stage.AttemptID, request.ID, reviewer.id, OTAApply, OTAApply)
	approve := OTAApprovalInput{ExpectedJobVersion: request.Revision, AttemptID: stage.AttemptID, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()}
	if _, err := approveReviewedOTAPhase(st, operator.ctx, operator.id, j.ID, request.ID, approve); !errors.Is(err, ErrOTAForbidden) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := approveReviewedOTAPhase(st, reviewer.ctx, reviewer.id, j.ID, request.ID, approve); err != nil {
		t.Fatal(err)
	}
	expectOTAGrantRejectionPG(t, db, stage.AttemptID, request.ID, operator.id, OTAApply, OTAApply)
	expectOTAGrantRejectionPG(t, db, stage.AttemptID, request.ID, reviewer.id, OTAReboot, OTAApply)
	expectOTAGrantRejectionPG(t, db, stage.AttemptID, request.ID, reviewer.id, OTAApply, OTAReboot)
	apply, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || apply.Action != OTAApply {
		t.Fatalf("apply intent %+v %v", apply, err)
	}
	claim := OTAClaim{CommandID: apply.ID, AttemptID: apply.AttemptID, Action: OTAApply, LeaseEpoch: apply.LeaseEpoch,
		BindingSHA256: apply.BindingSHA256, Challenge: apply.Challenge}
	bad := claim
	bad.Challenge[0] ^= 1
	if _, err := st.ClaimOTAStep(ctx, peer, bad); !errors.Is(err, ErrOTAUnauthenticated) {
		t.Fatalf("wrong challenge: %v", err)
	}
	grant, err := st.ClaimOTAStep(ctx, peer, claim)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := st.ClaimOTAStep(ctx, peer, claim)
	if err != nil || replay.Serial != grant.Serial || !replay.ExpiresAt.Equal(grant.ExpiresAt) {
		t.Fatalf("grant replay %+v %v", replay, err)
	}
	r = OTAReceipt{Command: apply, Sequence: 1, Outcome: "VERIFYING", Reason: "OK", ObservedAt: time.Now().UTC(),
		ProofRef: "device-cannot-verify", SystemVersion: "fixture-new"}
	if _, err = st.RecordOTAReceipt(ctx, peer, r); err != nil {
		t.Fatal(err)
	}
	reconcile, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || reconcile.Action != OTAReconcile {
		t.Fatalf("reconcile %+v %v", reconcile, err)
	}
	r = OTAReceipt{Command: reconcile, Sequence: 1, Outcome: "OBSERVED", Reason: "OK", ObservedAt: time.Now().UTC(),
		OriginCommandID: apply.ID, ProofRef: "device-cannot-verify", SystemVersion: "fixture-new"}
	if _, err = st.RecordOTAReceipt(ctx, peer, r); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "device cannot verify", `SELECT status='VERIFYING' FROM delivery.terminal_ota_attempts WHERE attempt_id=$1`, apply.AttemptID)
	// Advance the persisted fixture past the maintenance window and past the
	// original effect deadline. Independent proof still has time to complete
	// following the freshly accepted read-only observation.
	migrationExec(t, db, `UPDATE delivery.terminal_ota_jobs SET window_start=clock_timestamp()-interval '4 minutes',
		window_end=clock_timestamp()-interval '1 second' WHERE job_id=$1`, j.ID)
	migrationExec(t, db, `UPDATE delivery.terminal_ota_attempts SET last_effect_at=clock_timestamp()-interval '3 minutes' WHERE attempt_id=$1`, apply.AttemptID)
	if err := st.ExpireOTAFixtureAttempts(ctx); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "fresh read-only observation retains its proof window",
		`SELECT status='VERIFYING' FROM delivery.terminal_ota_attempts WHERE attempt_id=$1`, apply.AttemptID)
	proof, err := st.ReadOTAObservationChallenge(ctx, apply.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	proof.BootRef = stage.PreviousBoot
	proof.ProofRef, proof.ObservedAt, proof.Version, proof.Healthy = "independent-fixture", time.Now().UTC(), "fixture-new", true
	data, err := OTAObservationSigningBytes(proof)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, data)
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 1
	if err := st.VerifyOTAObservation(ctx, proof, badSig, pub); !errors.Is(err, ErrOTAUnauthenticated) {
		t.Fatalf("forged observation %v", err)
	}
	if err := st.VerifyOTAObservation(ctx, proof, sig, pub); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "independent verified and finished", `SELECT x.status='VERIFIED' AND j.status='FINISHED' AND x.verification_sha IS NOT NULL
		FROM delivery.terminal_ota_attempts x JOIN delivery.terminal_ota_jobs j ON j.job_id=x.job_id WHERE x.attempt_id=$1`, apply.AttemptID)
}

func TestOTADeviceSideEffectRacePG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	db.SetMaxOpenConns(4)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	actor := otaActorPG(t, db, "ota-race-creator", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate)
	st := NewPGStore(db)
	a := otaArtifactPG(t, st, db, actor)
	peer := otaBindPGDevice(t, db, "ota-race-device", a.Profile.ID, sha256.Sum256([]byte("race-cert")))
	now := time.Now().UTC().Truncate(time.Millisecond)
	input := OTAJobInput{ArtifactID: a.ID, DeviceIDs: []string{peer.DeviceID}, WindowStart: now.Add(-5 * time.Second),
		WindowEnd: now.Add(time.Minute), IANATimeZone: "UTC", BatchSize: 1}
	preview, err := st.PreviewOTAJob(actor.ctx, actor.id, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createReviewedOTAJob(st, actor.ctx, actor.id, input, preview.PreviewDigest, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	legacy, ota := make(chan error, 1), make(chan error, 1)
	go func() {
		<-gate
		legacy <- st.CreateCommandWithDeviceEffect(ctx, device.Command{ID: "fixture-race-cmd", CommandID: uuid.NewString(),
			DeviceID: peer.DeviceID, CommandType: device.CommandTypeReboot, Status: device.CommandStatusPending,
			IssuedAt: now.UnixMilli(), TimeoutSeconds: 30})
	}()
	go func() {
		<-gate
		_, err := st.ReserveOTACommand(ctx, peer)
		ota <- err
	}()
	close(gate)
	legErr, otaErr := <-legacy, <-ota
	if legErr == nil && !errors.Is(otaErr, ErrOTADeviceBusy) || otaErr == nil && !errors.Is(legErr, ErrOTADeviceBusy) || legErr != nil && otaErr != nil {
		t.Fatalf("exactly one committed side effect required, legacy=%v OTA=%v", legErr, otaErr)
	}
	migrationAssert(t, db, "one durable device lane", `SELECT
		(SELECT count(*) FROM ops.commands WHERE device_id=$1 AND status='pending') +
		(SELECT count(*) FROM delivery.terminal_ota_attempts WHERE device_id=$1 AND status='STAGING') = 1`, peer.DeviceID)
	migrationAssert(t, db, "loser created no outbox", `SELECT (SELECT count(*) FROM delivery.terminal_ota_outbox)=
		(SELECT count(*) FROM delivery.terminal_ota_attempts WHERE device_id=$1 AND status='STAGING')`, peer.DeviceID)
}

func expectOTAGrantRejectionPG(t *testing.T, db *sql.DB, attemptID, approvalID, actor, phase, action string) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	id := uuid.NewString()
	_, err = tx.ExecContext(t.Context(), `INSERT INTO delivery.terminal_ota_outbox(command_id,attempt_id,action,claim_epoch,binding_sha256,next_dispatch_at)
		VALUES($1,$2,$3,9876543,decode(repeat('00',32),'hex'),clock_timestamp())`, id, attemptID, action)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(t.Context(), `INSERT INTO delivery.terminal_ota_step_grants(command_id,approval_id,phase,approver_id,
		grant_serial,claim_sha256,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,decode(repeat('00',32),'hex'),
		clock_timestamp(),clock_timestamp()+interval '5 seconds')`, id, approvalID, phase, actor, uuid.NewString())
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" {
		t.Fatalf("mismatched %s/%s evidence was not rejected: %v", phase, action, err)
	}
}

func TestOTATerminalConfigConfirmRacePG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	db.SetMaxOpenConns(5)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	nativeActor := seedStep4ManagementAdmin(t, db)
	actor := otaActorPG(t, db, "ota-c2-race-creator", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate)
	configActor := seedConfigActor(t, db, "ota-c2-race-config", "operator", ScopeRestricted)
	grantFixtureGlobalActions(t, db, configActor.UserID, "device.read", "config.preview", "config.preview.read", "config.confirm")
	grantFixtureGlobalActions(t, db, nativeActor.UserID, "device.read", "device.reboot", "operation.reboot.draft.create")
	st := NewPGStore(db)
	artifact := otaArtifactPG(t, st, db, actor)
	for _, winner := range []string{"simultaneous", "config", "jarvis", "ota"} {
		t.Run(winner, func(t *testing.T) {
			id := "ota-race-device-" + winner
			peer := otaBindPGDevice(t, db, id, artifact.Profile.ID, sha256.Sum256([]byte("cert-"+id)))
			migrationExec(t, db, `UPDATE fleet.devices SET capabilities='{"supportedFeatures":["ota_v1","capability_manifest_v1","config_runtime_v1","command_reboot"]}'::jsonb WHERE id=$1`, id)
			now := time.Now().UTC().Truncate(time.Millisecond)
			input := OTAJobInput{ArtifactID: artifact.ID, DeviceIDs: []string{id}, WindowStart: now.Add(-5 * time.Second),
				WindowEnd: now.Add(time.Minute), IANATimeZone: "UTC", BatchSize: 1}
			preview, err := st.PreviewOTAJob(actor.ctx, actor.id, input)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = createReviewedOTAJob(st, actor.ctx, actor.id, input, preview.PreviewDigest, uuid.NewString()); err != nil {
				t.Fatal(err)
			}
			configCtx := ctx
			config, err := st.CreateTerminalConfigPreview(configCtx, configActor, configRuntimeFixture(id))
			if err != nil {
				t.Fatal(err)
			}
			recovery, err := st.CreateJarvisRecovery(ctx, id, JarvisRecoveryReboot, "synthetic competing operation", nativeActor.UserID, time.Minute, "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = st.ApproveJarvisRecovery(ctx, recovery.ID, recovery.SHA256, nativeActor.UserID); err != nil {
				t.Fatal(err)
			}
			native := reviewedNativeRecoveryFixture(t, ctx, st, nativeActor.UserID, nativeActor.SessionDigest, recovery)
			operations := []struct {
				name     string
				conflict error
				run      func() error
			}{
				{"config", ErrTerminalConfigConflict, func() error {
					_, err := st.ConfirmTerminalConfigPreview(configCtx, configActor, configConfirmRequest(config))
					return err
				}},
				{"jarvis", ErrJarvisConflict, native},
				{"ota", ErrOTADeviceBusy, func() error {
					_, err := st.ReserveOTACommand(ctx, peer)
					return err
				}},
			}
			if winner != "simultaneous" {
				for _, op := range operations {
					if op.name == winner {
						if err := op.run(); err != nil {
							t.Fatalf("expected initial %s claim: %v", op.name, err)
						}
					}
				}
			}
			type result struct {
				name          string
				conflict, err error
			}
			gate := make(chan struct{})
			results := make(chan result, len(operations))
			expected := 0
			for _, op := range operations {
				if op.name == winner {
					continue
				}
				expected++
				go func() {
					<-gate
					results <- result{op.name, op.conflict, op.run()}
				}()
			}
			close(gate)
			successes := 0
			for range expected {
				r := <-results
				if r.err == nil {
					successes++
				} else if !errors.Is(r.err, r.conflict) {
					t.Fatalf("%s: %v", r.name, r.err)
				}
			}
			want := 0
			if winner == "simultaneous" {
				want = 1
			}
			if successes != want {
				t.Fatalf("concurrent operations: %d successes, want %d", successes, want)
			}
			migrationAssert(t, db, "exactly one durable OTA/C2/C8 lane", `SELECT
				(SELECT count(*) FROM ops.terminal_config_attempts WHERE device_id=$1 AND state='QUEUED')+
				(SELECT count(*) FROM jarvis.recovery_dispatches WHERE device_id=$1 AND state='QUEUED')+
				(SELECT count(*) FROM delivery.terminal_ota_attempts WHERE device_id=$1 AND status='STAGING')=1`, id)
			migrationAssert(t, db, "no loser OTA outbox", `SELECT
				(SELECT count(*) FROM delivery.terminal_ota_outbox o JOIN delivery.terminal_ota_attempts x ON x.attempt_id=o.attempt_id
					WHERE x.device_id=$1)=(SELECT count(*) FROM delivery.terminal_ota_attempts WHERE device_id=$1 AND status='STAGING')`, id)
		})
	}
}

func TestOTAStopAfterVerifiedCanaryDeletionPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	operator := otaActorPG(t, db, "ota-tombstone-operator", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate,
		otaActionStop, otaActionFor(OTAApply, "request"))
	reviewer := otaActorPG(t, db, "ota-tombstone-reviewer", otaActionFor(OTAApply, "approve"))
	restrictedRole := uuid.NewString()
	restrictedActor := seedConfigActor(t, db, "ota-tombstone-restricted", "operator", ScopeRestricted)
	restricted := otaTestActor{restrictedActor.UserID, WithOTADashboardSession(ctx, hex.EncodeToString(restrictedActor.SessionDigest))}
	const project = "ota-tombstone-project"
	node := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: "ota-stop-fixture"}})
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'OTA synthetic regions',ARRAY['region'])`, project)
	migrationExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	migrationExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES ('region','ota-stop-fixture') ON CONFLICT DO NOTHING`)
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,'[{"key":"region","value":"ota-stop-fixture"}]')`, project, node)
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES ($1,'OTA tombstone scoped role')`, restrictedRole)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES ($1,'device.read'),($1,$2),($1,$3)`,
		restrictedRole, otaActionRead, otaActionStop)
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings (user_id,role_id,selector,project_id,node_id)
		VALUES($1,$2,'device_node',$3,$4)`, restricted.id, restrictedRole, project, node)

	st := NewPGStore(db)
	artifact := otaArtifactPG(t, st, db, operator)
	const canaryID = "ota-tombstone-1-canary"
	const stagingID = "ota-tombstone-2-staging"
	const waitingID = "ota-tombstone-3-waiting"
	peers := make(map[string]OTADevicePeer, 3)
	for _, id := range []string{canaryID, stagingID, waitingID} {
		peers[id] = otaBindPGDevice(t, db, id, artifact.Profile.ID, sha256.Sum256([]byte("cert-"+id)))
		migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
			VALUES($1,'region','ota-stop-fixture','manual')`, id)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	input := OTAJobInput{
		ArtifactID: artifact.ID, DeviceIDs: []string{canaryID, stagingID, waitingID}, BatchSize: 2,
		WindowStart: now.Add(-5 * time.Second), WindowEnd: now.Add(3 * time.Minute), IANATimeZone: "UTC",
	}
	preview, err := st.PreviewOTAJob(operator.ctx, operator.id, input)
	if err != nil || len(preview.Targets) != 3 {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	job, err := createReviewedOTAJob(st, operator.ctx, operator.id, input, preview.PreviewDigest, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	canary := verifyOTATombstoneCanaryPG(t, st, operator, reviewer, job.ID, peers[canaryID])
	staging, err := st.ReserveOTACommand(ctx, peers[stagingID])
	if err != nil || staging.Action != OTAStage {
		t.Fatalf("second target not staged for dispatch: %+v %v", staging, err)
	}
	restrictedView, err := st.ReadOTAJob(restricted.ctx, restricted.id, job.ID)
	if err != nil || !restrictedView.CanStop {
		t.Fatalf("restricted actor should cover every live target before deletion: %+v %v", restrictedView, err)
	}

	historicalDigest := func() string {
		t.Helper()
		var digest string
		err := db.QueryRowContext(ctx, `SELECT md5(concat(
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id,r.sequence)
				FROM delivery.terminal_ota_receipts r JOIN delivery.terminal_ota_outbox o ON o.command_id=r.command_id
				WHERE o.attempt_id=$1),
			(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.event_id) FROM delivery.terminal_ota_audit a WHERE a.attempt_id=$1)
		))`, canary.AttemptID).Scan(&digest)
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	migrationAssert(t, db, "canary completed with stored verification and three receipts", `SELECT
		x.status='VERIFIED' AND x.verification_sha IS NOT NULL AND
		(SELECT count(*) FROM delivery.terminal_ota_receipts r JOIN delivery.terminal_ota_outbox o ON o.command_id=r.command_id
		 WHERE o.attempt_id=x.attempt_id)=3
		FROM delivery.terminal_ota_attempts x WHERE x.attempt_id=$1`, canary.AttemptID)
	before := historicalDigest()
	migrationExec(t, db, `DELETE FROM fleet.devices WHERE id=$1`, canaryID)
	migrationAssert(t, db, "real device deletion preserved frozen target row", `SELECT
		t.removed_at IS NOT NULL AND NOT EXISTS (SELECT FROM fleet.devices d WHERE d.id=t.device_id)
		FROM delivery.terminal_ota_targets t WHERE t.job_id=$1 AND t.device_id=$2`, job.ID, canaryID)
	view, err := st.ReadOTAJob(operator.ctx, operator.id, job.ID)
	if err != nil || !view.CanStop || len(view.Targets) != 3 || view.Targets[0].Status != "REMOVED" || view.Targets[1].Status != "STAGING" ||
		view.Targets[2].Status != "APPROVED_FOR_STAGE" {
		t.Fatalf("unexpected active job after deletion: %+v %v", view, err)
	}

	stop := OTAStopInput{ExpectedJobVersion: view.RowVersion, Reason: "OPERATOR_STOP", IdempotencyKey: uuid.NewString()}
	if _, err := st.StopOTAJob(restricted.ctx, restricted.id, job.ID, stop); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("restricted operator must not stop a job with a historical target: %v", err)
	}
	migrationAssert(t, db, "restricted denial wrote no stop audit or transitioned staging", `SELECT
		NOT EXISTS (SELECT FROM delivery.terminal_ota_audit WHERE job_id=$1 AND action='ota.stop')
		AND (SELECT status='STAGING' FROM delivery.terminal_ota_attempts WHERE attempt_id=$2)`, job.ID, staging.AttemptID)
	stopped, err := st.StopOTAJob(operator.ctx, operator.id, job.ID, stop)
	if err != nil || stopped.Status != "STOPPED" || stopped.CanStop || len(stopped.Targets) != 3 || stopped.Targets[0].Status != "REMOVED" ||
		stopped.Targets[1].Status != "CANCELLED" || stopped.Targets[2].AttemptID != "" {
		t.Fatalf("global stop after canary deletion: %+v %v", stopped, err)
	}
	replayed, err := st.StopOTAJob(operator.ctx, operator.id, job.ID, stop)
	if err != nil || replayed.RowVersion != stopped.RowVersion {
		t.Fatalf("global stop replay: %+v %v", replayed, err)
	}
	if _, err := st.ReserveOTACommand(ctx, peers[waitingID]); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("stopped job scheduled an additional target: %v", err)
	}
	migrationAssert(t, db, "stop cancelled open stage and did not add dispatch", `SELECT
		(SELECT count(*) FROM delivery.terminal_ota_outbox o JOIN delivery.terminal_ota_attempts x ON x.attempt_id=o.attempt_id WHERE x.job_id=$1)=4
		AND NOT EXISTS (SELECT FROM delivery.terminal_ota_outbox o JOIN delivery.terminal_ota_attempts x ON x.attempt_id=o.attempt_id
			WHERE x.job_id=$1 AND o.closed_at IS NULL)
		AND (SELECT count(*) FROM delivery.terminal_ota_audit WHERE job_id=$1 AND action='ota.stop')=2`, job.ID)
	migrationAssert(t, db, "historical verification remains terminal", `SELECT status='VERIFIED' AND verification_sha IS NOT NULL
		FROM delivery.terminal_ota_attempts WHERE attempt_id=$1`, canary.AttemptID)
	if after := historicalDigest(); after != before {
		t.Fatalf("canary history changed after deletion and stop: %s -> %s", before, after)
	}
}

func verifyOTATombstoneCanaryPG(t *testing.T, st *PGStore, operator, reviewer otaTestActor, jobID string, peer OTADevicePeer) OTACommand {
	t.Helper()
	ctx := t.Context()
	stage, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || stage.Action != OTAStage {
		t.Fatalf("canary stage: %+v %v", stage, err)
	}
	write := func(command OTACommand, outcome, origin string) {
		t.Helper()
		_, err := st.RecordOTAReceipt(ctx, peer, OTAReceipt{Command: command, Sequence: 1, Outcome: outcome,
			Reason: "OK", ObservedAt: time.Now().UTC(), OriginCommandID: origin})
		if err != nil {
			t.Fatalf("canary %s receipt: %v", outcome, err)
		}
	}
	write(stage, "STAGED", "")
	job, err := st.ReadOTAJob(operator.ctx, operator.id, jobID)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := requestReviewedOTAPhase(st, operator.ctx, operator.id, jobID, OTAPhaseRequest{
		ExpectedJobVersion: job.RowVersion, AttemptID: stage.AttemptID, Phase: OTAApply, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = approveReviewedOTAPhase(st, reviewer.ctx, reviewer.id, jobID, pending.ID, OTAApprovalInput{
		ExpectedJobVersion: pending.Revision, AttemptID: stage.AttemptID, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString(),
	}); err != nil {
		t.Fatal(err)
	}
	apply, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || apply.Action != OTAApply {
		t.Fatalf("canary apply: %+v %v", apply, err)
	}
	if _, err = st.ClaimOTAStep(ctx, peer, OTAClaim{CommandID: apply.ID, AttemptID: apply.AttemptID,
		Action: OTAApply, LeaseEpoch: apply.LeaseEpoch, BindingSHA256: apply.BindingSHA256, Challenge: apply.Challenge}); err != nil {
		t.Fatal(err)
	}
	write(apply, "VERIFYING", "")
	reconcile, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || reconcile.Action != OTAReconcile {
		t.Fatalf("canary reconcile: %+v %v", reconcile, err)
	}
	write(reconcile, "OBSERVED", apply.ID)
	proof, err := st.ReadOTAObservationChallenge(ctx, stage.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	proof.BootRef, proof.ProofRef, proof.ObservedAt, proof.Version, proof.Healthy =
		stage.PreviousBoot, "independent-fixture", time.Now().UTC(), "fixture-new", true
	message, err := OTAObservationSigningBytes(proof)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.VerifyOTAObservation(ctx, proof, ed25519.Sign(priv, message), pub); err != nil {
		t.Fatal(err)
	}
	return stage
}
