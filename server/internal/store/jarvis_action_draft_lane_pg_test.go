//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
)

func TestJarvisActionDraftCarrierFourLanePostgres(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	competingStore, draftStore := NewPGStore(db), NewPGStore(app)
	if err := withRBACMutation(t.Context(), db, func(tx *sql.Tx) error { return seedRBACActions(t.Context(), tx) }); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-four-lane-fixture")
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	otaActor := otaActorPG(t, db, "draft-lane-ota", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate)
	configActor := seedConfigActor(t, db, "draft-lane-admin", "admin", ScopeGlobal)
	draftActor := JarvisAgentActor{UserID: configActor.UserID, SessionSHA: hex.EncodeToString(configActor.SessionDigest)}
	role := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic Draft lane authority')`, role)
	for _, action := range []string{
		"device.read", "device.reboot", "agent.thread.read", "agent.thread.write",
		RBACActionDraftCreate, RBACActionDraftRead, RBACActionDraftConfirm, RBACActionDraftCancel,
		"config.read", "config.preview", "config.preview.read", "config.confirm",
	} {
		migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, role, action)
	}
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, draftActor.UserID, role)
	nativeDigest := fmt.Sprintf("%x", sha256.Sum256([]byte("synthetic four-lane native session")))
	if err := competingStore.CreateToken(AuthToken{TokenHash: nativeDigest, UserID: RBACProtectedUserID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	artifact := otaArtifactPG(t, competingStore, db, otaActor)
	carrierSeedDraftLaneAuthority(t, db)

	for _, lane := range []string{"ota", "config", "native_jarvis", "legacy"} {
		t.Run(lane, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			id := "draft-lane-" + lane
			peer := otaBindPGDevice(t, db, id, artifact.Profile.ID, sha256.Sum256([]byte(id)))
			migrationExec(t, db, `UPDATE fleet.devices SET capabilities=
				'{"supportedFeatures":["ota_v1","capability_manifest_v1","config_runtime_v1","command_reboot"]}' WHERE id=$1`, id)
			migrationExec(t, db, `UPDATE fleet.device_enrollments SET target_org_project_id='draft-lane-project',
				target_org_labels='[{"key":"region","value":"draft-lane"}]' WHERE device_id=$1`, id)
			migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'region','draft-lane')`, id)
			if opened, err := draftStore.OpenJarvisRebootStream(ctx, id, strings.Repeat("a", 64), uuid.NewString()); err != nil || !opened {
				t.Fatalf("draft lane lease: %v %v", opened, err)
			}
			access := carrierDraftLaneAccess(draftActor, RBACActionDraftCreate)
			thread, err := draftStore.CreateJarvisAgentThread(ctx, draftActor, uuid.NewString(), "lane race")
			if err != nil {
				t.Fatal(err)
			}
			draft, _, err := draftStore.ReserveJarvisActionDraft(ctx, access, thread.ID, JarvisActionDraftRequest{
				RequestID: uuid.NewString(), TargetID: id, RequestSHA256: sha256.Sum256([]byte(id)),
			})
			if err != nil {
				t.Fatal(err)
			}
			draft, err = draftStore.FreezeJarvisActionDraft(ctx, access, thread.ID, draft.ID)
			if err != nil {
				t.Fatal(err)
			}
			compete, busy := carrierDraftLaneOperation(t, ctx, competingStore, lane, peer, artifact, otaActor, configActor, nativeDigest)
			start := make(chan struct{})
			draftResult, competitorResult := make(chan error, 1), make(chan error, 1)
			go func() {
				<-start
				_, err := draftStore.ConfirmJarvisActionDraft(ctx, carrierDraftLaneAccess(draftActor, RBACActionDraftConfirm),
					carrierDraftLaneAccess(draftActor, RBACActionDraftRead), thread.ID, draft.ID,
					JarvisDraftConfirmation{Key: uuid.NewString(), RequestSHA256: sha256.Sum256([]byte(draft.ID)),
						SnapshotSHA256: draft.SnapshotSHA256, ProposalSHA256: draft.ProposalSHA256,
						VerifyPreview: func(JarvisActionDraft, time.Time) error { return nil },
					})
				draftResult <- err
			}()
			go func() {
				<-start
				competitorResult <- compete()
			}()
			close(start)
			draftErr, competitorErr := <-draftResult, <-competitorResult
			if draftErr == nil && errors.Is(competitorErr, busy) {
				migrationAssert(t, db, "Draft winner committed exactly one receipt", `SELECT state='DISPATCHED' AND used_at IS NOT NULL
					AND (SELECT count(*) FROM jarvis.action_draft_receipts WHERE draft_id=$1)=1 FROM jarvis.action_drafts WHERE id=$1`, draft.ID)
			} else if competitorErr == nil && errors.Is(draftErr, ErrJarvisConflict) {
				migrationAssert(t, db, "busy device left the original available", `SELECT state='DRAFTED' AND used_at IS NULL
					AND NOT EXISTS(SELECT FROM jarvis.action_draft_receipts WHERE draft_id=$1) FROM jarvis.action_drafts WHERE id=$1`, draft.ID)
			} else {
				t.Fatalf("exactly one device lane must win: Draft=%v, %s=%v", draftErr, lane, competitorErr)
			}
			migrationAssert(t, db, "only one lane stored pending work", `SELECT
				(SELECT count(*) FROM ops.commands WHERE device_id=$1 AND status='pending') +
				(SELECT count(*) FROM ops.terminal_config_attempts WHERE device_id=$1 AND state='QUEUED') +
				(SELECT count(*) FROM delivery.terminal_ota_attempts WHERE device_id=$1 AND status='STAGING') +
				(SELECT count(*) FROM jarvis.recovery_dispatches WHERE device_id=$1 AND state='QUEUED') = 1`, id)
		})
	}
}

func carrierSeedDraftLaneAuthority(t *testing.T, db *sql.DB) {
	t.Helper()
	const project = "draft-lane-project"
	path := []LabelValue{{Key: "region", Value: "draft-lane"}}
	raw, err := json.Marshal(path)
	if err != nil {
		t.Fatal(err)
	}
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Synthetic Draft lane',ARRAY['region'])`, project)
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path) VALUES($1,$2,$3)`, project, OrganizationNodeID(project, path), string(raw))
	migrationExec(t, db, `SELECT jarvis.set_action_draft_gate(true,true)`)
}

func carrierDraftLaneAccess(actor JarvisAgentActor, action string) JarvisActionDraftAccess {
	return JarvisActionDraftAccess{Actor: actor, RequirePreview: true,
		Admit: func(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal) error {
			return AdmitJarvisActionDraftTx(ctx, tx, p, action)
		},
		Authorize: func(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, id string) (JarvisActionDraftTarget, [32]byte, error) {
			return AuthorizeJarvisActionDraftTx(ctx, tx, p, id, action)
		}}
}

func carrierDraftLaneOperation(t *testing.T, ctx context.Context, s *PGStore, lane string, peer OTADevicePeer,
	artifact OTAArtifact, otaActor otaTestActor, configActor TerminalConfigActor, nativeDigest string) (func() error, error) {
	t.Helper()
	id := peer.DeviceID
	switch lane {
	case "ota":
		now := time.Now().UTC().Truncate(time.Millisecond)
		input := OTAJobInput{ArtifactID: artifact.ID, DeviceIDs: []string{id}, WindowStart: now.Add(-5 * time.Second),
			WindowEnd: now.Add(time.Minute), IANATimeZone: "UTC", BatchSize: 1}
		preview, err := s.PreviewOTAJob(otaActor.ctx, otaActor.id, input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := createReviewedOTAJob(s, otaActor.ctx, otaActor.id, input, preview.PreviewDigest, uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		return func() error { _, err := s.ReserveOTACommand(ctx, peer); return err }, ErrOTADeviceBusy
	case "config":
		configCtx := ctx
		preview, err := s.CreateTerminalConfigPreview(configCtx, configActor, configRuntimeFixture(id))
		if err != nil {
			t.Fatal(err)
		}
		return func() error {
			_, err := s.ConfirmTerminalConfigPreview(configCtx, configActor, configConfirmRequest(preview))
			return err
		}, ErrTerminalConfigConflict
	case "native_jarvis":
		job, err := s.CreateJarvisRecovery(ctx, id, JarvisRecoveryReboot, "synthetic native competitor", configActor.UserID, time.Minute, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ApproveJarvisRecovery(ctx, job.ID, job.SHA256, configActor.UserID); err != nil {
			t.Fatal(err)
		}
		rawDigest, err := hex.DecodeString(nativeDigest)
		if err != nil {
			t.Fatal(err)
		}
		grantFixtureGlobalActions(t, s.db, RBACProtectedUserID, "operation.reboot.draft.create")
		return reviewedNativeRecoveryFixture(t, ctx, s, RBACProtectedUserID, rawDigest, job), ErrJarvisConflict
	case "legacy":
		return func() error {
			return s.CreateCommandWithDeviceEffect(ctx, device.Command{ID: uuid.NewString(), CommandID: uuid.NewString(), DeviceID: id,
				CommandType: device.CommandTypeReboot, Status: device.CommandStatusPending, IssuedAt: time.Now().UnixMilli(), TimeoutSeconds: 30})
		}, ErrOTADeviceBusy
	default:
		t.Fatalf("unexpected lane %q", lane)
		return nil, nil
	}
}
