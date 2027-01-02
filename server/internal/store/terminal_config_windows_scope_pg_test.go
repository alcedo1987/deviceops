//go:build integration

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/google/uuid"
)

func TestTerminalConfigWindowsScopePG(t *testing.T) {
	for _, tc := range []struct {
		name, initial, inventory string
		legacy                   bool
	}{
		{"first_inventory", "windows", "win", false},
		{"new_short_name", "win", "windows", false},
		{"old_short_snapshot", "win", "windows", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, db := t.Context(), openVersionedPostgresFixture(t)
			initPhase1Migration(t, db)
			s := NewPGStore(db)
			actor := seedConfigWriter(t, db, "config-writer")
			const id = "config-windows"
			spec := configReviewedBusinessFixture(t, s, db, actor, id)
			grantFixtureGlobalActions(t, db, actor.UserID, "operation.config_file_deploy.draft.create")
			setPlatform := func(platform string) {
				migrationExec(t, db, "UPDATE fleet.devices SET platform=$1 WHERE id=$2", platform, id)
			}
			setPlatform(tc.initial)
			spec.Binding.Platform, spec.Binding.Root = "windows", `C:\Fixture`
			spec.Targets[0].Platform = "windows"
			migrationExec(t, db, "UPDATE ops.terminal_app_config_profiles SET platform='windows',root=$1 WHERE id=$2", spec.Binding.Root, spec.Binding.ProfileID)
			migrationExec(t, db, "UPDATE delivery.files SET platform='windows' WHERE file_id=$1", spec.ArtifactID)
			viewer := seedConfigActor(t, db, "config-reader", "viewer", ScopeRestricted)
			role := uuid.NewString()
			node := OrganizationNodeID("config-org", []LabelValue{{Key: "fixture_site", Value: "west"}})
			migrationExec(t, db, "INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Scoped reader')", role)
			migrationExec(t, db, "INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'config.read')", role)
			migrationExec(t, db, "INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id) VALUES($1,$2,'device_node','config-org',$3)", viewer.UserID, role, node)

			// Independently reproduce the pre-upgrade JSONB digest. The platform field
			// in the preview was already normalized, but the hash used the raw value.
			digest := func(platform string) []byte {
				var b []byte
				err := db.QueryRowContext(ctx, `SELECT sha256(convert_to(jsonb_build_array($1::text,e.id,
					e.target_org_project_id,e.target_org_labels,jsonb_build_object('fixture_site','west'))::text,'UTF8'))
					FROM fleet.device_enrollments e WHERE e.device_id=$2`, platform, id).Scan(&b)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			preview, err := s.CreateTerminalConfigPreview(ctx, actor, spec)
			if err != nil {
				t.Fatal(err)
			}
			if tc.legacy {
				preview.Spec.Targets[0].ScopeSHA256 = digest("win")
				raw, err := json.Marshal(preview.Spec)
				if err != nil {
					t.Fatal(err)
				}
				h := sha256.Sum256(raw)
				preview.RequestSHA256 = h[:]
				migrationExec(t, db, "UPDATE ops.terminal_config_previews SET snapshot=$1::jsonb,request_sha256=$2 WHERE id=$3", string(raw), h[:], preview.ID)
				setPlatform(tc.inventory)
			} else if !bytes.Equal(preview.Spec.Targets[0].ScopeSHA256, digest("windows")) {
				t.Fatal("new Windows snapshot used a raw platform alias")
			}
			if _, err = s.GetTerminalConfigPreview(ctx, actor, preview.ID); err != nil {
				t.Fatal(err)
			}
			proof := configTestProof(t, s, preview, id)
			submit := WithTerminalConfigReviewEvidence(ctx, []TerminalConfigReviewObservation{proof}, "", configTestArtifact)
			review, err := s.SubmitTerminalConfigNativeGesture(submit, configTestOperationActor(actor), configConfirmRequest(preview))
			if err != nil || review.State != operationQueued {
				t.Fatalf("submit %s: %v", review.State, err)
			}
			task, err := s.TerminalConfigTaskForReview(ctx, actor, review.ID)
			if err != nil {
				t.Fatal(err)
			}
			gen := uuid.NewString()
			validate := func(context.Context, *sql.Tx, TerminalConfigDispatch) error { return nil }
			dispatchCtx := WithTerminalConfigReviewEvidence(ctx, []TerminalConfigReviewObservation{proof}, id, nil)
			apply, err := s.ReserveTerminalConfigAttempt(dispatchCtx, id, gen, true, validate)
			if err != nil || apply == nil {
				t.Fatalf("apply reservation: %v", err)
			}
			result := &v1.CommandResult{DeviceId: id, CommandId: apply.Attempt.CommandID, TerminalConfig: &v1.TerminalConfigReceipt{
				Version: 1, Seq: 1, TaskId: task.ID, AttemptId: apply.Attempt.ID, Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT,
				BackupSha256: apply.Target.BaselineSHA256, TargetSha256: apply.Target.TargetSHA256, ObservedSha256: apply.Target.TargetSHA256}}
			if err = s.RecordTerminalConfigAttemptReceipt(ctx, id, gen, result, sha256.Sum256([]byte("applied"))); err != nil {
				t.Fatal(err)
			}
			setPlatform(tc.inventory)
			page, err := s.ListTerminalConfigTargets(ctx, viewer, task.ID, TerminalConfigListQuery{})
			if err != nil || page.Total != 1 || len(page.Items) != 1 {
				t.Fatalf("scoped history after inventory: %v", err)
			}
			artifact, err := s.FindTerminalConfigBaselineArtifact(ctx, actor, id, apply.Attempt.TargetKey, apply.Target.TargetSHA256)
			if err != nil || artifact != spec.ArtifactID {
				t.Fatalf("baseline: %v", err)
			}
			in := TerminalConfigRollbackInput{TaskID: task.ID, DeviceID: id, OriginalCommandID: apply.Attempt.CommandID, ExpectedVersion: page.Items[0].RowVersion,
				BackupSHA256: apply.Target.BaselineSHA256, IdempotencyKey: uuid.NewString(), Reason: "Restore fixture"}
			assertDenied := func() {
				t.Helper()
				if _, err := s.GetTerminalConfigTask(ctx, viewer, task.ID); !errors.Is(err, ErrTerminalConfigNotFound) {
					t.Fatalf("history after scope change: %v", err)
				}
				if _, err := s.QueueTerminalConfigRollback(ctx, actor, in); !errors.Is(err, ErrTerminalConfigNotFound) {
					t.Fatalf("rollback after scope change: %v", err)
				}
			}
			setPlatform("linux")
			assertDenied()
			setPlatform(tc.inventory)
			migrationExec(t, db, "UPDATE fleet.device_enrollments SET target_org_labels='[]' WHERE device_id=$1", id)
			assertDenied()
			migrationExec(t, db, `UPDATE fleet.device_enrollments SET target_org_labels='[{"key":"fixture_site","value":"west"}]' WHERE device_id=$1`, id)
			migrationExec(t, db, "INSERT INTO fleet.label_keys(key,kind) VALUES('extra','dimension')")
			migrationExec(t, db, "INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'extra','changed')", id)
			assertDenied()
			migrationExec(t, db, "DELETE FROM fleet.device_labels WHERE key='extra'")
			if _, err = s.QueueTerminalConfigRollback(ctx, actor, in); err != nil {
				t.Fatalf("first rollback: %v", err)
			}
			rollback, err := s.ReserveTerminalConfigAttempt(ctx, id, gen, true, validate)
			if err != nil || rollback == nil || rollback.Attempt.Op != "rollback" {
				t.Fatalf("rollback reservation: %v", err)
			}
			migrationAssert(t, db, "original scope preserved", `SELECT scope_snapshot->>'scope_sha256'=encode($1::bytea,'base64') FROM ops.terminal_config_targets WHERE task_id=$2`, preview.Spec.Targets[0].ScopeSHA256, task.ID)
		})
	}
}
