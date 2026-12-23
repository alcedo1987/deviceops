//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestWave3EAuthorityRevocationPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	st := NewPGStore(db)
	admin := seedStep4ManagementAdmin(t, db)
	fixture := step4ManagementFixture{t: t, db: db, store: st, admin: admin}
	global := otaActorPG(t, db, "wave3e-global", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate, "mole.read")
	reviewer := otaActorPG(t, db, "wave3e-approval", otaActionRead, otaActionFor(OTAApply, "approve"))

	const device = "wave3e-cfg-mole-device"
	const otaDevice = "wave3e-ota-device"
	const principal = "wave3e-restricted-operator"
	const viewer = "wave3e-restricted-viewer"
	const noScope = "wave3e-empty-operator"
	const east = "fixture-east"
	const west = "fixture-west"
	op := seedConfigActor(t, db, principal, "operator", ScopeRestricted)
	seedConfigActor(t, db, viewer, "viewer", ScopeRestricted)
	seedConfigActor(t, db, noScope, "operator", ScopeRestricted)
	opOTA := WithOTADashboardSession(ctx, hex.EncodeToString(op.SessionDigest))
	const project = "wave3e-regions"
	eastNode := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: east}})
	westNode := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: west}})
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Synthetic regions',ARRAY['region'])`, project)
	migrationExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	migrationExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES('region',$1),('region',$2) ON CONFLICT DO NOTHING`, east, west)
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,'[{"key":"region","value":"fixture-east"}]'),($1,$3,'[{"key":"region","value":"fixture-west"}]')`, project, eastNode, westNode)
	requestRole, readRole := uuid.NewString(), uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic scoped operator'),($2,'Synthetic scoped viewer')`, requestRole, readRole)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		VALUES ($1,$3),($1,$4),($1,'operation.ota_upgrade.draft.create'),($1,'device.read'),($1,'mole.read'),($1,'config.read'),($1,'config.preview.read'),($1,'config.preview'),($1,'config.confirm'),
		($2,'device.read'),($2,'mole.read')`, requestRole, readRole, otaActionFor(OTAApply, "request"), otaActionRead)
	eastBinding := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings (id,user_id,role_id,selector,project_id,node_id)
		VALUES ($1,$2,$3,'device_node',$5,$6), (gen_random_uuid(),$2,$3,'device_node',$5,$7),
		       (gen_random_uuid(),$4,$8,'device_node',$5,$6)`, eastBinding, principal, requestRole, viewer, project, eastNode, westNode, readRole)

	seedConfigDevice(t, db, device)
	artifact := otaArtifactPG(t, st, db, global)
	peer := otaBindPGDevice(t, db, otaDevice, artifact.Profile.ID, sha256.Sum256([]byte("wave3e synthetic fixture certificate")))
	migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
		VALUES($1,'region',$3,'manual'),($2,'region',$3,'manual')`, device, otaDevice, east)
	migrationExec(t, db, `UPDATE fleet.devices SET token=repeat('c',64) WHERE id=$1`, device)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET device_token=repeat('c',64),approved_at=clock_timestamp()
		WHERE device_id=$1`, device)

	preview, err := st.CreateTerminalConfigPreview(ctx, op, configRuntimeFixture(device))
	if err != nil {
		t.Fatal(err)
	}
	task, err := st.ConfirmTerminalConfigPreview(ctx, op, configConfirmRequest(preview))
	if err != nil {
		t.Fatal(err)
	}
	pendingPreview, err := st.CreateTerminalConfigPreview(ctx, op, configRuntimeFixture(device))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.GetTerminalConfigPreview(ctx, op, pendingPreview.ID); err != nil {
		t.Fatalf("authorized operator could not read pending C-2 preview: %v", err)
	}
	query := TerminalConfigListQuery{Page: 1, PageSize: 10}
	if page, err := st.ListTerminalConfigTasks(ctx, op, query); err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != task.ID {
		t.Fatalf("pre-revocation C-2 count/page: %+v %v", page, err)
	}

	// The machine and human fences are deliberately distinct. Removing a
	// human node binding must not revoke a valid device's ingest identity.
	molePolicy := MolePolicy{AllowedPeripheralMask: 7}
	tokenDigest := sha256.Sum256([]byte(strings.Repeat("c", 64)))
	resource := MoleTelemetryInput{SchemaVersion: 1, Resources: &MoleResources{SampledAt: moleDBSample(t, db),
		Availability: MoleAvailable, CPUBP: moleTestValue(uint16(3200)), MemoryBP: moleTestValue(uint16(4000)),
		DiskBP: moleTestValue(uint16(5100))}}
	if _, err = st.IngestMoleTelemetry(ctx, device, tokenDigest, resource, molePolicy); err != nil {
		t.Fatalf("Mole ingest with current enrolled identity: %v", err)
	}
	for _, id := range []string{principal, viewer, global.id} {
		snapshot, err := st.ReadMole(ctx, id, device, molePolicy)
		if err != nil || snapshot.Resources.Values.CPUBP == nil || *snapshot.Resources.Values.CPUBP != 3200 {
			t.Fatalf("pre-revocation Mole snapshot for %s: %+v %v", id, snapshot, err)
		}
	}
	if _, err = st.ReadMoleProcesses(ctx, viewer, device, molePolicy); !errors.Is(err, ErrMoleForbidden) {
		t.Fatalf("viewer read process details: %v", err)
	}
	if _, err = st.ReadMole(ctx, noScope, device, molePolicy); !errors.Is(err, ErrMoleForbidden) {
		t.Fatalf("zero-grant human received scoped data: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	jobIn := OTAJobInput{ArtifactID: artifact.ID, DeviceIDs: []string{otaDevice},
		WindowStart: now.Add(-5 * time.Second), WindowEnd: now.Add(3 * time.Minute), IANATimeZone: "UTC", BatchSize: 1}
	otaPreview, err := st.PreviewOTAJob(global.ctx, global.id, jobIn)
	if err != nil {
		t.Fatal(err)
	}
	job, err := createReviewedOTAJob(st, global.ctx, global.id, jobIn, otaPreview.PreviewDigest, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	stage, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || stage.Action != OTAStage {
		t.Fatalf("fixture stage: %+v %v", stage, err)
	}
	if _, err = st.AuthorizeOTADownload(ctx, peer, artifact.ID, stage.AttemptID); err != nil {
		t.Fatalf("preflight read with current OTA lease: %v", err)
	}
	if _, err = st.RecordOTAReceipt(ctx, peer, OTAReceipt{Command: stage, Sequence: 1,
		Outcome: "STAGED", Reason: "OK", ObservedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	view, err := st.ReadOTAJob(opOTA, principal, job.ID)
	if err != nil || len(view.Targets) != 1 || !view.Targets[0].CanApply {
		t.Fatalf("device-node applicant must see only the allowed staged target: %+v %v", view, err)
	}
	if jobs, err := st.ListOTAJobs(opOTA, principal, 1, ""); err != nil || len(jobs) != 1 || jobs[0].ID != job.ID {
		t.Fatalf("pre-revocation OTA job page: %+v %v", jobs, err)
	}
	request, err := requestReviewedOTAPhase(st, opOTA, principal, job.ID, OTAPhaseRequest{ExpectedJobVersion: view.RowVersion,
		AttemptID: stage.AttemptID, Phase: OTAApply, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	approve := OTAApprovalInput{ExpectedJobVersion: request.Revision, AttemptID: stage.AttemptID,
		Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()}
	if _, err = approveReviewedOTAPhase(st, reviewer.ctx, reviewer.id, job.ID, request.ID, approve); err != nil {
		t.Fatal(err)
	}
	apply, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || apply.Action != OTAApply {
		t.Fatalf("approved OTA intent: %+v %v", apply, err)
	}
	claim := OTAClaim{CommandID: apply.ID, AttemptID: apply.AttemptID, Action: OTAApply, LeaseEpoch: apply.LeaseEpoch,
		BindingSHA256: apply.BindingSHA256, Challenge: apply.Challenge}

	before, err := st.RBACAuthorityVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeleteRBACBinding(ctx, fixture.request(), principal, eastBinding); err != nil {
		t.Fatalf("revoke east node assignment: %v", err)
	}
	after, err := st.RBACAuthorityVersion(ctx)
	if err != nil || after != before+1 {
		t.Fatalf("published revocation version %d → %d: %v", before, after, err)
	}
	if _, err = st.GetTerminalConfigPreview(ctx, op, pendingPreview.ID); !errors.Is(err, ErrTerminalConfigNotFound) {
		t.Fatalf("old C-2 preview remained readable: %v", err)
	}
	if _, err = st.ConfirmTerminalConfigPreview(ctx, op, configConfirmRequest(pendingPreview)); !errors.Is(err, ErrTerminalConfigNotFound) {
		t.Fatalf("old C-2 preview remained confirmable: %v", err)
	}
	if page, err := st.ListTerminalConfigTasks(ctx, op, query); err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Fatalf("post-revocation C-2 count/page exposed a target: %+v %v", page, err)
	}
	if offPage, err := st.ListTerminalConfigTasks(ctx, op, TerminalConfigListQuery{Page: 2, PageSize: 10}); err != nil ||
		offPage.Total != 0 || len(offPage.Items) != 0 {
		t.Fatalf("post-revocation C-2 later page exposed a count: %+v %v", offPage, err)
	}
	dispatch, err := st.ReserveTerminalConfigAttempt(ctx, device, uuid.NewString(), true,
		func(context.Context, *sql.Tx, TerminalConfigDispatch) error {
			t.Error("a stale C-2 receipt reached the materializer")
			return errors.New("stale materialization")
		})
	if err != nil || dispatch != nil {
		t.Fatalf("queued C-2 authorization escaped its epoch: %+v %v", dispatch, err)
	}
	if _, err = st.ReadMole(ctx, principal, device, molePolicy); !errors.Is(err, ErrMoleNotFound) {
		t.Fatalf("old Mole scope remained readable: %v", err)
	}
	if receipt, err := st.IngestMoleTelemetry(ctx, device, tokenDigest, resource, molePolicy); err != nil || !receipt.Duplicate {
		t.Fatalf("human revocation incorrectly changed the device ingest authority: %+v %v", receipt, err)
	}
	if _, err = st.ReadMole(ctx, viewer, device, molePolicy); err != nil {
		t.Fatalf("revocation unexpectedly affected another permitted human: %v", err)
	}
	if _, err = st.ReadOTAJob(opOTA, principal, job.ID); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("old OTA target stayed visible: %v", err)
	}
	if jobs, err := st.ListOTAJobs(opOTA, principal, 1, ""); err != nil || len(jobs) != 0 {
		t.Fatalf("post-revocation OTA page: %+v %v", jobs, err)
	}
	if _, err = st.ListOTAJobs(opOTA, principal, 1, job.ID); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("old OTA page cursor exposed its anchor: %v", err)
	}
	if _, err = approveReviewedOTAPhase(st, reviewer.ctx, reviewer.id, job.ID, request.ID, approve); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("same authorized reviewer replayed an approval with an out-of-scope requester: %v", err)
	}
	if _, err = st.ClaimOTAStep(ctx, peer, claim); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("in-flight OTA intent honored stale requester: %v", err)
	}
	migrationAssert(t, db, "zero new authorized mutations from all stale requests", `SELECT
		(SELECT count(*) FROM ops.terminal_config_tasks) = 1
		AND NOT EXISTS(SELECT FROM ops.terminal_config_receipts)
		AND (SELECT used_at IS NULL FROM ops.terminal_config_previews WHERE id=$1)
		AND (SELECT count(*) FROM telemetry.mole_latest WHERE device_id=$2) = 1
		AND NOT EXISTS(SELECT FROM delivery.terminal_ota_step_grants)
		AND (SELECT count(*) FROM delivery.terminal_ota_receipts) = 1
		AND (SELECT count(*) FROM delivery.terminal_ota_outbox) = 2
		AND EXISTS (SELECT FROM delivery.terminal_ota_attempts WHERE attempt_id=$4 AND status='READY' AND last_effect_at IS NULL)
		AND (SELECT count(*) FROM delivery.terminal_ota_approvals WHERE approver_id=$3 AND approved_at IS NOT NULL) = 1
		AND NOT EXISTS (SELECT FROM delivery.terminal_ota_audit WHERE action='grant.issue')`, pendingPreview.ID, device, reviewer.id, apply.AttemptID)
	t.Logf("one east-scope revocation authz_version=%d→%d; C-2/Mole/OTA allowed pre-revoke and fenced post-revoke; device ingest and west node binding retained", before, after)
}
