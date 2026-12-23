//go:build integration

package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

func TestJarvisCollectionEnrollmentFencePostgres(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	ctx := t.Context()
	st := NewPGStore(db)
	const project = "collection-enrollment"
	oldNode := seedJarvisPGNode(t, db, project, "old-collection")
	newNode := seedJarvisPGNode(t, db, project, "new-collection")
	actor := jarvisAgentPGActor(t, db, "collection-enrollment-op", "operator", "restricted")
	grantJarvisPGRole(t, db, actor.UserID, project, oldNode, true, "device.read", "device.organization.read")
	admin := jarvisAgentPGActor(t, db, "collection-enrollment-admin", "admin", "global")
	grantJarvisPGRole(t, db, admin.UserID, "", "", false, "enrollment.approve", "device.read")
	makeDevice := func(id string) {
		t.Helper()
		migrationExec(t, db, `INSERT INTO fleet.devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
			VALUES($1,$1,'synthetic','','online',now(),'','{}',now(),'{}')`, id)
		migrationExec(t, db, `INSERT INTO fleet.device_labels (device_id,key,value,source)
			VALUES($1,'region','old-collection','enroll')`, id)
	}
	version := func() int64 {
		t.Helper()
		var v int64
		if err := db.QueryRowContext(ctx, `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	key, err := GenerateDeviceToken()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(enrollmentInstallerKeyEnv, key)
	installerSecret, err := GenerateInstallerKeySecret()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"old-collection", "new-collection"} {
		if err := st.CreateInstallerKey(ctx, EnrollmentInstallerKey{ID: "slice-b-" + value,
			SecretPlaintext: installerSecret, LabelKey: "region", LabelValue: value, CreatedBy: "fixture"}); err != nil {
			t.Fatal(err)
		}
	}
	autoEnroll := func(device, label string) {
		t.Helper()
		req := EnrollmentRequest{DeviceID: device, HardwareFingerprintHash: "fixture-" + device,
			InstallerKeyID: "slice-b-" + label, Nonce: "fixture-" + device, Timestamp: time.Now(), ShortCode: "FIXTURE"}
		req.InstallerKeyProof = InstallerKeyProof(installerSecret, req.DeviceID, req.Nonce, req.Timestamp)
		result, err := st.EnrollDevice(ctx, req)
		if err != nil || result.Status != EnrollmentStatusActive {
			t.Fatalf("auto enroll %q: status=%s error=%v", device, result.Status, err)
		}
	}
	for i := 0; i < 39; i++ {
		makeDevice(fmt.Sprintf("synthetic-device-%02d", i))
	}
	q := jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: jarvisquery.DatasetVersion,
		Action: jarvisquery.Aggregate, GroupBy: []string{"platform"}, Filters: []jarvisquery.Filter{
			{Field: "project_id", Op: "eq", Value: project}, {Field: "org_node_id", Op: "eq", Value: oldNode},
		}}
	var capture JarvisConsoleCollectionCapture
	reader := &JarvisQueryReader{db: db}
	err = st.WithJarvisReportingScope(WithJarvisConsoleCollectionCapture(ctx, &capture), actor.UserID,
		[]string{"device.read", "device.organization.read"}, func(readCtx context.Context, scope map[string]RBACNodeProjection) error {
			device, org := scope["device.read"], scope["device.organization.read"]
			plan, err := jarvisquery.NewPlan(q, jarvisquery.Scope{Global: device.Global, Nodes: device.Nodes,
				Additional: []jarvisquery.NodeScope{{Global: org.Global, Nodes: org.Nodes}}})
			if err != nil {
				return err
			}
			result, err := reader.Execute(WithJarvisContextContributors(readCtx), plan, "synthetic-query")
			if err == nil && (result.Totals[jarvisquery.DeviceCount] != 39 || result.ContextDeviceIDs != nil) {
				t.Fatalf("expected 39-device aggregate with no legacy contributors")
			}
			return err
		})
	if err != nil || capture.claim == nil {
		t.Fatalf("collection proof not captured: %v", err)
	}
	claim := *capture.claim
	claim.Ordinal = 1
	checkClaim := func() error {
		d, err := st.ReadRBACNodeProjections(ctx, actor.UserID, "device.read", "device.organization.read")
		if err != nil {
			return err
		}
		device, org := d["device.read"], d["device.organization.read"]
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		return claim.recheck(ctx, tx, jarvisConsoleAuthorization{version: device.Version,
			scope: jarvisquery.Scope{Global: device.Global, Nodes: device.Nodes}, organization: org,
			snapshot: jarvisConsoleScopeSnapshot{Device: jarvisProjectionFingerprint(device), Organization: jarvisProjectionFingerprint(org)}})
	}
	before := version()
	t.Run("pure new membership does not cut off a historical aggregate", func(t *testing.T) {
		autoEnroll("new-synthetic-device", "old-collection")
		if got := version(); got != before || checkClaim() != nil {
			t.Fatalf("new member unexpectedly broke authority v%d => v%d, error=%v", before, got, checkClaim())
		}
	})
	t.Run("compat enrollment replacement advances the authority fence", func(t *testing.T) {
		autoEnroll("synthetic-device-00", "new-collection")
		if got := version(); got != before+1 || checkClaim() != ErrJarvisDatasetForbidden {
			t.Fatalf("membership replacement not fenced: version %d, error=%v", got, checkClaim())
		}
	})
	t.Run("scoped approval override advances the authority fence", func(t *testing.T) {
		const id = "synthetic-device-01"
		migrationExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,
			short_code,label_key,label_value,target_org_project_id,target_org_labels)
			VALUES($1,'synthetic','slice-b-old-collection','pending','FIXTURE','region','old-collection',$2,'[{"key":"region","value":"old-collection"}]')`, id, project)
		override := &EnrollmentOrganization{ProjectID: project, NodeID: newNode, Path: []LabelValue{{Key: "region", Value: "new-collection"}}}
		count, err := st.ApproveEnrollmentsScoped(ctx, admin.UserID, EnrollmentSelector{DeviceIDs: []string{id}}, override)
		if err != nil || count != 1 || version() != before+2 {
			t.Fatalf("approval did not fence old membership: count=%d version=%d error=%v", count, version(), err)
		}
	})
}
