//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

func openMolePostgresFixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	raw := os.Getenv("MOLE_TEST_DSN")
	if raw == "" {
		t.Skip("set MOLE_TEST_DSN to the isolated PostgreSQL 18.3 fixture")
	}
	db, dsn := openIsolatedMigrationFixture(t, raw, "deviceops_mole_test", "")
	migrationAssert(t, db, "PostgreSQL 18.3", `SELECT current_setting('server_version_num') = '180003'`)
	return db, dsn
}

func TestMoleSchemaMigrationPG(t *testing.T) {
	base, dsn := openMolePostgresFixture(t)
	for _, shape := range []string{"fresh", "w3b_upgrade"} {
		t.Run(shape, func(t *testing.T) {
			db := migrationNamespace(t, base, dsn, "mole_shape_"+shape)
			if shape == "w3b_upgrade" {
				migrationExec(t, db, schemaSQL+jarvisSchemaSQL+accountSecuritySchemaSQL+terminalPolicySchemaSQL+
					terminalFilePullSchemaSQL+setupSchemaSQL+terminalConfigSchemaSQL+jarvisAgentSchemaSQL+rbacSchemaSQL)
				seedConfigDevice(t, db, "old-mole-fixture")
				migrationAssert(t, db, "no Mole table before upgrade", `SELECT to_regclass('mole_latest') IS NULL`)
			}
			applyPreBatch0Fixture(t, db)
			before := migrationSchemaFingerprint(t, db)
			applyPreBatch0Fixture(t, db)
			if migrationSchemaFingerprint(t, db) != before {
				t.Fatal("repeated migration changed catalog shape")
			}
			migrationAssert(t, db, "no automatic rows", `SELECT (SELECT count(*) FROM mole_latest)=0
				AND (SELECT count(*) FROM mole_device_profiles)=0 AND (SELECT count(*) FROM mole_profile_audit)=0`)
			if shape == "w3b_upgrade" {
				migrationAssert(t, db, "legacy device preserved", `SELECT count(*)=1 FROM devices WHERE id='old-mole-fixture'`)
			}
		})
	}
	for _, drift := range []struct{ name, sql, errorPart string }{
		{"retention", `ALTER TABLE mole_latest DROP CONSTRAINT mole_retention;
			ALTER TABLE mole_latest ADD CONSTRAINT mole_retention CHECK (expires_at>received_at)`, "Mole check"},
		{"cascade", `ALTER TABLE mole_latest_processes DROP CONSTRAINT mole_latest_processes_device_id_group_kind_fkey;
			ALTER TABLE mole_latest_processes ADD FOREIGN KEY(device_id,group_kind) REFERENCES mole_latest(device_id,group_kind) ON DELETE RESTRICT`, "Mole foreign key"},
		{"index", `DROP INDEX mole_latest_purge_idx;
			CREATE INDEX mole_latest_purge_idx ON mole_latest(device_id,purge_after,group_kind)`, "Mole index"},
	} {
		t.Run(drift.name, func(t *testing.T) {
			db := migrationNamespace(t, base, dsn, "mole_drift_"+drift.name)
			applyPreBatch0Fixture(t, db)
			migrationExec(t, db, drift.sql)
			migrationExec(t, db, `DELETE FROM rbac_authority WHERE id=1`)
			var pgErr *pq.Error
			err := initPreBatch0Schema(db)
			if !errors.As(err, &pgErr) || pgErr.Code != "42P16" || !strings.Contains(pgErr.Message, drift.errorPart) {
				t.Fatalf("drift accepted or unexpected error: %v", err)
			}
			migrationAssert(t, db, "combined atomic rollback", `SELECT count(*)=0 FROM rbac_authority`)
		})
	}
}

func TestMoleSchemaPublicACLPG(t *testing.T) {
	base, dsn := openMolePostgresFixture(t)
	db := migrationNamespace(t, base, dsn, "mole_public_acl")
	migrationExec(t, db, `ALTER DEFAULT PRIVILEGES IN SCHEMA mole_public_acl GRANT ALL ON TABLES TO PUBLIC`)
	const tables = `mole_device_profiles, mole_profile_aliases, mole_profile_audit,
		mole_latest, mole_latest_peripherals, mole_latest_processes`
	const assertPublicACL = `SELECT count(*) = 6 AND bool_and(
		has_table_privilege(current_user,c.oid,'SELECT') AND
		$1 = EXISTS (SELECT FROM aclexplode(c.relacl) AS acl WHERE acl.grantee=0))
		FROM pg_class c WHERE c.relnamespace=current_schema()::regnamespace AND c.relkind='r'
		AND c.relname IN ('mole_device_profiles','mole_profile_aliases','mole_profile_audit',
			'mole_latest','mole_latest_peripherals','mole_latest_processes')`

	applyPreBatch0Fixture(t, db)
	migrationAssert(t, db, "default PUBLIC privileges reached a legacy table", `SELECT EXISTS (
		SELECT FROM pg_class c, LATERAL aclexplode(c.relacl) AS acl
		WHERE c.oid='devices'::regclass AND acl.grantee=0 AND acl.privilege_type='SELECT')`)
	migrationAssert(t, db, "fresh Mole tables revoke inherited defaults without removing owner privileges", assertPublicACL, false)

	migrationExec(t, db, `GRANT ALL ON TABLE `+tables+` TO PUBLIC`)
	migrationAssert(t, db, "synthetic direct PUBLIC grants reached all six tables", assertPublicACL, true)
	applyPreBatch0Fixture(t, db)
	migrationAssert(t, db, "repeated migration removes drifted PUBLIC grants", assertPublicACL, false)
}

const moleFixtureDevice = "mole-fixture-device"

func newMoleStoreFixture(t *testing.T, schema string) (*PGStore, *sql.DB) {
	t.Helper()
	db := openVersionedPostgresFixture(t)
	if err := withRBACMutation(t.Context(), db, func(tx *sql.Tx) error { return seedRBACActions(t.Context(), tx) }); err != nil {
		t.Fatal(err)
	}
	seedStep4ManagementAdmin(t, db)
	seedConfigActor(t, db, "mole-fixture-admin", "operator", ScopeRestricted)
	seedConfigActor(t, db, "mole-fixture-viewer", "viewer", ScopeRestricted)
	seedConfigActor(t, db, "mole-fixture-cross", "operator", ScopeRestricted)
	grantFixtureGlobalActions(t, db, "mole-fixture-admin", "device.read", "mole.read", "mole.process.read", "mole.process.manage")
	grantFixtureGlobalActions(t, db, "mole-fixture-viewer", "device.read", "mole.read")
	const project = "mole-fixture-org"
	westNode := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: "west"}})
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Mole synthetic regions',ARRAY['region'])`, project)
	migrationExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	migrationExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES ('region','west') ON CONFLICT DO NOTHING`)
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,'[{"key":"region","value":"west"}]')`, project, westNode)
	role := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Mole other node')`, role)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'device.read'),($1,'mole.read')`, role)
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
		VALUES('mole-fixture-cross',$1,'device_node',$2,$3)`, role, project, westNode)
	seedConfigDevice(t, db, moleFixtureDevice)
	migrationExec(t, db, `UPDATE fleet.devices SET token=repeat('a',64) WHERE id=$1`, moleFixtureDevice)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET device_token=repeat('a',64),approved_at=clock_timestamp()
		WHERE device_id=$1`, moleFixtureDevice)
	migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
		VALUES($1,'region','east','manual')`, moleFixtureDevice)
	return NewPGStore(db), db
}

func moleDBSample(t *testing.T, db *sql.DB) time.Time {
	t.Helper()
	var out time.Time
	if err := db.QueryRowContext(t.Context(), `SELECT date_trunc('milliseconds',clock_timestamp())`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out.UTC()
}

func TestMoleTrustedIngestReplayAndPrivacyPG(t *testing.T) {
	st, db := newMoleStoreFixture(t, "mole_ingest")
	db.SetMaxOpenConns(1)
	ctx := t.Context()
	valid := sha256.Sum256([]byte(strings.Repeat("a", 64)))
	wrong := sha256.Sum256([]byte(strings.Repeat("b", 64)))
	policy := MolePolicy{AllowedPeripheralMask: 7}
	sampled := moleDBSample(t, db)
	zero := moleTestValue(uint16(0))
	in := MoleTelemetryInput{SchemaVersion: 1, Resources: &MoleResources{SampledAt: sampled, Availability: MoleAvailable, CPUBP: zero},
		PowerPeripherals: &MolePowerPeripherals{SampledAt: sampled, PowerAvailability: MoleUnsupported, PeripheralAvailability: MoleAvailable,
			PeripheralChecks: []MolePeripheralCheck{{ClassCode: 1, Count: zero, Result: 1}}},
	}
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, wrong, in, policy); !errors.Is(err, ErrMoleUnauthenticated) {
		t.Fatalf("wrong token: %v", err)
	}
	migrationAssert(t, db, "wrong token zero rows", `SELECT count(*)=0 FROM telemetry.mole_latest`)

	receipt, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy)
	if err != nil || receipt.Duplicate || receipt.ProcessProfile.Mode != MoleProcessOff {
		t.Fatalf("first status: %+v %v", receipt, err)
	}
	migrationAssert(t, db, "real zero, absent kept null", `SELECT cpu_bp=0 AND memory_bp IS NULL AND disk_bp IS NULL
		FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=1`, moleFixtureDevice)
	var received time.Time
	if err := db.QueryRowContext(ctx, `SELECT received_at FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=1`, moleFixtureDevice).Scan(&received); err != nil {
		t.Fatal(err)
	}
	receipt, err = st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy)
	if err != nil || !receipt.Duplicate {
		t.Fatalf("exact replay: %+v %v", receipt, err)
	}
	migrationAssert(t, db, "replay did not extend data", `SELECT received_at=$2 AND expires_at=$2::timestamptz+interval '24 hours'
		FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=1`, moleFixtureDevice, received)
	in.Desktop = &MoleDesktop{SampledAt: sampled, Availability: MoleAvailable, LockState: moleTestValue(uint8(1)), AssistState: moleTestValue(uint8(1))}
	in.Resources.CPUBP = moleTestValue(uint16(1))
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy); !errors.Is(err, ErrMoleConflict) {
		t.Fatalf("same sample different content: %v", err)
	}
	in.Resources.SampledAt = sampled.Add(time.Millisecond)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy); !errors.Is(err, ErrMoleRateLimited) {
		t.Fatalf("resource interval: %v", err)
	}
	in.Resources.SampledAt = sampled.Add(-time.Millisecond)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy); !errors.Is(err, ErrMoleConflict) {
		t.Fatalf("older resource sample: %v", err)
	}

	migrationAssert(t, db, "invalid mixed frames did not write fresh desktop", `SELECT count(*)=0 FROM telemetry.mole_latest WHERE group_kind=3`)
	in.Resources.SampledAt, in.Resources.CPUBP = sampled, zero
	receipt, err = st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy)
	if err != nil || receipt.Duplicate {
		t.Fatalf("duplicate plus a new group must apply exactly once: %+v %v", receipt, err)
	}
	migrationAssert(t, db, "mixed successful frame preserved duplicate times", `SELECT received_at=$2
		FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=1`, moleFixtureDevice, received)

	snapshot, err := st.ReadMole(ctx, "mole-fixture-viewer", moleFixtureDevice, policy)
	if err != nil || snapshot.Desktop.Values.AssistState != "unknown" || snapshot.Desktop.Values.LockState != "locked" ||
		snapshot.PowerPeripherals.Power.Availability != "unsupported" || snapshot.PowerPeripherals.Peripherals.Availability != "available" ||
		snapshot.Resources.Values.CPUBP == nil || *snapshot.Resources.Values.CPUBP != 0 {
		t.Fatalf("projected snapshot: %+v %v", snapshot, err)
	}
	if _, err := st.ReadMoleProcesses(ctx, "mole-fixture-viewer", moleFixtureDevice, policy); !errors.Is(err, ErrMoleForbidden) {
		t.Fatalf("viewer read process detail: %v", err)
	}
	if _, err := st.ReadMole(ctx, "mole-fixture-cross", moleFixtureDevice, policy); !errors.Is(err, ErrMoleNotFound) {
		t.Fatalf("cross-scope: %v", err)
	}

	// A device credential replacement at the same approved_at cannot revive
	// pre-existing evidence or its replay state.
	migrationExec(t, db, `UPDATE fleet.devices SET token=repeat('b',64) WHERE id=$1`, moleFixtureDevice)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET device_token=repeat('b',64) WHERE device_id=$1`, moleFixtureDevice)
	migrationAssert(t, db, "replacement removed evidence", `SELECT count(*)=0 FROM telemetry.mole_latest`)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, valid, in, policy); !errors.Is(err, ErrMoleUnauthenticated) {
		t.Fatalf("old token survived reissue: %v", err)
	}
	in.Resources.SampledAt = moleDBSample(t, db)
	in.PowerPeripherals, in.Desktop = nil, nil
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, wrong, in, policy); err != nil {
		t.Fatalf("new credentials cannot collect: %v", err)
	}
	migrationExec(t, db, `UPDATE telemetry.mole_latest SET sampled_at=received_at-interval '24 hours',
		received_at=received_at-interval '24 hours',purge_after=received_at-interval '1 hour',expires_at=received_at
		WHERE device_id=$1`, moleFixtureDevice)
	unknown, err := st.ReadMole(ctx, "mole-fixture-viewer", moleFixtureDevice, policy)
	if err != nil || unknown.Resources.Availability != "unknown" {
		t.Fatalf("expired snapshot visible: %+v %v", unknown, err)
	}
	if n, err := st.PurgeMoleTelemetry(ctx, 100); err != nil || n != 1 {
		t.Fatalf("purge count %d %v", n, err)
	}
}

func TestMoleProcessConsentAndOwnerChangePG(t *testing.T) {
	st, db := newMoleStoreFixture(t, "mole_process")
	ctx := t.Context()
	policy := MolePolicy{ProcessEnabled: true, AliasCatalog: map[uint16]string{1: "approved scanner", 2: "approved helper"}}
	const admin = "mole-fixture-admin"
	token := sha256.Sum256([]byte(strings.Repeat("a", 64)))
	mutate := func(ctx context.Context, input MoleProcessProfileUpdate) (MoleProcessProfile, error) {
		return st.UpdateMoleProcessProfile(ctx, admin, moleFixtureDevice, input, policy)
	}
	profile, err := mutate(ctx, MoleProcessProfileUpdate{Mode: MoleProcessOff})
	if err != nil || profile.Revision != 0 || profile.Mode != MoleProcessOff {
		t.Fatalf("initial off: %+v %v", profile, err)
	}
	migrationAssert(t, db, "off no-op no audit", `SELECT count(*)=0 FROM telemetry.mole_profile_audit`)
	if err := st.WithScopeAuthorityContext(ctx, true, func(held context.Context) {
		profile, err = mutate(held, MoleProcessProfileUpdate{Mode: MoleProcessAliases, AliasIDs: []uint16{2, 1}})
	}); err != nil {
		t.Fatal(err)
	}
	if err != nil || profile.Revision != 1 || !slices.Equal(profile.AliasIDs, []uint16{1, 2}) {
		t.Fatalf("explicit consent: %+v %v", profile, err)
	}
	in := MoleTelemetryInput{SchemaVersion: 1, Processes: &MoleProcesses{SampledAt: moleDBSample(t, db),
		Availability: MoleAvailable, ProfileRevision: 1, ManagedCount: moleTestValue(uint16(2)),
		Rows: []MoleProcessRow{{AppAliasID: 1, State: 1}, {AppAliasID: 2, State: 1, CPU: moleTestValue(uint8(4))}}}}
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, in, policy); err != nil {
		t.Fatal(err)
	}
	result, err := st.ReadMoleProcesses(ctx, admin, moleFixtureDevice, policy)
	if err != nil || result.Availability != "available" || len(result.Rows) != 2 ||
		result.Rows[0].Alias != "approved helper" || result.Rows[0].CPU != "80-100" ||
		result.Rows[1].Alias != "approved scanner" || result.Rows[1].CPU != "" {
		t.Fatalf("allowlisted ranked process snapshot: %+v %v", result, err)
	}
	raw, err := json.Marshal(result)
	if err != nil || strings.Contains(string(raw), "profile_revision") || strings.Contains(string(raw), "app_path") {
		t.Fatalf("unexpected process contract %s %v", raw, err)
	}

	// Force an audit failure: the revision, allowlist and previous snapshot
	// must all be preserved by rollback.
	migrationExec(t, db, `ALTER TABLE telemetry.mole_profile_audit ADD CONSTRAINT mole_audit_fixture_failure CHECK (new_revision<>2)`)
	if _, err := mutate(ctx, MoleProcessProfileUpdate{ExpectedRevision: 1, Mode: MoleProcessOff}); err == nil {
		t.Fatal("audit failure did not abort profile write")
	}
	migrationAssert(t, db, "revoke rolled back", `SELECT profile_revision=1 AND process_mode=2
		AND (SELECT count(*) FROM telemetry.mole_latest_processes)=2 FROM telemetry.mole_device_profiles WHERE device_id=$1`, moleFixtureDevice)
	migrationExec(t, db, `ALTER TABLE telemetry.mole_profile_audit DROP CONSTRAINT mole_audit_fixture_failure`)

	// A pending upload and the revoke may linearize in either order. After
	// both return, no process row or reusable authorization may remain.
	db.SetMaxOpenConns(3)
	var wg sync.WaitGroup
	start := make(chan struct{})
	var hitErr, revokeErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, hitErr = st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, in, policy)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, revokeErr = mutate(ctx, MoleProcessProfileUpdate{ExpectedRevision: 1, Mode: MoleProcessOff})
	}()
	close(start)
	wg.Wait()
	if revokeErr != nil || hitErr != nil && !errors.Is(hitErr, ErrMoleForbidden) {
		t.Fatalf("revoke/read ordering %v %v", revokeErr, hitErr)
	}
	migrationAssert(t, db, "revoke clears stored captures", `SELECT (SELECT count(*) FROM telemetry.mole_latest_processes)=0
		AND (SELECT count(*) FROM telemetry.mole_latest WHERE group_kind=4)=0
		AND (SELECT count(*) FROM telemetry.mole_profile_aliases)=0
		AND (SELECT count(*) FROM telemetry.mole_profile_audit)=2`)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, in, policy); !errors.Is(err, ErrMoleForbidden) {
		t.Fatalf("revoke permitted old revision: %v", err)
	}

	profile, err = mutate(ctx, MoleProcessProfileUpdate{ExpectedRevision: 2, Mode: MoleProcessCountsOnly})
	if err != nil || profile.Revision != 3 {
		t.Fatalf("approved counts only: %+v %v", profile, err)
	}
	in.Processes.ProfileRevision = 3
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, in, policy); !errors.Is(err, ErrMoleForbidden) {
		t.Fatalf("counts only accepted rows: %v", err)
	}
	in.Processes.Rows = nil
	in.Processes.ManagedCount = moleTestValue(uint16(0))
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, in, policy); err != nil {
		t.Fatal(err)
	}

	migrationExec(t, db, `UPDATE fleet.device_labels SET value='west' WHERE device_id=$1 AND key='region'`, moleFixtureDevice)
	migrationExec(t, db, `UPDATE fleet.device_labels SET value='east' WHERE device_id=$1 AND key='region'`, moleFixtureDevice)
	profile, err = st.ReadMoleProcessProfile(ctx, admin, moleFixtureDevice, policy)
	if err != nil || profile.Mode != MoleProcessOff || profile.Revision != 4 || len(profile.AliasIDs) != 0 {
		t.Fatalf("changed ownership revived consent: %+v %v", profile, err)
	}
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, in, policy); !errors.Is(err, ErrMoleForbidden) {
		t.Fatalf("changed ownership permits previous report: %v", err)
	}
	migrationAssert(t, db, "owner transition clears process capture", `SELECT count(*)=0 FROM telemetry.mole_latest WHERE group_kind=4`)
}

func TestMoleSetupEnrollmentLinkPG(t *testing.T) {
	st, db := newMoleStoreFixture(t, "mole_setup_link")
	ctx := t.Context()
	const installer = "mole-setup-fixture"
	const codeID = "51561903-4d9e-460b-a6d4-ae9e5a3e1111"
	const fileID = "51561903-4d9e-460b-a6d4-ae9e5a3e1112"
	const sessionID = "51561903-4d9e-460b-a6d4-ae9e5a3e1113"
	migrationExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash,key_origin,revoked)
		VALUES($1,repeat('b',64),'setup_session',true)`, installer)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET installer_key_id=$2 WHERE device_id=$1`, moleFixtureDevice, installer)
	report := MoleTelemetryInput{SchemaVersion: 1, Resources: &MoleResources{
		SampledAt: moleDBSample(t, db), Availability: MoleAvailable, CPUBP: moleTestValue(uint16(0))}}
	token := sha256.Sum256([]byte(strings.Repeat("a", 64)))
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, report, MolePolicy{}); !errors.Is(err, ErrMoleUnauthenticated) {
		t.Fatalf("a setup credential with no approved session must be denied: %v", err)
	}
	migrationExec(t, db, `INSERT INTO fleet.setup_codes(code_id,pepper_key_id,code_digest,issuer_id,project_id,org_node_id,
			org_path,kit_mode,approval_mode,max_uses)
		VALUES($1,'fixture',decode(repeat('ab',32),'hex'),'fixture-owner','fixture-project',
			repeat('a',64),'[{"key":"region","value":"fixture"}]'::jsonb,'single','manual',1)`, codeID)
	migrationExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,
		storage_mode,owner_user_id,scope_mode,purpose,platform,artifact_version,setup_only)
		VALUES($1,'mole-fixture.apk',1,'apk',repeat('a',64),'fixture','local','fixture-owner',
			'global_shared','installer_bundle','android','fixture',true)`, fileID)
	migrationExec(t, db, `INSERT INTO fleet.setup_code_kits(code_id,platform,file_id,file_sha256,file_size,artifact_version,file_updated_at)
		VALUES($1,'android',$2,repeat('a',64),1,'fixture',clock_timestamp())`, codeID, fileID)
	migrationExec(t, db, `INSERT INTO fleet.setup_install_sessions(install_session_id,redeem_request_id,redeem_request_sha256,
		code_id,platform,file_id,stage,created_at,updated_at,expires_at,credential_deadline,device_id,enrollment_id,installer_key_id,approved_at)
		SELECT $1,gen_random_uuid(),decode(repeat('ab',32),'hex'),$2,'android',$3,'pending',clock_timestamp(),clock_timestamp(),
			clock_timestamp()+interval '5 minutes',clock_timestamp()+interval '10 minutes',e.device_id,e.id,e.installer_key_id,NULL
		FROM fleet.device_enrollments e WHERE e.device_id=$4`, sessionID, codeID, fileID, moleFixtureDevice)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, report, MolePolicy{}); !errors.Is(err, ErrMoleUnauthenticated) {
		t.Fatalf("an unapproved setup link must be denied: %v", err)
	}
	migrationAssert(t, db, "no trusted samples before approved link", `SELECT count(*)=0 FROM telemetry.mole_latest`)
	migrationExec(t, db, `UPDATE fleet.setup_install_sessions SET approved_at=clock_timestamp() WHERE install_session_id=$1`, sessionID)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, report, MolePolicy{}); err != nil {
		t.Fatalf("correct approved setup link rejected: %v", err)
	}
	migrationExec(t, db, `UPDATE fleet.setup_install_sessions SET device_id='another-synthetic-device' WHERE install_session_id=$1`, sessionID)
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, report, MolePolicy{}); !errors.Is(err, ErrMoleUnauthenticated) {
		t.Fatalf("an approved setup link for another device must be denied: %v", err)
	}
	snapshot, err := st.ReadMole(ctx, "mole-fixture-viewer", moleFixtureDevice, MolePolicy{})
	if err != nil || snapshot.Resources.Availability != "unknown" {
		t.Fatalf("invalid current setup linkage disclosed an old sample: %+v %v", snapshot, err)
	}
}

func TestMoleHealthProjectionPolicyAndRecoveryCutoffPG(t *testing.T) {
	st, db := newMoleStoreFixture(t, "mole_projection")
	ctx := t.Context()
	const viewer = "mole-fixture-viewer"
	migrationExec(t, db, `INSERT INTO telemetry.mole_device_profiles(device_id,profile_revision,enrollment_id,
		enrollment_approved_at,process_mode,required_peripheral_mask)
		SELECT device_id,1,id,approved_at,0,1 FROM fleet.device_enrollments WHERE device_id=$1`, moleFixtureDevice)
	sample := moleDBSample(t, db)
	zero := moleTestValue(uint16(0))
	report := MoleTelemetryInput{
		SchemaVersion: 1,
		Resources:     &MoleResources{SampledAt: sample, Availability: MoleAvailable, CPUBP: zero, MemoryBP: zero, DiskBP: zero},
		PowerPeripherals: &MolePowerPeripherals{SampledAt: sample, PowerAvailability: MoleUnsupported,
			PeripheralAvailability: MoleAvailable, PeripheralChecks: []MolePeripheralCheck{{ClassCode: 1, Result: 3}}},
	}
	token := sha256.Sum256([]byte(strings.Repeat("a", 64)))
	allowed := MolePolicy{AllowedPeripheralMask: 1}
	if _, err := st.IngestMoleTelemetry(ctx, moleFixtureDevice, token, report, allowed); err != nil {
		t.Fatal(err)
	}
	project := func(policy MolePolicy, grade, freshness string) MoleSnapshot {
		t.Helper()
		snapshot, err := st.ReadMole(ctx, viewer, moleFixtureDevice, policy)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := st.beginJarvisAgentWork(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		worker, err := ReadMoleSummaryTx(ctx, tx, viewer, moleFixtureDevice, policy)
		if err != nil || worker == nil {
			t.Fatalf("Mole summary: %+v %v", worker, err)
		}
		if snapshot.Health.HealthGrade != grade || snapshot.Health.Freshness != freshness ||
			worker.HealthGrade != grade || worker.Freshness != freshness || !slices.Equal(worker.ReasonCodes, snapshot.Health.ReasonCodes) {
			t.Fatalf("HTTP and Worker diverged: %+v %+v", snapshot.Health, worker)
		}
		body, err := json.Marshal(worker)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil || len(fields) != 3 ||
			fields["health_grade"] == nil || fields["freshness"] == nil || fields["reason_codes"] == nil {
			t.Fatalf("unexpected C-8 fields: %s %v", body, err)
		}
		if denied, err := ReadMoleSummaryTx(ctx, tx, "mole-fixture-cross", moleFixtureDevice, policy); err != nil || denied != nil {
			t.Fatalf("cross-scope summary: %+v %v", denied, err)
		}
		return snapshot
	}
	failed := project(allowed, "degraded", "fresh")
	if failed.Health.Score == nil || *failed.Health.Score != 69 || failed.PowerPeripherals.Peripherals.Values.Checks == nil {
		t.Fatalf("allowed required peripheral did not contribute: %+v", failed)
	}
	shrunk := project(MolePolicy{}, "watch", "partial")
	if shrunk.Health.Score == nil || *shrunk.Health.Score != 89 ||
		shrunk.PowerPeripherals.Peripherals.Values.Checks == nil || len(*shrunk.PowerPeripherals.Peripherals.Values.Checks) != 0 {
		t.Fatalf("withdrawn peripheral category still projected: %+v", shrunk)
	}

	backdate := func(interval string) {
		t.Helper()
		migrationExec(t, db, `UPDATE telemetry.mole_latest SET sampled_at=sampled_at-$2::interval,
			received_at=received_at-$2::interval, purge_after=purge_after-$2::interval, expires_at=expires_at-$2::interval
			WHERE device_id=$1`, moleFixtureDevice, interval)
	}
	backdate("11 minutes")
	stale := project(allowed, "stale", "stale")
	if stale.Health.Score != nil || stale.Resources.SampledAt == nil || stale.Resources.Values.CPUBP != nil ||
		stale.PowerPeripherals.Peripherals.Values.Checks != nil {
		t.Fatalf("stale snapshot disclosed values or lost observation time: %+v", stale)
	}
	backdate("24 hours")
	expired := project(allowed, "insufficient_data", "unknown")
	if expired.Resources.SampledAt != nil || expired.Resources.ReceivedAt != nil || expired.Resources.Values.CPUBP != nil {
		t.Fatalf("unpurged restored snapshot crossed logical expiry: %+v", expired)
	}
	if n, err := st.PurgeMoleTelemetry(ctx, 100); err != nil || n != 2 {
		t.Fatalf("recovery purge count %d %v", n, err)
	}
	migrationAssert(t, db, "purge cleared peripheral children", `SELECT count(*)=0 FROM telemetry.mole_latest_peripherals`)
}
