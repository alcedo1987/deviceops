//go:build integration

package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openPhase1EnrollmentPG(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("DEVICEOPS_PHASE1_TEST_DSN")
	if dsn == "" {
		t.Skip("DEVICEOPS_PHASE1_TEST_DSN not set; isolated PostgreSQL approval fixture not run")
	}
	// This fixture performs DDL. Accept only a dedicated database over a
	// Unix socket in a temporary directory, never a network or business DSN.
	settings := make(map[string]string)
	for _, part := range strings.Fields(dsn) {
		key, value, ok := strings.Cut(part, "=")
		if !ok || value == "" || settings[key] != "" {
			t.Fatal("invalid isolated PostgreSQL fixture connection parameters")
		}
		switch key {
		case "host", "port", "dbname", "user":
		case "sslmode":
			if value != "disable" {
				t.Fatal("isolated fixture requires sslmode=disable")
			}
		default:
			t.Fatal("unexpected PostgreSQL fixture connection parameter")
		}
		settings[key] = value
	}
	if settings["dbname"] != "deviceops_phase1_test" || settings["port"] == "" || settings["user"] == "" {
		t.Fatal("use a dedicated deviceops_phase1_test database and explicit fixture user and port")
	}
	socket := filepath.Clean(settings["host"])
	if strings.ContainsAny(socket, ",\\'\"") || (!strings.HasPrefix(socket, "/private/tmp/") &&
		!strings.HasPrefix(socket, "/tmp/") && !strings.HasPrefix(socket, filepath.Clean(os.TempDir())+string(os.PathSeparator))) {
		t.Fatal("fixture requires a Unix socket under a temporary directory")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var isolated bool
	err = db.QueryRowContext(t.Context(), `
		SELECT current_database()='deviceops_phase1_test' AND inet_server_addr() IS NULL AND current_schema()='public'
			AND NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') AND schemaname NOT LIKE 'pg_%')`).Scan(&isolated)
	if err != nil || !isolated {
		t.Fatalf("refusing to initialize a nonempty or nonlocal fixture database: %v", err)
	}
	return db
}

func TestJarvisPhase1EnrollmentApprovalPG(t *testing.T) {
	db := openPhase1EnrollmentPG(t)
	ctx := t.Context()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO fleet.enrollment_installer_keys(id, secret_hash) VALUES('fixture', 'fixture')`)
	insertPending := func(id, site string) {
		t.Helper()
		exec(`INSERT INTO fleet.device_enrollments
			(device_id, hardware_fingerprint_hash, installer_key_id, status, short_code, hostname, label_key, label_value,
			 target_org_project_id, target_org_labels)
			VALUES($1, 'fixture-fingerprint', 'fixture', 'pending', 'FIXTURE', $1, 'site', $2::text,
			 'fixture-project',jsonb_build_array(jsonb_build_object('key','site','value',$2::text)))`, id, site)
	}
	exec(`INSERT INTO fleet.device_enrollments
		(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,hostname,label_key,label_value)
		VALUES('legacy','fixture-fingerprint','fixture','pending','FIXTURE','legacy','site','A')`)
	for range 2 {
		if err := InitSchema(db); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO iam.users(id, username, password_hash, role, scope_mode, principal_kind) VALUES
		('op-a','operator-a','fixture','operator','restricted','human'),
		('op-a2','operator-a2','fixture','operator','restricted','human'),
		('op-b','operator-b','fixture','operator','restricted','human'),
		('admin','admin','fixture','admin','global','human'),
		('viewer','viewer','fixture','viewer','restricted','human'),
		('no-scope','no-scope','fixture','operator','restricted','human');
		INSERT INTO fleet.label_keys(key, kind, controlled) VALUES ('site','dimension',true), ('area','dimension',true);
		INSERT INTO fleet.label_values(key, value) VALUES
			('site','A'),('site','B'),('area','same'),('area','device-bound'),('area','controlled-only');
		INSERT INTO fleet.projects(id,display_name,dimensions) VALUES ('fixture-project','Fixture',ARRAY['site','area']);`)
	st := NewPGStore(db)
	target := func(site, area string) *EnrollmentOrganization {
		return &EnrollmentOrganization{ProjectID: "fixture-project", Path: []LabelValue{
			{Key: "site", Value: site}, {Key: "area", Value: area},
		}}
	}
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]string{}
	for _, site := range []string{"A", "B"} {
		path := target(site, "same").Path
		for _, part := range [][]LabelValue{path[:1], path} {
			if _, _, err := st.RegisterOrganizationPath(ctx, "fixture-project", part); err != nil {
				t.Fatal(err)
			}
		}
		nodes[site] = OrganizationNodeID("fixture-project", path[:1])
	}
	actions := []string{"enrollment.read", "enrollment.approve", "device.read"}
	operator := grantJarvisPGRole(t, db, "op-a", "fixture-project", nodes["A"], true, actions...)
	bindJarvisPGRole(t, db, "op-a2", operator, "fixture-project", nodes["A"], true)
	bindJarvisPGRole(t, db, "op-b", operator, "fixture-project", nodes["B"], true)
	bindJarvisPGRole(t, db, "admin", operator, "", "", false)
	grantJarvisPGRole(t, db, "viewer", "fixture-project", nodes["A"], true, "enrollment.read")
	pending := ScopedEnrollmentFilter{
		EnrollmentFilter: EnrollmentFilter{Status: EnrollmentStatusPending}, Page: 1, PageSize: 10,
	}
	page, err := st.ListScopedEnrollments(ctx, "op-a", pending)
	if err != nil || page.Total != 0 {
		t.Fatalf("an unclassified historical label conferred device-node authority: %+v, error %v", page, err)
	}
	page, err = st.ListScopedEnrollments(ctx, "admin", pending)
	if err != nil || page.Total != 1 || len(page.Records) != 1 || page.Records[0].DeviceID != "legacy" ||
		page.Records[0].TargetOrg != nil || page.Records[0].DeviceToken != "" {
		t.Fatalf("historical unclassified row lost after migration: %+v, error %v", page, err)
	}
	exec(`UPDATE fleet.device_enrollments SET target_org_project_id='fixture-project',
		target_org_labels='[{"key":"site","value":"A"}]' WHERE device_id='legacy'`)
	page, err = st.ListScopedEnrollments(ctx, "op-a", pending)
	if err != nil || page.Total != 1 || len(page.Records) != 1 || page.Records[0].TargetOrg == nil ||
		page.Records[0].TargetOrg.NodeID != nodes["A"] || page.Records[0].HardwareFingerprintHash != "" ||
		page.Records[0].DeviceToken != "" {
		t.Fatalf("explicit organization did not project the pending row correctly: %+v, error %v", page, err)
	}

	if _, err := st.ListScopedEnrollments(ctx, "no-scope", ScopedEnrollmentFilter{}); !errors.Is(err, ErrEnrollmentForbidden) {
		t.Fatalf("empty scope was not refused: %v", err)
	}

	insertPending("hidden", "B")
	insertPending("rollback", "A")
	insertPending("race", "A")
	approve := func(actor, id, code string, org *EnrollmentOrganization) (int, error) {
		return st.ApproveEnrollmentsScoped(ctx, actor, EnrollmentSelector{DeviceIDs: []string{id}, ShortCode: code}, org)
	}
	requireRefusal := func(actor, id, code string, org *EnrollmentOrganization, expected error) {
		t.Helper()
		if n, err := approve(actor, id, code, org); n != 0 || !errors.Is(err, expected) {
			t.Fatalf("approval %s by %s: count=%d err=%v, want %v", id, actor, n, err, expected)
		}
	}
	requireRefusal("viewer", "legacy", "FIXTURE", nil, ErrEnrollmentForbidden)
	requireRefusal("op-a", "hidden", "WRONG", target("A", "same"), ErrEnrollmentForbidden)
	requireRefusal("op-a", "hidden", "FIXTURE", target("A", "same"), ErrEnrollmentForbidden)
	requireRefusal("op-a", "legacy", "WRONG", target("A", "same"), ErrEnrollmentStateChanged)
	requireRefusal("op-a", "legacy", "FIXTURE", target("B", "same"), ErrEnrollmentForbidden)
	requireRefusal("op-a", "legacy", "FIXTURE", target("A", "unregistered"), ErrEnrollmentOrgInvalid)
	requireRefusal("op-a", "legacy", "FIXTURE", target("A", "controlled-only"), ErrEnrollmentOrgInvalid)

	if n, err := st.ApproveEnrollmentsScoped(ctx, "op-a", EnrollmentSelector{DeviceIDs: []string{"legacy", "hidden"}}, nil); n != 0 ||
		!errors.Is(err, ErrEnrollmentForbidden) {
		t.Fatalf("mixed-source selection: count=%d err=%v", n, err)
	}
	if n, err := approve("op-a", "legacy", "FIXTURE", target("A", "same")); n != 1 || err != nil {
		t.Fatalf("valid override: count=%d err=%v", n, err)
	}
	var token, state, actorName string
	var audited bool
	err = db.QueryRowContext(ctx, `
		SELECT d.token, e.status, a.actor_username,
			a.old_org @> '{"path":[{"key":"site","value":"A"}]}'::jsonb
			AND a.new_org @> '{"project_id":"fixture-project","path":[{"key":"area","value":"same"}]}'::jsonb
			AND NOT (a.new_org::text LIKE '%FIXTURE%' OR a.new_org::text LIKE '%'||d.token||'%')
		FROM fleet.devices d JOIN fleet.device_enrollments e ON e.device_id=d.id
		JOIN fleet.device_enrollment_approval_audit a ON a.enrollment_id=e.id
		WHERE d.id='legacy' AND d.token=e.device_token
			AND e.label_key='area' AND e.label_value='same' AND e.target_org_project_id='fixture-project'
			AND (SELECT COUNT(*) FROM fleet.device_labels WHERE device_id=d.id AND source='enroll' AND locked)=2`).
		Scan(&token, &state, &actorName, &audited)
	if err != nil || token == "" || state != EnrollmentStatusActive || actorName != "operator-a" || !audited {
		t.Fatalf("atomic approval missing a record, device credential, labels or safe audit: %v", err)
	}

	insertPending("derived", "A")
	exec(`UPDATE fleet.device_labels SET value='device-bound' WHERE device_id='legacy' AND key='area'`)
	if n, err := approve("op-a", "derived", "", target("A", "device-bound")); n != 1 || err != nil {
		t.Fatalf("device-derived B-1 path: count=%d error=%v", n, err)
	}
	exec(`UPDATE fleet.device_labels SET value='same' WHERE device_id='legacy' AND key='area'`)

	insertPending("preserve-labels", "A")
	exec(`UPDATE fleet.device_enrollments SET label_key='area',label_value='same',target_org_project_id=NULL,target_org_labels=NULL
			WHERE device_id='preserve-labels';
		INSERT INTO fleet.devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
			VALUES ('preserve-labels','fixture','fixture','','offline',NOW(),'','{}',NOW(),'{}');
		INSERT INTO fleet.device_labels (device_id,key,value,source,locked) VALUES
			('preserve-labels','area','same','enroll',true),('preserve-labels','other','retained','manual',false);`)
	prefix := &EnrollmentOrganization{ProjectID: "fixture-project", Path: []LabelValue{{Key: "site", Value: "A"}}}
	if n, err := approve("admin", "preserve-labels", "", prefix); n != 1 || err != nil {
		t.Fatalf("override with unclassified old project: count=%d error=%v", n, err)
	}
	var preserved bool
	err = db.QueryRowContext(ctx, `SELECT COUNT(*)=3 FROM fleet.device_labels WHERE device_id='preserve-labels'
		AND ((key='site' AND value='A') OR (key='area' AND value='same') OR (key='other' AND value='retained'))`).Scan(&preserved)
	if err != nil || !preserved {
		t.Fatalf("override removed labels with unproven project ownership: %v", err)
	}

	exec(`ALTER TABLE fleet.device_enrollment_approval_audit ADD CONSTRAINT reject_rollback_fixture CHECK (device_id <> 'rollback')`)
	if n, err := approve("op-a", "rollback", "", target("A", "same")); n != 0 || err == nil {
		t.Fatalf("audit failure did not fail approval: count=%d err=%v", n, err)
	}
	var unchanged bool
	err = db.QueryRowContext(ctx, `
		SELECT e.status='pending' AND e.device_token IS NULL AND e.target_org_project_id='fixture-project'
			AND e.target_org_labels='[{"key":"site","value":"A"}]'::jsonb
			AND NOT EXISTS(SELECT 1 FROM fleet.devices d WHERE d.id=e.device_id)
			AND NOT EXISTS(SELECT 1 FROM fleet.device_labels l WHERE l.device_id=e.device_id)
			AND NOT EXISTS(SELECT 1 FROM fleet.device_enrollment_approval_audit a WHERE a.enrollment_id=e.id)
		FROM fleet.device_enrollments e WHERE e.device_id='rollback'`).Scan(&unchanged)
	if err != nil || !unchanged {
		t.Fatalf("audit failure left partial changes: %v", err)
	}

	type approvalResult struct {
		n   int
		err error
	}
	start := make(chan struct{})
	results := make(chan approvalResult, 2)
	for _, actor := range []string{"op-a", "op-a2"} {
		go func() {
			<-start
			n, err := approve(actor, "race", "", target("A", "same"))
			results <- approvalResult{n, err}
		}()
	}
	close(start)
	success, stale := 0, 0
	for range 2 {
		result := <-results
		switch {
		case result.n == 1 && result.err == nil:
			success++
		case result.n == 0 && errors.Is(result.err, ErrEnrollmentStateChanged):
			stale++
		default:
			t.Fatalf("unexpected concurrent approval result: %+v", result)
		}
	}
	var audits int
	err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fleet.device_enrollment_approval_audit WHERE device_id='race'`).Scan(&audits)
	if err != nil || success != 1 || stale != 1 || audits != 1 {
		t.Fatalf("concurrent approvals: success=%d stale=%d audit rows=%d error=%v", success, stale, audits, err)
	}

	exec(`UPDATE fleet.device_labels SET value='B' WHERE device_id='legacy' AND key='site'`)
	page, err = st.ListScopedEnrollments(ctx, "op-b", ScopedEnrollmentFilter{
		EnrollmentFilter: EnrollmentFilter{Status: EnrollmentStatusActive, DeviceID: "legacy"},
	})
	if err != nil || page.Total != 1 || len(page.Records) != 1 || page.Records[0].TargetOrg != nil ||
		page.Records[0].LabelKey != "" || page.Records[0].LabelValue != "" || !page.Records[0].DeviceVisible {
		t.Fatalf("current-scope read leaked the formerly approved target: %+v, error %v", page, err)
	}
	page, err = st.ListScopedEnrollments(ctx, "op-b", ScopedEnrollmentFilter{
		EnrollmentFilter: EnrollmentFilter{Status: EnrollmentStatusActive, DeviceID: "legacy", LabelKey: "area", LabelValue: "same"},
	})
	if err != nil || page.Total != 0 || page.Counts[EnrollmentStatusActive] != 0 {
		t.Fatalf("filter leaked a hidden former target: %+v, error %v", page, err)
	}
	page, err = st.ListScopedEnrollments(ctx, "op-a", ScopedEnrollmentFilter{
		EnrollmentFilter: EnrollmentFilter{Status: EnrollmentStatusActive},
		OrgNodeID:        OrganizationNodeID("fixture-project", target("B", "same").Path),
	})
	if err != nil || page.Total != 0 || page.Counts[EnrollmentStatusActive] != 0 {
		t.Fatalf("forbidden sibling node leaked through scope: %+v, error %v", page, err)
	}

	exec(`INSERT INTO fleet.device_enrollments
		(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,label_key,label_value,target_org_project_id,target_org_labels)
		SELECT 'count-'||i,'fixture','fixture','pending','FIXTURE','site',zone,'fixture-project',
			jsonb_build_array(jsonb_build_object('key','site','value',zone))
		FROM (SELECT i,CASE WHEN i<=510 THEN 'A' ELSE 'B' END AS zone FROM generate_series(1,520) i) seed`)
	page, err = st.ListScopedEnrollments(ctx, "viewer", ScopedEnrollmentFilter{
		EnrollmentFilter: EnrollmentFilter{Status: EnrollmentStatusPending}, Query: "count-", Page: 51, PageSize: 10,
	})
	if err != nil || page.Total != 510 || len(page.Records) != 10 || page.Counts[EnrollmentStatusPending] != 510 {
		t.Fatalf("pending counts and pagination must use full authorized selection: %+v, error %v", page, err)
	}

	exec(`DELETE FROM iam.rbac_bindings WHERE user_id='op-a'`)
	requireRefusal("op-a", "rollback", "", nil, ErrEnrollmentForbidden)
}
