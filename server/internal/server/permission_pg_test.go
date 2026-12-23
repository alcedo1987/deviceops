//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/tasks"
)

func TestP001PGScopeRecheck(t *testing.T) {
	root := os.Getenv("DEVICEOPS_RECOVERY_TEST_ROOT")
	if root == "" {
		t.Skip("disposable PostgreSQL cluster required")
	}
	dsn, err := labrecovery.DSN(root)
	if err != nil {
		t.Fatal(err)
	}
	dsn = strings.Replace(dsn, "dbname=deviceops_e2e", "dbname=deviceops_p001_scope", 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	open := func() *sql.DB {
		t.Helper()
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		var isolated bool
		err = db.QueryRowContext(ctx, `SELECT current_database()='deviceops_p001_scope'
			AND current_user='deviceops_lab_app' AND inet_server_addr() IS NULL
			AND current_setting('listen_addresses')='' AND NOT rolsuper
			FROM pg_roles WHERE rolname=current_user`).Scan(&isolated)
		if err != nil || !isolated {
			t.Fatalf("unsafe PG fixture: %v", err)
		}
		return db
	}
	db, other := open(), open()
	var empty bool
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&empty); err != nil || !empty {
		t.Fatalf("PG fixture must be empty: %v", err)
	}
	if err := store.InitSchema(db); err != nil {
		t.Fatal(err)
	}
	if err := store.InitSchema(db); err != nil {
		t.Fatal("schema must be idempotent:", err)
	}

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('p001-key','fixture')`)
	a, b := "mac-"+strings.Repeat("a", 64), "mac-"+strings.Repeat("b", 64)
	for _, id := range []string{a, b} {
		exec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
			VALUES($1,'synthetic','lab','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, id)
		exec(`INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,platform,device_token)
			VALUES($1,$2,'p001-key','active','fixture','mac',$2)`, id, hashToken(id))
	}
	exec(`INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'region','A'),($2,'region','B')`, a, b)
	st, peer := store.NewPGStore(db), store.NewPGStore(other)
	for _, u := range []store.User{
		{ID: "pa", Username: "pa", Role: "admin", ScopeMode: store.ScopeGlobal},
		{ID: "po", Username: "po", Role: "operator", Regions: []string{"A"}},
	} {
		if err := st.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateToken(store.AuthToken{UserID: u.ID, TokenHash: hashBearerToken(u.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	jobs := labrecovery.NewJobs(db)
	if err := jobs.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	ledger, err := tasks.NewLabRecoveryStore(db, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now()
	for i, id := range []string{a, b} {
		if err := st.CreateFaultLog(device.FaultLog{ID: "p001-log-" + id[:6], DeviceID: id, Timestamp: stamp.Add(time.Duration(i) * time.Second), Type: "network", Severity: device.SeverityHigh, Message: "synthetic-" + id}); err != nil {
			t.Fatal(err)
		}
	}
	srv := NewServer(st, nil, "")
	srv.EnableLabRecoveryDashboard(jobs)
	h := AuthMiddleware(SetupRouter(srv), st)
	if _, err := labrecovery.ProvisionIntelligence(ctx, db, b, "region", "B"); err != labrecovery.ErrDenied {
		t.Fatalf("provisioning another target: %v", err)
	}
	service, err := labrecovery.ProvisionIntelligence(ctx, db, a, "region", "A")
	if err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, service, "", nil), 200)
	replacement, err := labrecovery.ProvisionIntelligence(ctx, db, a, "region", "A")
	if err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, service, "", nil), 401)
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, replacement, "", nil), 200)
	log := p001Request(h, "GET", "/api/v1/ops/logs?limit=1", "po", "", nil)
	p001Status(t, log, 200)
	if !strings.Contains(log.Body.String(), a) || strings.Contains(log.Body.String(), b) {
		t.Fatal(log.Body.String())
	}

	raw, _ := json.Marshal(map[string]any{
		"schema": "deviceops.lab.proposal-receipt.v1", "eventId": "p001-event", "status": "PASS",
		"proposal": labrecovery.Proposal{Diagnosis: "probe", Rationale: "fixture", EvidenceRefs: []string{"fixture-health"},
			RecommendedAction: labrecovery.Restart, State: "PROPOSAL_ONLY", RequiresHumanApproval: true},
	})
	digest := hashToken(string(raw))
	if _, err := jobs.Propose(ctx, "p001-event", a, labrecovery.Restart, digest, raw); err != nil {
		t.Fatal(err)
	}
	wrong, _ := json.Marshal(map[string]any{
		"schema": "deviceops.lab.proposal-receipt.v1", "eventId": "p001-other", "status": "PASS",
		"proposal": labrecovery.Proposal{Diagnosis: "probe", Rationale: "fixture", EvidenceRefs: []string{"fixture-health"},
			RecommendedAction: labrecovery.Restart, State: "PROPOSAL_ONLY", RequiresHumanApproval: true},
	})
	wrongDigest := hashToken(string(wrong))
	if _, err := jobs.Propose(ctx, "p001-other", b, labrecovery.Restart, wrongDigest, wrong); err != nil {
		t.Fatal(err)
	}
	wrongApproval, _ := json.Marshal(map[string]string{"event_id": "p001-other", "proposal_sha": wrongDigest})
	p001Status(t, p001Request(h, "POST", recoveryApprovalPath, "pa", string(wrongApproval), nil), 409)
	approval, _ := json.Marshal(map[string]string{"event_id": "p001-event", "proposal_sha": digest})

	held, release, revokeDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		var changeErr error
		lockErr := peer.WithScopeAuthorityContext(ctx, true, func(locked context.Context) {
			close(held)
			<-release
			_, changeErr = peer.ChangePrincipalAccessContext(locked, "po", store.PrincipalAccessChange{Remove: &store.UserLabelGrant{Key: "region", Value: "A"}})
		})
		if lockErr != nil {
			changeErr = lockErr
		}
		revokeDone <- changeErr
	}()
	select {
	case <-held:
	case err := <-revokeDone:
		t.Fatalf("failed to acquire revoke lock: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	requestStarted := make(chan struct{})
	approvalDone := make(chan int, 1)
	go func() {
		close(requestStarted)
		approvalDone <- p001Request(h, "POST", recoveryApprovalPath, "po", string(approval), nil).Code
	}()
	<-requestStarted
	close(release)
	if err := <-revokeDone; err != nil {
		t.Fatal(err)
	}
	if code := <-approvalDone; code != 403 {
		t.Fatalf("approval after revocation=%d", code)
	}
	job, err := jobs.Get(ctx, labrecovery.Scope{Unrestricted: true}, "p001-event")
	if err != nil || job.State != "PROPOSED" {
		t.Fatalf("rejected approval changed ledger: %v %v", job.State, err)
	}
	p001Status(t, p001Request(h, "POST", "/api/v1/ops/devices/"+a+"/reboot", "po", "{}", nil), 403)
	commands, err := st.ListCommands(device.CommandFilters{DeviceID: a})
	if err != nil || len(commands) != 0 {
		t.Fatalf("revoked actor enqueued command: %d %v", len(commands), err)
	}

	if _, err := peer.ChangePrincipalAccess("po", store.PrincipalAccessChange{Add: &store.UserLabelGrant{Key: "region", Value: "A"}}); err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "POST", recoveryApprovalPath, "po", string(approval), nil), 200)
	if ok, err := jobs.DispatchEligible(ctx, "p001-event", a); err != nil || !ok {
		t.Fatalf("valid approval cannot dispatch: %v %v", ok, err)
	}
	if err := peer.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: a, Key: "region", Value: "B", Source: store.LabelSourceManual}); err != nil {
		t.Fatal(err)
	}
	if ok, err := jobs.DispatchEligible(ctx, "p001-event", a); err != nil || ok {
		t.Fatalf("label change left an eligible dispatch: %v %v", ok, err)
	}
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, replacement, "", nil), 404)
}
