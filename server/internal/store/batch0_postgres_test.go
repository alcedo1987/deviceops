//go:build integration

package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func openBatch0TestRole(t *testing.T, env, role string) *sql.DB {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skip(env + " is supplied by DevLab verify batch0")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var local bool
	if err := db.QueryRowContext(t.Context(), `
		SELECT current_user = $1 AND current_database() LIKE 'deviceops_%_test'
			AND inet_client_addr() IS NULL AND current_setting('listen_addresses') = ''
			AND current_setting('server_version_num')::int BETWEEN 180000 AND 189999
	`, role).Scan(&local); err != nil || !local {
		t.Fatalf("require isolated PostgreSQL 18 over a Unix socket as %s: %v", role, err)
	}
	return db
}

func TestBatch0PostgreSQLRoleBoundaries(t *testing.T) {
	app := openBatch0TestRole(t, "DEVICEOPS_BATCH0_APP_DSN", "deviceops_app")
	reader := openBatch0TestRole(t, "DEVICEOPS_BATCH0_RO_DSN", "deviceops_ro")
	ctx := t.Context()
	if err := migrations.Verify(ctx, app); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := SeedData(app); err != nil {
			t.Fatal(err)
		}
	}
	for _, stmt := range []string{
		`CREATE TABLE fleet.unauthorized (id int)`,
		`CREATE TABLE public.unauthorized (id int)`,
		`CREATE SCHEMA unauthorized`,
		`UPDATE iam.rbac_authority SET emergency_read_only=true WHERE FALSE`,
	} {
		assertBatch0PermissionDenied(t, ctx, app, stmt)
	}
	// Even a session that disables its default read-only policy has no DML.
	var defaultReadOnly string
	if err := reader.QueryRowContext(ctx, "SHOW default_transaction_read_only").Scan(&defaultReadOnly); err != nil || defaultReadOnly != "on" {
		t.Fatalf("deviceops_ro default_transaction_read_only=%q: %v", defaultReadOnly, err)
	}
	if _, err := reader.ExecContext(ctx, "SET default_transaction_read_only = off"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`SELECT password_hash FROM iam.users`,
		`SELECT token_hash FROM iam.auth_tokens`,
		`SELECT token_hash FROM iam.dashboard_share_authority`,
		`SELECT emergency_read_only FROM iam.rbac_authority`,
		`SELECT * FROM ops.command_authority`,
		`SELECT device_secret FROM fleet.devices`,
		`SELECT token FROM fleet.devices`,
		`SELECT secret_cipher FROM fleet.enrollment_installer_keys`,
		`SELECT device_token FROM fleet.device_enrollments`,
		`SELECT file_name FROM delivery.files`,
		`SELECT name FROM delivery.release_tasks`,
		`SELECT status FROM delivery.release_batches`,
		`SELECT status FROM delivery.release_batch_devices`,
		`SELECT received_at FROM telemetry.device_telemetry_samples`,
		`SELECT severity FROM telemetry.fault_logs`,
		`CREATE TEMP TABLE unauthorized (id int)`,
		`CREATE TABLE reporting.unauthorized (id int)`,
		`INSERT INTO fleet.devices (id) VALUES ('unauthorized')`,
		`UPDATE fleet.devices SET name = 'unauthorized' WHERE FALSE`,
		`DELETE FROM fleet.devices WHERE FALSE`,
	} {
		assertBatch0PermissionDenied(t, ctx, reader, stmt)
	}
	var unexpectedPrivileges int
	if err := reader.QueryRowContext(ctx, `
		SELECT count(*)
		FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname IN ('iam','fleet','ops','delivery','telemetry','jarvis','reporting')
		  AND c.relkind IN ('r','p','v','m','f')
		  AND (
			has_table_privilege(c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
			OR has_any_column_privilege(c.oid, 'INSERT, UPDATE, REFERENCES')
			OR (has_any_column_privilege(c.oid, 'SELECT') AND (
				n.nspname <> 'reporting' OR c.relname NOT IN (
					'device_current_v', 'device_scope_labels_v', 'device_organization_memberships_v', 'organization_paths_v',
					'delivery_device_outcomes_v', 'device_health_latest_v', 'device_fault_events_v', 'organization_bindable_paths_v')
			))
		  )`).Scan(&unexpectedPrivileges); err != nil || unexpectedPrivileges != 0 {
		t.Fatalf("unexpected reporting login privileges: count=%d err=%v", unexpectedPrivileges, err)
	}
	for _, query := range []string{
		`SELECT device_id, key, value FROM reporting.device_scope_labels_v LIMIT 1`,
		`SELECT device_id, project_id, matching_keys, matching_values, path_keys, path_values FROM reporting.device_organization_memberships_v LIMIT 1`,
		`SELECT project_id, project_name, path_keys, path_values FROM reporting.organization_paths_v LIMIT 1`,
		`SELECT project_id, project_name, node_id, path_keys, path_values, policy_bindable
			FROM reporting.organization_bindable_paths_v LIMIT 1`,
		`SELECT task_id, batch_id, device_id, outcome_status FROM reporting.delivery_device_outcomes_v LIMIT 1`,
		`SELECT device_id, telemetry_received_at, telemetry_reported_at, open_fault_count FROM reporting.device_health_latest_v LIMIT 1`,
		`SELECT fault_id, device_id, severity, occurred_at FROM reporting.device_fault_events_v LIMIT 1`,
	} {
		for _, role := range []*sql.DB{reader, app} {
			if _, err := role.ExecContext(ctx, query); err != nil {
				t.Fatalf("reporting projection not readable: %v", err)
			}
		}
	}
	assertBatch0ReportingColumns(t, reader)
	var v2Fenced bool
	if err := reader.QueryRowContext(ctx, `
		SELECT NOT reporting.jarvis_release_task_visible_v2($1,true,'[]'::jsonb)
			AND NOT reporting.jarvis_release_task_visible_v2($1,true,'[true]'::jsonb)
			AND NOT reporting.jarvis_release_task_visible_v2(
				$1,false,$2,ARRAY['region'],ARRAY['unregistered'],true
			)
			AND NOT reporting.device_node_contains($2,ARRAY['region'],ARRAY['unregistered'],true,$2)
	`, uuid.NewString(), uuid.NewString()).Scan(&v2Fenced); err != nil || !v2Fenced {
		t.Fatalf("deviceops_ro v2 reporting must deny absent tasks, malformed selectors and nonexistent nodes: %v", err)
	}
	var count int
	if err := reader.QueryRowContext(ctx, "SELECT count(*) FROM reporting.device_current_v").Scan(&count); err != nil || count == 0 {
		t.Fatalf("read restricted device projection after SeedData: count=%d err=%v", count, err)
	}

	queryID := uuid.NewString()
	if _, err := app.ExecContext(ctx, `INSERT INTO jarvis.query_audit
		(entry,user_id,query_id,dataset_id,action,result_status,elapsed_ms)
		VALUES ('console','fixture',$1,'devices.current','aggregate','READY',0)`, queryID); err != nil {
		t.Fatal(err)
	}
	var auditEntry string
	if err := app.QueryRowContext(ctx, "SELECT entry FROM jarvis.query_audit WHERE query_id=$1", queryID).Scan(&auditEntry); err != nil || auditEntry != "console" {
		t.Fatalf("app may append and read audit events: entry=%q err=%v", auditEntry, err)
	}
	for _, stmt := range []string{
		`UPDATE jarvis.query_audit SET elapsed_ms = 0 WHERE FALSE`,
		`DELETE FROM jarvis.query_audit WHERE FALSE`,
		`TRUNCATE jarvis.query_audit`,
		`DELETE FROM ops.remote_desktop_sessions WHERE FALSE`,
		`TRUNCATE ops.remote_desktop_sessions`,
	} {
		assertBatch0PermissionDenied(t, ctx, app, stmt)
	}
}

func assertBatch0ReportingColumns(t *testing.T, reader *sql.DB) {
	t.Helper()
	rows, err := reader.QueryContext(t.Context(), `
		SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema='reporting' ORDER BY table_name, ordinal_position
	`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string][]string{}
	for rows.Next() {
		var view, column string
		if err := rows.Scan(&view, &column); err != nil {
			t.Fatal(err)
		}
		columns[view] = append(columns[view], column)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	expected := map[string][]string{
		"device_current_v":                  {"device_id", "name", "platform", "status", "last_heartbeat", "project_id", "org_node_id", "org_path"},
		"device_scope_labels_v":             {"device_id", "key", "value"},
		"device_organization_memberships_v": {"device_id", "project_id", "matching_keys", "matching_values", "path_keys", "path_values"},
		"organization_paths_v":              {"project_id", "project_name", "path_keys", "path_values"},
		"organization_bindable_paths_v":     {"project_id", "project_name", "node_id", "path_keys", "path_values", "policy_bindable"},
		"delivery_device_outcomes_v": {
			"task_id", "task_name", "task_status", "strategy", "file_type", "is_seed_batch", "is_install_task", "file_id", "file_name",
			"batch_id", "batch_number", "batch_status", "device_id", "device_name", "platform", "device_status", "project_id", "org_node_id",
			"outcome_status", "error_code", "retry_count", "failed_at", "installed_at", "updated_at",
		},
		"device_health_latest_v": {
			"device_id", "device_name", "platform", "device_status", "last_heartbeat", "cpu_percent", "memory_percent", "disk_percent",
			"network_rx_bytes", "network_tx_bytes", "uptime_seconds", "telemetry_received_at", "telemetry_reported_at", "open_fault_count",
		},
		"device_fault_events_v": {
			"fault_id", "device_id", "device_name", "platform", "device_status", "fault_type", "severity", "resolved", "occurred_at", "resolved_at",
		},
	}
	if len(columns) != len(expected) {
		t.Fatalf("unexpected reporting projections: %v", columns)
	}
	for view, want := range expected {
		if !slices.Equal(columns[view], want) {
			t.Errorf("%s columns=%q, want %q", view, columns[view], want)
		}
	}
}

func TestBatch0PostgreSQLRemoteDesktopTransitions(t *testing.T) {
	app := openBatch0TestRole(t, "DEVICEOPS_BATCH0_APP_DSN", "deviceops_app")
	store := NewPGStore(app)
	ctx, now := t.Context(), time.Now().UTC()
	first, second, deviceID := uuid.NewString(), uuid.NewString(), "batch0-"+uuid.NewString()
	for _, id := range []string{first, second} {
		err := store.CreateRemoteDesktopSession(ctx, RemoteDesktopSession{
			ID: id, DeviceID: deviceID, InitiatorUserID: "past-operator",
			InitiatorUsername: "synthetic", Entry: "dashboard", Status: RemoteDesktopStatusPending,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := store.ActivateRemoteDesktopSession(ctx, first, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateRemoteDesktopSession(ctx, second, now, now.Add(time.Minute)); !errors.Is(err, ErrRemoteDesktopBusy) {
		t.Fatalf("second active session must fail with ErrRemoteDesktopBusy, got %v", err)
	}
	if ok, err := store.ExtendRemoteDesktopSession(ctx, first, now.Add(2*time.Minute), now); err != nil || !ok {
		t.Fatalf("extend active session: ok=%t err=%v", ok, err)
	}
	if err := store.EndRemoteDesktopSession(ctx, first, RemoteDesktopStatusEnded, RemoteDesktopReasonManual, "", now, 3); err != nil {
		t.Fatal(err)
	}
	if err := store.ActivateRemoteDesktopSession(ctx, second, now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.EndRemoteDesktopSession(ctx, second, RemoteDesktopStatusExpired, RemoteDesktopReasonExpire, "", now, 3); err != nil {
		t.Fatal(err)
	}
	rows, total, err := store.ListRemoteDesktopAudit(ctx, deviceID, 1, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("read both retained session states: total=%d entries=%d err=%v", total, len(rows), err)
	}
}

func assertBatch0PermissionDenied(t *testing.T, ctx context.Context, db *sql.DB, statement string) {
	t.Helper()
	_, err := db.ExecContext(ctx, statement)
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Errorf("want insufficient privilege for %q, got %v", statement, err)
	}
}
