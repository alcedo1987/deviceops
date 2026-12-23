//go:build integration

package store

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
)

// These hashes were recorded on the reviewed 009 baseline before Step 2A.
var batch0Step2BaselineHashes = [...]string{
	"7e8d77bb99a77dd4cacd018b385b34764c603ee37a602575bb591feb034a242d",
	"7228bfd7362b0895812504eedfce94280cd13409dfb88373b6a8a1f0a5d304af",
	"5400545c6d1205f1d9416397e0ad188de928c85582c368d40eefd9f62b4cd35d",
	"8bcaf5250064f0b8dc0ab5cb6df9876220ce3cb8a2177a9d46392aa4a461219e",
	"dc68ccb20c53e332c3f4e877dc9eed30d05f1d2f64d44d1c54616329dbd91c95",
	"23dab8d02fa01633aeb6fef73f9dd5177e86d7f11b4493967a4661946b8cf78c",
	"303b50b51054a93d9e304f19e57a43b6ead83cad03b3e5d15a89a86ac5524508",
	"19a451de73ff514660c531a288fc357373579f329b37f948d5d305550084cb67",
	"7ae953493bb89f3f38042586272310d845541d8c14f994e221e723578d2a022e",
}

func TestBatch0PostgreSQLStep2Reporting(t *testing.T) {
	db := pgtest.OpenUnmigrated(t)
	applyBatch0Reporting009(t, db)
	before := batch0ReportingLedger(t, db)
	if !strings.Contains(before, "009_reporting_scope.sql") || strings.Contains(before, "010_reporting_step2.sql") {
		t.Fatalf("want a 009 baseline, got %s", before)
	}
	migrationExec(t, db, batch0Step2ReportingRows)
	migrationExec(t, db, batch0Step2ExplainRows)
	started := time.Now()
	if err := migrations.Apply(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	t.Logf("009 -> 010 on 8195 synthetic fault events took %s (uncontended fixture)", time.Since(started))
	upgraded := batch0ReportingLedger(t, db)
	if tail, found := strings.CutPrefix(upgraded, before+"\n"); !found || !strings.HasPrefix(tail, "10:010_reporting_step2.sql:") {
		t.Fatalf("upgrade changed the original migration ledger: %s", upgraded)
	}
	if err := migrations.Apply(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	if after := batch0ReportingLedger(t, db); after != upgraded {
		t.Fatal("repeating the migration changed the version, checksum or application time")
	}
	if err := migrations.Verify(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	assertBatch0Step2ReportingGrants(t, db)
	migrationExec(t, db, `ANALYZE fleet.devices; ANALYZE telemetry.device_telemetry_samples; ANALYZE telemetry.fault_logs`)
	reader, err := db.BeginTx(t.Context(), &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	if _, err := reader.ExecContext(t.Context(), `SET LOCAL ROLE deviceops_ro`); err != nil {
		t.Fatal(err)
	}
	assertBatch0Step2ReportingRows(t, reader)
	assertBatch0Step2Explain(t, reader, `SELECT cpu_percent, telemetry_received_at, open_fault_count
		FROM reporting.device_health_latest_v WHERE device_id = 'step2-on'`,
		"idx_device_telemetry_device_received", "idx_fault_logs_open_device_timestamp_id")
	assertBatch0Step2Explain(t, reader, `SELECT fault_id, occurred_at
		FROM reporting.device_fault_events_v
		WHERE device_id = 'step2-extra-42'
		  AND occurred_at >= '2026-01-02 00:40:00+00' AND occurred_at < '2026-01-02 00:41:00+00'
		ORDER BY occurred_at DESC, fault_id DESC LIMIT 51`, "idx_fault_logs_device_timestamp_id")
}

func applyBatch0Reporting009(t *testing.T, db *sql.DB) {
	t.Helper()
	baseline, err := filepath.Glob("migrations/00[1-9]_*.sql")
	if err != nil || len(baseline) != len(batch0Step2BaselineHashes) {
		t.Fatalf("find 001–009 SQL baseline: %v", err)
	}
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path TO pg_catalog`); err != nil {
		t.Fatal(err)
	}
	for i, name := range baseline {
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(body))
		if hash != batch0Step2BaselineHashes[i] {
			t.Fatalf("baseline checksum changed: %s = %s", name, hash)
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("apply 009 baseline file %s: %v", name, err)
		}
		if i == 0 {
			if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE deviceops_migrator`); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.deviceops_schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`,
			i+1, filepath.Base(name), hash); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func batch0ReportingLedger(t *testing.T, db *sql.DB) string {
	t.Helper()
	var fingerprint string
	err := db.QueryRowContext(t.Context(), `SELECT string_agg(version || ':' || name || ':' || checksum || ':' || applied_at, E'\n' ORDER BY version)
		FROM public.deviceops_schema_migrations`).Scan(&fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

func assertBatch0Step2ReportingGrants(t *testing.T, db *sql.DB) {
	t.Helper()
	var n int
	err := db.QueryRowContext(t.Context(), `SELECT count(*)
		FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace
		WHERE s.nspname = 'reporting' AND c.relkind = 'v'
		AND c.relname IN ('delivery_device_outcomes_v', 'device_health_latest_v', 'device_fault_events_v')
		AND 'security_barrier=true' = ANY (c.reloptions)
		AND has_table_privilege('deviceops_app', c.oid, 'SELECT')
		AND has_table_privilege('deviceops_ro', c.oid, 'SELECT')
		AND NOT EXISTS (SELECT 1 FROM aclexplode(c.relacl) WHERE grantee = 0)`).Scan(&n)
	if err != nil || n != 3 {
		t.Fatalf("reporting view grants and barriers: count=%d err=%v", n, err)
	}
	var aclSafe bool
	err = db.QueryRowContext(t.Context(), `SELECT prosecdef AND provolatile = 's'
		AND 'search_path=pg_catalog' = ANY (proconfig)
		AND has_function_privilege('deviceops_ro', oid, 'EXECUTE')
		AND NOT EXISTS (SELECT 1 FROM aclexplode(proacl) WHERE grantee = 0)
		FROM pg_proc WHERE oid = 'reporting.jarvis_release_task_visible(uuid,boolean,text[],text[])'::regprocedure`).Scan(&aclSafe)
	if err != nil || !aclSafe {
		t.Fatalf("reporting task predicate security settings: %t err=%v", aclSafe, err)
	}
}

func assertBatch0Step2ReportingRows(t *testing.T, reader *sql.Tx) {
	t.Helper()
	ctx := t.Context()
	var cpu, memory sql.NullFloat64
	var received, reported sql.NullTime
	var faults int
	const health = `SELECT cpu_percent, memory_percent, telemetry_received_at, telemetry_reported_at, open_fault_count
		FROM reporting.device_health_latest_v WHERE device_id = $1`
	if err := reader.QueryRowContext(ctx, health, "step2-on").Scan(&cpu, &memory, &received, &reported, &faults); err != nil ||
		!cpu.Valid || cpu.Float64 != 0 || memory.Valid || !received.Valid || reported.Valid || faults != 2 {
		t.Fatalf("latest tie and independently nullable metrics: cpu=%+v memory=%+v, received=%+v reported=%+v faults=%d err=%v",
			cpu, memory, received, reported, faults, err)
	}
	if err := reader.QueryRowContext(ctx, health, "step2-off").Scan(&cpu, &memory, &received, &reported, &faults); err != nil ||
		cpu.Valid || memory.Valid || received.Valid || reported.Valid || faults != 0 {
		t.Fatalf("missing telemetry: cpu=%+v memory=%+v, received=%+v reported=%+v faults=%d err=%v",
			cpu, memory, received, reported, faults, err)
	}
	var normalized bool
	err := reader.QueryRowContext(ctx, `SELECT bool_and(CASE fault_id
		WHEN 'step2-one' THEN fault_type = 'network' AND severity = 'high' AND NOT resolved AND resolved_at IS NULL
		WHEN 'step2-two' THEN fault_type = 'unknown' AND severity = 'unknown' AND NOT resolved
		WHEN 'step2-three' THEN fault_type = 'software' AND severity = 'low' AND resolved AND resolved_at IS NOT NULL
		ELSE false END) AND count(*) = 3 FROM reporting.device_fault_events_v WHERE device_id = 'step2-on'`).Scan(&normalized)
	if err != nil || !normalized {
		t.Fatalf("fault enum, timestamps and resolution projection: %t err=%v", normalized, err)
	}
	err = reader.QueryRowContext(ctx, `SELECT bool_and(CASE batch_number
		WHEN 1 THEN file_id IS NOT NULL AND file_name = 'synthetic package' AND device_name = 'synthetic device' AND outcome_status = 'downloaded'
		            AND error_code IS NULL AND NOT is_install_task AND NOT is_seed_batch
		WHEN 2 THEN file_id IS NULL AND file_name IS NULL AND outcome_status = 'unknown' AND error_code IS NULL
		WHEN 3 THEN file_id IS NULL AND file_name IS NULL AND outcome_status = 'needs_attended' AND error_code = 'BUSINESS_ERROR'
		WHEN 4 THEN file_id IS NULL AND file_name IS NULL AND outcome_status = 'installed' AND is_install_task
		WHEN 5 THEN file_id IS NULL AND file_name IS NULL AND outcome_status = 'ready'
		WHEN 0 THEN is_seed_batch AND device_id = 'step2-off'
		ELSE false END) AND count(*) = 6
		FROM reporting.delivery_device_outcomes_v WHERE device_id IN ('step2-on', 'step2-off')`).Scan(&normalized)
	if err != nil || !normalized {
		t.Fatalf("delivery normalization and file identity parity: %t err=%v", normalized, err)
	}
	err = reader.QueryRowContext(ctx, `SELECT
		NOT reporting.jarvis_release_task_visible(md5('matching')::uuid, false, ARRAY['region'], ARRAY['west'])
		AND reporting.jarvis_release_task_visible(md5('matching')::uuid, false, ARRAY['region'], ARRAY[''])
		AND NOT reporting.jarvis_release_task_visible(md5('matching')::uuid, NULL, ARRAY['region'], ARRAY['west'])
		AND NOT reporting.jarvis_release_task_visible(md5('matching')::uuid, true, ARRAY['region'], ARRAY[]::text[])
		AND reporting.jarvis_release_task_visible(md5('absent')::uuid, true, ARRAY[]::text[], ARRAY[]::text[])
		AND NOT reporting.jarvis_release_task_visible(md5('dangling')::uuid, true, ARRAY[]::text[], ARRAY[]::text[])
		AND reporting.jarvis_release_task_visible(md5('different')::uuid, false, ARRAY['region'], ARRAY['west'])
		AND NOT reporting.jarvis_release_task_visible(md5('different')::uuid, false, ARRAY['region'], ARRAY['east'])
		AND NOT reporting.jarvis_release_task_visible(md5('inactive')::uuid, true, ARRAY[]::text[], ARRAY[]::text[])`).Scan(&normalized)
	if err != nil || !normalized {
		t.Fatalf("delivery authorization includes seed and real file partition: %t err=%v", normalized, err)
	}
}

func assertBatch0Step2Explain(t *testing.T, reader *sql.Tx, query string, indexes ...string) {
	t.Helper()
	rows, err := reader.QueryContext(t.Context(), `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) `+query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var step string
		if err := rows.Scan(&step); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(step + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s", plan.String())
	for _, index := range indexes {
		if !strings.Contains(plan.String(), index) {
			t.Errorf("plan did not use %s", index)
		}
	}
}

const batch0Step2ReportingRows = `
	INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat, firmware, config, installed_at, stats, platform)
	VALUES ('step2-on', E'synthetic\tdevice', 'fixture', '', 'online', now(), '', '{}', now(), '{}', 'android'),
	       ('step2-off', 'without telemetry', 'fixture', '', 'offline', now(), '', '{}', now(), '{}', 'windows');
	INSERT INTO fleet.device_labels (device_id, key, value) VALUES ('step2-on','region','west'), ('step2-off','region','east');
	INSERT INTO telemetry.device_telemetry_samples (device_id, cpu_percent, memory_percent, reported_at, received_at)
	VALUES ('step2-on', 89, 71, '2026-01-02 00:00:00+00', '2026-01-03 00:00:00+00'), ('step2-on', 0, NULL, NULL, '2026-01-03 00:00:00+00');
	INSERT INTO telemetry.fault_logs (id, device_id, timestamp, type, severity, message, resolved, resolved_at)
	VALUES ('step2-one', 'step2-on', '2026-01-03 00:00:00+00', 'network', 'high', 'fixture', false, NULL),
	       ('step2-two', 'step2-on', '2026-01-03 00:00:00+00', 'unlisted fixture', 'unlisted fixture', 'fixture', false, NULL),
	       ('step2-three', 'step2-on', '2026-01-02 00:00:00+00', 'software', 'low', 'fixture', true, '2026-01-03 00:00:00+00');
	INSERT INTO delivery.files (file_id, file_name, file_size, file_type, sha256, storage_path, scope_mode, owner_user_id, scope_key, scope_value)
	VALUES (md5('shared-package')::uuid, E'synthetic\tpackage', 1, 'apk', repeat('a', 64), '', 'global_shared', 'fixture', '', ''),
	       (md5('private-package')::uuid, 'unverified package', 1, 'apk', repeat('a', 64), '', 'restricted', 'fixture', 'region', 'west'),
	       (md5('inactive-package')::uuid, 'unverified package', 1, 'apk', repeat('a', 64), '', 'restricted', 'fixture', 'missing-dimension', 'west');
	INSERT INTO delivery.release_tasks (task_id, name, file_id, file_type, install_args)
	VALUES (md5('matching')::uuid, 'fixture matching', md5('shared-package')::uuid, 'apk', '  '),
	       (md5('absent')::uuid, 'fixture without file', NULL, 'apk', ''),
	       (md5('dangling')::uuid, 'fixture dangling file', md5('missing-package')::uuid, 'apk', ''),
	       (md5('different')::uuid, 'fixture different file', md5('private-package')::uuid, 'apk', '--fixture'),
	       (md5('inactive')::uuid, 'fixture inactive partition', md5('inactive-package')::uuid, 'apk', '');
	INSERT INTO delivery.release_batches (task_id, batch_id, batch_number, is_seed_batch)
	VALUES (md5('matching')::uuid, md5('batch-1')::uuid, 1, false),
	       (md5('matching')::uuid, md5('batch-0')::uuid, 0, true),
	       (md5('absent')::uuid, md5('batch-2')::uuid, 2, false),
	       (md5('dangling')::uuid, md5('batch-3')::uuid, 3, false),
	       (md5('different')::uuid, md5('batch-4')::uuid, 4, false),
	       (md5('inactive')::uuid, md5('batch-5')::uuid, 5, false);
	INSERT INTO delivery.release_batch_devices (batch_id, device_id, file_id, status, error_code, error_message, completion_path)
	VALUES (md5('batch-1')::uuid, 'step2-on', md5('shared-package')::uuid, 'downloaded', NULL, 'fixture', 'fixture'),
	       (md5('batch-0')::uuid, 'step2-off', md5('shared-package')::uuid, 'ready', NULL, NULL, NULL),
	       (md5('batch-2')::uuid, 'step2-on', md5('shared-package')::uuid, 'unlisted fixture', 'unlisted fixture', NULL, NULL),
	       (md5('batch-3')::uuid, 'step2-on', md5('shared-package')::uuid, 'needs_attended', 'BUSINESS_ERROR', NULL, NULL),
	       (md5('batch-4')::uuid, 'step2-on', md5('shared-package')::uuid, 'installed', NULL, NULL, NULL),
	       (md5('batch-5')::uuid, 'step2-on', md5('shared-package')::uuid, 'ready', NULL, NULL, NULL);
`

const batch0Step2ExplainRows = `
	INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat, firmware, config, installed_at, stats)
	SELECT 'step2-extra-' || i, 'fixture device', 'fixture', '', 'offline', now(), '', '{}', now(), '{}'
	FROM generate_series(1, 64) AS g(i);
	INSERT INTO telemetry.device_telemetry_samples (device_id, cpu_percent, received_at)
	SELECT 'step2-extra-' || i, 30, '2026-01-02 00:00:00+00'::timestamptz + (j / 2) * interval '1 minute'
	FROM generate_series(1, 64) AS devices(i) CROSS JOIN generate_series(1, 256) AS samples(j);
	INSERT INTO telemetry.fault_logs (id, device_id, timestamp, type, severity, message, resolved)
	SELECT 'step2-synthetic-' || i || '-' || j, 'step2-extra-' || i,
	       '2026-01-02 00:00:00+00'::timestamptz + (j / 2) * interval '1 minute', 'network', 'high', 'fixture', j % 5 <> 0
	FROM generate_series(1, 64) AS devices(i) CROSS JOIN generate_series(1, 128) AS faults(j);
`
