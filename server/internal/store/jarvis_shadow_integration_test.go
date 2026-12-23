//go:build integration

package store

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/lib/pq"
)

func TestJarvisShadowScopeMigrationPG(t *testing.T) {
	dsn := os.Getenv("DEVICEOPS_SHADOW_TEST_DSN")
	if dsn == "" {
		t.Skip("fresh isolated PostgreSQL required")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	var isolated bool
	err = db.QueryRowContext(ctx, `SELECT current_database()='deviceops_shadow_test'
		AND current_schema()='public' AND inet_server_addr() IS NULL
		AND NOT EXISTS(SELECT 1 FROM pg_tables WHERE schemaname='public')`).Scan(&isolated)
	if err != nil || !isolated {
		t.Fatalf("unsafe shadow migration test database: %v", err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	initSchema := func() {
		t.Helper()
		if err := initPreBatch0Schema(db); err != nil {
			t.Fatal(err)
		}
	}
	initSchema()
	const scopeCheck = "jarvis_shadow_rule_scope_shape"
	const oldScopeExpr = "(((project_id IS NULL) = (label_key IS NULL)) AND ((label_key IS NULL) = (label_value IS NULL)))"
	const checks = `SELECT count(*) FROM pg_constraint WHERE conrelid='public.jarvis_shadow_rules'::regclass AND contype='c'`
	const oldChecks = checks + " AND pg_get_expr(conbin, conrelid)=$1"
	const namedChecks = checks + " AND conname=$1"
	if count(namedChecks, scopeCheck) != 1 || count(oldChecks, oldScopeExpr) != 0 {
		t.Fatal("fresh schema does not use the named scope check")
	}

	// Reproduce the old anonymous constraint and add an unrecognized scope
	// constraint. The attempted replacement must roll back as a unit.
	exec(`ALTER TABLE jarvis_shadow_rules DROP CONSTRAINT jarvis_shadow_rule_scope_shape,
		ADD CHECK ((project_id IS NULL) = (label_key IS NULL) AND (label_key IS NULL) = (label_value IS NULL)),
		ADD CONSTRAINT shadow_unrecognized_scope CHECK (label_key <> 'blocked-key'),
		ADD CONSTRAINT shadow_fixture_name CHECK (name <> 'blocked-name')`)
	exec(`CREATE SCHEMA shadow_other_schema;
		CREATE TABLE shadow_other_schema.jarvis_shadow_rules (
			project_id VARCHAR(64), label_key TEXT, label_value TEXT,
			CHECK ((project_id IS NULL) = (label_key IS NULL) AND (label_key IS NULL) = (label_value IS NULL))
		)`)
	exec(`INSERT INTO projects(id,display_name) VALUES('legacy-project','Legacy project')`)
	exec(`INSERT INTO jarvis_shadow_rules(id,project_id,label_key,label_value,name,predicate,window_seconds,enabled,created_by,updated_at) VALUES
		('11111111-1111-4111-8111-111111111111',NULL,NULL,NULL,'legacy global','DEVICE_ERROR',60,true,'fixture','2026-01-01T00:00:00Z'),
		('22222222-2222-4222-8222-222222222222','legacy-project','site','A','legacy leaf','DEVICE_ERROR',60,false,'fixture','2026-01-01T00:00:00Z')`)
	if err := initPreBatch0Schema(db); err == nil || !strings.Contains(err.Error(), "unrecognized jarvis_shadow_rules scope constraint public.shadow_unrecognized_scope") {
		t.Fatalf("unexpected migration result for unknown scope constraint: %v", err)
	}
	if count(namedChecks, scopeCheck) != 0 || count(oldChecks, oldScopeExpr) != 1 || count(namedChecks, "shadow_unrecognized_scope") != 1 {
		t.Fatal("failed migration changed existing checks or installed a partial replacement")
	}

	exec(`ALTER TABLE jarvis_shadow_rules DROP CONSTRAINT shadow_unrecognized_scope`)
	for range 2 {
		initSchema()
	}
	if count(namedChecks, scopeCheck) != 1 || count(oldChecks, oldScopeExpr) != 0 ||
		count(namedChecks, "jarvis_shadow_rules_predicate_check") != 1 ||
		count(namedChecks, "jarvis_shadow_rules_window_seconds_check") != 1 ||
		count(namedChecks, "shadow_fixture_name") != 1 ||
		count(`SELECT count(*) FROM pg_constraint WHERE conrelid='public.jarvis_shadow_rules'::regclass
			AND confrelid='public.projects'::regclass AND contype='f'`) != 1 ||
		count(`SELECT count(*) FROM pg_constraint WHERE conrelid='shadow_other_schema.jarvis_shadow_rules'::regclass
			AND contype='c' AND pg_get_expr(conbin, conrelid)=$1`, oldScopeExpr) != 1 {
		t.Fatal("migration changed unrelated checks, an FK, or another schema")
	}
	if count(`SELECT count(*) FROM jarvis_shadow_rules WHERE created_by='fixture'
		AND predicate='DEVICE_ERROR' AND window_seconds=60 AND updated_at='2026-01-01T00:00:00Z' AND (
			(id='11111111-1111-4111-8111-111111111111' AND name='legacy global' AND enabled
				AND project_id IS NULL AND label_key IS NULL AND label_value IS NULL) OR
			(id='22222222-2222-4222-8222-222222222222' AND name='legacy leaf' AND NOT enabled
				AND project_id='legacy-project' AND label_key='site' AND label_value='A')
		)`) != 2 {
		t.Fatal("legacy global and concrete rows were changed")
	}

	const insertScope = `INSERT INTO jarvis_shadow_rules(id,project_id,label_key,label_value,name,predicate,window_seconds,created_by)
		VALUES('33333333-3333-4333-8333-333333333333',$1,$2,$3,'root fixture','DEVICE_ERROR',60,'fixture')`
	for _, scope := range [][3]any{
		{nil, "site", "A"}, {nil, "site", nil}, {nil, nil, "A"},
		{"legacy-project", "site", nil}, {"legacy-project", nil, "A"},
		{"legacy-project", "", "A"}, {"legacy-project", "site", ""}, {"legacy-project", " ", "A"},
		{"", nil, nil}, {" ", nil, nil},
	} {
		_, err := db.ExecContext(ctx, insertScope, scope[0], scope[1], scope[2])
		var pg *pq.Error
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.Constraint != scopeCheck {
			t.Fatalf("scope %v should fail the named check: %v", scope, err)
		}
	}
	exec(insertScope, "legacy-project", nil, nil)
	initSchema()
	if count(`SELECT count(*) FROM jarvis_shadow_rules WHERE id='33333333-3333-4333-8333-333333333333'
		AND project_id='legacy-project' AND label_key IS NULL AND label_value IS NULL`) != 1 {
		t.Fatal("project root did not survive a schema restart")
	}
}
