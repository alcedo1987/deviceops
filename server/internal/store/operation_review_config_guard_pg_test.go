//go:build integration

package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func TestOperationReviewConfigPreviewGuardPG(t *testing.T) {
	db := pgtest.Open(t)
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	migrationAssert(t, app, "preview writes run as the application role", `SELECT current_user='deviceops_app'`)

	businessID, runtimeID := uuid.NewString(), uuid.NewString()
	for _, preview := range []struct{ id, kind string }{
		{businessID, TerminalConfigBusinessKind},
		{runtimeID, TerminalConfigRuntimeKind},
	} {
		migrationExec(t, app, `INSERT INTO ops.terminal_config_previews
			(id,actor_id,session_digest,request_sha256,snapshot,created_at,expires_at)
			VALUES($1,'synthetic-config',sha256('session'::bytea),sha256('snapshot'::bytea),
				jsonb_build_object('kind',$2::text),statement_timestamp(),statement_timestamp()+interval '5 minutes')`,
			preview.id, preview.kind)
	}

	for _, tc := range []struct{ name, query string }{
		{"consume", `UPDATE ops.terminal_config_previews
			SET used_at=created_at,task_id=gen_random_uuid() WHERE id=$1`},
		{"insert-consumed", `INSERT INTO ops.terminal_config_previews
			(id,actor_id,session_digest,request_sha256,snapshot,created_at,expires_at,used_at,task_id)
			SELECT gen_random_uuid(),actor_id,session_digest,request_sha256,snapshot,created_at,expires_at,created_at,gen_random_uuid()
			FROM ops.terminal_config_previews WHERE id=$1`},
		{"extend", `UPDATE ops.terminal_config_previews SET expires_at=expires_at+interval '1 minute' WHERE id=$1`},
		{"shorten", `UPDATE ops.terminal_config_previews SET expires_at=expires_at-interval '1 minute' WHERE id=$1`},
		{"change-kind", `UPDATE ops.terminal_config_previews SET snapshot='{"kind":"runtime_parameters"}'::jsonb WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := app.ExecContext(t.Context(), tc.query, businessID)
			var pgErr *pq.Error
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.Constraint != "guard_terminal_config_review_preview" {
				t.Fatalf("wanted preview trigger rejection, got %v", err)
			}
		})
	}
	migrationAssert(t, app, "business preview retains its original binding, use and deadline", `SELECT
		operation_request_id IS NULL AND used_at IS NULL AND task_id IS NULL
		AND expires_at=created_at+interval '5 minutes' AND snapshot->>'kind'='business_config'
		FROM ops.terminal_config_previews WHERE id=$1`, businessID)

	migrationExec(t, app, `UPDATE ops.terminal_config_previews
		SET expires_at=expires_at+interval '1 minute',used_at=created_at,task_id=gen_random_uuid() WHERE id=$1`, runtimeID)
	migrationAssert(t, app, "runtime preview retains legacy consumption", `SELECT
		operation_request_id IS NULL AND used_at=created_at AND task_id IS NOT NULL AND expires_at=created_at+interval '6 minutes'
		FROM ops.terminal_config_previews WHERE id=$1`, runtimeID)

	migrationAssert(t, db, "preview trigger function denies EXECUTE to PUBLIC and deviceops_ro", `SELECT
		NOT has_function_privilege('deviceops_ro',p.oid,'EXECUTE')
		AND NOT EXISTS (SELECT FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
			WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
		FROM pg_proc p WHERE p.oid='ops.guard_terminal_config_review_preview()'::regprocedure`)
}
