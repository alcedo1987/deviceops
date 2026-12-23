package store

// These immutable fixtures exercise historical upgrades only. The running
// service and the versioned migrator do not load or execute them.
import (
	"context"
	"database/sql"
	_ "embed"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
)

//go:embed testdata/pre_batch0/core.sql
var schemaSQL string

//go:embed testdata/pre_batch0/jarvis_schema.sql
var jarvisSchemaSQL string

//go:embed testdata/pre_batch0/account_security_schema.sql
var accountSecuritySchemaSQL string

//go:embed testdata/pre_batch0/terminal_policy_schema.sql
var terminalPolicySchemaSQL string

//go:embed testdata/pre_batch0/terminal_file_pull_schema.sql
var terminalFilePullSchemaSQL string

//go:embed testdata/pre_batch0/setup_schema.sql
var setupSchemaSQL string

//go:embed testdata/pre_batch0/terminal_config_schema.sql
var terminalConfigSchemaSQL string

//go:embed testdata/pre_batch0/jarvis_agent_schema.sql
var jarvisAgentSchemaSQL string

//go:embed testdata/pre_batch0/rbac_schema.sql
var rbacSchemaSQL string

//go:embed testdata/pre_batch0/mole_schema.sql
var moleSchemaSQL string

//go:embed testdata/pre_batch0/terminal_ota_schema.sql
var terminalOTASchemaSQL string

//go:embed testdata/pre_batch0/terminal_ota_fixture_schema.sql
var terminalOTAFixtureSchemaSQL string

// initPreBatch0Schema replays the pre-Batch-0 contract in an isolated legacy test database.
func initPreBatch0Schema(db *sql.DB) error {
	var migrationErr error
	err := withPGScopeAuthorityContext(context.Background(), db, true, func(ctx context.Context, conn *sql.Conn) {
		defer authbarrier.BeginMutation()()
		// The singleton does not exist yet on a fresh database. Use the
		// advisory connection for the combined atomic DDL, even on a
		// one-connection pool.
		_, migrationErr = conn.ExecContext(ctx, schemaSQL+jarvisSchemaSQL+accountSecuritySchemaSQL+terminalPolicySchemaSQL+terminalFilePullSchemaSQL+setupSchemaSQL+terminalConfigSchemaSQL+jarvisAgentSchemaSQL+rbacSchemaSQL+moleSchemaSQL+terminalOTASchemaSQL+terminalOTAFixtureSchemaSQL)
	})
	if err != nil {
		return err
	}
	return migrationErr
}

func applyPreBatch0Fixture(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := initPreBatch0Schema(db); err != nil {
		t.Fatalf("apply archived pre-Batch-0 fixture: %v", err)
	}
}
