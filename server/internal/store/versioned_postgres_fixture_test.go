//go:build integration

package store

import (
	"database/sql"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
)

func openVersionedPostgresFixture(t *testing.T) *sql.DB {
	t.Helper()
	return pgtest.Open(t)
}
