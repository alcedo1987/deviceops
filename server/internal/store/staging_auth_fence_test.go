package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
)

var stagingSQLCount atomic.Int64
var errStagingBegin = errors.New("synthetic begin rejected")

type stagingAuthDriver struct{}
type stagingAuthConn struct{}

func (stagingAuthDriver) Open(string) (driver.Conn, error) { return stagingAuthConn{}, nil }
func (stagingAuthConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("synthetic prepare rejected")
}
func (stagingAuthConn) Close() error              { return nil }
func (stagingAuthConn) Begin() (driver.Tx, error) { return nil, errStagingBegin }
func (stagingAuthConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if query == "SELECT pg_advisory_lock($1)" || query == "SELECT pg_advisory_unlock($1)" {
		// The distributed lock brackets the local Host gate.
		return driver.RowsAffected(0), nil
	}
	stagingSQLCount.Add(1)
	return driver.RowsAffected(1), nil
}
func (stagingAuthConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if query == "SELECT pg_advisory_unlock($1)" {
		return &fakeRows{columns: []string{"unlocked"}, values: [][]driver.Value{{true}}}, nil
	}
	return nil, errors.New("synthetic query rejected")
}
func init() { sql.Register("staging-auth-fence-offline", stagingAuthDriver{}) }

func TestStagingAuthAllMutatorsFenceAndNoNestedDeadlock(t *testing.T) {
	db, e := sql.Open("staging-auth-fence-offline", "")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	s := NewPGStore(db)
	cases := []struct {
		name  string
		run   func() error
		sql   int64
		epoch uint64
		want  error
	}{
		{"create-user", func() error { return s.CreateUser(User{ID: "synthetic-user", Role: "operator"}) }, 0, 1, errStagingBegin},
		{"retired-update-user", func() error { return s.UpdateUser(User{ID: "synthetic-user", Role: "operator"}) }, 0, 0, ErrRBACLegacyAccessRetired},
		{"create-token", func() error { return s.CreateToken(AuthToken{}) }, 1, 1, nil},
		{"delete-token", func() error { return s.DeleteToken("synthetic-hash") }, 1, 1, nil},
		{"retired-grant", func() error {
			return s.UpsertUserLabelGrant(UserLabelGrant{UserID: "synthetic-user", Key: "synthetic-key"})
		}, 0, 0, ErrRBACLegacyAccessRetired},
		{"retired-revoke", func() error { return s.DeleteUserLabelGrant("synthetic-user", "synthetic-key", "") }, 0, 0, ErrRBACLegacyAccessRetired},
		{"retired-sync", func() error { return s.SyncRegionLabelGrants("synthetic-user", []string{"synthetic-region"}) }, 0, 0, ErrRBACLegacyAccessRetired},
		{"schema", func() error { return initPreBatch0Schema(db) }, 1, 1, nil},
		// The synthetic driver fails before the RBAC/operational seed transaction.
		{"seed-fails-invalidates", func() error { return SeedData(db) }, 0, 1, errStagingBegin},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stagingSQLCount.Store(0)
			done := make(chan error, 1)
			var epoch uint64
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if e := authbarrier.View(ctx, func(_ context.Context, r uint64) error {
				epoch = r
				go func() { done <- tc.run() }()
				if stagingSQLCount.Load() != 0 {
					t.Fatal("SQL crossed read lease")
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			select {
			case e := <-done:
				if !errors.Is(e, tc.want) {
					t.Fatalf("seed or mutation error=%v want=%v", e, tc.want)
				}
			case <-ctx.Done():
				t.Fatal("nested mutation deadlocked")
			}
			if stagingSQLCount.Load() != tc.sql {
				t.Fatalf("SQL count=%d want=%d", stagingSQLCount.Load(), tc.sql)
			}
			if e := authbarrier.View(ctx, func(_ context.Context, r uint64) error {
				if r != epoch+tc.epoch {
					t.Fatalf("want %d epoch advance, observed %d -> %d", tc.epoch, epoch, r)
				}
				return nil
			}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
