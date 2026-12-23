package labrecovery

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// BoundarySchema is installed only by the separate private-LAB bootstrap
// principal. A runtime connection must be unable to install or bypass it.
//
//go:embed boundary.sql
var BoundarySchema string

var ErrBoundary = errors.New("protected recovery authority unavailable")
var boundaryEpoch = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

type boundaryQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// RequireBoundary is used on the protected Offer and Claim paths, including
// duplicate claims that do not perform a write and so do not fire triggers.
func RequireBoundary(ctx context.Context, q boundaryQuery) error {
	var allowed bool
	if err := q.QueryRowContext(ctx, "SELECT recovery_boundary.allowed(true)").Scan(&allowed); err != nil || !allowed {
		return ErrBoundary
	}
	return nil
}

func readBoundaryEpoch(root string) (string, error) {
	path := filepath.Join(root, "recovery-writer.epoch")
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() > 32 {
		return "", ErrBoundary
	}
	f, err := os.Open(path)
	if err != nil {
		return "", ErrBoundary
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(fi, current) {
		return "", ErrBoundary
	}
	raw, err := io.ReadAll(io.LimitReader(f, 33))
	epoch := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > 32 || !boundaryEpoch.MatchString(epoch) {
		return "", ErrBoundary
	}
	return epoch, nil
}

// OpenBoundDatabase pins the writer epoch on this pool. Reconnecting an old
// process retains its old epoch. A missing or invalid admission opens a fresh
// read-only pool for reconciliation; it does not create or repair authority.
func OpenBoundDatabase(ctx context.Context, root string) (*sql.DB, error) {
	dsn, err := DSN(root)
	if err != nil {
		return nil, err
	}
	if epoch, err := readBoundaryEpoch(root); err == nil {
		db, err := openPrivateDatabase(ctx, dsn+" options='-c deviceops.recovery_epoch="+epoch+"'")
		if err != nil {
			return nil, err
		}
		if RequireBoundary(ctx, db) == nil {
			return db, nil
		}
		db.Close()
	}
	return openPrivateDatabase(ctx, dsn+" default_transaction_read_only=on")
}
