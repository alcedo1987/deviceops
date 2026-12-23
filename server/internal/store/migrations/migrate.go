// Package migrations installs and verifies the PostgreSQL schema for DeviceOps.
package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"fmt"
	"strconv"
	"strings"
)

//go:embed *.sql
var files embed.FS

type migration struct {
	version int
	name    string
	body    string
	hash    string
}

// Apply atomically runs pending migrations. The first run needs a database
// owner with preprovisioned roles or an administrator able to create them.
// Subsequent runs use deviceops_migrator and may be invoked by that role.
func Apply(ctx context.Context, db *sql.DB) error {
	list, err := load()
	if err != nil {
		return err
	}
	// A runner that waited for the lock must see the preceding commit when
	// it reads the ledger, even if the user's default isolation is stronger.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(1146048580, 1396918349)`); err != nil {
		return fmt.Errorf("lock schema migration: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL search_path TO pg_catalog`); err != nil {
		return fmt.Errorf("isolate schema migration search path: %w", err)
	}

	ledger, legacy, err := inspectHistory(ctx, tx)
	if err != nil {
		return err
	}
	fresh := !ledger
	if fresh {
		if legacy {
			return fmt.Errorf("schema migration requires an empty database; found legacy DeviceOps tables in public")
		}
		if _, err := tx.ExecContext(ctx, list[0].body); err != nil {
			return fmt.Errorf("apply schema migration %s: %w", list[0].name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE deviceops_migrator`); err != nil {
		return fmt.Errorf("assume schema migration role: %w", err)
	}
	count, err := checkHistory(ctx, tx, list)
	if err != nil {
		return err
	}
	if !fresh && count == 0 {
		return fmt.Errorf("existing schema migration history is empty")
	}
	for _, entry := range list[count:] {
		// Migration 001 creates the ledger itself and runs under the bootstrap
		// identity. An existing ledger always has its corresponding version.
		if entry.version != 1 {
			if _, err := tx.ExecContext(ctx, entry.body); err != nil {
				return fmt.Errorf("apply schema migration %s: %w", entry.name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO public.deviceops_schema_migrations (version, name, checksum) VALUES ($1, $2, $3)
		`, entry.version, entry.name, entry.hash); err != nil {
			return fmt.Errorf("record schema migration %s: %w", entry.name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema migrations: %w", err)
	}
	return nil
}

// Verify checks the full history without running DDL or taking a write lock.
func Verify(ctx context.Context, db *sql.DB) error {
	list, err := load()
	if err != nil {
		return err
	}
	ledger, legacy, err := inspectHistory(ctx, db)
	if err != nil {
		return err
	}
	if !ledger {
		if legacy {
			return fmt.Errorf("found legacy DeviceOps tables in public; use a fresh database for versioned migrations")
		}
		return fmt.Errorf("schema migration history is missing; initialize the empty database with device-ctl db migrate")
	}
	count, err := checkHistory(ctx, db, list)
	if err != nil {
		return err
	}
	if count != len(list) {
		return fmt.Errorf("pending schema migration %s; run device-ctl db migrate", list[count].name)
	}
	return nil
}

type schemaInspector interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func inspectHistory(ctx context.Context, reader schemaInspector) (ledger, legacy bool, err error) {
	err = reader.QueryRowContext(ctx, `
		SELECT pg_catalog.to_regclass('public.deviceops_schema_migrations') IS NOT NULL,
		       pg_catalog.to_regclass('public.devices') IS NOT NULL OR pg_catalog.to_regclass('public.users') IS NOT NULL
	`).Scan(&ledger, &legacy)
	if err != nil {
		return false, false, fmt.Errorf("inspect schema migration history: %w", err)
	}
	return ledger, legacy, nil
}

func load() ([]migration, error) {
	dir, err := files.ReadDir(".")
	if err != nil {
		return nil, err
	}
	list := make([]migration, 0, len(dir))
	for _, file := range dir {
		prefix, name, ok := strings.Cut(file.Name(), "_")
		version, err := strconv.Atoi(prefix)
		if err != nil || !ok || name == "" || prefix != fmt.Sprintf("%03d", len(list)+1) {
			return nil, fmt.Errorf("invalid schema migration filename %q", file.Name())
		}
		body, err := files.ReadFile(file.Name())
		if err != nil {
			return nil, err
		}
		list = append(list, migration{version, file.Name(), string(body), fmt.Sprintf("%x", sha256.Sum256(body))})
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("no schema migrations embedded")
	}
	return list, nil
}

type historyReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func checkHistory(ctx context.Context, reader historyReader, list []migration) (int, error) {
	rows, err := reader.QueryContext(ctx, `SELECT version, name, checksum FROM public.deviceops_schema_migrations ORDER BY version`)
	if err != nil {
		return 0, fmt.Errorf("read schema migration history: %w", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var version int
		var name, hash string
		if err := rows.Scan(&version, &name, &hash); err != nil {
			return 0, fmt.Errorf("scan schema migration history: %w", err)
		}
		if count >= len(list) {
			return 0, fmt.Errorf("database has unknown schema migration %d (%s)", version, name)
		}
		expected := list[count]
		if version != expected.version || name != expected.name || hash != expected.hash {
			return 0, fmt.Errorf("schema migration history differs at version %d (%s)", expected.version, expected.name)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate schema migration history: %w", err)
	}
	return count, nil
}
