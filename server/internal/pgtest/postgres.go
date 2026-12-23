//go:build integration

// Package pgtest provides disposable PostgreSQL databases for integration tests.
package pgtest

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func Open(t *testing.T, options ...string) *sql.DB {
	t.Helper()
	db := open(t, options...)
	if err := migrations.Apply(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

// OpenUnmigrated uses the same isolated database fixture for migration tests.
func OpenUnmigrated(t *testing.T) *sql.DB {
	t.Helper()
	return open(t)
}

func open(t *testing.T, options ...string) *sql.DB {
	t.Helper()
	raw := os.Getenv("DEVICEOPS_BATCH0_FIXTURE_DSN")
	if raw == "" {
		t.Skip("DEVICEOPS_BATCH0_FIXTURE_DSN is supplied by DevLab verify batch0")
	}
	settings := map[string]string{}
	for _, option := range strings.Fields(raw) {
		key, value, ok := strings.Cut(option, "=")
		switch key {
		case "host", "port", "dbname", "user", "sslmode":
		default:
			t.Fatal("unexpected PostgreSQL fixture connection parameter")
		}
		if !ok || value == "" || settings[key] != "" || strings.ContainsAny(value, ",\\'\"") {
			t.Fatal("invalid PostgreSQL fixture connection parameter")
		}
		settings[key] = value
	}
	socket, err := filepath.EvalSymlinks(settings["host"])
	port, portErr := strconv.ParseUint(settings["port"], 10, 16)
	if err != nil || !privateTempChild(socket) || portErr != nil || port == 0 ||
		settings["user"] != "postgres" || settings["dbname"] != "postgres" || settings["sslmode"] != "disable" {
		t.Fatal("require the private DevLab maintenance database over a local Unix socket")
	}
	info, err := os.Stat(socket)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("fixture Unix socket directory must be private")
	}
	admin, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	var local bool
	err = admin.QueryRowContext(t.Context(), `
		SELECT inet_client_addr() IS NULL AND current_database() = 'postgres' AND current_user = 'postgres'
		AND current_setting('listen_addresses') = ''
		AND current_setting('server_version_num')::int BETWEEN 180000 AND 189999
	`).Scan(&local)
	if err != nil || !local {
		t.Fatalf("unsafe PostgreSQL fixture: %v", err)
	}

	name := "deviceops_case_" + strings.ReplaceAll(uuid.NewString(), "-", "") + "_test"
	quoted := pq.QuoteIdentifier(name)
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Errorf("drop PostgreSQL fixture %s: %v", name, err)
		}
	})
	for _, option := range options {
		key, value, ok := strings.Cut(option, "=")
		if !ok || key != "timezone" || value == "" || strings.ContainsAny(value, ",\\'\" \t\r\n") {
			t.Fatal("invalid PostgreSQL fixture session option")
		}
	}
	db, err := sql.Open("postgres", raw+" dbname="+name+" "+strings.Join(options, " "))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(12)
	return db
}

func privateTempChild(path string) bool {
	for _, root := range []string{"/tmp", "/private/tmp", os.TempDir()} {
		base, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(base, path)
		if err == nil && relative != "." && !filepath.IsAbs(relative) &&
			relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// Peer opens a second pool against the disposable database made by Open.
func Peer(t *testing.T, primary *sql.DB) *sql.DB {
	t.Helper()
	var name string
	if err := primary.QueryRowContext(t.Context(), "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "deviceops_case_") || !strings.HasSuffix(name, "_test") {
		t.Fatal("peer requires a disposable DevLab database")
	}
	db, err := sql.Open("postgres", os.Getenv("DEVICEOPS_BATCH0_FIXTURE_DSN")+" dbname="+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// RoleDSN returns a named runtime role on a disposable database from Open.
func RoleDSN(t *testing.T, fixture *sql.DB, role string) string {
	t.Helper()
	if role != "deviceops_app" && role != "deviceops_ro" {
		t.Fatal("unsupported DeviceOps fixture role")
	}
	var name string
	if err := fixture.QueryRowContext(t.Context(), "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "deviceops_case_") || !strings.HasSuffix(name, "_test") {
		t.Fatal("runtime role requires a disposable DevLab database")
	}
	return os.Getenv("DEVICEOPS_BATCH0_FIXTURE_DSN") + " dbname=" + name + " user=" + role
}
