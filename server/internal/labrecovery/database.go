package labrecovery

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"

	_ "github.com/lib/pq"
)

var labPath = regexp.MustCompile(`^/private/tmp/deviceops-e2e\.[A-Za-z0-9]+$`)

func DSN(root string) (string, error) {
	if !labPath.MatchString(root) {
		return "", errors.New("private recovery lab directory required")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return "", errors.New("private recovery lab directory required")
	}
	socketDir := filepath.Join(root, "socket")
	socket, err := os.Lstat(socketDir)
	if err != nil || !socket.IsDir() || socket.Mode().Perm() != 0700 {
		return "", errors.New("private recovery PostgreSQL socket directory required")
	}
	return "host=" + socketDir + " port=15432 user=deviceops_lab_app dbname=deviceops_e2e sslmode=disable", nil
}

func Open(ctx context.Context, root string) (*sql.DB, error) {
	dsn, err := DSN(root)
	if err != nil {
		return nil, err
	}
	return openPrivateDatabase(ctx, dsn)
}

func openPrivateDatabase(ctx context.Context, dsn string) (*sql.DB, error) {
	db, err := sql.Open("postgres", dsn+" connect_timeout=3")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var name, role string
	var unixSocket, limitedRole bool
	err = db.QueryRowContext(ctx, `SELECT current_database(),current_user,inet_server_addr() IS NULL,
		NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
		FROM pg_roles WHERE rolname=current_user`).Scan(&name, &role, &unixSocket, &limitedRole)
	if err != nil || name != "deviceops_e2e" || role != "deviceops_lab_app" || !unixSocket || !limitedRole {
		db.Close()
		return nil, errors.New("disposable PostgreSQL database required")
	}
	return db, nil
}
