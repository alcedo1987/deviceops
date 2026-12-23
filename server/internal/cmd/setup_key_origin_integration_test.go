//go:build integration

package cmd

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/server"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	_ "github.com/lib/pq"
	"github.com/spf13/cobra"
)

func TestSetupCLIOriginIsolationPG(t *testing.T) {
	db := openSetupCLIPG(t)
	if err := store.InitSchema(db); err != nil {
		t.Fatal(err)
	}
	previous := Store
	Store = store.NewPGStore(db)
	t.Cleanup(func() { Store = previous })

	encryptionKey, err := store.GenerateInstallerKeySecret()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", encryptionKey)
	const setupKey = "fixture-setup-key"
	const manualKey = "fixture-manual-key"
	const rotatedKey = "fixture-rotated-key"
	const anomalousLink = "fixture-legacy-link-on-setup-key"

	setupLinkToken, err := store.GenerateBootstrapToken()
	if err != nil {
		t.Fatal(err)
	}
	commands := func(cmd *cobra.Command, args ...string) (string, error) {
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(args)
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		err := cmd.Execute()
		return out.String(), err
	}
	enroll := func(args ...string) (string, error) { return commands(newEnrollKeyCommand(), args...) }
	bootstrap := func(args ...string) (string, error) { return commands(newBootstrapLinkCommand(), args...) }
	execSQL := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	execSQL(`INSERT INTO fleet.enrollment_installer_keys(id,secret_hash,key_origin,revoked)
		VALUES($1,repeat('0',64),'setup_session',true)`, setupKey)
	execSQL(`INSERT INTO fleet.enrollment_installer_key_events(key_id,action) VALUES($1,'create')`, setupKey)
	execSQL(`INSERT INTO fleet.bootstrap_links(id,token_hash,installer_key_id) VALUES($1,$2,$3)`,
		anomalousLink, store.HashBootstrapToken(setupLinkToken), setupKey)
	execSQL(`INSERT INTO fleet.bootstrap_link_events(link_id,action) VALUES($1,'create')`, anomalousLink)

	t.Run("manual-create-and-list", func(t *testing.T) {
		out, err := enroll("create", "--id", manualKey, "--actor", "fixture")
		if err != nil || !strings.Contains(out, "one_time: true") || !strings.Contains(out, "installer_key: ") {
			t.Fatalf("manual create did not return its one-time receipt: %v", err)
		}
		for _, args := range [][]string{{"list"}, {"list", "--all"}} {
			out, err = enroll(args...)
			if err != nil || !strings.Contains(out, "key_id: "+manualKey) || strings.Contains(out, setupKey) ||
				strings.Contains(out, "\ninstaller_key: ") {
				t.Fatalf("manual-only key list: %v", err)
			}
		}
	})

	for _, operation := range []struct {
		name string
		args []string
	}{
		{"create-conflict", []string{"create", "--id", setupKey}},
		{"rotate-source", []string{"rotate", setupKey, "--id", rotatedKey}},
		{"rotate-target-conflict", []string{"rotate", manualKey, "--id", setupKey}},
		{"revoke-setup-key", []string{"revoke", setupKey}},
	} {
		t.Run(operation.name, func(t *testing.T) {
			out, err := enroll(append(operation.args, "--actor", "fixture")...)
			if err == nil || out != "" {
				t.Fatalf("old CLI action accepted setup origin or returned a receipt: error=%v, output bytes=%d", err != nil, len(out))
			}
		})
	}
	t.Run("key-audit-and-conflict-rollback", func(t *testing.T) {
		if out, err := enroll("events", setupKey); err != nil || strings.TrimSpace(out) != "no events" {
			t.Fatalf("legacy CLI exposed setup-key events: %v", err)
		}
		if out, err := enroll("events", manualKey); err != nil || !strings.Contains(out, "action=create") || strings.Contains(out, "rotate_") {
			t.Fatalf("failed rotation changed manual audit: %v", err)
		}
		var unchanged bool
		err := db.QueryRowContext(t.Context(), `
			SELECT (SELECT revoked AND key_origin='setup_session' AND secret_cipher IS NULL AND enroll_count=0
				FROM fleet.enrollment_installer_keys WHERE id=$1)
				AND (SELECT NOT revoked FROM fleet.enrollment_installer_keys WHERE id=$2)
				AND NOT EXISTS(SELECT FROM fleet.enrollment_installer_keys WHERE id=$3)
				AND (SELECT count(*)=1 FROM fleet.enrollment_installer_key_events WHERE key_id=$1)
		`, setupKey, manualKey, rotatedKey).Scan(&unchanged)
		if err != nil || !unchanged {
			t.Fatalf("old CLI origin conflicts changed database state: %v", err)
		}
	})

	srv := server.NewServer(Store, server.NewConnectionManager(), "https://fixture.test")
	srv.SetBootstrapRequireHTTPS(true)
	router := server.AuthMiddleware(server.SetupRouter(srv), Store)
	pull := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://fixture.test"+path, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	t.Run("bootstrap-setup-origin-reject", func(t *testing.T) {
		out, err := bootstrap("create", "--installer-key-id", setupKey, "--actor", "fixture")
		if err == nil || out != "" {
			t.Fatal("bootstrap CLI issued a legacy link for setup origin")
		}
		for _, args := range [][]string{{"list", "--all"}, {"list", "--all", "--installer-key-id", setupKey}} {
			out, err = bootstrap(args...)
			if err != nil || strings.TrimSpace(out) != "no bootstrap links" {
				t.Fatalf("bootstrap CLI listed anomalous link: %v", err)
			}
		}
		out, err = bootstrap("revoke", anomalousLink, "--actor", "fixture")
		if err == nil || out != "" {
			t.Fatal("bootstrap CLI changed an anomalous link or returned a receipt")
		}
		response := pull("/bootstrap/" + setupLinkToken)
		if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "installer_key=") {
			t.Fatalf("legacy pull resolved setup origin: status=%d", response.Code)
		}
		var unchanged bool
		err = db.QueryRowContext(t.Context(), `
			SELECT NOT revoked AND use_count=0 AND last_used_at IS NULL
				AND (SELECT count(*)=1 FROM fleet.bootstrap_link_events WHERE link_id=$1)
			FROM fleet.bootstrap_links WHERE id=$1`, anomalousLink).Scan(&unchanged)
		if err != nil || !unchanged {
			t.Fatalf("forbidden bootstrap changed history or use count: %v", err)
		}
	})
	t.Run("bootstrap-protected-artifact-reject", func(t *testing.T) {
		id := uuid.NewString()
		execSQL(`INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,storage_mode,
			owner_user_id,scope_mode,purpose,platform,artifact_version,setup_only)
			VALUES($1,'fixture.apk',1,'apk',repeat('a',64),'fixture','local','fixture',
				'global_shared','installer_bundle','android','fixture',true)`, id)
		out, err := bootstrap("create", "--installer-key-id", manualKey, "--file-id", id, "--actor", "fixture")
		if err == nil || out != "" {
			t.Fatal("bootstrap CLI issued a legacy link to a setup-only artifact")
		}
	})
	t.Run("manual-bootstrap-create-list-pull-and-revoke", func(t *testing.T) {
		out, err := bootstrap("create", "--installer-key-id", manualKey, "--max-uses", "1", "--actor", "fixture")
		path := setupCLIField(out, "bootstrap_path")
		id := setupCLIField(out, "link_id")
		if err != nil || !strings.HasPrefix(path, "/bootstrap/") || id == "" {
			t.Fatalf("manual bootstrap CLI receipt missing: %v", err)
		}
		out, err = bootstrap("list", "--all")
		if err != nil || !strings.Contains(out, "link_id: "+id) || strings.Contains(out, anomalousLink) || strings.Contains(out, path) {
			t.Fatalf("ordinary bootstrap list exposed forbidden data: %v", err)
		}
		response := pull(path)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(response.Body.String(), "installer_key_id="+manualKey+"\n") ||
			setupCLIAnswerSecret(response.Body.String()) == "" {
			t.Fatalf("manual bootstrap pull did not return the legacy config: status=%d", response.Code)
		}
		if response := pull(path); response.Code != http.StatusNotFound {
			t.Fatalf("legacy max-uses did not block replay: status=%d", response.Code)
		}
		if out, err = bootstrap("revoke", id, "--actor", "fixture"); err != nil || !strings.Contains(out, "revoked: true") {
			t.Fatalf("ordinary bootstrap revoke failed: %v", err)
		}
	})
	t.Run("manual-key-rotate-and-revoke", func(t *testing.T) {
		if out, err := enroll("rotate", manualKey, "--id", rotatedKey, "--actor", "fixture"); err != nil ||
			!strings.Contains(out, "key_id: "+rotatedKey) || !strings.Contains(out, "one_time: true") {
			t.Fatalf("ordinary rotate failed: %v", err)
		}
		if out, err := enroll("revoke", rotatedKey, "--actor", "fixture"); err != nil || !strings.Contains(out, "revoked: true") {
			t.Fatalf("ordinary revoke failed: %v", err)
		}
		if out, err := enroll("events", rotatedKey); err != nil || !strings.Contains(out, "action=rotate_new") || !strings.Contains(out, "action=revoke") {
			t.Fatalf("ordinary key audit missing: %v", err)
		}
		if out, err := enroll("list", "--all"); err != nil || strings.Contains(out, setupKey) ||
			!strings.Contains(out, "key_id: "+manualKey+"\nstatus: revoked") ||
			!strings.Contains(out, "key_id: "+rotatedKey+"\nstatus: revoked") {
			t.Fatalf("legacy key list did not preserve manual revoke semantics: %v", err)
		}
	})
}

func setupCLIField(out, field string) string {
	for line := range strings.SplitSeq(out, "\n") {
		if value, ok := strings.CutPrefix(line, field+": "); ok {
			return value
		}
	}
	return ""
}

func setupCLIAnswerSecret(out string) string {
	for line := range strings.SplitSeq(out, "\n") {
		if value, ok := strings.CutPrefix(line, "installer_key="); ok {
			return value
		}
	}
	return ""
}

func openSetupCLIPG(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("DEVICEOPS_W2A1_SETUP_TEST_DSN")
	if raw == "" {
		t.Skip("set DEVICEOPS_W2A1_SETUP_TEST_DSN to the isolated PostgreSQL 18.3 fixture")
	}
	settings := make(map[string]string)
	for _, field := range strings.Fields(raw) {
		key, value, ok := strings.Cut(field, "=")
		if !ok || value == "" || settings[key] != "" {
			t.Fatal("invalid setup CLI fixture DSN")
		}
		switch key {
		case "host", "port", "dbname", "user", "sslmode":
		default:
			t.Fatal("unexpected setup CLI fixture DSN parameter")
		}
		settings[key] = value
	}
	port, err := strconv.ParseUint(settings["port"], 10, 16)
	namePattern := regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	if err != nil || port == 0 || settings["dbname"] != "deviceops_w2a1_setup_test" ||
		!namePattern.MatchString(settings["user"]) || settings["sslmode"] != "disable" ||
		!filepath.IsAbs(settings["host"]) {
		t.Fatal("use the named setup fixture database and explicit local Unix socket")
	}
	socket, err := filepath.EvalSymlinks(settings["host"])
	info, statErr := os.Stat(socket)
	if err != nil || statErr != nil || !strings.HasPrefix(socket, "/private/tmp/") && !strings.HasPrefix(socket, "/tmp/") ||
		!info.IsDir() || info.Mode().Perm() != 0700 || strings.ContainsAny(socket, ",\\'\" \t\n\r") {
		t.Fatal("setup CLI fixture socket must be private and under a temporary directory")
	}
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable connect_timeout=3 lock_timeout=5000 statement_timeout=15000",
		socket, port, settings["dbname"], settings["user"])
	base, err := sql.Open("postgres", dsn+" search_path=public")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	var safe bool
	err = base.QueryRowContext(t.Context(), `
		SELECT current_database()=$1 AND current_user=$2 AND inet_client_addr() IS NULL AND inet_server_addr() IS NULL
			AND current_setting('listen_addresses')='' AND current_setting('server_version_num')='180003'
			AND EXISTS(SELECT FROM pg_roles WHERE rolname=current_user
				AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
			AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')
	`, settings["dbname"], settings["user"]).Scan(&safe)
	if err != nil || !safe {
		t.Fatalf("refusing setup CLI fixture: %v", err)
	}
	schema := "setup_cli_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := base.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := base.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("remove isolated CLI test schema: %v", err)
		}
	})
	db, err := sql.Open("postgres", dsn+" search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
