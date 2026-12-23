package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRBACStartupRejectsMockFallback(t *testing.T) {
	t.Setenv("DATABASE_URL", "host")
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	err := initializeRuntimeStore(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "连接 DeviceOps PostgreSQL 失败") {
		t.Fatalf("startup with unavailable authorization store = %v", err)
	}
}

func TestRuntimeDSNRequiresExplicitConfiguration(t *testing.T) {
	t.Setenv("DEVICEOPS_LAB_RECOVERY_DASHBOARD_ROOT", "")
	for _, value := range []string{"", " \t\n"} {
		got, err := runtimeDSN(t.Context(), value)
		if got != "" || err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
			t.Fatal("missing database configuration must fail before opening a connection")
		}
		t.Setenv("DATABASE_URL", value)
		if err := runDatabaseCommand(t.Context(), "DATABASE_URL", nil); err == nil || !strings.Contains(err.Error(), "DATABASE_URL is required") {
			t.Fatalf("maintenance command accepted missing configuration: %v", err)
		}
	}
	const configured = "host=db.example.invalid dbname=deviceops sslmode=verify-full"
	if got, err := runtimeDSN(t.Context(), configured); err != nil || got != configured {
		t.Fatal("explicit DSN was not preserved")
	}
}

func TestRuntimeDSNDoesNotBypassLabGuard(t *testing.T) {
	t.Setenv("DEVICEOPS_LAB_RECOVERY_DASHBOARD_ROOT", t.TempDir())
	t.Setenv("DEVICEOPS_LAB_ENROLLMENT_AUTH", "")
	if got, err := runtimeDSN(t.Context(), "host=db.example.invalid"); err == nil || got != "" {
		t.Fatal("lab must reject an unverified database")
	}
}
