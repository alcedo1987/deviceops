package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOrdinaryCommandCreationSourceGuards(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	ordinaryCLI := []string{"reboot.go", "config.go", "upgrade_app.go", "check_apk.go"}
	for _, name := range ordinaryCLI {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "cmd", name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.Contains(text, "Store.CreateCommand(") || !strings.Contains(text, "createOrdinaryCommand(") {
			t.Fatalf("%s must create ordinary commands only through createOrdinaryCommand", name)
		}
	}

	batchRaw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "cmd", "batch.go"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(batchRaw), "createOrdinaryCommand("); got != 3 {
		t.Fatalf("batch ordinary guarded callsites=%d, want 3", got)
	}
	if strings.Contains(string(batchRaw), "Store.CreateCommand(") || strings.Contains(string(batchRaw), ".PushCommand(") {
		t.Fatal("maintenance batch commands must use the authorized outbox")
	}

	actionRaw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "server", "device_action_handler.go"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(actionRaw), ".CreateCommand(") || strings.Contains(string(actionRaw), "QueueAuthorizedCommand(") ||
		!strings.Contains(string(actionRaw), "submitNativeOperationIntent(") {
		t.Fatal("native reboot must enter the shared operation service")
	}
	reviewRaw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "store", "operation_review_reboot.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reviewRaw), "queueCommandWithAuthorityTx(") ||
		!strings.Contains(string(reviewRaw), "checkOperationRebootCapability(") ||
		!strings.Contains(string(reviewRaw), "ops.operation_domain_bindings") {
		t.Fatal("operation adapter must save capability-checked authority and its binding")
	}
}

func TestRawCreateCommandCallsiteInventory(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	expected := map[string]int{
		"internal/server/release_handler.go": 1, // S3 lifecycle
	}
	for _, dir := range []string{"internal/cmd", "internal/server"} {
		entries, err := os.ReadDir(filepath.Join(repoRoot, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			rel := filepath.Join(dir, entry.Name())
			raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
			if err != nil {
				t.Fatal(err)
			}
			count := strings.Count(string(raw), ".CreateCommand(")
			want := expected[rel]
			if count != want {
				t.Fatalf("%s raw CreateCommand callsites=%d, want=%d; route new ordinary creation through the shared preflight", rel, count, want)
			}
			delete(expected, rel)
		}
	}
	if len(expected) != 0 {
		t.Fatalf("expected CreateCommand files missing: %+v", expected)
	}
}

func TestDirectSendSourceGuardInventory(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	expected := map[string]int{
		"commander.go":     1,
		"config_pusher.go": 1,
		"grpc_server.go":   1,
	}
	entries, err := os.ReadDir(filepath.Join(repoRoot, "internal", "server"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "server", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		count := strings.Count(string(raw), ".connMgr.Send(")
		want := expected[entry.Name()]
		if count != want {
			t.Fatalf("%s direct connMgr.Send callsites=%d, want=%d; classify new delivery path before adding", entry.Name(), count, want)
		}
		delete(expected, entry.Name())
	}
	if len(expected) != 0 {
		t.Fatalf("expected direct-send files missing: %+v", expected)
	}
}

func TestAttendedInstallSendUsesFinalRecheckWrapper(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", ".."))
	raw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "server", "release_handler.go"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "srv.connMgr.Send(") || strings.Contains(text, "srv.connMgr.sendCommand(") ||
		strings.Count(text, "deliverAttendedInstall(") != 1 {
		t.Fatal("attended install must reach transport only through deliverAttendedInstall final recheck")
	}
	gateRaw, err := os.ReadFile(filepath.Join(repoRoot, "internal", "server", "command_gate.go"))
	if err != nil {
		t.Fatal(err)
	}
	gateText := string(gateRaw)
	if !strings.Contains(gateText, "func deliverAttendedInstall(") ||
		!strings.Contains(gateText, "recheckCommandDelivery(") ||
		!strings.Contains(gateText, "rejectCapabilityDeniedProto(") ||
		strings.Contains(gateText, "connMgr.Send(") || strings.Count(gateText, "connMgr.sendCommand(") != 1 {
		t.Fatal("attended final wrapper must recheck, durably close deny, then use its sole transport send")
	}
}
