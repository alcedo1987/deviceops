package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestP2PSetThenGet(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	setOut, err := executeP2PCommand(
		"set",
		"--ttl-hours", "2",
		"--share-ratio", "1.5",
		"--cellular-enabled",
		"--max-upload-kbps", "128",
	)
	if err != nil {
		t.Fatalf("p2p set returned error: %v", err)
	}
	var setCfg store.P2PConfig
	if err := json.Unmarshal([]byte(setOut), &setCfg); err != nil {
		t.Fatalf("set output is not JSON: %v, output=%q", err, setOut)
	}
	if setCfg.SeedingTTLSeconds != 7200 ||
		setCfg.MaxShareRatio != 1.5 ||
		!setCfg.CellularSeedingEnabled ||
		setCfg.MaxUploadKbps != 128 {
		t.Fatalf("set config = %+v", setCfg)
	}

	getOut, err := executeP2PCommand("get")
	if err != nil {
		t.Fatalf("p2p get returned error: %v", err)
	}
	var getCfg store.P2PConfig
	if err := json.Unmarshal([]byte(getOut), &getCfg); err != nil {
		t.Fatalf("get output is not JSON: %v, output=%q", err, getOut)
	}
	if getCfg != setCfg {
		t.Fatalf("get config = %+v, want %+v", getCfg, setCfg)
	}
}

func TestP2PSetRejectsInvalidValues(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	if _, err := executeP2PCommand("set", "--ttl-hours", "0"); err == nil {
		t.Fatal("p2p set --ttl-hours 0 returned nil error")
	}
	if _, err := executeP2PCommand("set", "--share-ratio", "0"); err == nil {
		t.Fatal("p2p set --share-ratio 0 returned nil error")
	}
	if _, err := executeP2PCommand("set", "--max-upload-kbps", "-1"); err == nil {
		t.Fatal("p2p set --max-upload-kbps -1 returned nil error")
	}
}

func TestP2PHelpMarksGAReservedFlags(t *testing.T) {
	out, err := executeP2PCommand("set", "--help")
	if err != nil {
		t.Fatalf("p2p set --help returned error: %v", err)
	}
	if !strings.Contains(out, "--cellular-enabled") ||
		!strings.Contains(out, "--max-upload-kbps") ||
		strings.Count(out, "(reserved for GA)") < 2 {
		t.Fatalf("help output missing reserved markers: %q", out)
	}
}

func TestP2PPolicyCreateWithSelectorAndConfigFlags(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	out, err := executeP2PCommand(
		"policy", "create",
		"--name", "site-a",
		"--priority", "7",
		"--network", "wifi",
		"--selector", "site=A",
		"--config", "max_upload_kbps=256",
		"--config", "p2p_enabled=false",
	)
	if err != nil {
		t.Fatalf("p2p policy create returned error: %v", err)
	}
	var policy store.P2PPolicy
	if err := json.Unmarshal([]byte(out), &policy); err != nil {
		t.Fatalf("create output is not JSON: %v, output=%q", err, out)
	}
	if policy.Name != "site-a" || policy.Priority != 7 || policy.Network != "wifi" ||
		len(policy.Selectors) != 1 || policy.Selectors[0].Key != "site" || policy.Selectors[0].Value != "A" ||
		policy.Config.MaxUploadKbps == nil || *policy.Config.MaxUploadKbps != 256 ||
		policy.Config.P2PEnabled == nil || *policy.Config.P2PEnabled {
		t.Fatalf("created policy = %+v", policy)
	}
}

func TestP2PPolicyImportYAMLCommand(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	path := filepath.Join(t.TempDir(), "policies.yaml")
	if err := os.WriteFile(path, []byte(`
policies:
  - name: imported
    priority: 2
    network: any
    enabled: true
    config:
      min_file_size_mb_for_p2p: 64
`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	out, err := executeP2PCommand("policy", "import", "--file", path)
	if err != nil {
		t.Fatalf("p2p policy import returned error: %v", err)
	}
	var result store.P2PPolicyImportResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("import output is not JSON: %v, output=%q", err, out)
	}
	if result.Created != 1 || len(result.Policies) != 1 ||
		result.Policies[0].Config.MinFileSizeMBForP2P == nil ||
		*result.Policies[0].Config.MinFileSizeMBForP2P != 64 {
		t.Fatalf("import result = %+v", result)
	}
}

func TestReportP2PCommand(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	out, err := executeReportCommand(
		"p2p",
		"--from", "2026-06-11T00:00:00Z",
		"--to", "2026-06-11T01:00:00Z",
		"--label", "site=hospital-a",
	)
	if err != nil {
		t.Fatalf("report p2p returned error: %v", err)
	}
	var stats store.P2PStats
	if err := json.Unmarshal([]byte(out), &stats); err != nil {
		t.Fatalf("report p2p output is not JSON: %v, output=%q", err, out)
	}
	if !stats.SavedBytesEstimate.Estimate {
		t.Fatalf("estimate marker = false, want true")
	}
	if stats.LabelSelector["site"] != "hospital-a" {
		t.Fatalf("label selector = %+v, want site=hospital-a", stats.LabelSelector)
	}
}

func TestReportP2PCommandRejectsInvalidLabel(t *testing.T) {
	if _, err := executeReportCommand("p2p", "--label", "site"); err == nil {
		t.Fatal("report p2p --label site returned nil error")
	}
}

func executeReportCommand(args ...string) (string, error) {
	cmd := newReportCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func executeP2PCommand(args ...string) (string, error) {
	cmd := newP2PCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}
