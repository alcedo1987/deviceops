package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestRateLimitSetThenGet(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	setOut, err := executeRateLimitCommand("set", "--mbps", "20", "--max-pushes", "30")
	if err != nil {
		t.Fatalf("ratelimit set returned error: %v", err)
	}
	if !strings.Contains(setOut, "bps_limit: 2621440") {
		t.Fatalf("set output missing bps: %q", setOut)
	}
	if !strings.Contains(setOut, "max_concurrent_pushes: 30") {
		t.Fatalf("set output missing max pushes: %q", setOut)
	}

	getOut, err := executeRateLimitCommand("get")
	if err != nil {
		t.Fatalf("ratelimit get returned error: %v", err)
	}
	if !strings.Contains(getOut, "bps_limit: 2621440") {
		t.Fatalf("get output missing bps: %q", getOut)
	}
	if !strings.Contains(getOut, "max_concurrent_pushes: 30") {
		t.Fatalf("get output missing max pushes: %q", getOut)
	}
}

func TestRateLimitSetRejectsInvalidValues(t *testing.T) {
	oldStore := Store
	Store = store.NewMockStore()
	defer func() { Store = oldStore }()

	if _, err := executeRateLimitCommand("set", "--mbps", "0"); err == nil {
		t.Fatal("ratelimit set --mbps 0 returned nil error")
	}
	if _, err := executeRateLimitCommand("set", "--max-pushes", "0"); err == nil {
		t.Fatal("ratelimit set --max-pushes 0 returned nil error")
	}
}

func executeRateLimitCommand(args ...string) (string, error) {
	cmd := newRateLimitCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}
