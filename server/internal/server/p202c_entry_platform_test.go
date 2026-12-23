package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestP202CEntryRejectsUnadmittedPlatformBeforeLookup(t *testing.T) {
	for _, tc := range []struct {
		name, target string
	}{
		{"noncanonical-android", "android-" + strings.Repeat("1", 64)},
		{"malformed-android", "and-" + strings.Repeat("1", 63) + "g"},
		{"unknown", "linux-" + strings.Repeat("1", 64)},
		{"malformed-windows", "win-" + strings.Repeat("1", 63)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := &multiEntryAuthority{MultiEntryBinding: MultiEntryBinding{Target: tc.target}}
			if mark, err := (&Server{}).activeEntryEnrollment(t.Context(), authority); mark != "" || !errors.Is(err, labrecovery.ErrNotFound) {
				t.Fatalf("unadmitted enrollment: mark=%q err=%v", mark, err)
			}
		})
	}
}

func TestP202CWin64RemoteReadback(t *testing.T) {
	root := os.Getenv("DEVICEOPS_P202C_RD_TEST_ROOT")
	if root == "" {
		t.Skip("requires the isolated Windows heartbeat database")
	}
	target := os.Getenv("DEVICEOPS_P202C_RD_TEST_TARGET")
	platform, digest, _ := strings.Cut(target, "-")
	if platform != "win" || !labrecovery.ValidDigest(digest) {
		t.Fatal("a bound Windows lab enrollment is required")
	}
	ctx := t.Context()
	db, err := labrecovery.Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	t.Setenv(capability.EnvMaxAgeSeconds, "")
	staleSeconds := int((capability.DefaultMaxAge + time.Second).Seconds())
	var admitted bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM fleet.device_enrollments
		WHERE device_id=$1 AND platform='win' AND status='active') AND EXISTS (
		SELECT 1 FROM fleet.devices WHERE id=$1 AND capabilities::text LIKE '%remote_desktop_vnc%')`, target).Scan(&admitted)
	if err != nil || !admitted {
		t.Fatalf("fresh Guest VNC manifest required: %v", err)
	}
	job := labrecovery.Job{Target: target}
	srv := &Server{store: store.NewPGStore(db)}
	type caseResult struct {
		Reason string `json:"reason"`
	}
	var states []caseResult
	for _, tc := range []struct {
		reason string
		query  string
	}{
		{"INDEPENDENT_SCOPE_REQUIRED", `UPDATE fleet.devices SET last_heartbeat=clock_timestamp(),status='online',
			capabilities_received_at=clock_timestamp() WHERE id=$1`},
		{"CAPABILITY_UNAVAILABLE", fmt.Sprintf(`UPDATE fleet.devices SET last_heartbeat=clock_timestamp(),status='online',
			capabilities_received_at=clock_timestamp()-interval '%d seconds' WHERE id=$1`, staleSeconds)},
		{"DEVICE_OFFLINE", `UPDATE fleet.devices SET last_heartbeat=clock_timestamp()-interval '1 hour',
			status='offline' WHERE id=$1`},
	} {
		if _, err := db.ExecContext(ctx, tc.query, target); err != nil {
			t.Fatal(err)
		}
		if got := srv.remoteEntryReason(job); got != tc.reason {
			t.Fatalf("ordinary remote projection=%q, want %q", got, tc.reason)
		}
		states = append(states, caseResult{Reason: tc.reason})
	}
	srv.labEnrollment = &labEnrollmentGuard{}
	strict := srv.remoteEntryReason(job)
	if strict != "STRICT_RELAY_DISABLED" {
		t.Fatalf("strict remote projection=%q", strict)
	}
	wire, err := json.Marshal(map[string]any{
		"actualManifest": true, "statusAndTimeReplay": true, "ordinary": states,
		"strict": strict, "remoteSessionsIssued": 0, "ttlSeconds": int(capability.DefaultMaxAge.Seconds()), "staleReplaySeconds": staleSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("P202_REMOTE=%s", wire)
}
