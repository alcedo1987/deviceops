package store

import (
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

func TestParseNeedsAttended(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantOK     bool
		wantReason string
	}{
		{
			name:       "sentinel with reason and package",
			in:         "NEEDS_ATTENDED: silent install timed out after 120s package=C:\\DeviceAgent\\downloads\\file-1",
			wantOK:     true,
			wantReason: "silent install timed out after 120s package=C:\\DeviceAgent\\downloads\\file-1",
		},
		{
			name:       "sentinel with leading whitespace",
			in:         "  NEEDS_ATTENDED:  needs human  ",
			wantOK:     true,
			wantReason: "needs human",
		},
		{"plain install error not matched", "installer exit code 5", false, ""},
		{"empty", "", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, ok := ParseNeedsAttended(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("ParseNeedsAttended(%q) ok = %v, want %v", tc.in, ok, tc.wantOK)
			}
			if reason != tc.wantReason {
				t.Fatalf("ParseNeedsAttended(%q) reason = %q, want %q", tc.in, reason, tc.wantReason)
			}
		})
	}

	// needs_attended 子态字符串须落得进 release_batch_devices.status VARCHAR(30)。
	if got := len(ReleaseDeviceStatusNeedsAttended); got > 30 {
		t.Fatalf("needs_attended status length = %d, exceeds VARCHAR(30)", got)
	}
	// 子态不得与任何 proto 枚举派生的状态串重合(零 proto,纯 DB 子态)。
	if ParseReleaseDeviceStatus(ReleaseDeviceStatusNeedsAttended) != v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_UNSPECIFIED {
		t.Fatalf("needs_attended must not map to any proto enum")
	}
}

func TestCompletionPathString(t *testing.T) {
	cases := []struct {
		name string
		in   v1.CompletionPath
		want string
	}{
		{"unspecified", v1.CompletionPath_COMPLETION_PATH_UNSPECIFIED, ""},
		{"p2p", v1.CompletionPath_P2P_PRIMARY, "P2P_PRIMARY"},
		{"web_seed", v1.CompletionPath_WEB_SEED_PRIMARY, "WEB_SEED_PRIMARY"},
		{"stall_fallback", v1.CompletionPath_HTTP_FALLBACK_STALL, "HTTP_FALLBACK_STALL"},
		{"sha_fallback", v1.CompletionPath_HTTP_FALLBACK_SHA_MISMATCH, "HTTP_FALLBACK_SHA_MISMATCH"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CompletionPathString(tc.in); got != tc.want {
				t.Fatalf("CompletionPathString(%s) = %q, want %q", tc.in.String(), got, tc.want)
			}
		})
	}
}
