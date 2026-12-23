//go:build windows

package ownedproc

import (
	"os/exec"
	"testing"
)

// Native positive Job/IPC/Wait execution requires the S2 Windows carrier grant.
// This compiled test only exercises invalid launch parameter rejection.
func TestRejectNonPrivateWindowsLaunch(t *testing.T) {
	for _, cmd := range []*exec.Cmd{nil, exec.Command("missing.exe", "unapproved-argument"), exec.Command("missing.exe")} {
		if g, e := Start(cmd); g != nil || e == nil {
			t.Fatal("unrestricted launch")
		}
	}
}
