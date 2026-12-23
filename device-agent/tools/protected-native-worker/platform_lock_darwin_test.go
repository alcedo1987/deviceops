//go:build darwin && rs4dev && ad5platform

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Platform capability proof only: does not assert that every external writer honors this lock.
func TestPlatformFlockOriginalChild(t *testing.T) {
	if p := os.Getenv("AD5_S2_FLOCK_CHILD"); p != "" {
		f, e := os.OpenFile(p, os.O_RDWR, 0600)
		if e != nil {
			os.Exit(21)
		}
		defer f.Close()
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(e, syscall.EWOULDBLOCK) {
			os.Exit(20)
		}
		if e != nil {
			os.Exit(22)
		}
		if e = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); e != nil {
			os.Exit(23)
		}
		return
	}
	t.Skip("owned subprocess only")
}
func TestPlatformFlockConflictAndOriginalWait(t *testing.T) {
	p := filepath.Join(t.TempDir(), "owned.lock")
	f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	run := func() error {
		cmd := exec.Command(exe, "-test.run=^TestPlatformFlockOriginalChild$")
		cmd.Env = append(os.Environ(), "AD5_S2_FLOCK_CHILD="+p)
		return cmd.Run()
	}
	e = run()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 20 {
		t.Fatalf("lock conflict expected original child20, got %v", e)
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); e != nil {
		t.Fatal(e)
	}
	if e = run(); e != nil {
		t.Fatal(e)
	}
	t.Log("real kernel flock conflict then release/reacquire; both original child Wait returned")
}
