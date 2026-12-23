//go:build darwin || linux

package ownedproc

import (
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

func TestOwnedHelper(t *testing.T) {
	if os.Getenv("AD5_OWNED_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}
func TestKillActualWaitAndNoRekill(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestOwnedHelper$")
	cmd.Env = append(os.Environ(), "AD5_OWNED_HELPER=1")
	g, e := Start(cmd)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = g.Wait(); e == nil {
		t.Fatal("forced process not success")
	}
	if e = g.Kill(); e != nil {
		t.Fatal("reaped group must not signal")
	}
}
func TestWaitKillRace(t *testing.T) {
	for i := 0; i < 8; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOwnedHelper$")
		cmd.Env = append(os.Environ(), "AD5_OWNED_HELPER=1")
		g, e := Start(cmd)
		if e != nil {
			t.Fatal(e)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); g.Wait() }()
		go func() { defer wg.Done(); g.Kill() }()
		wg.Wait()
	}
}
