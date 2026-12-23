//go:build rs4dev

package ad4rs4_test

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"github.com/QF1987/deviceops-protected-proto/localtest"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	host "github.com/QF1987/terminal-agent-go/internal/protectedhost"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRegressionBlockedPipeWriteActuallyReaped(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	must(t, l.child.close())
	a, e := l.keys.Authority()
	must(t, e)
	w, e := broker.StartWorker(l.ctx, a, broker.WorkerOptions{Path: selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), DBPath: l.keys.Signed.Body.BrokerDBPath})
	must(t, e)
	must(t, syscall.Kill(-w.PIDLocal(), syscall.SIGSTOP))
	done := make(chan error, 1)
	ctx, cn := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cn()
	start := time.Now()
	go func() { done <- w.BlockedWriteLocal(ctx) }()
	denied(t, <-done)
	cc, cl := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cl()
	denied(t, w.Close(cc))
	if time.Since(start) > 3*time.Second {
		t.Fatal("unbounded write/Wait cleanup")
	}
	must(t, os.WriteFile(filepath.Join(l.dir, "blocked-write-reaped.json"), c.Canonical(struct {
		PID                                 int
		WriterReturned, OwnedWaitAndReaders bool
	}{w.PIDLocal(), true, true}), 0600))
}
func TestCrashCppAfterBoundaryReopenQuarantine(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldAfterBoundary: true})
	op, o := intent(t, l)
	_, e := l.store.H3(l.ctx, op)
	must(t, e)
	s, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	if s.BoundarySequence == 0 || s.SinkCalls != 0 {
		t.Fatal(s)
	}
	must(t, l.child.control(l.ctx, "kill-worker"))
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	denied(t, e)
	must(t, l.child.close())
	a, e := l.keys.Authority()
	must(t, e)
	w, e := broker.StartWorker(l.ctx, a, broker.WorkerOptions{Path: selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), DBPath: l.keys.Signed.Body.BrokerDBPath})
	must(t, e)
	s, e = w.QueryLocal(l.ctx)
	must(t, e)
	if s.Stage != pb.Stage_START_DISABLED || s.BoundarySequence == 0 {
		t.Fatal(s)
	}
	cc, cn := context.WithTimeout(context.Background(), 3*time.Second)
	defer cn()
	must(t, w.Close(cc))
	r, e := l.store.Original(l.ctx, o.Operation)
	must(t, e)
	if !r.Claimed || len(r.Result) > 0 {
		t.Fatal("UNKNOWN manufactured result")
	}
}
func TestCrashGoBrokerRequiresSeparateOwnedGroupCleanup(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldAfterBoundary: true})
	op, o := intent(t, l)
	_, e := l.store.H3(l.ctx, op)
	must(t, e)
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	p := l.child
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	must(t, syscall.Kill(-p.hello.PID, syscall.SIGKILL))
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Go Wait pending")
	} // CPP is an independently owned group, not implicitly joined by Go Wait.
	_ = syscall.Kill(-p.hello.WorkerPID, syscall.SIGKILL)
	terminated := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		e := syscall.Kill(p.hello.WorkerPID, 0)
		if e == syscall.ESRCH {
			terminated = true
			break
		}
		out, _ := exec.Command("/bin/ps", "-o", "stat=", "-p", fmt.Sprint(p.hello.WorkerPID)).Output()
		if strings.HasPrefix(strings.TrimSpace(string(out)), "Z") {
			terminated = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !terminated {
		t.Fatal("owned CPP termination not observed")
	}
	must(t, os.WriteFile(filepath.Join(l.dir, "go-crash-cleanup.json"), c.Canonical(struct {
		GoPID, CppPID                                           int
		GoWaitAndReaders, CppTerminationObserved, CppWaitByRoot bool
		Contract                                                string
	}{p.hello.PID, p.hello.WorkerPID, true, true, false, "UNKNOWN/HOLD; no formal join claimed across parent death"}), 0600))
	r, e := l.store.Original(l.ctx, o.Operation)
	must(t, e)
	if len(r.Result) > 0 {
		t.Fatal("result after lost authority")
	}
	s, e := host.Open(l.ctx, l.db, l.a, l.keys.Permit)
	must(t, e)
	h, e := s.Head(l.ctx)
	must(t, e)
	_, e = s.H1(l.ctx, h)
	denied(t, e)
}

type hostCrashConfig struct {
	Signed              c.SignedProfile
	Roots               c.Roots
	Time, Floor, Permit []byte
	Parent              int
}
type hostCheckpoint struct {
	PID               int
	Operation, Schema string
	Claimed           bool
}

func TestRS4HostCrashChild(t *testing.T) {
	if os.Getenv("RS4_HOST_CRASH_CHILD") != "1" {
		return
	}
	var cfg hostCrashConfig
	if json.NewDecoder(os.Stdin).Decode(&cfg) != nil || cfg.Parent != os.Getppid() {
		os.Exit(2)
	}
	a, e := childAuthority(childConfig{Signed: cfg.Signed, Roots: cfg.Roots, Time: cfg.Time, Floor: cfg.Floor})
	if e != nil {
		os.Exit(3)
	}
	dsn := os.Getenv("RS4_PG_DSN")
	if dsn == "" {
		dsn = "host=" + filepath.Join(work, "runtime/pgsocket") + " port=55432 dbname=deviceops_rs4_dev sslmode=disable"
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		os.Exit(4)
	}
	ctx := context.Background()
	s, e := host.Open(ctx, db, a, cfg.Permit)
	if e != nil {
		os.Exit(5)
	}
	h, e := s.Head(ctx)
	if e != nil {
		os.Exit(6)
	}
	op, e := s.H1(ctx, h)
	if e != nil {
		os.Exit(7)
	}
	h, e = s.Head(ctx)
	if e != nil {
		os.Exit(8)
	}
	o, e := s.H2(ctx, op, h)
	if e != nil {
		os.Exit(9)
	}
	o, e = s.H3(ctx, op)
	if e != nil {
		os.Exit(10)
	}
	_ = json.NewEncoder(os.Stdout).Encode(hostCheckpoint{os.Getpid(), o.Operation, cfg.Signed.Body.Schema, o.Claimed})
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
	os.Exit(11)
}
func TestCrashHostAfterH3DurableClaim(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	k, e := localtest.New(selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), filepath.Join(work, "device-agent/.rs4-build/rs4-owned-app"))
	must(t, e)
	p := k.Signed.Body
	p.BrokerDBPath = filepath.Join(l.dir, "unused-witness")
	p.BrokerReceiptPath = filepath.Join(l.dir, "unused-result")
	k.Resign(p)
	exe, e := os.Executable()
	must(t, e)
	cmd := exec.Command(exe, "-test.run=^TestRS4HostCrashChild$")
	cmd.Env = append(os.Environ(), "RS4_HOST_CRASH_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, e := cmd.StdinPipe()
	must(t, e)
	out, e := cmd.StdoutPipe()
	must(t, e)
	must(t, cmd.Start())
	waited := false
	t.Cleanup(func() {
		in.Close()
		if !waited {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
		}
	})
	must(t, json.NewEncoder(in).Encode(hostCrashConfig{k.Signed, k.Roots, k.Time, k.Floor, k.Permit, os.Getpid()}))
	checkpoint := make(chan []byte, 1)
	go func() { b, _ := bufio.NewReader(out).ReadBytes('\n'); checkpoint <- b }()
	var cp hostCheckpoint
	select {
	case raw := <-checkpoint:
		must(t, json.Unmarshal(raw, &cp))
	case <-time.After(5 * time.Second):
		t.Fatal("H3 checkpoint timeout")
	}
	if cp.PID != cmd.Process.Pid || !cp.Claimed {
		t.Fatal(cp)
	}
	must(t, syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL))
	denied(t, cmd.Wait())
	waited = true
	a, e := k.Authority()
	must(t, e)
	s, e := host.Open(l.ctx, l.db, a, k.Permit)
	must(t, e)
	r, e := s.Original(l.ctx, cp.Operation)
	must(t, e)
	if !r.Claimed || len(r.Result) > 0 {
		t.Fatal("claim or UNKNOWN lost")
	}
	h, e := s.Head(l.ctx)
	must(t, e)
	_, e = s.H1(l.ctx, h)
	denied(t, e)
	must(t, os.WriteFile(filepath.Join(l.dir, "host-crash-checkpoint.json"), c.Canonical(cp), 0600))
}
