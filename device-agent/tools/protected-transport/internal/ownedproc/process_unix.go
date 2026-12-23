//go:build darwin || linux

// Package ownedproc is private to the protected transport. It is not a command API.
package ownedproc

import (
	"os/exec"
	"sync"
	"syscall"
)

type Group struct {
	mu              sync.Mutex
	cmd             *exec.Cmd
	reaping, reaped bool
	inherit         bool
}

func Start(cmd *exec.Cmd) (*Group, error)    { return start(cmd, false) }
func StartApp(cmd *exec.Cmd) (*Group, error) { return start(cmd, true) }
func start(cmd *exec.Cmd, inherit bool) (*Group, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: !inherit}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &Group{cmd: cmd, inherit: inherit}, nil
}
func (g *Group) Wait() error {
	g.mu.Lock()
	g.reaping = true
	g.mu.Unlock()
	e := g.cmd.Wait()
	g.mu.Lock()
	g.reaped = true
	g.mu.Unlock()
	return e
}
func (g *Group) Kill() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reaped {
		return nil
	}
	// Before Wait starts the original root cannot be reaped/reused. Once reaping
	// starts use Go's Process signal interlock, never a potentially reused PGID.
	// Worker drains both original pipe readers before entering this reaping phase.
	if g.reaping || g.inherit {
		return g.cmd.Process.Kill()
	}
	return syscall.Kill(-g.cmd.Process.Pid, syscall.SIGKILL)
}
