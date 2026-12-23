//go:build rs4dev

package protectedtransport

import (
	"context"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
)

func (w *OwnedWorker) ReleaseLocal(ctx context.Context, name string) error {
	if name != "prepare" && name != "after" && name != "helper" {
		return c.ErrBinding
	}
	_, e := w.request(ctx, "release-"+name, nil, nil, nil, nil)
	return e
}
func (w *OwnedWorker) QueryLocal(ctx context.Context) (*pb.Snapshot, error) {
	return w.request(ctx, "query", nil, nil, nil, nil)
}
func (w *OwnedWorker) KillLocal(ctx context.Context) error {
	if w == nil || w.self != w {
		return c.ErrClosed
	}
	w.mu.Lock()
	w.closing = true
	w.mu.Unlock()
	if e := w.group.Kill(); e != nil {
		return e
	}
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ErrUnknown
	}
}
func (w *OwnedWorker) PIDLocal() int {
	if w == nil || w.self != w {
		return 0
	}
	return w.cmd.Process.Pid
}

func (w *OwnedWorker) FailWriteLocal(ctx context.Context) error {
	_, e := w.request(ctx, "fail-write", nil, nil, nil, nil)
	return e
}

// Exercise the actual bounded pipe write; excluded from release reachability.
func (w *OwnedWorker) BlockedWriteLocal(ctx context.Context) error {
	_, e := w.request(ctx, "query", nil, nil, make([]byte, 65536), nil)
	return e
}
