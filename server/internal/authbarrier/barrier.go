// Package authbarrier coordinates the local Host with all instrumented PG Auth
// mutation entry points in THIS PROCESS. It makes no cross-process/SQL guarantee.
package authbarrier

import (
	"context"
	"sync"
	"sync/atomic"
)

type leaseKey struct{}
type lease struct {
	mu       sync.Mutex
	children sync.WaitGroup
	active   atomic.Bool
	rev      uint64
}

var gate = make(chan struct{}, 1)
var epoch atomic.Uint64

func init() { gate <- struct{}{}; epoch.Store(1) } // No files, DB, timers or network.

// BeginMutation is called ONCE by the outermost SQL mutation, including failed
// or partially successful operations. Private unlocked helpers avoid reentry.
// Advancing before SQL invalidates frozen Host authority even on an SQL error.
func BeginMutation() func() {
	<-gate
	epoch.Add(1)
	return func() { gate <- struct{}{} }
}

// Mutate is the cancellable Host metadata-writer counterpart. A writer may not
// be invoked from inside a read lease, which would deadlock a non-reentrant gate.
func Mutate(ctx context.Context, fn func(uint64) error) error {
	if _, ok := ctx.Value(leaseKey{}).(*lease); ok {
		return context.Canceled
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-gate:
	}
	defer func() { gate <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(epoch.Add(1))
}

// Revision is available only inside a live View callback. Leaked contexts lose
// their lease after callback return. Callers may not mutate from inside View.
func Revision(ctx context.Context) (uint64, bool) {
	l, ok := ctx.Value(leaseKey{}).(*lease)
	returnValue := uint64(0)
	if ok && l.active.Load() && ctx.Err() == nil {
		returnValue = l.rev
	}
	return returnValue, returnValue != 0
}

// View holds the entire callback against all participating writers. Acquisition
// is cancellable; nested metadata reads reuse this exact request lease.
func View(ctx context.Context, fn func(context.Context, uint64) error) error {
	if l, ok := ctx.Value(leaseKey{}).(*lease); ok {
		l.mu.Lock()
		if !l.active.Load() || ctx.Err() != nil {
			l.mu.Unlock()
			return context.Canceled
		}
		l.children.Add(1)
		l.mu.Unlock()
		defer l.children.Done()
		return fn(ctx, l.rev)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-gate:
	}
	l := &lease{rev: epoch.Load()}
	l.active.Store(true)
	defer func() {
		l.mu.Lock()
		l.active.Store(false)
		l.mu.Unlock()
		// No new children can enter after active=false. Already-entered nested
		// callbacks retain exclusion until they finish; context values alone do
		// not keep a completed lease alive. Callbacks must honor cancellation.
		l.children.Wait()
		gate <- struct{}{}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(context.WithValue(ctx, leaseKey{}, l), l.rev)
}
