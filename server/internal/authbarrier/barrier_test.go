package authbarrier

import (
	"context"
	"testing"
	"time"
)

func TestBarrierLeaseAndInvalidation(t *testing.T) {
	var saved context.Context
	var before uint64
	if e := View(context.Background(), func(c context.Context, r uint64) error {
		saved = c
		before = r
		if got, ok := Revision(c); !ok || got != r {
			t.Fatal("missing lease")
		}
		return View(c, func(_ context.Context, n uint64) error {
			if n != r {
				t.Fatal("nested epoch")
			}
			if Mutate(c, func(uint64) error { return nil }) == nil {
				t.Fatal("reentrant writer accepted")
			}
			return nil
		})
	}); e != nil {
		t.Fatal(e)
	}
	if _, ok := Revision(saved); ok {
		t.Fatal("escaped lease active")
	}
	finish := BeginMutation()
	finish()
	if e := View(context.Background(), func(_ context.Context, r uint64) error {
		if r <= before {
			t.Fatal("mutation did not invalidate")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
}
func TestBarrierCanceledWaitAndWriterOrdering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	writer := make(chan struct{})
	started := make(chan struct{})
	if e := View(ctx, func(c context.Context, _ uint64) error {
		cancelled, stop := context.WithCancel(context.Background())
		stop()
		if View(cancelled, func(context.Context, uint64) error { t.Fatal("cancelled acquisition ran"); return nil }) == nil {
			t.Fatal("cancelled accepted")
		}
		go func() { close(started); defer close(writer); defer BeginMutation()() }()
		<-started
		select {
		case <-writer:
			t.Fatal("writer passed held lease")
		default:
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	select {
	case <-writer:
	case <-ctx.Done():
		t.Fatal("writer did not resume")
	}
}
