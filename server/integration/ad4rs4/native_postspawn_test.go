//go:build rs4dev && ad5native

package ad4rs4_test

import (
	broker "github.com/QF1987/device-agent/protectedtransport"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	"testing"
)

// Independent reviewer regression: B2 is durable, then the first post-spawn
// journal write fails. Spawn observation alone must never become formal R.
func TestNativePostSpawnJournalFailureRemainsUnknown(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldAfterBoundary: true})
	op, o := intent(t, l)
	_, e := l.store.H3(l.ctx, op)
	must(t, e)
	s, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	if s.BoundarySequence == 0 || s.SinkCalls != 0 {
		t.Fatal("unexpected pre-fault boundary", s)
	}
	must(t, l.child.control(l.ctx, "fail-write"))
	must(t, l.child.control(l.ctx, "release-after"))
	s = await(t, l, l.client, o, all)
	if s.Stage != pb.Stage_START_DISABLED || s.SinkCalls != 1 {
		t.Fatal("post-spawn unknown not quarantined", s)
	}
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	denied(t, e)
	original, e := l.store.Original(l.ctx, o.Operation)
	must(t, e)
	if !original.Claimed || len(original.Result) != 0 {
		t.Fatal("unknown manufactured R")
	}
	must(t, l.child.close())
	t.Log("durable B2; owned spawn observed once; failed post-spawn journal; original 5 members returned, owned native supervisor waited; no formal R")
}
