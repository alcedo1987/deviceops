package protectedhost

import (
	"bytes"
	"context"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"sync"
	"time"
)

type ExchangeClient interface {
	Exchange(context.Context, *pb.Envelope) (*pb.Snapshot, error)
}
type runState struct {
	prepare, dispatch, transport          chan struct{}
	original                              Original
	prepareErr, dispatchErr, transportErr error
}

var runRegistry sync.Map // key is a live private Operation; DATA cannot recreate it.
func envelope(op pb.Operation, o Original, f wire.Frame) *pb.Envelope {
	return &pb.Envelope{Operation: op, G: append([]byte(nil), o.G...), Head: auth.Head(f.Binding.Head), CanonicalWire: append([]byte(nil), o.Wire...), HostPermitSignature: append([]byte(nil), o.Permit...)}
}
func joined(s *pb.Snapshot) bool {
	if s == nil || len(s.Members) != 5 {
		return false
	}
	m := map[string]bool{"PREPARE": false, "BROKER_SOURCE": false, "BROKER_HELPER": false, "HOST_DISPATCH": false, "TRANSPORT_CALLBACK": false}
	for _, x := range s.Members {
		old, ok := m[x.Name]
		if !ok || old || !x.Returned {
			return false
		}
		m[x.Name] = true
	}
	return true
}
func (s *Store) Run(ctx context.Context, o Operation, client ExchangeClient) error {
	if !s.valid(o) || client == nil {
		return c.ErrBinding
	}
	r := &runState{prepare: make(chan struct{}), dispatch: make(chan struct{}), transport: make(chan struct{})}
	if _, loaded := runRegistry.LoadOrStore(o, r); loaded {
		return c.ErrReplay
	}
	go func() {
		func() {
			r.original, r.prepareErr = s.Original(ctx, o.id)
			if r.prepareErr == nil {
				_, r.prepareErr = s.p.a.ValidateWire(r.original.Wire, true)
			}
		}()
		close(r.prepare)
	}()
	go func() {
		func() {
			<-r.prepare
			if r.prepareErr != nil {
				r.dispatchErr = r.prepareErr
				return
			}
			out, e := s.H3(ctx, o)
			if e != nil {
				r.dispatchErr = e
				return
			}
			f, e := wire.Decode(out.Wire)
			if e != nil {
				r.dispatchErr = e
				return
			}
			_, r.dispatchErr = client.Exchange(ctx, envelope(pb.Operation_DISPATCH_ORIGINAL, out, f))
		}()
		close(r.dispatch)
	}()
	go func() {
		func() {
			<-r.dispatch
			if r.dispatchErr != nil {
				r.transportErr = ErrUnknown
				return
			}
			f, e := wire.Decode(r.original.Wire)
			if e != nil {
				r.transportErr = e
				return
			}
			ticker := time.NewTicker(2 * time.Millisecond)
			defer ticker.Stop()
			for {
				x, e := client.Exchange(ctx, envelope(pb.Operation_QUERY_ORIGINAL, r.original, f))
				if e != nil {
					r.transportErr = ErrUnknown
					return
				}
				if joined(x) {
					_, r.transportErr = client.Exchange(ctx, envelope(pb.Operation_JOIN_ORIGINAL, r.original, f))
					return
				}
				select {
				case <-ctx.Done():
					r.transportErr = ErrUnknown
					return
				case <-ticker.C:
				}
			}
		}()
		close(r.transport)
	}()
	// Even canceled callers must observe actual returns of all original members.
	<-r.prepare
	<-r.dispatch
	<-r.transport
	if r.prepareErr != nil {
		return r.prepareErr
	}
	if r.dispatchErr != nil || r.transportErr != nil {
		return ErrUnknown
	}
	return s.Reconcile(ctx, o, client)
}

// Reconcile reads/joins the same original only. It never calls H3 or DISPATCH.
func (s *Store) Reconcile(ctx context.Context, o Operation, client ExchangeClient) error {
	if !s.valid(o) || client == nil {
		return c.ErrBinding
	}
	v, ok := runRegistry.Load(o)
	if !ok {
		return c.ErrClosed
	}
	r := v.(*runState)
	for _, done := range []chan struct{}{r.prepare, r.dispatch, r.transport} {
		select {
		case <-done:
		default:
			return c.ErrClosed
		}
	}
	original, e := s.Original(ctx, o.id)
	if e != nil {
		return e
	}
	if len(original.Result) > 0 {
		return c.ErrReplay
	}
	if !original.Claimed {
		return c.ErrBinding
	}
	f, e := wire.Decode(original.Wire)
	if e != nil {
		return e
	}
	x, e := client.Exchange(ctx, envelope(pb.Operation_JOIN_ORIGINAL, original, f))
	if e != nil {
		return ErrUnknown
	}
	if x.Stage != pb.Stage_RESULT_RECORDED || !joined(x) || x.SinkCalls != 1 || !bytes.Equal(x.G, original.G) || s.p.a.VerifyEvidence(auth.EvidenceBytes(x), x.EvidenceSignature) != nil {
		return c.ErrBinding
	}
	observed, e := wire.Decode(x.ObservedWire)
	if e != nil || observed.Kind != wire.Observed || !bytes.Equal(c.Canonical(observed.Binding), c.Canonical(f.Binding)) {
		return c.ErrBinding
	}
	f.Kind = wire.FormalClaim
	f.Stage = wire.ClaimedResult
	f.MessageID += "::formal"
	f.Payload = append([]byte(nil), observed.Payload...)
	for n := 1; n <= 8; n++ {
		f.Members = append(f.Members, wire.Member{ID: uint16(n), State: wire.JoinedClaim})
	}
	raw, e := wire.Encode(f)
	if e != nil {
		return e
	}
	return s.settle(ctx, o, joinedProof{valid: true, raw: raw})
}
