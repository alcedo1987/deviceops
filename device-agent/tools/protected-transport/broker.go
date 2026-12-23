package protectedtransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type job struct {
	cancel                     context.CancelFunc
	frame                      wire.Frame
	raw                        []byte
	dispatchDone, callbackDone chan struct{}
	err                        error
	evidence                   *pb.Snapshot
	reads                      uint64
}
type Broker struct {
	*brokerCore
	self *Broker
}
type brokerCore struct {
	closed bool
	pb.UnimplementedProtectedBrokerServer
	mu          sync.Mutex
	a           *c.Authority
	auth        *auth.Server
	worker      *OwnedWorker
	signer      ed25519.PrivateKey
	job         *job
	receiptPath string
}

func NewBroker(a *c.Authority, w *OwnedWorker, signer ed25519.PrivateKey, selfDER []byte, receiptPath string) (*Broker, error) {
	if a == nil || receiptPath != a.Profile().BrokerReceiptPath || a.Check(true) != nil || w == nil || w.self != w || w.authority != a || w.profileHash != c.SHA(c.Canonical(a.Profile())) || len(signer) != 64 || !bytes.Equal(signer.Public().(ed25519.PublicKey), a.Profile().BrokerEvidenceKey) {
		return nil, c.ErrClosed
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.self != w || w.brokerBound || w.startDisabled || w.closing {
		return nil, c.ErrClosed
	}
	w.brokerBound = true
	b := &Broker{brokerCore: &brokerCore{a: a, worker: w, signer: append([]byte(nil), signer...), auth: auth.NewServer(a, selfDER), receiptPath: receiptPath}}
	b.self = b
	return b, nil
}
func (b *Broker) Open(ctx context.Context, r *pb.OpenRequest) (*pb.OpenReply, error) {
	if b == nil || b.self != b {
		return nil, c.ErrClosed
	}
	return b.auth.Open(ctx, r)
}
func originalMembers(s *pb.Snapshot, j *job) *pb.Snapshot {
	r := proto.Clone(s).(*pb.Snapshot)
	for _, x := range []struct {
		name string
		done <-chan struct{}
	}{{"HOST_DISPATCH", j.dispatchDone}, {"TRANSPORT_CALLBACK", j.callbackDone}} {
		joined := false
		select {
		case <-x.done:
			joined = true
		default:
		}
		r.Members = append(r.Members, &pb.Member{Name: x.name, Returned: joined})
	}
	return r
}
func allJoined(s *pb.Snapshot) bool {
	want := map[string]bool{"PREPARE": false, "BROKER_SOURCE": false, "BROKER_HELPER": false, "HOST_DISPATCH": false, "TRANSPORT_CALLBACK": false}
	if len(s.Members) != 5 {
		return false
	}
	for _, m := range s.Members {
		v, ok := want[m.Name]
		if !ok || v || !m.Returned {
			return false
		}
		want[m.Name] = true
	}
	return true
}
func (b *Broker) Exchange(ctx context.Context, r *pb.Envelope) (out *pb.Snapshot, err error) {
	if b == nil || b.self != b {
		return nil, c.ErrClosed
	}
	defer func() {
		if out != nil && (r.Operation == pb.Operation_QUERY_ORIGINAL || r.Operation == pb.Operation_JOIN_ORIGINAL) && b.a.Check(false) != nil {
			out = &pb.Snapshot{Stage: pb.Stage_ACK_ONLY}
			err = nil
		}
	}()
	if e := b.auth.Authenticate(ctx, r); e != nil {
		return nil, e
	}
	if r.Operation == pb.Operation_DISPATCH_ORIGINAL {
		return b.dispatch(ctx, r)
	}
	b.mu.Lock()
	j := b.job
	b.mu.Unlock()
	if j == nil || !bytes.Equal(r.G, j.frame.Binding.G[:]) || auth.CheckHead(r.Head, j.frame.Binding.Head) != nil {
		return nil, status.Error(codes.FailedPrecondition, "original required")
	}
	if r.Operation == pb.Operation_QUERY_ORIGINAL || r.Operation == pb.Operation_JOIN_ORIGINAL {
		b.mu.Lock()
		allowed := j.reads > 0
		if allowed {
			j.reads--
		}
		b.mu.Unlock()
		if e := b.a.Check(false); e != nil || !allowed {
			return &pb.Snapshot{Stage: pb.Stage_ACK_ONLY}, nil
		}
	}
	switch r.Operation {
	case pb.Operation_CUT_ORIGINAL:
		return b.worker.request(ctx, "cut", r.G, nil, nil, nil)
	case pb.Operation_CANCEL_ORIGINAL:
		return b.worker.request(ctx, "cancel", r.G, nil, nil, nil)
	case pb.Operation_QUERY_ORIGINAL:
		b.mu.Lock()
		if j.evidence != nil {
			out := proto.Clone(j.evidence).(*pb.Snapshot)
			b.mu.Unlock()
			return out, nil
		}
		b.mu.Unlock()
		s, e := b.worker.request(ctx, "query", r.G, nil, nil, nil)
		if e != nil {
			return nil, status.Error(codes.Unavailable, "original unknown")
		}
		return originalMembers(s, j), nil
	case pb.Operation_JOIN_ORIGINAL:
		b.mu.Lock()
		defer b.mu.Unlock()
		if j.evidence != nil {
			return proto.Clone(j.evidence).(*pb.Snapshot), nil
		}
		s, e := b.worker.request(ctx, "query", r.G, nil, nil, nil)
		if e != nil {
			return nil, status.Error(codes.Unavailable, "original unknown")
		}
		s = originalMembers(s, j)
		if !allJoined(s) || s.SinkCalls != 1 || !b.a.EvidenceAllowed() {
			return nil, status.Error(codes.FailedPrecondition, "actual join or source trust missing")
		}
		s, e = b.worker.request(ctx, "record", r.G, nil, nil, nil)
		if e != nil {
			return nil, status.Error(codes.FailedPrecondition, "result not durably recorded")
		}
		s = originalMembers(s, j)
		f := j.frame
		f.Kind = wire.Observed
		f.Stage = wire.ObservedStage
		f.Payload = []byte("STARTED")
		for n := 1; n <= 8; n++ {
			st := wire.Pending
			if n == 7 {
				st = wire.JoinedClaim
			}
			f.Members = append(f.Members, wire.Member{ID: uint16(n), State: st})
		}
		f.MessageID += "::observed"
		s.ObservedWire, e = wire.Encode(f)
		if e != nil {
			return nil, status.Error(codes.Internal, "observed encoding")
		}
		s.EvidenceSignature = ed25519.Sign(b.signer, auth.EvidenceBytes(s))
		raw, e := proto.MarshalOptions{Deterministic: true}.Marshal(s)
		if e != nil || b.persistReceipt(ctx, j.frame.Binding.G[:], raw) != nil {
			return nil, status.Error(codes.Unavailable, "result persistence unknown")
		}
		j.evidence = proto.Clone(s).(*pb.Snapshot)
		return s, nil
	}
	return nil, status.Error(codes.InvalidArgument, "unsupported original operation")
}
func writeReceipt(path string, raw []byte) error {
	if _, e := os.Lstat(path); e == nil {
		return c.ErrReplay
	}
	f, e := os.OpenFile(path+".pending", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(path+".pending", path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (b *Broker) dispatch(ctx context.Context, r *pb.Envelope) (*pb.Snapshot, error) {
	f, e := b.a.ValidateWire(r.CanonicalWire, true)
	if e != nil || f.Kind != wire.Outbox || !bytes.Equal(r.G, f.Binding.G[:]) || auth.CheckHead(r.Head, f.Binding.Head) != nil || b.a.VerifyPermit(r.CanonicalWire, r.HostPermitSignature) != nil {
		return nil, status.Error(codes.PermissionDenied, "protected intent rejected")
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "closed")
	}
	if b.job != nil {
		b.mu.Unlock()
		return nil, status.Error(codes.AlreadyExists, "original Inbox occupied")
	}
	jobctx, jobcancel := context.WithCancel(ctx)
	j := &job{reads: b.a.Profile().QueryBudget, cancel: jobcancel, frame: f, raw: append([]byte(nil), r.CanonicalWire...), dispatchDone: make(chan struct{}), callbackDone: make(chan struct{})}
	b.job = j
	b.mu.Unlock()
	bind, _ := hex.DecodeString(c.SHA(c.Canonical(b.a.Profile())))
	// Both original Go tasks are registered before launch. The IPC reader cannot
	// create requests and Query has no route to arm or enter after these return.
	go func() {
		func() {
			_, e := b.worker.request(jobctx, "arm", f.Binding.G[:], f.Binding.OriginalIntent, j.raw, bind)
			if e != nil {
				j.err = e
				return
			}
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
			for {
				s, e := b.worker.request(jobctx, "query", f.Binding.G[:], nil, nil, nil)
				if e != nil {
					j.err = e
					return
				}
				ready := false
				for _, m := range s.Members {
					if m.Name == "PREPARE" && m.Returned {
						ready = true
					}
				}
				if ready {
					j.err = b.a.WithEntryFor(j.raw, func() error {
						if jobctx.Err() != nil {
							return ErrUnknown
						}
						return b.worker.enter(f.Binding.G[:])
					})
					if j.err != nil {
						cc, cn := context.WithTimeout(context.Background(), 2*time.Second)
						_, _ = b.worker.request(cc, "cancel", f.Binding.G[:], nil, nil, nil)
						cn()
					}
					return
				}
				select {
				case <-jobctx.Done():
					j.err = ErrUnknown
					return
				case <-ticker.C:
				}
			}
		}()
		close(j.dispatchDone)
	}()
	go func() { func() { <-j.dispatchDone }(); close(j.callbackDone) }()
	select {
	case <-j.callbackDone:
		if j.err != nil {
			return nil, status.Error(codes.FailedPrecondition, "entry unknown or denied")
		}
		s, e := b.worker.request(ctx, "query", r.G, nil, nil, nil)
		if e != nil {
			return nil, status.Error(codes.Unavailable, "state unknown")
		}
		return originalMembers(s, j), nil
	case <-ctx.Done():
		return nil, status.Error(codes.DeadlineExceeded, "dispatch outcome unknown")
	}
}

// Close revokes admission before canceling original dispatch tasks and reaps all
// owned IPC tasks/processes. Closing never proves no-start for admitted work.
func (b *Broker) Close(ctx context.Context) error {
	if b == nil || b.self != b {
		return c.ErrClosed
	}
	b.mu.Lock()
	b.closed = true
	j := b.job
	if j != nil && j.cancel != nil {
		j.cancel()
	}
	b.mu.Unlock()
	cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Reap IPC first so even a blocked pipe writer is interrupted.
	closeErr := b.worker.Close(cleanup)
	if j != nil {
		<-j.dispatchDone
		<-j.callbackDone
	}
	return closeErr
}
