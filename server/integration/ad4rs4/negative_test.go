//go:build rs4dev

package ad4rs4_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"github.com/QF1987/deviceops-protected-proto/localtest"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	host "github.com/QF1987/terminal-agent-go/internal/protectedhost"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func denied(t *testing.T, e error) {
	t.Helper()
	if e == nil {
		t.Fatal("expected refusal")
	}
}
func intent(t *testing.T, l *lab) (host.Operation, host.Original) {
	t.Helper()
	h, e := l.store.Head(l.ctx)
	must(t, e)
	op, e := l.store.H1(l.ctx, h)
	must(t, e)
	h, e = l.store.Head(l.ctx)
	must(t, e)
	out, e := l.store.H2(l.ctx, op, h)
	must(t, e)
	time.Sleep(15 * time.Millisecond)
	return op, out
}
func envelope(t *testing.T, out host.Original, op pb.Operation) *pb.Envelope {
	t.Helper()
	f, e := wire.Decode(out.Wire)
	must(t, e)
	return &pb.Envelope{Operation: op, G: out.G, Head: auth.Head(f.Binding.Head), CanonicalWire: out.Wire, HostPermitSignature: out.Permit}
}
func extraClient(t *testing.T, l *lab) *auth.Client {
	t.Helper()
	x, e := auth.OpenClient(l.ctx, l.rpc, l.a, l.keys.HostCert.Certificate[0])
	must(t, e)
	return x
}
func await(t *testing.T, l *lab, cl *auth.Client, out host.Original, pred func(*pb.Snapshot) bool) *pb.Snapshot {
	t.Helper()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	for {
		s, e := cl.Exchange(l.ctx, envelope(t, out, pb.Operation_QUERY_ORIGINAL))
		if e != nil && !(status.Code(e) == codes.FailedPrecondition && strings.Contains(e.Error(), "original required")) {
			t.Fatal(e)
		}
		if e == nil && pred(s) {
			return s
		}
		select {
		case <-timer.C:
			t.Fatalf("condition pending: %v", s)
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func dispatchAsync(t *testing.T, l *lab, out host.Original) chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, e := l.client.Exchange(l.ctx, envelope(t, out, pb.Operation_DISPATCH_ORIGINAL)); done <- e }()
	return done
}
func inbox(s *pb.Snapshot) bool { return s.OriginalInbox }
func all(s *pb.Snapshot) bool {
	if len(s.Members) != 5 {
		return false
	}
	for _, m := range s.Members {
		if !m.Returned {
			return false
		}
	}
	return true
}
func table(l *lab, n string) string { return `"` + l.keys.Signed.Body.Schema + `".` + n }
func TestN01ForgedProfileAndDigest(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	p := l.keys.Signed
	p.Body.Binding.SourceProfile[0] ^= 1
	_, e := c.NewLocalAuthority(p, l.keys.Roots)
	denied(t, e)
	_, o := intent(t, l)
	x := envelope(t, o, pb.Operation_DISPATCH_ORIGINAL)
	x.CanonicalWire = append([]byte(nil), x.CanonicalWire...)
	x.CanonicalWire[len(x.CanonicalWire)-1] ^= 1
	_, e = l.client.Exchange(l.ctx, x)
	denied(t, e)
}
func TestN02WrongTLSRoleAndNoCertificate(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	for _, role := range []string{"none", "broker-as-host", "wrong-SAN-same-CA", "wrong-EKU-same-CA"} {
		t.Run(role, func(t *testing.T) {
			cfg := auth.TLSConfig(l.keys.BrokerCert, l.keys.TLSRoot, false)
			cfg.ServerName = "localhost"
			if role == "wrong-SAN-same-CA" {
				cfg.Certificates = []tls.Certificate{l.keys.WrongSANCert}
			}
			if role == "wrong-EKU-same-CA" {
				cfg.Certificates = []tls.Certificate{l.keys.WrongEKUCert}
			}
			if role == "none" {
				cfg.Certificates = nil
			}
			conn, e := grpc.NewClient(l.address, grpc.WithTransportCredentials(credentials.NewTLS(cfg)), grpc.WithDisableRetry())
			must(t, e)
			defer conn.Close()
			ctx, cn := context.WithTimeout(l.ctx, time.Second)
			defer cn()
			_, e = auth.OpenClient(ctx, pb.NewProtectedBrokerClient(conn), l.a, l.keys.BrokerCert.Certificate[0])
			denied(t, e)
		})
	}
}
func TestN03BodyPrincipalMetadataCannotOverride(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	f, e := wire.Decode(o.Wire)
	must(t, e)
	f.Binding.Tenant = "forged"
	raw, e := wire.Encode(f)
	if e == nil {
		x := envelope(t, o, pb.Operation_DISPATCH_ORIGINAL)
		x.CanonicalWire = raw
		x.HostPermitSignature = ed25519.Sign(l.keys.Permit, raw)
		_, e = l.client.Exchange(metadata.AppendToOutgoingContext(l.ctx, "principal", l.keys.Signed.Body.HostURI), x)
	}
	denied(t, e)
}
func TestN04DualClaimAndAliasRemainConflicts(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	h, e := l.store.Head(l.ctx)
	must(t, e)
	_, e = l.store.H1(l.ctx, h)
	must(t, e)
	h, e = l.store.Head(l.ctx)
	must(t, e)
	_, e = l.store.H1(l.ctx, h)
	denied(t, e)
	_, e = l.db.ExecContext(l.ctx, "INSERT INTO "+table(l, "operations")+"(id,target_key,pek,phase,definition,reads_left) SELECT 'alias','another target',pek,phase,definition,reads_left FROM "+table(l, "operations")+" LIMIT 1")
	denied(t, e)
	t.Log("synthetic PEK unique constraint; physical nonclone root remains NOT_PROVEN")
}
func TestN05CloneCannotEnableRelease(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	p := l.keys.Signed.Body
	p.Mode = "REAL_SOURCE_READY"
	l.keys.Resign(p)
	_, e := c.NewLocalAuthority(l.keys.Signed, l.keys.Roots)
	denied(t, e)
	denied(t, c.NewReleaseAuthority().Check(true))
	t.Log("UNSUPPORTED real anti-clone provider; copied local development key is not physical proof")
}
func TestN06DirectCppExporterUnsupported(t *testing.T) {
	cmd := exec.Command(filepath.Join(work, "device-agent/.rs4-build/protected-broker-release"))
	out, e := cmd.CombinedOutput()
	denied(t, e)
	if !bytes.Contains(out, []byte("START_DISABLED")) {
		t.Fatal(string(out))
	}
	t.Log("direct C++ exporter UNSUPPORTED; Go shim actual exporter tested on positive path")
}
func TestN07ReplayAndReconnectionBinding(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	x := l.client.CaptureLocal(envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	_, e := l.client.SendCapturedLocal(l.ctx, x)
	must(t, e)
	_, e = l.client.SendCapturedLocal(l.ctx, x)
	denied(t, e)
	fresh := extraClient(t, l)
	y := fresh.CaptureLocal(envelope(t, o, pb.Operation_QUERY_ORIGINAL))
	cfg := auth.TLSConfig(l.keys.HostCert, l.keys.TLSRoot, false)
	cfg.ServerName = "localhost"
	conn, e := grpc.NewClient(l.address, grpc.WithTransportCredentials(credentials.NewTLS(cfg)), grpc.WithDisableRetry())
	must(t, e)
	defer conn.Close()
	_, e = pb.NewProtectedBrokerClient(conn).Exchange(l.ctx, y)
	denied(t, e)
}
func TestN08KnownRevocationBeforeEntry(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldPrepare: true})
	_, o := intent(t, l)
	other := extraClient(t, l)
	done := dispatchAsync(t, l, o)
	await(t, l, other, o, inbox)
	must(t, l.child.control(l.ctx, "revoke-execute"))
	must(t, l.child.control(l.ctx, "release-prepare"))
	denied(t, <-done)
	s := await(t, l, other, o, all)
	if s.BoundarySequence != 0 || s.SinkCalls != 0 {
		t.Fatal(s)
	}
}
func TestN09ExpiredClockFailsClosed(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	p := l.keys.Signed.Body
	p.UntilMS = time.Now().Add(-time.Hour).UnixMilli()
	l.keys.Resign(p)
	a, e := l.keys.Authority()
	must(t, e)
	denied(t, a.Check(true))
}

type dropReply struct {
	client *auth.Client
	store  *host.Store
	op     host.Operation
}

func (d dropReply) Exchange(ctx context.Context, x *pb.Envelope) (*pb.Snapshot, error) {
	s, e := d.client.Exchange(ctx, x)
	if e == nil && x.Operation == pb.Operation_DISPATCH_ORIGINAL {
		_ = d.store.Stop(ctx, d.op, "response lost after dispatch")
		return nil, host.ErrUnknown
	}
	return s, e
}
func TestN10H3ReplyLossAfterStopNoSecondStart(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	op, o := intent(t, l)
	e := l.store.Run(l.ctx, op, dropReply{l.client, l.store, op})
	if !errors.Is(e, host.ErrUnknown) {
		t.Fatal(e)
	}
	_, e = l.store.H3(l.ctx, op)
	denied(t, e)
	other := extraClient(t, l)
	s := await(t, l, other, o, all)
	if s.SinkCalls != 1 {
		t.Fatal(s)
	}
	must(t, l.store.Reconcile(l.ctx, op, other))
	r, e := l.store.Original(l.ctx, o.Operation)
	must(t, e)
	if !r.Stopped || len(r.Result) == 0 {
		t.Fatal("original reconciliation lost")
	}
	denied(t, l.store.Run(l.ctx, op, l.client))
}
func TestN11CutWinsBeforeEntry(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldPrepare: true})
	_, o := intent(t, l)
	other := extraClient(t, l)
	done := dispatchAsync(t, l, o)
	await(t, l, other, o, inbox)
	s, e := other.Exchange(l.ctx, envelope(t, o, pb.Operation_CUT_ORIGINAL))
	must(t, e)
	if s.CutSequence == 0 {
		t.Fatal(s)
	}
	must(t, l.child.control(l.ctx, "release-prepare"))
	denied(t, <-done)
	s = await(t, l, other, o, all)
	if s.BoundarySequence != 0 || s.SinkCalls != 0 {
		t.Fatal(s)
	}
	_, e = other.Exchange(l.ctx, envelope(t, o, pb.Operation_CUT_ORIGINAL))
	denied(t, e)
}
func TestN12BoundaryWinsAndLateEffectIsOriginal(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldAfterBoundary: true})
	_, o := intent(t, l)
	_, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	other := extraClient(t, l)
	s, e := other.Exchange(l.ctx, envelope(t, o, pb.Operation_CUT_ORIGINAL))
	must(t, e)
	if s.BoundarySequence == 0 || s.BoundarySequence >= s.CutSequence || s.SinkCalls != 0 {
		t.Fatal(s)
	}
	must(t, l.child.control(l.ctx, "release-after"))
	s = await(t, l, other, o, all)
	if s.SinkCalls != 1 {
		t.Fatal(s)
	}
	s, e = other.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	must(t, e)
	if s.Stage != pb.Stage_RESULT_RECORDED {
		t.Fatal(s)
	}
}
func TestN13ObservedCancelIsNotActualJoin(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldHelper: true})
	_, o := intent(t, l)
	_, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	s := await(t, l, l.client, o, func(s *pb.Snapshot) bool { return s.Stage == pb.Stage_SOURCE_OBSERVED })
	if all(s) || len(s.EvidenceSignature) > 0 {
		t.Fatal(s)
	}
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_CANCEL_ORIGINAL))
	must(t, e)
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	denied(t, e)
	must(t, l.child.control(l.ctx, "release-helper"))
	await(t, l, l.client, o, all)
	s, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	must(t, e)
	if s.Stage != pb.Stage_RESULT_RECORDED {
		t.Fatal(s)
	}
}
func TestN14EvidenceRevocationAndTamper(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	_, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	await(t, l, l.client, o, all)
	s, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	must(t, e)
	must(t, l.a.VerifyEvidence(auth.EvidenceBytes(s), s.EvidenceSignature))
	s.SinkCalls++
	denied(t, l.a.VerifyEvidence(auth.EvidenceBytes(s), s.EvidenceSignature))
	l.a.RevokeLocal(false, false, true)
	s.SinkCalls--
	denied(t, l.a.VerifyEvidence(auth.EvidenceBytes(s), s.EvidenceSignature))
	t.Log("no historical-pin verifier is enabled")
}
func TestN15ReadRevokedNoCachedDisclosure(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	_, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	await(t, l, l.client, o, all)
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	must(t, e)
	must(t, l.child.control(l.ctx, "revoke-read"))
	s, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_QUERY_ORIGINAL))
	must(t, e)
	if s.Stage != pb.Stage_ACK_ONLY || len(s.G) > 0 || len(s.ObservedWire) > 0 || len(s.EvidenceSignature) > 0 {
		t.Fatal(s)
	}
	l.a.RevokeLocal(false, true, false)
	_, e = l.store.Head(l.ctx)
	denied(t, e)
	_, e = l.store.Original(l.ctx, o.Operation)
	denied(t, e)
}
func TestN16WholeLeaseIntervalAndLastEntryCheck(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	f, e := wire.Decode(o.Wire)
	must(t, e)
	lo, hi, e := l.a.Interval()
	must(t, e)
	f.EventTick = uint64(lo)
	f.Binding = c.NewIntent(f.Binding, f.Binding.Head, f.Binding.Operation, uint64(lo), uint64(hi))
	raw, e := wire.Encode(f)
	must(t, e)
	_, e = l.a.ValidateWire(raw, true)
	denied(t, e)
	f.Binding = c.NewIntent(f.Binding, f.Binding.Head, f.Binding.Operation, uint64(lo), uint64(hi+2000))
	raw, e = wire.Encode(f)
	must(t, e)
	called := false
	e = l.a.WithEntryFor(raw, func() error { called = true; return nil })
	denied(t, e)
	if called {
		t.Fatal("insufficient IPC lease window entered")
	}
}
func TestN17RestartQuarantineAndMissingWitness(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, _ = intent(t, l)
	a, e := l.keys.Authority()
	must(t, e)
	s, e := host.Open(l.ctx, l.db, a, l.keys.Permit)
	must(t, e)
	h, e := s.Head(l.ctx)
	must(t, e)
	_, e = s.H1(l.ctx, h)
	denied(t, e)
	must(t, l.child.close())
	w, e := broker.StartWorker(l.ctx, a, broker.WorkerOptions{Path: selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), DBPath: l.keys.Signed.Body.BrokerDBPath})
	must(t, e)
	snap, e := w.QueryLocal(l.ctx)
	must(t, e)
	if snap.Stage != pb.Stage_START_DISABLED {
		t.Fatal(snap)
	}
	cc, cn := context.WithTimeout(context.Background(), 3*time.Second)
	defer cn()
	must(t, w.Close(cc))
	must(t, os.Rename(l.keys.Signed.Body.BrokerDBPath, l.keys.Signed.Body.BrokerDBPath+".missing"))
	_, e = broker.StartWorker(l.ctx, a, broker.WorkerOptions{Path: selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), DBPath: l.keys.Signed.Body.BrokerDBPath})
	denied(t, e)
	t.Log("OS reboot/suspend real external monotonic provider remains NOT_PROVEN")
}
func TestN18IndependentClockEpochNoCrossSubtraction(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	a, e := c.NewLocalAuthority(l.keys.Signed, l.keys.Roots)
	must(t, e)
	now := time.Now().UnixMilli()
	p := c.TimeProof{Domain: l.keys.Signed.Body.Scope, Epoch: "other-epoch", Challenge: a.Challenge(), MinMS: now, MaxMS: now + 1, NextUpdateMS: now + 60000, Sequence: 1, MaxRTTMS: 1000, MaxAgeMS: 10000}
	denied(t, a.AcceptTime(p, ed25519.Sign(l.keys.Time, c.Canonical(p))))
	t.Log("each actual endpoint independently anchors its signed interval")
}
func TestN19ClockChallengeReplayStaleness(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	a, e := c.NewLocalAuthority(l.keys.Signed, l.keys.Roots)
	must(t, e)
	now := time.Now().UnixMilli()
	p := c.TimeProof{Domain: l.keys.Signed.Body.Scope, Epoch: l.keys.Signed.Body.Binding.ClockEpoch, Challenge: strings.Repeat("0", 64), MinMS: now - 5, MaxMS: now + 5, NextUpdateMS: now + 60000, Sequence: 1, MaxRTTMS: 1000, MaxAgeMS: 1}
	denied(t, a.AcceptTime(p, ed25519.Sign(l.keys.Time, c.Canonical(p))))
	p.Challenge = a.Challenge()
	must(t, a.AcceptTime(p, ed25519.Sign(l.keys.Time, c.Canonical(p))))
	denied(t, a.AcceptTime(p, ed25519.Sign(l.keys.Time, c.Canonical(p))))
	time.Sleep(4 * time.Millisecond)
	_, _, e = a.Interval()
	denied(t, e)
}
func TestN20FloorLineageAndOldOutbox(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldPrepare: true})
	_, o := intent(t, l)
	other := extraClient(t, l)
	done := dispatchAsync(t, l, o)
	await(t, l, other, o, inbox)
	must(t, l.child.control(l.ctx, "advance-floor"))
	must(t, l.child.control(l.ctx, "release-prepare"))
	denied(t, <-done)
	s := await(t, l, other, o, all)
	if s.SinkCalls != 0 {
		t.Fatal(s)
	}
	old := l.a.FloorLocal()
	f := old
	f.Sequence++
	f.Previous = c.SHA(c.Canonical(old))
	f.Revocation++
	must(t, l.a.AcceptFloor(f, ed25519.Sign(l.keys.Floor, c.Canonical(f))))
	denied(t, l.a.AcceptFloor(old, ed25519.Sign(l.keys.Floor, c.Canonical(old))))
	denied(t, l.a.Check(true))
	t.Log("external durable snapshot anchor NOT_PROVEN; local signed lineage rejects rollback")
}
func TestN21UnauthenticatedHigherFloor(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	f := l.a.FloorLocal()
	f.Sequence++
	f.Revocation++
	f.PEK = "another"
	denied(t, l.a.AcceptFloor(f, make([]byte, 64)))
	must(t, l.a.Check(true))
}
func TestN22EpochAliasCannotResetLineageOrPG(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	f := l.a.FloorLocal()
	f.Epoch++
	f.RegistryVersion++
	f.Sequence = 1
	denied(t, l.a.AcceptFloor(f, ed25519.Sign(l.keys.Floor, c.Canonical(f))))
	p := l.keys.Signed.Body
	p.AuthorityEpoch++
	p.Binding.Device = "new alias"
	l.keys.Resign(p)
	a, e := l.keys.Authority()
	if e == nil {
		_, e = host.Open(l.ctx, l.db, a, l.keys.Permit)
	}
	denied(t, e)
}
func TestN23GenerationRejectsExternalRoots(t *testing.T) {
	script := "../../../scripts/proto.py"
	for _, flag := range []string{"--backend", "--client"} {
		out, e := exec.Command("python3", "-B", script, "generate", "all", flag, t.TempDir()).CombinedOutput()
		denied(t, e)
		if !bytes.Contains(out, []byte(flag)) {
			t.Fatal(string(out))
		}
	}
}

func TestN24FixedToolHashStopsOffline(t *testing.T) {
	// The override points to an ordinary temporary file. It must be rejected
	// by the local hash check before the compiler can be invoked.
	tool := filepath.Join(t.TempDir(), "protoc")
	must(t, os.WriteFile(tool, []byte("#!/bin/sh\nexit 99\n"), 0700))
	cmd := exec.Command("python3", "-B", "../../../scripts/proto.py", "check", "--protoc", tool)
	out, e := cmd.CombinedOutput()
	denied(t, e)
	if !bytes.Contains(out, []byte("REFUSED: tool hash mismatch: desktop_protoc")) {
		t.Fatal(string(out))
	}
}

func TestN25TypedWireAndMissingFieldsCannotRouteLegacy(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	f, e := wire.Decode(o.Wire)
	must(t, e)
	raw, e := wire.Encode(f)
	must(t, e)
	if !bytes.Equal(raw, o.Wire) {
		t.Fatal("wire drift")
	}
	x := envelope(t, o, pb.Operation_DISPATCH_ORIGINAL)
	x.Head.OwnerEpoch = nil
	_, e = l.client.Exchange(l.ctx, x)
	denied(t, e)
	x = envelope(t, o, pb.Operation(99))
	_, e = l.client.Exchange(l.ctx, x)
	denied(t, e)
	f.Version = 2
	_, e = wire.Encode(f)
	denied(t, e)
	var y pb.Envelope
	raw, e = proto.Marshal(envelope(t, o, pb.Operation_QUERY_ORIGINAL))
	must(t, e)
	must(t, proto.Unmarshal(raw, &y))
	if y.Head.Version == nil || y.Head.OwnerEpoch == nil {
		t.Fatal("optional presence lost")
	}
	e = l.conn.Invoke(l.ctx, "/terminal_agent.v1.TerminalAgentService/ExecuteCommand", &pb.Envelope{}, &pb.Snapshot{})
	denied(t, e)
}
func TestN26ReleaseGraphExcludesDevelopmentIssuer(t *testing.T) {
	for _, root := range []string{"../..", "../../../device-agent/tools/protected-transport"} {
		cmd := exec.Command("go", "list", "-mod=mod", "-deps", func() string {
			if root == "../.." {
				return "./cmd/protected-host"
			}
			return "./cmd/protected-broker"
		}())
		cmd.Dir = root
		out, e := cmd.CombinedOutput()
		must(t, e)
		for _, bad := range []string{"/localtest", "/internal/agentexecutor", "/internal/agentqueue"} {
			if bytes.Contains(out, []byte(bad)) {
				t.Fatal("release reachable", bad)
			}
		}
	}
	denied(t, c.NewReleaseAuthority().Check(true))
}
func TestN27NumericRolloverFailsClosed(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, e := l.db.ExecContext(l.ctx, "UPDATE "+table(l, "meta")+" SET version=18446744073709551614")
	must(t, e)
	h, e := l.store.Head(l.ctx)
	must(t, e)
	if h.Version != math.MaxUint64 {
		t.Fatal(h)
	}
	_, e = l.store.H1(l.ctx, h)
	denied(t, e)
	_, e = l.store.Head(l.ctx)
	denied(t, e)
	a, e := c.NewLocalAuthority(l.keys.Signed, l.keys.Roots)
	must(t, e)
	f := l.a.FloorLocal()
	f.Sequence = math.MaxUint64
	denied(t, a.AcceptFloor(f, ed25519.Sign(l.keys.Floor, c.Canonical(f))))
}
func TestN28TLSWithoutPermitOrBudgetCannotMutate(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	x := envelope(t, o, pb.Operation_DISPATCH_ORIGINAL)
	x.HostPermitSignature = nil
	_, e := l.client.Exchange(l.ctx, x)
	denied(t, e)
	_, e = l.db.ExecContext(l.ctx, "UPDATE "+table(l, "meta")+" SET risk_budget=0")
	must(t, e)
	h, e := l.store.Head(l.ctx)
	must(t, e)
	_, e = l.store.H1(l.ctx, h)
	denied(t, e)
}
func TestRegressionB2SQLiteFailureDoesNotSpawn(t *testing.T) {
	l := setup(t, broker.WorkerOptions{HoldPrepare: true})
	_, o := intent(t, l)
	other := extraClient(t, l)
	done := dispatchAsync(t, l, o)
	await(t, l, other, o, inbox)
	must(t, l.child.control(l.ctx, "fail-write"))
	must(t, l.child.control(l.ctx, "release-prepare"))
	denied(t, <-done)
	s := await(t, l, other, o, all)
	if s.SinkCalls != 0 || s.Stage != pb.Stage_START_DISABLED {
		t.Fatal(s)
	}
}
func TestRegressionReadBudgetsBoundCachedResult(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	_, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_DISPATCH_ORIGINAL))
	must(t, e)
	await(t, l, l.client, o, all)
	_, e = l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_JOIN_ORIGINAL))
	must(t, e)
	seenACK := false
	for i := 0; i < 260; i++ {
		s, e := l.client.Exchange(l.ctx, envelope(t, o, pb.Operation_QUERY_ORIGINAL))
		must(t, e)
		if s.Stage == pb.Stage_ACK_ONLY {
			seenACK = true
			if len(s.G) > 0 {
				t.Fatal("data after budget")
			}
			break
		}
	}
	if !seenACK {
		t.Fatal("unbounded reads")
	}
}
func TestRegressionRevokedHostReadAfterH3IsUnknown(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	op, o := intent(t, l)
	l.a.RevokeLocal(false, true, false)
	_, e := l.store.H3(l.ctx, op)
	if !errors.Is(e, host.ErrUnknown) {
		t.Fatal(e)
	}
	var claimed bool
	must(t, l.db.QueryRowContext(l.ctx, "SELECT dispatch_claimed FROM "+table(l, "operations")+" WHERE id=$1", o.Operation).Scan(&claimed))
	if !claimed {
		t.Fatal("lost persistent once")
	}
}

func TestRegressionFullProfileAndWorkerAuthorityBinding(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	_, o := intent(t, l)
	changed := l.keys
	p := changed.Signed.Body
	p.Binding.Device = "same-schema-different-device"
	changed.Resign(p)
	a, e := changed.Authority()
	must(t, e)
	_, e = host.Open(l.ctx, l.db, a, changed.Permit)
	denied(t, e)
	// The old original remains available only through its original approved scope.
	_, e = l.store.Original(l.ctx, o.Operation)
	must(t, e)
	must(t, l.child.close())
	a, e = l.keys.Authority()
	must(t, e)
	other, e := l.keys.Authority()
	must(t, e)
	w, e := broker.StartWorker(l.ctx, a, broker.WorkerOptions{Path: selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), DBPath: l.keys.Signed.Body.BrokerDBPath})
	must(t, e)
	_, e = broker.NewBroker(other, w, l.keys.Evidence, l.keys.BrokerCert.Certificate[0], l.keys.Signed.Body.BrokerReceiptPath)
	denied(t, e)
	cc, cn := context.WithTimeout(context.Background(), 3*time.Second)
	defer cn()
	must(t, w.Close(cc))
}
func TestRegressionH2SignedTimeNearInt64Maximum(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	k, e := localtest.New(selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), filepath.Join(work, "device-agent/.rs4-build/rs4-owned-app"))
	must(t, e)
	p := k.Signed.Body
	p.UntilMS = math.MaxInt64
	p.BrokerDBPath = filepath.Join(l.dir, "overflow.sqlite")
	p.BrokerReceiptPath = filepath.Join(l.dir, "overflow.pb")
	k.Resign(p)
	a, e := c.NewLocalAuthority(k.Signed, k.Roots)
	must(t, e)
	proof := c.TimeProof{Domain: p.Scope, Epoch: p.Binding.ClockEpoch, Challenge: a.Challenge(), MinMS: math.MaxInt64 - 2000, MaxMS: math.MaxInt64 - 1000, NextUpdateMS: math.MaxInt64, Sequence: 1, MaxRTTMS: 10000, MaxAgeMS: 600000}
	must(t, a.AcceptTime(proof, ed25519.Sign(k.Time, c.Canonical(proof))))
	floor := c.Floor{Domain: p.Scope, PEK: p.Binding.PEK, Epoch: 1, RegistryVersion: 1, Revocation: 1, Sequence: 1, UntilMS: math.MaxInt64}
	must(t, a.AcceptFloor(floor, ed25519.Sign(k.Floor, c.Canonical(floor))))
	s, e := host.Open(l.ctx, l.db, a, k.Permit)
	must(t, e)
	h, e := s.Head(l.ctx)
	must(t, e)
	op, e := s.H1(l.ctx, h)
	must(t, e)
	h, e = s.Head(l.ctx)
	must(t, e)
	o, e := s.H2(l.ctx, op, h)
	must(t, e)
	f, e := wire.Decode(o.Wire)
	must(t, e)
	if f.Binding.Until != math.MaxInt64 {
		t.Fatal("lease overflow", f.Binding.Until)
	}
}
func TestRegressionH2RiskBudgetRollback(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	h, e := l.store.Head(l.ctx)
	must(t, e)
	op, e := l.store.H1(l.ctx, h)
	must(t, e)
	_, e = l.db.ExecContext(l.ctx, "UPDATE "+table(l, "meta")+" SET risk_budget=0")
	must(t, e)
	h, e = l.store.Head(l.ctx)
	must(t, e)
	_, e = l.store.H2(l.ctx, op, h)
	denied(t, e)
	var n int
	must(t, l.db.QueryRowContext(l.ctx, "SELECT count(*) FROM "+table(l, "outboxes")).Scan(&n))
	if n != 0 {
		t.Fatal("outbox escaped rollback")
	}
}

func TestRegressionPublicCapabilityCopiesAndRebindingRefused(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	clone := reflect.New(reflect.TypeOf(l.a).Elem()).Interface().(*c.Authority)
	reflect.ValueOf(clone).Elem().Set(reflect.ValueOf(l.a).Elem())
	denied(t, clone.Check(true))
	if clone.Profile().Scope != "" {
		t.Fatal("copied authority leaked profile")
	}
	clone.RevokeLocal(true, true, true)
	must(t, l.a.Check(true))
	// A new approved local test install, separate from restart, owns its one capability.
	k, e := localtest.New(selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), filepath.Join(work, "device-agent/.rs4-build/rs4-owned-app"))
	must(t, e)
	p := k.Signed.Body
	p.BrokerDBPath = filepath.Join(l.dir, "copy.sqlite")
	p.BrokerReceiptPath = filepath.Join(l.dir, "copy.pb")
	k.Resign(p)
	a, e := k.Authority()
	must(t, e)
	o := broker.WorkerOptions{Path: selectedWorkerImage(filepath.Join(work, "device-agent/.rs4-build")), DBPath: p.BrokerDBPath}
	cap, e := broker.ProvisionLocal(l.ctx, a, o)
	must(t, e)
	copiedCap := reflect.New(reflect.TypeOf(cap).Elem())
	copiedCap.Elem().Set(reflect.ValueOf(cap).Elem()) // Reflectively pass an inferred opaque copy: the public method must still refuse.
	fn := reflect.ValueOf(broker.StartWorker)
	args := reflect.MakeSlice(fn.Type().In(3), 1, 1)
	args.Index(0).Set(copiedCap)
	res := fn.CallSlice([]reflect.Value{reflect.ValueOf(l.ctx), reflect.ValueOf(a), reflect.ValueOf(o), args})
	if res[1].IsNil() {
		t.Fatal("copied activation accepted")
	}
	w, e := broker.StartWorker(l.ctx, a, o, cap)
	must(t, e)
	copied := reflect.New(reflect.TypeOf(w).Elem()).Interface().(*broker.OwnedWorker)
	reflect.ValueOf(copied).Elem().Set(reflect.ValueOf(w).Elem())
	_, e = copied.QueryLocal(l.ctx)
	denied(t, e)
	denied(t, copied.Close(l.ctx))
	_, e = broker.NewBroker(a, copied, k.Evidence, k.BrokerCert.Certificate[0], p.BrokerReceiptPath)
	denied(t, e)
	b, e := broker.NewBroker(a, w, k.Evidence, k.BrokerCert.Certificate[0], p.BrokerReceiptPath)
	must(t, e)
	_, e = broker.NewBroker(a, w, k.Evidence, k.BrokerCert.Certificate[0], p.BrokerReceiptPath)
	denied(t, e)
	copyB := reflect.New(reflect.TypeOf(b).Elem()).Interface().(*broker.Broker)
	reflect.ValueOf(copyB).Elem().Set(reflect.ValueOf(b).Elem())
	_, e = copyB.Open(l.ctx, &pb.OpenRequest{})
	denied(t, e)
	denied(t, copyB.Close(l.ctx))
	cc, cn := context.WithTimeout(context.Background(), 3*time.Second)
	defer cn()
	must(t, b.Close(cc))
}

func TestRegressionApprovedAuthorityOwnsDeepSnapshot(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	a, e := l.keys.Authority()
	must(t, e)
	before := c.Canonical(a.Profile())
	for _, v := range [][]byte{l.keys.Signed.Body.HostPermitKey, l.keys.Signed.Body.BrokerEvidenceKey, l.keys.Signed.Body.TimeKey, l.keys.Signed.Body.FloorKey, l.keys.Signed.Body.Binding.Definition, l.keys.Signed.Body.Binding.OriginalIntent} {
		if len(v) > 0 {
			v[0] ^= 1
		}
	}
	if !bytes.Equal(before, c.Canonical(a.Profile())) {
		t.Fatal("caller mutated approved authority")
	}
	must(t, a.Check(true))
}
