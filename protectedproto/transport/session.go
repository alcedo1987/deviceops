// Package transport authenticates every RPC with the actual TLS exporter. It
// never trusts metadata for principal, channel or joined state.
package transport

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"

	"math"
	"sync"

	c "github.com/QF1987/deviceops-protected-proto/contract"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
)

const label = "deviceops-ad4-rs4-shim-channel-v1"

func Root() []byte {
	root := wire.ContractRoot()
	descriptor := protodesc.ToFileDescriptorProto(pb.File_terminal_agent_protected_v1_protected_proto)
	raw, e := proto.MarshalOptions{Deterministic: true}.Marshal(descriptor)
	if e != nil {
		panic(e)
	}
	h := sha256.Sum256(append(append([]byte("RS4-Go-Shim-Owned-IPC-v1:"), root[:]...), raw...))
	return h[:]
}
func random() []byte {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return b
}
func mac(key, msg []byte) []byte { h := hmac.New(sha256.New, key); h.Write(msg); return h.Sum(nil) }
func protoBytes(x proto.Message) []byte {
	b, e := proto.MarshalOptions{Deterministic: true}.Marshal(x)
	if e != nil {
		panic(e)
	}
	return b
}
func proofBytes(e *pb.Envelope) []byte {
	x := proto.Clone(e).(*pb.Envelope)
	x.ChannelProof = nil
	return protoBytes(x)
}
func TLSConfig(cert tls.Certificate, roots *x509.CertPool, server bool) *tls.Config {
	x := &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: roots, ClientCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true}
	if server {
		x.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return x
}
func peerState(ctx context.Context, want string) (tls.ConnectionState, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return tls.ConnectionState{}, c.ErrBinding
	}
	t, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || t.State.Version != tls.VersionTLS13 || len(t.State.VerifiedChains) == 0 || len(t.State.PeerCertificates) == 0 {
		return tls.ConnectionState{}, c.ErrBinding
	}
	leaf := t.State.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want {
		return tls.ConnectionState{}, c.ErrBinding
	}
	return t.State, nil
}
func validateCert(a *c.Authority, t tls.ConnectionState) error {
	lo, hi, e := a.Interval()
	if e != nil || len(t.PeerCertificates) == 0 {
		return c.ErrTime
	}
	p := t.PeerCertificates[0]
	if lo < p.NotBefore.UnixMilli() || hi >= p.NotAfter.UnixMilli() {
		return c.ErrTime
	}
	return nil
}

type transcript struct {
	Root, Profile, HostCert, BrokerCert, ClientNonce, ServerNonce []byte
	Host, Broker, Session                                         string
}
type session struct {
	ctx []byte
	seq uint64
}
type Server struct {
	mu       sync.Mutex
	a        *c.Authority
	self     []byte
	sessions map[string]*session
}

func NewServer(a *c.Authority, selfDER []byte) *Server {
	return &Server{a: a, self: append([]byte(nil), selfDER...), sessions: make(map[string]*session)}
}
func (s *Server) Open(ctx context.Context, r *pb.OpenRequest) (*pb.OpenReply, error) {
	if s.a == nil || r == nil || len(r.ClientNonce) != 32 || !bytes.Equal(r.ContractRoot, Root()) || len(r.ProtoReflect().GetUnknown()) > 0 {
		return nil, status.Error(codes.Unauthenticated, "invalid channel challenge")
	}
	p := s.a.Profile()
	t, e := peerState(ctx, p.HostURI)
	if e != nil || validateCert(s.a, t) != nil {
		return nil, status.Error(codes.Unauthenticated, "TLS peer not currently valid")
	}
	sn := random()
	id := hex.EncodeToString(random())
	ph := sha256.Sum256(c.Canonical(p))
	hc := sha256.Sum256(t.PeerCertificates[0].Raw)
	bc := sha256.Sum256(s.self)
	tr := c.Canonical(transcript{Root(), ph[:], hc[:], bc[:], r.ClientNonce, sn, p.HostURI, p.BrokerURI, id})
	k, e := t.ExportKeyingMaterial(label, tr, 32)
	if e != nil {
		return nil, status.Error(codes.Unimplemented, "TLS exporter unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) >= 16 {
		return nil, status.Error(codes.ResourceExhausted, "session bound")
	}
	s.sessions[id] = &session{ctx: tr}
	return &pb.OpenReply{ServerNonce: sn, SessionId: id, Proof: mac(k, []byte("BROKER:"+id))}, nil
}
func (s *Server) Authenticate(ctx context.Context, r *pb.Envelope) error {
	if r == nil || len(r.ProtoReflect().GetUnknown()) > 0 || len(r.CanonicalWire) > 65536 || r.Sequence == 0 || r.Operation < pb.Operation_DISPATCH_ORIGINAL || r.Operation > pb.Operation_JOIN_ORIGINAL {
		return status.Error(codes.InvalidArgument, "unsupported protected envelope")
	}
	t, e := peerState(ctx, s.a.Profile().HostURI)
	if e != nil || validateCert(s.a, t) != nil {
		return status.Error(codes.Unauthenticated, "peer expired or unknown")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.sessions[r.SessionId]
	if x == nil || x.seq == math.MaxUint64 || r.Sequence != x.seq+1 {
		return status.Error(codes.AlreadyExists, "session replay or order")
	}
	k, e := t.ExportKeyingMaterial(label, x.ctx, 32)
	if e != nil || !hmac.Equal(r.ChannelProof, mac(k, proofBytes(r))) {
		return status.Error(codes.Unauthenticated, "channel binding rejected")
	}
	x.seq = r.Sequence
	return nil
}

type Client struct {
	mu         sync.Mutex
	rpc        pb.ProtectedBrokerClient
	a          *c.Authority
	key        []byte
	id         string
	seq        uint64
	transcript []byte
}

func OpenClient(ctx context.Context, rpc pb.ProtectedBrokerClient, a *c.Authority, selfDER []byte) (*Client, error) {
	cn := random()
	var p peer.Peer
	r, e := rpc.Open(ctx, &pb.OpenRequest{ClientNonce: cn, ContractRoot: Root()}, grpc.Peer(&p))
	if e != nil {
		return nil, e
	}
	t, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(t.State.PeerCertificates) == 0 {
		return nil, c.ErrBinding
	}
	leaf := t.State.PeerCertificates[0]
	prof := a.Profile()
	if t.State.Version != tls.VersionTLS13 || len(t.State.VerifiedChains) == 0 || len(leaf.URIs) != 1 || leaf.URIs[0].String() != prof.BrokerURI || validateCert(a, t.State) != nil || len(r.ServerNonce) != 32 {
		return nil, c.ErrBinding
	}
	ph := sha256.Sum256(c.Canonical(prof))
	hc := sha256.Sum256(selfDER)
	bc := sha256.Sum256(leaf.Raw)
	tr := c.Canonical(transcript{Root(), ph[:], hc[:], bc[:], cn, r.ServerNonce, prof.HostURI, prof.BrokerURI, r.SessionId})
	k, e := t.State.ExportKeyingMaterial(label, tr, 32)
	if e != nil || !hmac.Equal(r.Proof, mac(k, []byte("BROKER:"+r.SessionId))) {
		return nil, c.ErrBinding
	}
	return &Client{rpc: rpc, a: a, key: k, id: r.SessionId, transcript: tr}, nil
}
func (c1 *Client) Exchange(ctx context.Context, r *pb.Envelope) (*pb.Snapshot, error) {
	c1.mu.Lock()
	defer c1.mu.Unlock()
	if c1.seq == math.MaxUint64 {
		return nil, c.ErrReplay
	}
	c1.seq++
	x := proto.Clone(r).(*pb.Envelope)
	x.SessionId = c1.id
	x.Sequence = c1.seq
	x.ChannelProof = mac(c1.key, proofBytes(x))
	return c1.rpc.Exchange(ctx, x)
}
func EvidenceBytes(s *pb.Snapshot) []byte {
	x := proto.Clone(s).(*pb.Snapshot)
	x.EvidenceSignature = nil
	return protoBytes(x)
}
func Head(h wire.Head) *pb.Head {
	return &pb.Head{StoreGeneration: h.StoreGeneration, Version: proto.Uint64(h.Version), AuthorityRevision: proto.Uint64(h.AuthorityRevision), OwnerEpoch: proto.Uint64(h.OwnerEpoch)}
}
func CheckHead(p *pb.Head, h wire.Head) error {
	if p == nil || p.Version == nil || p.AuthorityRevision == nil || p.OwnerEpoch == nil || len(p.ProtoReflect().GetUnknown()) > 0 || p.StoreGeneration != h.StoreGeneration || p.GetVersion() != h.Version || p.GetAuthorityRevision() != h.AuthorityRevision || p.GetOwnerEpoch() != h.OwnerEpoch {
		return c.ErrBinding
	}
	return nil
}
