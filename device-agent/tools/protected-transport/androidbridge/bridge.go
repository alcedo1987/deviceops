// Package androidbridge owns the JNI lifecycle. Decoded data never grants Entry.
package androidbridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"sync"
	"time"
)

const (
	StartDisabled   = 2
	BindingRejected = 3
	UnknownHold     = 4
)

type core struct {
	endpoint *broker.EmbeddedEndpoint
	identity *broker.EmbeddedIdentity
	mu       sync.Mutex
	self     *core
	closed   bool
	active   sync.WaitGroup
	a        *c.Authority
}

var registry = struct {
	sync.Mutex
	handles map[uint64]*core
}{handles: map[uint64]*core{}}

func Open() uint64 {
	registry.Lock()
	defer registry.Unlock()
	if len(registry.handles) != 0 {
		return 0
	} // One private Service, no unbounded registry.
	var b [8]byte
	if _, e := rand.Read(b[:]); e != nil {
		return 0
	}
	id := binary.BigEndian.Uint64(b[:])
	if id == 0 {
		return 0
	}
	x := &core{a: c.NewReleaseAuthority()}
	x.self = x
	registry.handles[id] = x
	return id
}
func lookup(id uint64) *core { registry.Lock(); defer registry.Unlock(); return registry.handles[id] }
func Submit(id uint64, raw []byte) int {
	x := lookup(id)
	if x == nil {
		return BindingRejected
	}
	x.mu.Lock()
	if x.self != x || x.closed {
		x.mu.Unlock()
		return UnknownHold
	}
	x.active.Add(1)
	a := x.a
	x.mu.Unlock()
	defer x.active.Done()
	f, e := wire.Decode(raw)
	if e != nil || f.Kind != wire.Outbox {
		return BindingRejected
	}
	// Check the actual private authority again; JNI has no issuer, boolean to open,
	// caller-supplied exporter, target command, or serialized live capability.
	if a.Check(true) != nil {
		return StartDisabled
	}
	return UnknownHold
}
func Status(id uint64) int {
	x := lookup(id)
	if x == nil {
		return BindingRejected
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed {
		return UnknownHold
	}
	return StartDisabled
}
func Close(id uint64) int {
	x := lookup(id)
	if x == nil {
		return BindingRejected
	}
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()   // irreversible before waiting
	x.active.Wait() // actual original JNI work, never Service lifecycle inference
	if x.endpoint != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = x.endpoint.Close(ctx)
	}
	stopPlatformTestHelpers(x.a)
	registry.Lock()
	delete(registry.handles, id)
	registry.Unlock()
	return UnknownHold
}
func ContractRoot() []byte { return append([]byte(nil), auth.Root()...) }

// A channel proof can only originate from an actual completed TLS1.3 connection with a verified peer.
// JNI deliberately has no API accepting exporter bytes or credentials. This API
// is for the future separately reviewed profile loader, not a release enablement.
// Exporter equivalence alone does not prove mutual client-certificate admission;
// the protected auth.Open/Authenticate profile/nonce contract remains mandatory.
type Channel struct {
	*channelCore
	self *Channel
}
type channelCore struct {
	exporter []byte
	mu       sync.Mutex
	closed   bool
}

func BindTLS(ctx context.Context, conn *tls.Conn, wantURI string, peerSHA256 [32]byte) (*Channel, error) {
	if conn == nil || wantURI == "" {
		return nil, errors.New("TLS binding missing")
	}
	if e := conn.HandshakeContext(ctx); e != nil {
		return nil, e
	}
	s := conn.ConnectionState()
	if s.Version != tls.VersionTLS13 || !s.HandshakeComplete || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
		return nil, errors.New("verified peer TLS required")
	}
	leaf := s.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != wantURI || sha256.Sum256(leaf.Raw) != peerSHA256 {
		return nil, errors.New("peer profile mismatch")
	}
	root := auth.Root()
	key, e := s.ExportKeyingMaterial("deviceops-ad5-s1-android-channel-v1", root, 32)
	if e != nil || len(key) != 32 {
		return nil, errors.New("actual exporter unavailable")
	}
	x := &Channel{channelCore: &channelCore{exporter: key}}
	x.self = x
	return x, nil
}
func (x *Channel) valid() bool { return x != nil && x.self == x && x.channelCore != nil }
func (x *Channel) SameExporter(other *Channel) bool {
	if !x.valid() || !other.valid() {
		return false
	}
	if x == other {
		x.mu.Lock()
		defer x.mu.Unlock()
		return !x.closed && len(x.exporter) == 32
	}
	channelCompare.Lock()
	defer channelCompare.Unlock()
	x.mu.Lock()
	defer x.mu.Unlock()
	other.mu.Lock()
	defer other.mu.Unlock()
	return !x.closed && !other.closed && len(x.exporter) == 32 && len(other.exporter) == 32 && bytes.Equal(x.exporter, other.exporter)
}

var channelCompare sync.Mutex

func (x *Channel) Close() {
	if !x.valid() {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.closed = true
	for i := range x.exporter {
		x.exporter[i] = 0
	}
}

// OpenEmbedded is called only by the private Service/JNI with PackageManager
// facts, never a Binder-supplied command. Real root/credential loading remains
// NOT_ISSUED; without it this returns a closed handle and cannot dispatch.
func OpenEmbedded(dir, apk, pkg string, version uint64, signer string, uid int) uint64 {
	identity, e := broker.ReadEmbeddedIdentity(dir, apk, pkg, version, signer, uid)
	if e != nil {
		return 0
	}
	id := Open()
	if id == 0 {
		return 0
	}
	x := lookup(id)
	x.mu.Lock()
	x.identity = &identity
	x.mu.Unlock()
	// Default real-provider loader is deliberately closed. If a future issued
	// provider returns a live Authority, the same private endpoint factory is used;
	// no Binder/JSON boolean can replace that capability.
	a, options, err := installedProvider(identity)
	recordPlatformTestError(err)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := Attach(ctx, id, a, options); err != nil {
			recordPlatformTestError(err)
			Close(id)
			return 0
		}
	}
	return id
}

// Attach consumes an already live private Authority and matching embedded image
// identity, then constructs the same protected mTLS Broker/native B1-B4 worker.
// No JNI entry accepts Authority/issuer keys, credentials, exporter bytes or this
// pointer. Real provider installation must be separately reviewed/issued.
func Attach(ctx context.Context, id uint64, a *c.Authority, o broker.EmbeddedOptions) error {
	x := lookup(id)
	if x == nil || a == nil || a.Check(true) != nil {
		return c.ErrClosed
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed || x.endpoint != nil || x.identity == nil || *x.identity != o.Identity {
		return c.ErrBinding
	}
	endpoint, e := broker.StartEmbeddedEndpoint(ctx, a, o)
	if e != nil {
		return e
	}
	if err := startPlatformTestHelpers(a); err != nil {
		cc, cn := context.WithTimeout(context.Background(), 5*time.Second)
		defer cn()
		_ = endpoint.Close(cc)
		return err
	}
	x.a = a
	x.endpoint = endpoint
	return nil
}
func Address(id uint64) string {
	x := lookup(id)
	if x == nil {
		return ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.closed || x.endpoint == nil {
		return ""
	}
	return x.endpoint.Address()
}
