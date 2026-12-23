package androidbridge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"math/big"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"
)

func TestLifecycleClosed(t *testing.T) {
	h := Open()
	if h == 0 {
		t.Fatal("open")
	}
	if Open() != 0 {
		t.Fatal("duplicate Service")
	}
	if Status(h) != StartDisabled || Submit(h, []byte("invalid")) != BindingRejected {
		t.Fatal("closed/codec")
	}
	if Status(h+1) != BindingRejected {
		t.Fatal("forged")
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				Submit(h, []byte("invalid"))
				Status(h)
			}
		}()
	}
	wg.Wait()
	if Close(h) != UnknownHold || Status(h) != BindingRejected || Submit(h, nil) != BindingRejected {
		t.Fatal("close")
	}
}
func TestZeroCopyCloseNotProof(t *testing.T) {
	if (&Channel{}).SameExporter(&Channel{}) {
		t.Fatal("zero proof")
	}
	x := &Channel{channelCore: &channelCore{exporter: make([]byte, 32)}}
	x.self = x
	copy := *x
	if x.SameExporter(&copy) || copy.SameExporter(x) {
		t.Fatal("copied proof")
	}
	x.Close()
	if x.SameExporter(x) {
		t.Fatal("closed proof")
	}
}
func makeTLS(t *testing.T) (tls.Certificate, tls.Certificate, *x509.CertPool, [32]byte, [32]byte) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "offline-fixture"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	ca, _ = x509.ParseCertificate(raw)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf := func(serial int64, uri string) (tls.Certificate, [32]byte) {
		p, k, _ := ed25519.GenerateKey(rand.Reader)
		u, _ := url.Parse(uri)
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), URIs: []*url.URL{u}, DNSNames: []string{"localhost"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		b, e := x509.CreateCertificate(rand.Reader, c, ca, p, key)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: k}, sha256.Sum256(b)
	}
	s, sh := leaf(2, "spiffe://fixture/server")
	c, ch := leaf(3, "spiffe://fixture/client")
	return s, c, pool, sh, ch
}
func TestActualTLSExporterAndNegativeBindings(t *testing.T) {
	server, client, pool, sh, ch := makeTLS(t)
	makePair := func() (*Channel, *Channel) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{server}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
		c := tls.Client(b, &tls.Config{Certificates: []tls.Certificate{client}, RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13})
		type answer struct {
			x *Channel
			e error
		}
		done := make(chan answer, 1)
		go func() { x, e := BindTLS(ctx, s, "spiffe://fixture/client", ch); done <- answer{x, e} }()
		x, e := BindTLS(ctx, c, "spiffe://fixture/server", sh)
		y := <-done
		if e != nil || y.e != nil {
			t.Fatal(e, y.e)
		}
		if bad, e := BindTLS(ctx, c, "spiffe://fixture/wrong", sh); e == nil || bad != nil {
			t.Fatal("URI")
		}
		if bad, e := BindTLS(ctx, c, "spiffe://fixture/server", [32]byte{}); e == nil || bad != nil {
			t.Fatal("digest")
		}
		return x, y.x
	}
	x, y := makePair()
	if !x.SameExporter(y) {
		t.Fatal("actual TLS exporters differ")
	}
	z, w := makePair()
	defer z.Close()
	defer w.Close()
	if x.SameExporter(z) {
		t.Fatal("reused channel")
	}
	y.Close()
	if x.SameExporter(y) {
		t.Fatal("closed peer")
	}
	x.Close()
	if x, e := BindTLS(context.Background(), nil, "", [32]byte{}); e == nil || x != nil {
		t.Fatal("nil")
	}
}

func TestValidWireStillRequiresAuthority(t *testing.T) {
	h := func(s string) wire.Hash { return sha256.Sum256([]byte(s)) }
	sp, ap, pol := h("source"), h("app"), h("policy")
	b := wire.Binding{SourceProfile: sp, AppProfile: ap, PolicyDigest: pol, Registry: "fixture", Tenant: "fixture", Device: "fixture", PEK: "fixture", Host: "fixture", BrokerGeneration: "fixture", Boot: "fixture", Channel: "fixture", Owner: "fixture", Operation: "fixture", Command: "fixture", Realm: "fixture", Enrollment: "fixture", Issuer: "fixture", Challenge: "fixture", Attempt: 1, Head: wire.Head{StoreGeneration: "fixture", Version: 1, AuthorityRevision: 1, OwnerEpoch: 1}, ClockEpoch: "fixture", Issued: 10, Until: 100}
	b.Definition = c.Canonical(wire.OriginalDefinition{Tenant: b.Tenant, Device: b.Device, PEK: b.PEK, Realm: b.Realm, Enrollment: b.Enrollment, Profile: hex.EncodeToString(ap[:]), Target: "fixture", PolicyDigest: hex.EncodeToString(pol[:]), PlanRoot: wire.ParentPlanRoot})
	b = c.NewIntent(b, b.Head, b.Operation, 10, 100)
	raw, e := wire.Encode(wire.Frame{Version: 1, ContractRoot: wire.ContractRoot(), Kind: wire.Outbox, MessageID: "fixture", Binding: b, EventTick: 10, Fence: 1})
	if e != nil {
		t.Fatal(e)
	}
	id := Open()
	if id == 0 {
		t.Fatal("open")
	}
	defer Close(id)
	if Submit(id, raw) != StartDisabled {
		t.Fatal("valid data did not reach authority gate")
	}
	raw[len(raw)-1] ^= 1
	if Submit(id, raw) != BindingRejected {
		t.Fatal("tamper")
	}
}
