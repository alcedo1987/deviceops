//go:build rs4dev

// Package localtest is excluded from release builds. It creates ephemeral local
// test roots only; no production key or REAL_SOURCE_READY provider exists here.
package localtest

import (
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
	"os"
	"time"
)

type Keys struct {
	WrongSANCert, WrongEKUCert                   tls.Certificate
	Roots                                        c.Roots
	Release, A, B, Permit, Evidence, Time, Floor ed25519.PrivateKey
	Signed                                       c.SignedProfile
	TLSRoot                                      *x509.CertPool
	HostCert, BrokerCert                         tls.Certificate
}

func key() ed25519.PrivateKey {
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		panic(e)
	}
	return k
}
func token() string                      { var b [8]byte; _, _ = rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func public(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }
func Binding(scope string, head uint64) wire.Binding {
	h := func(s string) wire.Hash { return sha256.Sum256([]byte(s)) }
	sp, ap, pol := h("RS4 source"), h("RS4 app"), h("RS4 policy")
	b := wire.Binding{SourceProfile: sp, AppProfile: ap, PolicyDigest: pol, Registry: scope, Tenant: "LOCAL_DEV::tenant", Device: "LOCAL_DEV::device", PEK: "LOCAL_DEV::pek", Host: "LOCAL_DEV::host", BrokerGeneration: "LOCAL_DEV::broker", Boot: "LOCAL_DEV::boot", Channel: "LOCAL_DEV::channel", Owner: "LOCAL_DEV::owner", Operation: "LOCAL_DEV::op", Command: "LOCAL_DEV::command", Realm: "LOCAL_DEV::realm", Enrollment: "LOCAL_DEV::enroll", Issuer: "LOCAL_DEV::issuer", Challenge: "LOCAL_DEV::challenge", Attempt: 1, Head: wire.Head{StoreGeneration: scope, Version: head, AuthorityRevision: 1, OwnerEpoch: 1}, ClockEpoch: "LOCAL_DEV::clock", Issued: 10, Until: 100}
	b.Definition = c.Canonical(wire.OriginalDefinition{Tenant: b.Tenant, Device: b.Device, PEK: b.PEK, Realm: b.Realm, Enrollment: b.Enrollment, Profile: hex.EncodeToString(ap[:]), Target: "LOCAL_DEV::owned-app", PolicyDigest: hex.EncodeToString(pol[:]), PlanRoot: wire.ParentPlanRoot})
	return c.NewIntent(b, b.Head, b.Operation, 10, 100)
}
func New(worker, target string) (Keys, error) {
	k := Keys{Release: key(), A: key(), B: key(), Permit: key(), Evidence: key(), Time: key(), Floor: key()}
	k.Roots = c.Roots{Release: public(k.Release), ApproverA: public(k.A), ApproverB: public(k.B)}
	scope := "rs4_" + token()
	wp, e := os.ReadFile(worker)
	if e != nil {
		return k, e
	}
	tp, e := os.ReadFile(target)
	if e != nil {
		return k, e
	}
	p := c.Profile{Mode: c.Mode, Scope: scope, Schema: scope, HostURI: "spiffe://deviceops-rs4.test/host", BrokerURI: "spiffe://deviceops-rs4.test/broker", TargetPath: target, TargetSHA: c.SHA(tp), WorkerSHA: c.SHA(wp), Binding: Binding(scope, 1), UntilMS: time.Now().Add(15 * time.Minute).UnixMilli(), QueryBudget: 256, RiskBudget: 4, NormalBudget: 16, AuthorityEpoch: 1, RegistryVersion: 1, HostPermitKey: public(k.Permit), BrokerEvidenceKey: public(k.Evidence), TimeKey: public(k.Time), FloorKey: public(k.Floor)}
	k.Resign(p)
	caKey := key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "RS4 LOCAL TEST CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		return k, e
	}
	ca, e = x509.ParseCertificate(der)
	if e != nil {
		return k, e
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	k.TLSRoot = pool
	makeCert := func(uri string, server bool) (tls.Certificate, error) {
		priv := key()
		u, _ := url.Parse(uri)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(len(uri))), Subject: pkix.Name{CommonName: "RS4 owned local endpoint"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if server {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			leaf.DNSNames = []string{"localhost"}
		}
		d, e := x509.CreateCertificate(rand.Reader, leaf, ca, priv.Public(), caKey)
		return tls.Certificate{Certificate: [][]byte{d, der}, PrivateKey: priv}, e
	}
	k.HostCert, e = makeCert(p.HostURI, false)
	if e != nil {
		return k, e
	}
	k.BrokerCert, e = makeCert(p.BrokerURI, true)
	if e != nil {
		return k, e
	}
	k.WrongSANCert, e = makeCert("spiffe://deviceops-rs4.test/wrong-role", false)
	if e != nil {
		return k, e
	}
	k.WrongEKUCert, e = makeCert(p.HostURI, true)
	return k, e
}
func (k *Keys) Resign(p c.Profile) {
	raw := c.Canonical(p)
	k.Signed = c.SignedProfile{Body: p, Release: ed25519.Sign(k.Release, raw), ApproverA: ed25519.Sign(k.A, raw), ApproverB: ed25519.Sign(k.B, raw)}
}
func (k Keys) Authority() (*c.Authority, error) {
	a, e := c.NewLocalAuthority(k.Signed, k.Roots)
	if e != nil {
		return nil, e
	}
	now := time.Now().UnixMilli()
	p := c.TimeProof{Domain: k.Signed.Body.Scope, Epoch: k.Signed.Body.Binding.ClockEpoch, Challenge: a.Challenge(), MinMS: now - 5, MaxMS: now + 5, NextUpdateMS: now + 600000, Sequence: 1, MaxRTTMS: 10000, MaxAgeMS: 600000, DriftPPM: 1000}
	if e = a.AcceptTime(p, ed25519.Sign(k.Time, c.Canonical(p))); e != nil {
		return nil, e
	}
	f := c.Floor{Domain: k.Signed.Body.Scope, PEK: k.Signed.Body.Binding.PEK, Epoch: 1, RegistryVersion: 1, Revocation: 1, Sequence: 1, UntilMS: now + 600000}
	if e = a.AcceptFloor(f, ed25519.Sign(k.Floor, c.Canonical(f))); e != nil {
		return nil, e
	}
	return a, nil
}
