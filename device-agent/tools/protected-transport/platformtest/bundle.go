//go:build rs4dev && ad5platform

// Package platformtest is an explicitly compiled local-development harness.
// It is absent from normal release builds and is not a real-provider loader.
package platformtest

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"github.com/QF1987/deviceops-protected-proto/localtest"
	"os"
	"time"
)

type Bundle struct {
	Signed                        c.SignedProfile
	Roots                         c.Roots
	Time, Floor, Evidence, Permit []byte
	HostKey, BrokerKey            []byte
	HostChain, BrokerChain        [][]byte
	Worker                        broker.WorkerOptions
	ControlToken                  string
	RelayBind                     string
	Provision                     bool
}

func New(k localtest.Keys, o broker.WorkerOptions, token, bind string) Bundle {
	return Bundle{Signed: k.Signed, Roots: k.Roots, Time: k.Time, Floor: k.Floor, Evidence: k.Evidence, Permit: k.Permit, HostKey: append([]byte(nil), k.HostCert.PrivateKey.(ed25519.PrivateKey)...), BrokerKey: append([]byte(nil), k.BrokerCert.PrivateKey.(ed25519.PrivateKey)...), HostChain: k.HostCert.Certificate, BrokerChain: k.BrokerCert.Certificate, Worker: o, ControlToken: token, RelayBind: bind, Provision: true}
}
func Load(path string) (Bundle, error) {
	var x Bundle
	b, e := os.ReadFile(path)
	if e != nil {
		return x, e
	}
	if len(b) > 131072 {
		return x, errors.New("test fixture bound")
	}
	e = c.Strict(b, &x)
	return x, e
}
func Save(path string, x Bundle) error {
	b, e := json.Marshal(x)
	if e != nil {
		return e
	}
	return os.WriteFile(path, b, 0600)
}
func (x Bundle) Authority() (*c.Authority, error) {
	a, e := c.NewLocalAuthority(x.Signed, x.Roots)
	if e != nil {
		return nil, e
	}
	now := time.Now().UnixMilli()
	p := c.TimeProof{Domain: x.Signed.Body.Scope, Epoch: x.Signed.Body.Binding.ClockEpoch, Challenge: a.Challenge(), MinMS: now - 10, MaxMS: now + 10, NextUpdateMS: now + 600000, Sequence: 1, MaxRTTMS: 10000, MaxAgeMS: 600000, DriftPPM: 1000}
	if e = a.AcceptTime(p, ed25519.Sign(x.Time, c.Canonical(p))); e != nil {
		return nil, e
	}
	f := c.Floor{Domain: x.Signed.Body.Scope, PEK: x.Signed.Body.Binding.PEK, Epoch: 1, RegistryVersion: 1, Revocation: 1, Sequence: 1, UntilMS: now + 600000}
	if e = a.AcceptFloor(f, ed25519.Sign(x.Floor, c.Canonical(f))); e != nil {
		return nil, e
	}
	return a, nil
}
func (x Bundle) TLS(server bool) (tls.Certificate, *x509.CertPool, error) {
	chain, key := x.HostChain, x.HostKey
	if server {
		chain, key = x.BrokerChain, x.BrokerKey
	}
	if len(chain) < 2 || len(key) != 64 {
		return tls.Certificate{}, nil, errors.New("local test cert")
	}
	roots := x509.NewCertPool()
	ca, e := x509.ParseCertificate(chain[len(chain)-1])
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	roots.AddCert(ca)
	return tls.Certificate{Certificate: chain, PrivateKey: ed25519.PrivateKey(key)}, roots, nil
}
