//go:build rs4dev

package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"
)

// NewLocalAuthority is excluded from release builds. It validates three distinct
// purpose roots and an explicit local-candidate profile; no issuer key is created.
func NewLocalAuthority(s SignedProfile, r Roots) (*Authority, error) {
	raw := Canonical(s.Body)
	if !signOK(r.Release, raw, s.Release) || !signOK(r.ApproverA, raw, s.ApproverA) || !signOK(r.ApproverB, raw, s.ApproverB) || bytes.Equal(r.ApproverA, r.ApproverB) || bytes.Equal(r.Release, r.ApproverA) || bytes.Equal(r.Release, r.ApproverB) {
		return nil, ErrBinding
	}
	var p Profile
	if json.Unmarshal(raw, &p) != nil {
		return nil, ErrBinding
	}
	if p.Mode != Mode || !regexp.MustCompile(`^rs4_[a-f0-9]{12,32}$`).MatchString(p.Schema) || p.Scope == "" || p.AuthorityEpoch == 0 || p.RegistryVersion == 0 || p.QueryBudget == 0 || p.QueryBudget > 256 || p.RiskBudget == 0 || p.RiskBudget > 64 || p.NormalBudget < 3 || p.NormalBudget > 64 || len(p.HostPermitKey) != ed25519.PublicKeySize || len(p.BrokerEvidenceKey) != 32 || len(p.TimeKey) != 32 || len(p.FloorKey) != 32 || p.HostURI == p.BrokerURI || p.HostURI == "" || p.BrokerURI == "" || StaticDigest(p.Binding) == "" {
		return nil, ErrBinding
	}
	a := &Authority{authorityCore: &authorityCore{profile: p, ready: true, started: time.Now()}}
	a.self = a
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return nil, e
	}
	a.challenge = hex.EncodeToString(b[:])
	return a, nil
}
func (a *Authority) Challenge() string { return a.challengeTime() }

// RevokeLocal is sticky and exists only in the explicitly local test candidate.
func (a *Authority) RevokeLocal(execute, read, evidence bool) {
	if a == nil || a.self != a {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.revoked = a.revoked || execute
	a.readRevoked = a.readRevoked || read
	a.evidenceRevoked = a.evidenceRevoked || evidence
}
