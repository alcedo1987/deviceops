// Package contract contains protected DATA validation. Release authority is closed
// until independently supplied real root providers exist. Local-candidate roots
// are enabled only in rs4dev-tagged builds, never by a decoded boolean.
package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	"math"
	"math/big"
	"sync"
	"time"
)

var (
	ErrClosed  = errors.New("START_DISABLED_NOT_PROVEN")
	ErrBinding = errors.New("BINDING_REJECTED")
	ErrRevoked = errors.New("REVOKED")
	ErrTime    = errors.New("CLOCK_OR_LEASE_UNKNOWN")
	ErrReplay  = errors.New("REPLAY_REJECTED")
)

const Mode = "RS4_RESTRICTED_LOCAL_CANDIDATE"

type Profile struct {
	BrokerDBPath, BrokerReceiptPath                                           string
	Mode, Scope, Schema, HostURI, BrokerURI, TargetPath, TargetSHA, WorkerSHA string
	Binding                                                                   wire.Binding
	UntilMS                                                                   int64
	QueryBudget                                                               uint64
	RiskBudget, NormalBudget                                                  uint64
	AuthorityEpoch, RegistryVersion                                           uint64
	HostPermitKey, BrokerEvidenceKey, TimeKey, FloorKey                       []byte
}
type SignedProfile struct {
	Body                          Profile
	Release, ApproverA, ApproverB []byte
}
type Roots struct{ Release, ApproverA, ApproverB ed25519.PublicKey }
type TimeProof struct {
	Domain, Epoch, Challenge               string
	MinMS, MaxMS, NextUpdateMS             int64
	Sequence, MaxRTTMS, MaxAgeMS, DriftPPM uint64
}
type Floor struct {
	Domain, PEK                                                       string
	Epoch, RegistryVersion, Revocation, HostStop, BrokerCut, Sequence uint64
	Previous                                                          string
	UntilMS                                                           int64
}
type Authority struct {
	*authorityCore
	self *Authority
}
type authorityCore struct {
	mu                                           sync.Mutex
	profile                                      Profile
	ready, revoked, readRevoked, evidenceRevoked bool
	started, received                            time.Time
	challenge                                    string
	clock                                        TimeProof
	floor                                        Floor
	floorHash                                    string
}

func Canonical(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func SHA(v []byte) string { h := sha256.Sum256(v); return hex.EncodeToString(h[:]) }
func Strict(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || !bytes.Equal(Canonical(v), raw) {
		return ErrBinding
	}
	return nil
}
func (a *Authority) Profile() Profile {
	if a == nil || a.self != a {
		return Profile{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var p Profile
	_ = json.Unmarshal(Canonical(a.profile), &p)
	return p
}

// NewReleaseAuthority is intentionally disabled: document roots are not real roots.
func NewReleaseAuthority() *Authority {
	a := &Authority{authorityCore: &authorityCore{}}
	a.self = a
	return a
}
func (a *Authority) challengeTime() string {
	if a == nil || a.self != a {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.challenge
}
func signOK(pub, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig)
}
func (a *Authority) AcceptTime(p TimeProof, sig []byte) error {
	if a == nil || a.self != a {
		return ErrClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || !signOK(a.profile.TimeKey, Canonical(p), sig) || len(p.Challenge) != 64 || p.Challenge != a.challenge || p.Domain != a.profile.Scope || p.Epoch != a.profile.Binding.ClockEpoch || p.MinMS <= 0 || p.MaxMS < p.MinMS || p.NextUpdateMS <= p.MaxMS || p.DriftPPM >= 1000000 || p.MaxAgeMS == 0 || p.MaxAgeMS > 3600000 || p.MaxRTTMS == 0 || p.MaxRTTMS > 60000 || p.Sequence == 0 || p.Sequence <= a.clock.Sequence {
		return ErrTime
	}
	now := time.Now()
	if uint64(now.Sub(a.started).Milliseconds()) > p.MaxRTTMS {
		return ErrTime
	}
	a.clock = p
	a.received = now
	a.challenge = ""
	return nil
}
func scaled(n uint64, ppm uint64, upper bool) (int64, error) {
	den := new(big.Int).SetUint64(1000000)
	if upper {
		den.Sub(den, new(big.Int).SetUint64(ppm))
	} else {
		den.Add(den, new(big.Int).SetUint64(ppm))
	}
	num := new(big.Int).Mul(new(big.Int).SetUint64(n), big.NewInt(1000000))
	if upper {
		num.Add(num, new(big.Int).Sub(new(big.Int).Set(den), big.NewInt(1)))
	}
	num.Div(num, den)
	if !num.IsInt64() {
		return 0, ErrTime
	}
	return num.Int64(), nil
}
func (a *Authority) intervalLocked() (int64, int64, error) {
	if !a.ready || a.clock.Sequence == 0 || a.received.IsZero() {
		return 0, 0, ErrTime
	}
	now := time.Now()
	d := now.Sub(a.received).Milliseconds()
	rtt := a.received.Sub(a.started).Milliseconds()
	if d < 0 || rtt < 0 || uint64(d) > a.clock.MaxAgeMS {
		return 0, 0, ErrTime
	}
	lo, e := scaled(uint64(d), a.clock.DriftPPM, false)
	if e != nil {
		return 0, 0, e
	}
	hi, e := scaled(uint64(d+rtt), a.clock.DriftPPM, true)
	if e != nil || a.clock.MaxMS > math.MaxInt64-hi {
		return 0, 0, ErrTime
	}
	if a.clock.MinMS > math.MaxInt64-lo {
		return 0, 0, ErrTime
	}
	lo += a.clock.MinMS
	hi += a.clock.MaxMS
	if hi >= a.clock.NextUpdateMS {
		return 0, 0, ErrTime
	}
	return lo, hi, nil
}
func (a *Authority) Interval() (int64, int64, error) {
	if a == nil || a.self != a {
		return 0, 0, ErrClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.intervalLocked()
}
func (a *Authority) AcceptFloor(p Floor, sig []byte) error {
	if a == nil || a.self != a {
		return ErrClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.ready || !signOK(a.profile.FloorKey, Canonical(p), sig) || p.Domain != a.profile.Scope || p.PEK != a.profile.Binding.PEK || p.Epoch != a.profile.AuthorityEpoch || p.RegistryVersion != a.profile.RegistryVersion {
		return ErrBinding
	}
	h := SHA(Canonical(p))
	if a.floorHash == h {
		return nil
	}
	if a.floorHash == "" {
		if p.Sequence != 1 || p.Previous != "" {
			return ErrBinding
		}
	} else {
		f := a.floor
		if f.Sequence == math.MaxUint64 || p.Sequence != f.Sequence+1 || p.Previous != a.floorHash || p.RegistryVersion < f.RegistryVersion || p.Revocation < f.Revocation || p.HostStop < f.HostStop || p.BrokerCut < f.BrokerCut || p.RegistryVersion == f.RegistryVersion && p.Revocation == f.Revocation && p.HostStop == f.HostStop && p.BrokerCut == f.BrokerCut {
			return ErrBinding
		}
	}
	a.floor = p
	a.floorHash = h
	return nil
}
func (a *Authority) checkLocked(execute bool) error {
	if !a.ready {
		return ErrClosed
	}
	if execute && (a.revoked || a.floor.Revocation != 1 || a.floor.HostStop != 0 || a.floor.BrokerCut != 0) {
		return ErrRevoked
	}
	if !execute && a.readRevoked {
		return ErrRevoked
	}
	_, hi, e := a.intervalLocked()
	if e != nil || hi >= a.profile.UntilMS || a.floorHash == "" || hi >= a.floor.UntilMS {
		return ErrTime
	}
	return nil
}
func (a *Authority) Check(execute bool) error {
	if a == nil || a.self != a {
		return ErrClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.checkLocked(execute)
}

// WithEntry serializes local revocation with the private IPC Boundary operation.
func (a *Authority) WithEntryFor(raw []byte, f func() error) error {
	if a == nil || a.self != a {
		return ErrClosed
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.checkLocked(true); e != nil {
		return e
	}
	frame, e := wire.Decode(raw)
	if e != nil || frame.Kind != wire.Outbox || frame.Fence != a.floor.Revocation || a.floor.RegistryVersion != a.profile.RegistryVersion || a.floor.Epoch != a.profile.AuthorityEpoch {
		return ErrRevoked
	}
	lo, hi, e := a.intervalLocked()
	if e != nil || lo < 0 || frame.Binding.Issued > uint64(lo) || hi > math.MaxInt64-3000 || uint64(hi+3000) >= frame.Binding.Until {
		return ErrTime
	}
	return f()
}
func (a *Authority) EvidenceAllowed() bool {
	if a == nil || a.self != a {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return !a.evidenceRevoked && a.checkLocked(false) == nil
}
func StaticDigest(b wire.Binding) string {
	b.G = wire.Hash{}
	b.Head = wire.Head{}
	b.OriginalIntent = nil
	b.Operation = ""
	b.Command = ""
	b.Issued = 0
	b.Until = 0
	return SHA(Canonical(b))
}
func (a *Authority) ValidateWire(raw []byte, execute bool) (wire.Frame, error) {
	if e := a.Check(execute); e != nil {
		return wire.Frame{}, e
	}
	f, e := wire.Decode(raw)
	if e != nil {
		return f, e
	}
	p := a.Profile()
	if execute {
		a.mu.Lock()
		validFloor := f.Fence == a.floor.Revocation && a.floor.HostStop == 0 && a.floor.BrokerCut == 0
		a.mu.Unlock()
		if !validFloor {
			return f, ErrRevoked
		}
	}
	if StaticDigest(f.Binding) != StaticDigest(p.Binding) || f.Binding.Attempt != 1 {
		return f, ErrBinding
	}
	lo, hi, e := a.Interval()
	if e != nil || f.Binding.Issued > uint64(lo) || hi < 0 || uint64(hi) >= f.Binding.Until {
		return f, ErrTime
	}
	return f, nil
}
func (a *Authority) VerifyPermit(raw, sig []byte) error {
	p := a.Profile()
	if !signOK(p.HostPermitKey, raw, sig) {
		return ErrBinding
	}
	return nil
}
func (a *Authority) VerifyEvidence(raw, sig []byte) error {
	if !a.EvidenceAllowed() {
		return ErrRevoked
	}
	if !signOK(a.Profile().BrokerEvidenceKey, raw, sig) {
		return ErrBinding
	}
	return nil
}
func EqualHead(a, b wire.Head) bool { return a == b }
func NewIntent(b wire.Binding, h wire.Head, operation string, issued, until uint64) wire.Binding {
	b.Operation = operation
	b.Command = operation
	b.Head = h
	b.Issued = issued
	b.Until = until
	b.OriginalIntent = Canonical(wire.OriginalIntent{Operation: operation, Definition: SHA(b.Definition), Root: wire.ParentPlanRoot, EntryHead: h, Issued: issued, Until: until})
	g := sha256.Sum256(b.OriginalIntent)
	b.G = g
	return b
}
func FormatErr(e error) string {
	if e == nil {
		return ""
	}
	return fmt.Sprint(e)
}
