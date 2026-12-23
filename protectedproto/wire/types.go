// Package rs1 is an offline data codec and a bounded synthetic test gate.
// Decoding never creates authority, a dispatch ticket, or an actual join proof.
package rs1

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"unicode"
	"unicode/utf8"
)

//go:embed wire-schema.txt
var schema string

const ParentPlanRoot = "f8434d1276a3d5f8da4535d49102bddcfe688980fd22fc02e55eb8db962eb32a"
const MaxFrame = 65536

type Hash [32]byte

func ContractRoot() Hash { return sha256.Sum256([]byte(schema)) }

var (
	ErrWire    = errors.New("invalid canonical wire")
	ErrBinding = errors.New("invalid original binding")
	ErrReplay  = errors.New("replayed message or semantic slot")
	ErrOrder   = errors.New("invalid stage order")
	ErrStopped = errors.New("host stopped")
	ErrCut     = errors.New("broker cut")
	ErrExpired = errors.New("original lease expired")
	ErrClock   = errors.New("clock unknown or rollback")
	ErrBudget  = errors.New("normal budget exhausted")
	ErrPort    = errors.New("foreign or invalid port")
	ErrClosed  = errors.New("start disabled quarantined")
	ErrUsed    = errors.New("ticket already consumed")
	ErrState   = errors.New("invalid witness state")
)

type Head struct {
	StoreGeneration                        string
	Version, AuthorityRevision, OwnerEpoch uint64
}
type Binding struct {
	SourceProfile, AppProfile, PolicyDigest                                                                                               Hash
	Registry, Tenant, Device, PEK, Host, BrokerGeneration, Boot, Channel, Owner, Operation, Command, Realm, Enrollment, Issuer, Challenge string
	Attempt                                                                                                                               uint64
	Head                                                                                                                                  Head
	ClockEpoch                                                                                                                            string
	Issued, Until                                                                                                                         uint64
	G                                                                                                                                     Hash
	OriginalIntent, Definition                                                                                                            []byte
}
type Kind uint64

const (
	Outbox Kind = iota + 1
	Inbox
	Boundary
	Observed
	FormalClaim
	Stop
	Cut
)

type Stage uint64

const (
	None Stage = iota
	Armed
	Entered
	ObservedStage
	ClaimedResult
	CutStage
)

type MemberState uint8

const (
	Pending MemberState = iota + 1
	JoinedClaim
	NeverCreatedClaim
)

type Member struct {
	ID    uint16
	State MemberState
}
type Frame struct {
	Version          uint64
	ContractRoot     Hash
	Kind             Kind
	MessageID        string
	Binding          Binding
	EventTick, Fence uint64
	Stage            Stage
	Members          []Member
	Payload          []byte
	Reason           string
}

// OriginalDefinition and OriginalIntent intentionally retain the exact S1 field
// names/order and encoding/json domain. They are data, not S1 capability types.
type OriginalDefinition struct{ Tenant, Device, PEK, Realm, Enrollment, Profile, Target, PolicyDigest, PlanRoot string }
type OriginalIntent struct {
	Operation, Definition, Root string
	EntryHead                   Head
	Issued, Until               uint64
}

func id(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
func nonzero(h Hash) bool    { return h != Hash{} }
func hashText(h Hash) string { return hex.EncodeToString(h[:]) }
func strictJSON(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return ErrBinding
	}
	b, err := json.Marshal(v)
	if err != nil || !bytes.Equal(data, b) {
		return ErrBinding
	}
	return nil
}
func (b Binding) validate() error {
	if !nonzero(b.SourceProfile) || !nonzero(b.AppProfile) || !nonzero(b.PolicyDigest) || b.Attempt != 1 || b.Head.Version == 0 || b.Head.AuthorityRevision == 0 || b.Head.OwnerEpoch == 0 || b.Issued == 0 || b.Issued >= b.Until || len(b.OriginalIntent) > 8192 || len(b.Definition) > 4096 {
		return ErrBinding
	}
	for _, s := range b.ids() {
		if !id(s) {
			return ErrBinding
		}
	}
	var d OriginalDefinition
	var i OriginalIntent
	if strictJSON(b.Definition, &d) != nil || strictJSON(b.OriginalIntent, &i) != nil {
		return ErrBinding
	}
	if d.Tenant != b.Tenant || d.Device != b.Device || d.PEK != b.PEK || d.Realm != b.Realm || d.Enrollment != b.Enrollment || d.Profile != hashText(b.AppProfile) || d.PolicyDigest != hashText(b.PolicyDigest) || d.PlanRoot != ParentPlanRoot || !id(d.Target) {
		return ErrBinding
	}
	dh := sha256.Sum256(b.Definition)
	if i.Operation != b.Operation || i.Definition != hashText(dh) || i.Root != ParentPlanRoot || i.EntryHead != b.Head || i.Issued != b.Issued || i.Until != b.Until || sha256.Sum256(b.OriginalIntent) != b.G {
		return ErrBinding
	}
	return nil
}
func (b Binding) ids() []string {
	return []string{b.Registry, b.Tenant, b.Device, b.PEK, b.Host, b.BrokerGeneration, b.Boot, b.Channel, b.Owner, b.Operation, b.Command, b.Realm, b.Enrollment, b.Issuer, b.Challenge, b.Head.StoreGeneration, b.ClockEpoch}
}
func (f Frame) validate() error {
	if f.Version != 1 || f.ContractRoot != ContractRoot() || !id(f.MessageID) || f.Fence == 0 || len(f.Payload) > 4096 || len(f.Reason) > 256 || !utf8.ValidString(f.Reason) || f.EventTick < f.Binding.Issued || f.EventTick > f.Binding.Until {
		return ErrWire
	}
	for _, r := range f.Reason {
		if unicode.IsControl(r) {
			return ErrWire
		}
	}
	if err := f.Binding.validate(); err != nil {
		return err
	}
	if f.Kind < Outbox || f.Kind > Cut {
		return ErrWire
	}
	if len(f.Members) != 0 {
		if len(f.Members) != 8 {
			return ErrState
		}
		for n, m := range f.Members {
			if m.ID != uint16(n+1) || m.State < Pending || m.State > NeverCreatedClaim {
				return ErrState
			}
		}
	}
	stage := map[Kind]Stage{Outbox: None, Inbox: Armed, Boundary: Entered, Observed: ObservedStage, FormalClaim: ClaimedResult, Stop: None, Cut: CutStage}[f.Kind]
	if f.Stage != stage {
		return ErrState
	}
	switch f.Kind {
	case Outbox:
		if len(f.Members) != 0 || len(f.Payload) != 0 || f.Reason != "" {
			return ErrState
		}
	case Inbox, Boundary:
		if len(f.Members) != 8 || len(f.Payload) != 0 || f.Reason != "" {
			return ErrState
		}
		for _, m := range f.Members {
			if m.State != Pending {
				return ErrState
			}
		}
	case Observed:
		if len(f.Members) != 8 || f.Members[6].State != JoinedClaim || len(f.Payload) == 0 || f.Reason != "" {
			return ErrState
		}
	case FormalClaim:
		if len(f.Members) != 8 || len(f.Payload) == 0 || f.Reason != "" {
			return ErrState
		}
		for _, m := range f.Members {
			if m.State != JoinedClaim {
				return ErrState
			}
		}
	case Stop, Cut:
		if len(f.Members) != 0 || len(f.Payload) != 0 || f.Reason == "" {
			return ErrState
		}
	}
	return nil
}
func cloneBinding(b Binding) Binding {
	b.OriginalIntent = bytes.Clone(b.OriginalIntent)
	b.Definition = bytes.Clone(b.Definition)
	return b
}
