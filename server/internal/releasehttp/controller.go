//go:build darwin || linux

package releasehttp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math"
)

const ManagedStream = "managed_command_stream"

type Receipt struct {
	ClaimID string
	Seq     uint64
	Outcome string
}

type Operation struct {
	P2PManifest string      `json:",omitempty"`
	P2PResult   *P2PReceipt `json:",omitempty"`
	Command     Command
	GrantID     string
	Purpose     string
	Dispatches  []string
	Claim       *Claim
	Receipts    []Receipt
	Outcome     string
	ResultAtMS  int64
	Conflict    bool
	Version     *VersionEvidence
	Probes      [3]Probe
	Verdict     string
}

type State struct {
	Schema      int
	Plan        Plan
	PlanBytes   []byte
	PlanDigest  string
	Head        Head
	Phase       string
	LastMS      int64
	Install     Operation
	Rollback    *Operation
	Drain       *DrainEvidence
	DrainDigest string
}

func (s *State) operation() *Operation {
	if s.Rollback != nil {
		return s.Rollback
	}
	return &s.Install
}

func (s *State) command(purpose string, evidence *DrainEvidence) Command {
	p := s.Plan
	c := Command{Type: CommandType, Mode: Mode, Platform: Platform, Target: p.Target,
		Release: p.Release, Batch: p.Batch, Operation: p.Operation, Command: p.Command, Attempt: p.Attempt,
		BeforeApp: p.BeforeApp, BeforeVersion: p.Installer.Before.Version, Artifact: p.Installer.After,
		LaunchProfile: p.Installer.LaunchProfile, PlanDigest: s.PlanDigest, ProfileDigest: profileHash(p.Installer),
		OwnerEpoch: s.Head.Epoch, ResourceEpoch: s.Head.Resource, DeadlineMS: p.DeadlineMS,
		DownloadMS: p.Installer.DownloadMS, SoftTimeoutMS: p.Installer.SoftTimeoutMS}
	if purpose == "rollback" {
		c.Operation = hash([]byte(p.Operation + ":rollback"))
		c.Command = hash([]byte(p.Command + ":rollback"))
		c.Attempt = hash([]byte(p.Attempt + ":rollback"))
		c.BeforeApp = evidence.AppInstance
		c.BeforeVersion = p.Installer.After.Version
		c.Artifact = p.Installer.Before
	}
	return c
}

func (l *Ledger) Prepare(raw []byte, owner string, resource uint64) error {
	p, err := decodePlan(raw)
	if err != nil || !validIDs(owner) || resource == 0 || resource >= math.MaxInt64 {
		return ErrDenied
	}
	return l.update(func(s *State, now int64) (bool, error) {
		if s.Schema != 0 {
			if s.PlanDigest == hash(raw) && s.Head.Owner == owner && s.Head.Resource == resource {
				return false, nil
			}
			return false, ErrConflict
		}
		if now >= p.DeadlineMS {
			return false, ErrDenied
		}
		*s = State{Schema: 1, Plan: p, PlanBytes: append([]byte(nil), raw...), PlanDigest: hash(raw),
			Head: Head{Owner: owner, Epoch: 1, Resource: resource, Version: 1}, Phase: "PREPARING"}
		return true, nil
	})
}

func (l *Ledger) grant(s *State, c Command, purpose string, now int64, requireHealthy bool) (Grant, error) {
	g, f, err := l.authority.Current(c.Target, purpose)
	if err != nil || !g.Current || !validIDs(g.ID) || g.Purpose != purpose || g.Target != c.Target ||
		g.PlanDigest != c.PlanDigest || g.ExpiresMS <= now || now < s.Plan.NotBeforeMS || now >= c.DeadlineMS ||
		f.Target != c.Target || !f.HTTPOnly || !f.Online || !f.Fence || !f.Exclusive || !f.RollbackQualified ||
		f.LaunchProfile != c.LaunchProfile ||
		f.AppInstance != c.BeforeApp || f.Version != c.BeforeVersion || f.Signer != c.Artifact.Signer ||
		f.ObservedMS <= 0 || f.ObservedMS > now || now-f.ObservedMS > 15000 || (requireHealthy && !f.Healthy) {
		return Grant{}, ErrDenied
	}
	return g, nil
}

func (l *Ledger) Activate(head Head) error {
	return l.update(func(s *State, now int64) (bool, error) {
		if s.Phase != "PREPARING" || s.Head != head {
			return false, ErrConflict
		}
		c := s.command("install", nil)
		g, err := l.grant(s, c, "install", now, true)
		if err != nil {
			return false, err
		}
		s.Install = Operation{Command: c, Purpose: "install", GrantID: g.ID}
		s.Head.Version++
		s.Phase = "ACTIVE"
		return true, nil
	})
}

// ReserveDispatch is the last admission point for an actual publication. A
// repeated request may read its original command, but is not a new reservation.
func (l *Ledger) ReserveDispatch(route, request, owner string, epoch uint64) (Command, bool, error) {
	return l.reserveDispatch(route, request, owner, epoch, nil, "", 0, 0)
}

func (l *Ledger) reserveDispatch(route, request, owner string, epoch uint64, expected *Command, manifest string, since, until int64) (Command, bool, error) {
	var c Command
	var reserved bool
	err := l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if route != ManagedStream || !validIDs(request) || s.Phase != "ACTIVE" || s.Head.Owner != owner ||
			s.Head.Epoch != epoch || op.Claim != nil || op.Outcome != "" || op.Conflict {
			return false, ErrDenied
		}
		if expected != nil && (op.Command != *expected || now/1000 < since || now/1000 >= until) {
			return false, ErrDenied
		}
		if len(op.Dispatches) > 0 && op.P2PManifest != manifest {
			return false, ErrConflict
		}
		g, err := l.grant(s, op.Command, op.Purpose, now, op.Purpose == "install")
		if err != nil || g.ID != op.GrantID {
			return false, ErrDenied
		}
		for _, id := range op.Dispatches {
			if request == id {
				c = op.Command
				return false, nil
			}
		}
		if len(op.Dispatches) >= 3 {
			return false, ErrDenied
		}
		c, reserved = op.Command, true
		op.Dispatches = append(op.Dispatches, request)
		op.P2PManifest = manifest
		s.Head.Version++
		return true, nil
	})
	if err != nil {
		return Command{}, false, err
	}
	return c, reserved, nil
}

func (l *Ledger) StartClaim(peer Target, command Command, intentAttempt string) (Claim, error) {
	var claim Claim
	err := l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if command.Validate() != nil || peer != command.Target || intentAttempt != command.Attempt || op.Command != command || len(op.Dispatches) == 0 ||
			s.Phase != "ACTIVE" || op.Outcome != "" || op.Conflict {
			return false, ErrDenied
		}
		g, err := l.grant(s, command, op.Purpose, now, op.Purpose == "install")
		if err != nil || g.ID != op.GrantID {
			return false, ErrDenied
		}
		if op.Claim != nil {
			if now >= op.Claim.ExpiresMS {
				return false, ErrDenied
			}
			claim = *op.Claim
			return false, nil
		}
		id, err := nonce()
		if err != nil {
			return false, err
		}
		deadline := min(g.ExpiresMS, command.DeadlineMS)
		expires := now + min(s.Plan.Installer.ClaimTTLMS, deadline-now)
		claim = Claim{Command: command, ID: id, IssuedMS: now, ExpiresMS: expires}
		op.Claim = &claim
		s.Head.Version++
		return true, nil
	})
	if err != nil {
		return Claim{}, err
	}
	return claim, nil
}

func nonce() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

// Report durably acknowledges an original device receipt. An old owner receipt
// can be retained without advancing the new owner's view.
func (l *Ledger) Report(peer Target, c Command, receipt Receipt) error {
	conflict := false
	err := l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		if op.Command != c {
			op = &s.Install
		}
		if peer != c.Target || op.Command != c || op.Claim == nil || op.Claim.ID != receipt.ClaimID || receipt.Seq == 0 || receipt.Seq > 8 {
			return false, ErrDenied
		}
		if len(op.Receipts) == 0 && receipt.Seq != 1 {
			return false, ErrDenied
		}
		switch receipt.Outcome {
		case "INSTALLED", "INSTALL_FAILED", "NEEDS_ATTENDED", "REBOOT_REQUIRED", "OUTCOME_UNKNOWN":
		default:
			return false, ErrDenied
		}
		for _, old := range op.Receipts {
			if old == receipt {
				return false, nil
			}
			if old.Seq == receipt.Seq {
				conflict = true
				if op == s.operation() && c.OwnerEpoch == s.Head.Epoch && !op.Conflict {
					op.Conflict = true
					op.Verdict = "HOLD"
					s.Drain, s.DrainDigest = nil, ""
					s.Head.Version++
					return true, nil
				}
				return false, nil
			}
		}
		op.Receipts = append(op.Receipts, receipt)
		if op == s.operation() && c.OwnerEpoch == s.Head.Epoch {
			if op.Outcome == "" {
				op.Outcome, op.ResultAtMS = receipt.Outcome, now
			} else {
				op.Conflict = true
				op.Verdict = "HOLD"
				s.Drain, s.DrainDigest = nil, ""
			}
		}
		s.Head.Version++
		return true, nil
	})
	if err == nil && conflict {
		return ErrConflict
	}
	return err
}

type DrainEvidence struct {
	Target                       Target
	Operation, ClaimID           string
	Freeze, Epoch, Resource      uint64
	Dispatches                   []string
	Fence, Quiescent, NoPending  bool
	ClaimUnused, Healthy         bool
	EffectKnown                  bool
	Version, AppInstance, Signer string
	ObservedMS                   int64
}

func (l *Ledger) Freeze(head Head) error {
	return l.update(func(s *State, _ int64) (bool, error) {
		if s.Phase != "ACTIVE" || s.Head != head {
			return false, ErrConflict
		}
		s.Head.Version++
		s.Head.Freeze = s.Head.Version
		s.Phase = "FREEZING"
		return true, nil
	})
}

// Drain consumes independently read fence, transport and effect evidence.
// The caller must authenticate and scope that observer before calling this port.
func (l *Ledger) Drain(head Head, evidence DrainEvidence) error {
	return l.update(func(s *State, now int64) (bool, error) {
		op := s.operation()
		c := op.Command
		if (s.Phase != "FREEZING" && s.Phase != "DRAINED") || s.Head != head || evidence.Target != c.Target ||
			evidence.Operation != c.Operation || evidence.Freeze != head.Freeze || evidence.Epoch != head.Epoch ||
			evidence.Resource != head.Resource || !evidence.Fence || !evidence.Quiescent || !evidence.NoPending ||
			evidence.ObservedMS < s.LastMS || evidence.ObservedMS > now || now-evidence.ObservedMS > 15000 ||
			evidence.Signer != c.Artifact.Signer || !validIDs(evidence.Version, evidence.AppInstance) || op.Conflict ||
			!sameDispatches(evidence.Dispatches, op.Dispatches) {
			return false, ErrHold
		}
		if op.Claim != nil {
			if evidence.ClaimID != op.Claim.ID || (!evidence.ClaimUnused && op.Outcome == "") ||
				(evidence.ClaimUnused && op.Outcome != "") || op.Outcome == "REBOOT_REQUIRED" ||
				(op.Outcome == "OUTCOME_UNKNOWN" && !evidence.EffectKnown) {
				return false, ErrHold
			}
		} else if evidence.ClaimID != "" || evidence.ClaimUnused {
			return false, ErrHold
		}
		if evidence.Version != c.BeforeVersion && evidence.Version != c.Artifact.Version {
			return false, ErrHold
		}
		if (evidence.Version == c.BeforeVersion && (evidence.AppInstance != c.BeforeApp || !evidence.Healthy)) ||
			(evidence.Version == c.Artifact.Version && evidence.AppInstance == c.BeforeApp) {
			return false, ErrHold
		}
		if op.Claim == nil || evidence.ClaimUnused {
			if evidence.Version != c.BeforeVersion {
				return false, ErrHold
			}
			op.Verdict = "CANCELLED_NO_EFFECT"
		}
		if op.Outcome == "OUTCOME_UNKNOWN" {
			op.Verdict = "EFFECT_RECONCILED"
		}
		b, err := json.Marshal(evidence)
		if err != nil {
			return false, err
		}
		s.Drain, s.DrainDigest = &evidence, hash(b)
		s.Phase = "DRAINED"
		s.Head.Version++
		return true, nil
	})
}

func sameDispatches(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (l *Ledger) Transfer(head Head, drainDigest, nextOwner string) error {
	return l.update(func(s *State, now int64) (bool, error) {
		if s.Phase != "DRAINED" || s.Head != head || s.Drain == nil || drainDigest != s.DrainDigest ||
			now-s.Drain.ObservedMS > 15000 || !validIDs(nextOwner) || head.Owner == nextOwner || head.Epoch >= math.MaxInt64 {
			return false, ErrConflict
		}
		s.Head.Owner = nextOwner
		s.Head.Epoch++
		s.Head.Version++
		s.Phase = "PAUSED"
		return true, nil
	})
}

// StartRollback creates a separate operation after the forward tail is closed.
// A second grant cannot reopen the original operation's execution slot.
func (l *Ledger) StartRollback(head Head, drainDigest string) error {
	return l.update(func(s *State, now int64) (bool, error) {
		if s.Phase != "DRAINED" || s.Head != head || s.Drain == nil || s.DrainDigest != drainDigest ||
			now-s.Drain.ObservedMS > 15000 || s.Rollback != nil || s.Install.Claim == nil || s.Drain.ClaimUnused ||
			s.Drain.Version != s.Plan.Installer.After.Version || s.Head.Resource >= math.MaxInt64 {
			return false, ErrHold
		}
		s.Head.Resource++
		c := s.command("rollback", s.Drain)
		g, err := l.grant(s, c, "rollback", now, false)
		if err != nil || g.ID == s.Install.GrantID {
			return false, ErrDenied
		}
		s.Rollback = &Operation{Command: c, GrantID: g.ID, Purpose: "rollback"}
		s.Head.Version++
		s.Drain, s.DrainDigest = nil, ""
		s.Phase = "ACTIVE"
		return true, nil
	})
}
