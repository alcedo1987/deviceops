// Package labrecovery defines shared wire types and validation without a database or execution engine.
package labrecovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

type Job struct {
	ID               string     `json:"id"`
	State            string     `json:"state"`
	Target           string     `json:"target"`
	Recommendation   string     `json:"recommendation"`
	ProposalSHA256   string     `json:"proposalSha256"`
	Proposal         *Proposal  `json:"proposal,omitempty"`
	Task             string     `json:"taskId,omitempty"`
	Expires          time.Time  `json:"expiresAt"`
	ProposalExpires  time.Time  `json:"proposalExpiresAt"`
	ApprovedAt       *time.Time `json:"approvedAt,omitempty"`
	ApprovedBy       string     `json:"approvedBy,omitempty"`
	ApproverID       string     `json:"approverId,omitempty"`
	ReceiptSHA256    string     `json:"receiptSha256,omitempty"`
	HealthSHA256     string     `json:"healthSha256,omitempty"`
	HealthAt         *time.Time `json:"healthAt,omitempty"`
	OriginalProposal []byte     `json:"-"`
	ProposedAt       time.Time  `json:"-"`
	ClaimedAt        *time.Time `json:"-"`
	EffectAt         *time.Time `json:"-"`
	Effect           string     `json:"-"`
	StoppedAt        *time.Time `json:"-"`
}

type LabelGrant struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type Scope struct {
	Target       string
	Unrestricted bool
	Grants       []LabelGrant
	DeviceNodes  json.RawMessage
}

type Approval struct {
	EventID          string
	Digest           string
	Target           string
	ActorID          string
	ActorName        string
	Scope            Scope
	RequireOriginal  bool
	CredentialDigest string
}

var ErrNotFound = errors.New("proposal not found")

var ErrDenied = errors.New("proposal approval denied")

var ErrDigest = errors.New("displayed proposal digest does not match")

var ErrEvidence = errors.New("original proposal bytes are unavailable")

var ErrExpiredOrBusy = errors.New("proposal expired or already being processed")

var ErrTargetUnavailable = errors.New("target is offline, stale, or no longer enrolled")

var ErrUnavailable = errors.New("recovery ledger is not ready")

var ErrConflict = errors.New("proposal identity conflict")

const TargetGeneration = 1

const Restart = "restart_demo_after_approval"

var eventPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func ValidEvent(value string) bool { return eventPattern.MatchString(value) }

func ValidDigest(value string) bool { return digestPattern.MatchString(value) }

const IntelligenceTokenPrefix = "intelligence1_"

func IntelligenceTokenDigest(raw string) string {
	sum := sha256.Sum256([]byte("intelligence-v1\x00" + raw))
	return hex.EncodeToString(sum[:])
}

type Proposal struct {
	Diagnosis             string   `json:"diagnosis"`
	Rationale             string   `json:"rationale"`
	EvidenceRefs          []string `json:"evidenceRefs"`
	RecommendedAction     string   `json:"recommendedAction"`
	State                 string   `json:"state"`
	RequiresHumanApproval bool     `json:"requiresHumanApproval"`
}
