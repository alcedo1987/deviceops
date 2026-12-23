package store

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

type OperationKind string
type OperationVerb string
type OperationMode string
type OperationScope string

const (
	OperationReboot  OperationKind = "reboot"
	OperationRelease OperationKind = "software_release"
	OperationOTA     OperationKind = "ota_upgrade"
	OperationConfig  OperationKind = "config_file_deploy"

	OperationDirect      OperationMode = "direct"
	OperationSelfConfirm OperationMode = "self_confirm"
	OperationDualReview  OperationMode = "dual_review"

	OperationGlobal       OperationScope = "global"
	OperationDeviceNode   OperationScope = "device_node"
	OperationProtectedSet OperationScope = "specific_protected_devices"

	OperationRebootDevice   OperationVerb = "reboot.device"
	OperationRebootBatch    OperationVerb = "reboot.batch"
	OperationRebootRecovery OperationVerb = "reboot.recovery"
	OperationControlledBoot OperationVerb = "reboot.controlled"
	OperationReleaseStart   OperationVerb = "release.start"
	OperationReleaseResume  OperationVerb = "release.resume"
	OperationReleaseAttend  OperationVerb = "release.attend_install"
	OperationOTAStage       OperationVerb = "ota.stage"
	OperationOTAApply       OperationVerb = "ota.apply"
	OperationOTAReboot      OperationVerb = "ota.reboot"
	OperationOTARecover     OperationVerb = "ota.recover"
	OperationConfigConfirm  OperationVerb = "config.confirm"

	maxOperationTargets = 4096
)

var (
	ErrOperationInvalid      = errors.New("invalid operation review input")
	ErrOperationConflict     = errors.New("operation review conflict")
	ErrOperationDenied       = errors.New("operation review denied")
	ErrOperationSelfApproval = errors.New("initiator cannot decide own dual review")
	ErrOperationTarget       = errors.New("operation review target unavailable")
)

var operationKinds = [...]OperationKind{OperationReboot, OperationRelease, OperationOTA, OperationConfig}

type OperationPolicyDefault struct {
	Kind    OperationKind `json:"kind"`
	Enabled bool          `json:"enabled"`
	Mode    OperationMode `json:"mode"`
}

type OperationPolicyRule struct {
	ID                 string         `json:"id"`
	Kind               OperationKind  `json:"kind"`
	Mode               OperationMode  `json:"mode"`
	Threshold          int            `json:"threshold"`
	Scope              OperationScope `json:"scope"`
	NodeID             string         `json:"node_id,omitempty"`
	IncludeDescendants bool           `json:"include_descendants"`
	ProtectionSetID    string         `json:"protection_set_id,omitempty"`
}

type OperationProtectionMember struct {
	DeviceID   string `json:"device_id"`
	InstanceID string `json:"instance_id"`
}

type OperationProtectionSet struct {
	ID      string                      `json:"id"`
	Name    string                      `json:"name"`
	Members []OperationProtectionMember `json:"members"`
}

type OperationPolicy struct {
	Version  int64
	Defaults []OperationPolicyDefault
	Rules    []OperationPolicyRule
	Sets     []OperationProtectionSet
}

type OperationPolicyTarget struct {
	DeviceID   string
	InstanceID string
	Nodes      []string
	Ancestors  []string
}

type OperationPolicyMatch struct {
	RuleID    string
	DeviceIDs []string
}

type OperationPolicyResult struct {
	PolicyVersion int64
	TargetCount   int
	PolicyMode    OperationMode
	DomainMinimum OperationMode
	EffectiveMode OperationMode
	Matches       []OperationPolicyMatch
}

func operationModeRank(m OperationMode) int {
	switch m {
	case OperationDirect:
		return 1
	case OperationSelfConfirm:
		return 2
	case OperationDualReview:
		return 3
	default:
		return 0
	}
}

func operationKindForVerb(verb OperationVerb) OperationKind {
	switch verb {
	case OperationRebootDevice, OperationRebootBatch, OperationRebootRecovery, OperationControlledBoot:
		return OperationReboot
	case OperationReleaseStart, OperationReleaseResume, OperationReleaseAttend:
		return OperationRelease
	case OperationOTAStage, OperationOTAApply, OperationOTAReboot, OperationOTARecover:
		return OperationOTA
	case OperationConfigConfirm:
		return OperationConfig
	}
	return ""
}

func operationDomainMinimum(verb OperationVerb) OperationMode {
	switch verb {
	case OperationOTAApply, OperationOTAReboot, OperationOTARecover:
		return OperationDualReview
	default:
		return OperationDirect
	}
}

func operationReviewWindow(kind OperationKind, mode OperationMode) time.Duration {
	if mode != OperationDualReview {
		return 5 * time.Minute
	}
	if kind == OperationReboot || kind == OperationConfig {
		return 30 * time.Minute
	}
	return 2 * time.Hour
}

// EvaluateOperationPolicy operates only on server-resolved targets and their
// node memberships. It does not authorize callers or admit device effects.
func EvaluateOperationPolicy(p OperationPolicy, verb OperationVerb, targets []OperationPolicyTarget) (OperationPolicyResult, error) {
	p, err := canonicalOperationPolicy(p)
	kind := operationKindForVerb(verb)
	if err != nil || p.Version < 1 || kind == "" || len(targets) == 0 || len(targets) > maxOperationTargets {
		return OperationPolicyResult{}, ErrOperationInvalid
	}
	targets = slices.Clone(targets)
	for i := range targets {
		t := &targets[i]
		if !validOperationText(t.DeviceID, 100) || !operationUUID(t.InstanceID) {
			return OperationPolicyResult{}, ErrOperationInvalid
		}
		t.Nodes = sortedOperationStrings(t.Nodes)
		t.Ancestors = sortedOperationStrings(t.Ancestors)
	}
	slices.SortFunc(targets, func(a, b OperationPolicyTarget) int { return cmp.Compare(a.DeviceID, b.DeviceID) })
	for i := 1; i < len(targets); i++ {
		a, b := targets[i-1], targets[i]
		if a.DeviceID == b.DeviceID && (a.InstanceID != b.InstanceID || !slices.Equal(a.Nodes, b.Nodes) || !slices.Equal(a.Ancestors, b.Ancestors)) {
			return OperationPolicyResult{}, ErrOperationInvalid
		}
	}
	targets = slices.CompactFunc(targets, func(a, b OperationPolicyTarget) bool { return a.DeviceID == b.DeviceID })
	defaultPolicy := p.Defaults[slices.IndexFunc(p.Defaults, func(d OperationPolicyDefault) bool { return d.Kind == kind })]
	result := OperationPolicyResult{PolicyVersion: p.Version, TargetCount: len(targets), PolicyMode: OperationDirect,
		DomainMinimum: operationDomainMinimum(verb)}
	if defaultPolicy.Enabled {
		result.PolicyMode = defaultPolicy.Mode
		for _, rule := range p.Rules {
			if rule.Kind != kind || len(targets) < rule.Threshold && rule.Scope != OperationProtectedSet {
				continue
			}
			match := OperationPolicyMatch{RuleID: rule.ID}
			for _, target := range targets {
				applies, err := operationRuleMatches(p, rule, target)
				if err != nil {
					return OperationPolicyResult{}, err
				}
				if applies && len(targets) >= rule.Threshold {
					match.DeviceIDs = append(match.DeviceIDs, target.DeviceID)
				}
			}
			if len(match.DeviceIDs) > 0 {
				result.Matches = append(result.Matches, match)
				if operationModeRank(rule.Mode) > operationModeRank(result.PolicyMode) {
					result.PolicyMode = rule.Mode
				}
			}
		}
	}
	result.EffectiveMode = result.PolicyMode
	if operationModeRank(result.DomainMinimum) > operationModeRank(result.EffectiveMode) {
		result.EffectiveMode = result.DomainMinimum
	}
	return result, nil
}

func operationRuleMatches(p OperationPolicy, rule OperationPolicyRule, target OperationPolicyTarget) (bool, error) {
	switch rule.Scope {
	case OperationGlobal:
		return true, nil
	case OperationDeviceNode:
		return slices.Contains(target.Nodes, rule.NodeID) ||
			rule.IncludeDescendants && slices.Contains(target.Ancestors, rule.NodeID), nil
	case OperationProtectedSet:
		i, _ := slices.BinarySearchFunc(p.Sets, rule.ProtectionSetID, func(s OperationProtectionSet, id string) int { return cmp.Compare(s.ID, id) })
		members := p.Sets[i].Members
		j, found := slices.BinarySearchFunc(members, target.DeviceID, func(m OperationProtectionMember, id string) int { return cmp.Compare(m.DeviceID, id) })
		if !found {
			return false, nil
		}
		if members[j].InstanceID != target.InstanceID {
			return false, ErrOperationTarget
		}
		return true, nil
	}
	return false, ErrOperationInvalid
}

func canonicalOperationPolicy(p OperationPolicy) (OperationPolicy, error) {
	if len(p.Defaults) != len(operationKinds) || len(p.Rules) > 1024 || len(p.Sets) > 256 {
		return OperationPolicy{}, ErrOperationInvalid
	}
	p.Defaults, p.Rules, p.Sets = slices.Clone(p.Defaults), slices.Clone(p.Rules), slices.Clone(p.Sets)
	slices.SortFunc(p.Defaults, func(a, b OperationPolicyDefault) int { return cmp.Compare(a.Kind, b.Kind) })
	slices.SortFunc(p.Rules, func(a, b OperationPolicyRule) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(p.Sets, func(a, b OperationProtectionSet) int { return cmp.Compare(a.ID, b.ID) })
	seen := make(map[OperationKind]bool)
	for _, d := range p.Defaults {
		if !slices.Contains(operationKinds[:], d.Kind) || seen[d.Kind] || operationModeRank(d.Mode) == 0 {
			return OperationPolicy{}, ErrOperationInvalid
		}
		seen[d.Kind] = true
	}
	setIDs := make(map[string]bool, len(p.Sets))
	totalMembers := 0
	for i, set := range p.Sets {
		totalMembers += len(set.Members)
		if !operationUUID(set.ID) || setIDs[set.ID] || !validOperationText(set.Name, 120) || totalMembers > maxOperationTargets {
			return OperationPolicy{}, ErrOperationInvalid
		}
		setIDs[set.ID] = true
		set.Members = slices.Clone(set.Members)
		slices.SortFunc(set.Members, func(a, b OperationProtectionMember) int { return cmp.Compare(a.DeviceID, b.DeviceID) })
		for j, m := range set.Members {
			if !validOperationText(m.DeviceID, 100) || !operationUUID(m.InstanceID) || j > 0 && set.Members[j-1].DeviceID == m.DeviceID {
				return OperationPolicy{}, ErrOperationInvalid
			}
		}
		p.Sets[i] = set
	}
	for i, r := range p.Rules {
		if !operationUUID(r.ID) || i > 0 && p.Rules[i-1].ID == r.ID || !seen[r.Kind] ||
			r.Threshold < 1 || r.Threshold > maxOperationTargets || operationModeRank(r.Mode) == 0 {
			return OperationPolicy{}, ErrOperationInvalid
		}
		if !validOperationSelector(r, setIDs) {
			return OperationPolicy{}, ErrOperationInvalid
		}
	}
	return p, nil
}

func validOperationSelector(r OperationPolicyRule, setIDs map[string]bool) bool {
	switch r.Scope {
	case OperationGlobal:
		return r.NodeID == "" && r.ProtectionSetID == "" && !r.IncludeDescendants
	case OperationDeviceNode:
		return validOperationText(r.NodeID, 256) && r.ProtectionSetID == ""
	case OperationProtectedSet:
		return r.NodeID == "" && !r.IncludeDescendants && setIDs[r.ProtectionSetID]
	default:
		return false
	}
}

func sortedOperationStrings(values []string) []string {
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}

func validOperationText(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && !strings.ContainsRune(s, 0)
}

func operationUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id != uuid.Nil && id.String() == s
}
