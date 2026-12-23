package store

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
)

type operationSpec struct {
	Verb               OperationVerb
	ObjectID           string
	DeviceIDs          []string
	RequestedDeviceIDs []string `json:",omitempty"`
	Source             string
	ThreadID           string
	SourceOrdinal      int64
	DraftID            string
	Input              json.RawMessage `json:",omitempty"`
}

type operationEffectSlot struct {
	DeviceID string
	Slot     string
}

type operationDomainEvidence struct {
	ArtifactAuthoritySHA256 [32]byte `json:",omitzero"`
	ObjectSHA256            [32]byte
	ArtifactSHA256          [32]byte
	BaselineSHA256          [32]byte
	MaintenanceEnd          time.Time
	ShortReviewEnd          time.Time `json:",omitzero"`
	ReviewEnd               time.Time `json:",omitzero"`
	ArtifactExpiresAt       time.Time
	DispatchEnd             time.Time
	Slots                   []operationEffectSlot
	OTAExcluded             []OTAExcludedTarget `json:",omitempty"`
}

// Adapters run inside the owner's transaction and must resolve authoritative
// domain evidence, acquire any
// domain locks after device locks and avoid network I/O inside this contract.
type operationEffectAdapter interface {
	evidence(context.Context, *sql.Tx, operationActor, operationSpec) (operationDomainEvidence, error)
	enqueue(context.Context, *sql.Tx, operationEnvelope) error
}

type operationEnvelope struct {
	RequestID      string
	Spec           operationSpec
	Evidence       operationDomainEvidence
	SnapshotSHA256 [32]byte
	Record         operationRecord
	Decider        operationActor
}

type operationTargetSnapshot struct {
	Policy               OperationPolicyTarget
	EnrollmentID         int64
	EnrollmentGeneration time.Time
	EnrollmentTokenSHA   string
	Placement            [32]byte
	ProtectionGeneration int64
}

type operationSnapshot struct {
	Spec                     operationSpec
	Policy                   OperationPolicyResult
	Evidence                 operationDomainEvidence
	TargetsSHA256            [32]byte
	InitiatorAuthoritySHA256 [32]byte
	EmergencyGeneration      int64
}

func (s operationSpec) canonical() (operationSpec, error) {
	if operationKindForVerb(s.Verb) == "" || len(s.DeviceIDs) == 0 || len(s.DeviceIDs) > maxOperationTargets ||
		s.ObjectID != "" && (!validOperationText(s.ObjectID, 100) || strings.TrimSpace(s.ObjectID) != s.ObjectID) {
		return operationSpec{}, ErrOperationInvalid
	}
	if len(s.Input) > 64<<10 {
		return operationSpec{}, ErrOperationInvalid
	}
	if len(s.Input) != 0 {
		value := make(map[string]any)
		decoder := json.NewDecoder(bytes.NewReader(s.Input))
		decoder.UseNumber()
		if !json.Valid(s.Input) || decoder.Decode(&value) != nil || value == nil {
			return operationSpec{}, ErrOperationInvalid
		}
		var err error
		s.Input, err = json.Marshal(value)
		if err != nil {
			return operationSpec{}, ErrOperationInvalid
		}
	}
	switch s.Source {
	case "native":
		if s.ThreadID != "" || s.SourceOrdinal != 0 || s.DraftID != "" || s.Verb == OperationControlledBoot {
			return operationSpec{}, ErrOperationInvalid
		}
	case "agent_draft":
		if (operationKindForVerb(s.Verb) == OperationReboot && s.Verb != OperationControlledBoot) ||
			!operationUUID(s.ThreadID) || s.SourceOrdinal < 0 ||
			(s.Verb == OperationControlledBoot && !operationUUID(s.DraftID)) ||
			(s.Verb != OperationControlledBoot && (s.DraftID != "" || s.SourceOrdinal == 0)) {
			return operationSpec{}, ErrOperationInvalid
		}
	default:
		return operationSpec{}, ErrOperationInvalid
	}
	seen := make(map[string]bool)
	ids := make([]string, 0, len(s.DeviceIDs))
	for _, id := range s.DeviceIDs {
		if !validOperationText(id, 100) {
			return operationSpec{}, ErrOperationInvalid
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if (s.Verb == OperationRebootDevice || s.Verb == OperationRebootRecovery ||
		s.Verb == OperationControlledBoot || s.Verb == OperationReleaseAttend) && len(ids) != 1 {
		return operationSpec{}, ErrOperationInvalid
	}
	slices.Sort(ids)
	s.DeviceIDs = ids
	if len(s.RequestedDeviceIDs) != 0 {
		if s.Verb != OperationOTAStage || len(s.RequestedDeviceIDs) > 25 {
			return operationSpec{}, ErrOperationInvalid
		}
		s.RequestedDeviceIDs = sortedOperationStrings(s.RequestedDeviceIDs)
		if len(slices.Compact(slices.Clone(s.RequestedDeviceIDs))) != len(s.RequestedDeviceIDs) {
			return operationSpec{}, ErrOperationInvalid
		}
		for _, id := range s.RequestedDeviceIDs {
			if !validOperationText(id, 100) {
				return operationSpec{}, ErrOperationInvalid
			}
		}
		for _, id := range s.DeviceIDs {
			if !slices.Contains(s.RequestedDeviceIDs, id) {
				return operationSpec{}, ErrOperationInvalid
			}
		}
	}
	return s, nil
}

func checkOperationSource(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) error {
	if spec.Source == "native" {
		return nil
	}
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM jarvis.threads th
		WHERE th.id=$1 AND th.owner_user_id=$2 AND th.owner_created_at=$3
		  AND th.deleted_at IS NULL AND th.archived_at IS NULL
		  AND ($4=0 OR EXISTS(SELECT FROM jarvis.turns t WHERE t.thread_id=th.id AND t.ordinal=$4 AND t.status='completed'))
		  AND ($5='' OR EXISTS(SELECT FROM jarvis.action_drafts d WHERE d.id::text=$5 AND d.thread_id=th.id AND d.creator_id=$2
		        AND d.creator_generation=$3 AND d.session_id::text=$6 AND d.requested_target_id=$7
		        AND COALESCE(d.source_ordinal,0)=$4)))`,
		spec.ThreadID, actor.user, actor.generation, spec.SourceOrdinal, spec.DraftID, actor.session, spec.DeviceIDs[0]).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrOperationDenied
	}
	if spec.Verb != OperationControlledBoot {
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT result_payload->'operation_candidate'
			FROM jarvis.turns WHERE thread_id=$1 AND ordinal=$2 AND status='completed'`,
			spec.ThreadID, spec.SourceOrdinal).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOperationDenied
		}
		if err != nil {
			return err
		}
		var candidate OperationInput
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(&candidate) != nil || candidate.Source != "" || candidate.ThreadID != "" ||
			candidate.SourceOrdinal != 0 || candidate.DraftID != "" {
			return ErrOperationDenied
		}
		expected := candidate.spec()
		expected.Source = "native"
		expected, err = expected.canonical()
		roster := spec.DeviceIDs
		if spec.Verb == OperationOTAStage && len(spec.RequestedDeviceIDs) != 0 {
			roster = spec.RequestedDeviceIDs
		}
		if err != nil || expected.Verb != spec.Verb || expected.ObjectID != spec.ObjectID ||
			!slices.Equal(expected.DeviceIDs, roster) || !bytes.Equal(expected.Input, spec.Input) {
			return ErrOperationDenied
		}
	}
	return nil
}

func operationInitiatorActions(spec operationSpec) []string {
	actions := []string{"device.read", "operation." + string(operationKindForVerb(spec.Verb)) + ".draft.create"}
	switch spec.Verb {
	case OperationRebootDevice, OperationRebootBatch, OperationControlledBoot:
		actions = append(actions, "device.reboot")
	case OperationRebootRecovery:
		actions = append(actions, "device.reboot", "governance.recovery.write")
	case OperationReleaseStart, OperationReleaseResume, OperationReleaseAttend:
		actions = append(actions, "release.lifecycle")
	case OperationOTAStage:
		actions = append(actions, "ota.job.create")
	case OperationOTAApply, OperationOTAReboot, OperationOTARecover:
		actions = append(actions, string(spec.Verb)+".request")
	case OperationConfigConfirm:
		actions = append(actions, "config.confirm", "config.preview", "config.preview.read")
	}
	if spec.Source == "agent_draft" {
		actions = append(actions, RBACActionDraftCreate, RBACActionDraftConfirm)
	}
	return actions
}

func operationReviewerActions(spec operationSpec) []string {
	actions := []string{"operation." + string(operationKindForVerb(spec.Verb)) + ".review.decide"}
	if operationDomainMinimum(spec.Verb) == OperationDualReview {
		actions = append(actions, string(spec.Verb)+".approve")
	}
	if spec.Source == "agent_draft" {
		actions = append(actions, RBACActionDraftApprove)
	}
	return actions
}

type operationLiveTarget struct {
	operationTargetSnapshot
	online bool
}

type operationTargetContext struct {
	devices []rbacDeviceTarget
	org     organizationSnapshot
	live    []operationLiveTarget
}

func readOperationTargets(ctx context.Context, tx *sql.Tx, spec operationSpec) (operationTargetContext, error) {
	var result operationTargetContext
	live, err := operationRows(ctx, tx, `SELECT d.id,d.instance_id::text,
		COALESCE(e.id,0),COALESCE(e.approved_at,'epoch'::timestamptz),
		COALESCE(encode(sha256(convert_to(e.device_token,'UTF8')),'hex'),''),
		COALESCE(g.generation,0),(d.status='online' AND d.last_heartbeat > clock_timestamp()-interval '10 minutes')
		FROM fleet.devices d LEFT JOIN fleet.device_enrollments e ON e.device_id=d.id AND e.status='active'
		  AND e.approved_at IS NOT NULL AND e.revoked_at IS NULL AND e.device_token<>''
		LEFT JOIN ops.operation_protection_generations g ON g.kind=$2 AND g.device_id=d.id
		WHERE d.id=ANY($1::text[]) ORDER BY d.id COLLATE "C"`, func(rows *sql.Rows, t *operationLiveTarget) error {
		return rows.Scan(&t.Policy.DeviceID, &t.Policy.InstanceID, &t.EnrollmentID, &t.EnrollmentGeneration, &t.EnrollmentTokenSHA,
			&t.ProtectionGeneration, &t.online)
	}, pq.Array(spec.DeviceIDs), operationKindForVerb(spec.Verb))
	if err != nil {
		return result, err
	}
	devices, err := readRBACDeviceTargets(ctx, tx, spec.DeviceIDs)
	if err != nil {
		return result, err
	}
	if len(live) != len(spec.DeviceIDs) || len(devices) != len(spec.DeviceIDs) {
		return result, ErrOperationTarget
	}
	slices.SortFunc(devices, func(a, b rbacDeviceTarget) int { return cmp.Compare(a.id, b.id) })
	org, err := readOperationOrganization(ctx, tx, devices)
	if err != nil {
		return result, err
	}
	for i := range live {
		t := &live[i]
		var projects, nodes []string
		for project, member := range org.memberships[t.Policy.DeviceID] {
			for depth := 0; depth <= len(member.Path); depth++ {
				id := OrganizationNodeID(project, member.Path[:depth])
				entry := org.nodes[id]
				if entry == nil || !entry.node.PolicyBindable {
					continue
				}
				projects, nodes = append(projects, project), append(nodes, id)
				if depth == len(member.Path) {
					t.Policy.Nodes = append(t.Policy.Nodes, id)
				} else {
					t.Policy.Ancestors = append(t.Policy.Ancestors, id)
				}
			}
		}
		stamp, proved, err := commandPlacementStamp(ctx, tx, t.Policy.DeviceID, projects, nodes)
		if err != nil {
			return result, err
		}
		if !proved {
			return result, ErrOperationTarget
		}
		t.Placement = sha256.Sum256([]byte(stamp))
		t.Policy.Nodes = sortedOperationStrings(t.Policy.Nodes)
		t.Policy.Ancestors = sortedOperationStrings(t.Policy.Ancestors)
	}
	return operationTargetContext{devices, org, live}, nil
}

func (t operationTargetContext) ready() bool {
	for _, target := range t.live {
		if !target.online || target.EnrollmentID == 0 {
			return false
		}
	}
	return true
}

// Excluded domain rows still participate in the frozen roster, policy and
// visibility checks. A target with no effect slot need not be online.
func (t operationTargetContext) readyForEffects(verb OperationVerb, slots []operationEffectSlot) bool {
	if verb != OperationOTAStage && verb != OperationConfigConfirm {
		return t.ready()
	}
	executable := make(map[string]bool, len(slots))
	for _, slot := range slots {
		executable[slot.DeviceID] = true
	}
	for _, target := range t.live {
		if executable[target.Policy.DeviceID] && (!target.online || target.EnrollmentID == 0) {
			return false
		}
	}
	return true
}

func (t operationTargetContext) policyTargets() []OperationPolicyTarget {
	out := make([]OperationPolicyTarget, 0, len(t.live))
	for _, row := range t.live {
		out = append(out, row.Policy)
	}
	return out
}

func (t operationTargetContext) seal() ([][]byte, [32]byte, error) {
	raw := make([][]byte, 0, len(t.live))
	hash := sha256.New()
	for _, target := range t.live {
		b, err := json.Marshal(target.operationTargetSnapshot)
		if err != nil {
			return nil, [32]byte{}, err
		}
		raw = append(raw, b)
		digest := sha256.Sum256(b)
		hash.Write([]byte(hex.EncodeToString(digest[:])))
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return raw, result, nil
}

func readOperationFence(ctx context.Context, tx *sql.Tx) (int64, int64, bool, error) {
	var version, emergency int64
	var readOnly bool
	err := tx.QueryRowContext(ctx, `SELECT authz_version,emergency_read_only,
		COALESCE((SELECT max(policy_version) FROM iam.rbac_audit WHERE operation='rbac.emergency_read_only.set'),0)
		FROM iam.rbac_authority WHERE id=1`).Scan(&version, &readOnly, &emergency)
	return version, emergency, readOnly, err
}

func operationEarliest(first time.Time, bounds ...time.Time) time.Time {
	for _, b := range bounds {
		if !b.IsZero() && b.Before(first) {
			first = b
		}
	}
	return first
}

func operationSnapshotFor(ctx context.Context, tx *sql.Tx, adapter operationEffectAdapter, actor operationActor, spec operationSpec, targets operationTargetContext) (operationSnapshot, int64, error) {
	authz, emergency, readOnly, err := readOperationFence(ctx, tx)
	if err != nil {
		return operationSnapshot{}, 0, err
	}
	if readOnly {
		return operationSnapshot{}, 0, ErrOperationDenied
	}
	auth, err := operationAuthority(ctx, tx, actor, operationInitiatorActions(spec), targets.devices, targets.org)
	if err != nil {
		return operationSnapshot{}, 0, err
	}
	if err := checkOperationSource(ctx, tx, actor, spec); err != nil {
		return operationSnapshot{}, 0, err
	}
	policy, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return operationSnapshot{}, 0, err
	}
	result, err := EvaluateOperationPolicy(policy, spec.Verb, targets.policyTargets())
	if err != nil {
		return operationSnapshot{}, 0, err
	}
	evidence, err := adapter.evidence(ctx, tx, actor, spec)
	if err != nil {
		return operationSnapshot{}, 0, err
	}
	if !validOperationSlots(spec.DeviceIDs, evidence.Slots) {
		return operationSnapshot{}, 0, ErrOperationInvalid
	}
	if !targets.readyForEffects(spec.Verb, evidence.Slots) {
		return operationSnapshot{}, 0, ErrOperationTarget
	}
	_, digest, err := targets.seal()
	return operationSnapshot{spec, result, evidence, digest, auth, emergency}, authz, err
}

func validOperationSlots(devices []string, slots []operationEffectSlot) bool {
	if len(slots) == 0 || len(slots) > maxOperationTargets*4 {
		return false
	}
	valid := make(map[string]bool, len(devices))
	for _, id := range devices {
		valid[id] = true
	}
	seen := make(map[operationEffectSlot]bool, len(slots))
	for _, slot := range slots {
		if !valid[slot.DeviceID] || !validOperationText(slot.Slot, 256) || seen[slot] {
			return false
		}
		seen[slot] = true
	}
	return true
}

func operationTargetLock(ctx context.Context, tx *sql.Tx, ids []string) error {
	err := lockDeviceEffectRows(ctx, tx, ids, false)
	if errors.Is(err, ErrOTANotFound) {
		return ErrOperationTarget
	}
	return err
}
