package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
)

// OperationFrozenView exposes whitelisted review evidence. It is deliberately
// separate from operationFrozenSnapshot, which contains credential and device
// enrollment evidence internal to dispatch.
type OperationFrozenView struct {
	ObjectID         string                 `json:"object_id,omitempty"`
	ObjectSHA256     string                 `json:"object_sha256,omitempty"`
	ArtifactID       string                 `json:"artifact_id,omitempty"`
	ArtifactName     string                 `json:"artifact_name,omitempty"`
	ArtifactSHA256   string                 `json:"artifact_sha256,omitempty"`
	BaselineSHA256   string                 `json:"baseline_sha256,omitempty"`
	MaintenanceEnd   time.Time              `json:"maintenance_end,omitzero"`
	ArtifactExpiry   time.Time              `json:"artifact_expires_at,omitzero"`
	BatchCount       *int                   `json:"batch_count,omitempty"`
	Force            *bool                  `json:"force,omitempty"`
	SkipCanary       *bool                  `json:"skip_canary,omitempty"`
	ConfigPath       string                 `json:"config_path,omitempty"`
	ConfigActivation string                 `json:"config_activation,omitempty"`
	RuleHits         []operationRuleHitView `json:"rule_hits,omitempty"`
}

type operationRuleHitView struct {
	ScopeLabel  string `json:"scope_label,omitempty"`
	TargetCount int    `json:"target_count,omitempty"`
}

// OperationTargetChange is a projection of a single C-2 target's frozen
// inspection result. Digests are omitted if the current artifact ACL denies.
type OperationTargetChange struct {
	DeviceID       string `json:"device_id"`
	State          string `json:"state"`
	ReasonCode     string `json:"reason_code,omitempty"`
	BaselineSHA256 string `json:"baseline_sha256,omitempty"`
	TargetSHA256   string `json:"target_sha256,omitempty"`
}

func readFrozenOperationConfig(ctx context.Context, tx *sql.Tx, record operationRecord) (TerminalConfigPreview, bool, error) {
	id := record.snapshot.Spec.ObjectID
	preview, err := scanConfigPreview(tx.QueryRowContext(ctx, `SELECT `+configPreviewColumns+`
		FROM ops.terminal_config_previews WHERE id=$1 AND operation_request_id=$2`, id, record.ID))
	if errors.Is(err, ErrTerminalConfigNotFound) || errors.Is(err, sql.ErrNoRows) {
		return preview, false, nil
	}
	if err != nil {
		return preview, false, err
	}
	evidence := record.snapshot.Evidence
	ok := preview.Spec.Kind == TerminalConfigBusinessKind && preview.Spec.Binding != nil &&
		bytes.Equal(preview.RequestSHA256, evidence.ObjectSHA256[:]) &&
		slices.Equal(configPreviewDeviceIDs(preview.Spec), record.snapshot.Spec.DeviceIDs)
	return preview, ok, nil
}

func readOperationConfigChanges(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) (map[string]OperationTargetChange, error) {
	preview, ok, err := readFrozenOperationConfig(ctx, tx, record)
	if !ok || err != nil {
		return nil, err
	}
	var artifact OperationFrozenView
	if err := readReviewArtifact(ctx, tx, actor, preview.Spec.ArtifactID, record.snapshot.Evidence, &artifact); err != nil {
		return nil, err
	}
	out := make(map[string]OperationTargetChange, len(preview.Spec.Targets))
	for _, target := range preview.Spec.Targets {
		row := OperationTargetChange{DeviceID: target.DeviceID, State: "unavailable"}
		switch target.State {
		case "QUEUED":
			row.State = "eligible"
			if artifact.ArtifactSHA256 != "" && len(target.BaselineSHA256) == 32 &&
				hex.EncodeToString(target.TargetSHA256) == artifact.ArtifactSHA256 {
				row.BaselineSHA256 = hex.EncodeToString(target.BaselineSHA256)
				row.TargetSHA256 = artifact.ArtifactSHA256
			}
		case "SKIPPED_SCOPE":
			row.State = "skipped_scope"
		case "SKIPPED_UNSUPPORTED":
			row.State = "skipped_unsupported"
		case "EXPIRED":
			row.State = "inspection_unavailable"
		}
		switch target.Reason {
		case "capability_unavailable", "profile_not_applicable", "artifact_not_applicable",
			"inspect_unavailable", "current_file_unavailable":
			row.ReasonCode = target.Reason
		}
		out[target.DeviceID] = row
	}
	return out, nil
}

type OperationDomainReceiptView struct {
	Available    int    `json:"available"`
	Reserved     int    `json:"reserved"`
	Closed       int    `json:"closed"`
	Unknown      int    `json:"unknown"`
	ConfigTaskID string `json:"config_task_id,omitempty"`
}

func reviewEvidenceDigest(raw [32]byte) string {
	if raw == ([32]byte{}) {
		return ""
	}
	return hex.EncodeToString(raw[:])
}

func readOperationReviewDetail(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord, out *OperationView) error {
	spec, evidence := record.snapshot.Spec, record.snapshot.Evidence
	own := record.initiator.user == actor.user && record.initiator.generation.Equal(actor.generation)
	summary := &OperationFrozenView{ObjectSHA256: reviewEvidenceDigest(evidence.ObjectSHA256),
		BaselineSHA256: reviewEvidenceDigest(evidence.BaselineSHA256), MaintenanceEnd: evidence.MaintenanceEnd}
	out.Frozen = summary
	var fileID string
	switch out.Kind {
	case OperationReboot:
		in, err := readRebootOperationInput(spec)
		if err != nil {
			return err
		}
		summary.Force = &in.Force
	case OperationRelease:
		in, err := decodeReleaseOperationInput(spec)
		if err != nil {
			return err
		}
		summary.ObjectID = spec.ObjectID
		if spec.Verb != OperationReleaseAttend {
			batches := make(map[string]bool)
			for _, slot := range evidence.Slots {
				if strings.HasPrefix(slot.Slot, "release.batch:") {
					batches[slot.Slot] = true
				}
			}
			count := len(batches)
			summary.BatchCount, summary.SkipCanary = &count, &in.SkipCanary
		}
		err = tx.QueryRowContext(ctx, `SELECT file_id::text FROM delivery.release_tasks WHERE task_id=$1`, spec.ObjectID).Scan(&fileID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	case OperationOTA:
		in, err := decodeOTAOperationInput(spec)
		if err != nil {
			return err
		}
		fileID = in.FileID
		if spec.Verb != OperationOTAStage {
			summary.ObjectID = spec.ObjectID
			job, _, err := otaLoadJob(ctx, tx, spec.ObjectID, false)
			if err != nil {
				return operationOTAError(err)
			}
			_, file, err := otaLoadArtifact(ctx, tx, job.ArtifactID, false)
			if err != nil {
				return operationOTAError(err)
			}
			fileID = file.FileID
		}
	case OperationConfig:
		preview, ok, err := readFrozenOperationConfig(ctx, tx, record)
		if err != nil {
			return err
		}
		if ok {
			summary.ConfigPath = preview.Spec.Binding.RelativePath
			summary.ConfigActivation = preview.Spec.Binding.Action
			fileID = preview.Spec.ArtifactID
		}
	}
	if fileID != "" {
		if err := readReviewArtifact(ctx, tx, actor, fileID, evidence, summary); err != nil {
			return err
		}
	}
	if len(record.snapshot.Policy.Matches) != 0 {
		hits, err := readOperationRuleHits(ctx, tx, actor, record.snapshot.Policy)
		if err != nil {
			return err
		}
		summary.RuleHits = hits
	}
	receipt := &OperationDomainReceiptView{}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state='queued'),
		count(*) FILTER (WHERE state='claimed'), count(*) FILTER (WHERE state IN ('cancelled','succeeded','failed')),
		count(*) FILTER (WHERE state='unknown') FROM ops.operation_permits WHERE request_id=$1`, record.ID).
		Scan(&receipt.Available, &receipt.Reserved, &receipt.Closed, &receipt.Unknown); err != nil {
		return err
	}
	if own && out.Kind == OperationConfig {
		err := tx.QueryRowContext(ctx, `SELECT b.config_task_id::text FROM ops.operation_domain_bindings b
			JOIN ops.terminal_config_tasks t ON t.id=b.config_task_id
			WHERE b.request_id=$1 AND t.actor_id=$2`, record.ID, actor.user).Scan(&receipt.ConfigTaskID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	out.DomainReceipt = receipt
	err := tx.QueryRowContext(ctx, `SELECT reason FROM ops.operation_decisions WHERE request_id=$1`, record.ID).Scan(&out.DecisionReason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func readReviewArtifact(ctx context.Context, tx *sql.Tx, actor operationActor, fileID string, evidence operationDomainEvidence, view *OperationFrozenView) error {
	scope, err := ReadRBACNodeProjectionTx(ctx, tx, actor.user, "file.read")
	if err != nil {
		return err
	}
	if !scope.Allowed() {
		return nil
	}
	file, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id=$1`, fileID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil || file == nil {
		return err
	}
	raw := reviewEvidenceDigest(evidence.ArtifactSHA256)
	if raw == "" || raw != file.SHA256 || !FileCatalogScopeForRBAC(scope).Allows(*file) {
		return nil
	}
	view.ArtifactID, view.ArtifactName, view.ArtifactSHA256 = file.FileID, file.FileName, raw
	view.ArtifactExpiry = evidence.ArtifactExpiresAt
	return nil
}

func readOperationRuleHits(ctx context.Context, tx *sql.Tx, actor operationActor, result OperationPolicyResult) ([]operationRuleHitView, error) {
	policy, err := readOperationPolicyAt(ctx, tx, result.PolicyVersion)
	if err != nil {
		return nil, err
	}
	var organization organizationSnapshot
	hits := make([]operationRuleHitView, 0, len(result.Matches))
	restricted := false
	for _, match := range result.Matches {
		index := slices.IndexFunc(policy.Rules, func(rule OperationPolicyRule) bool { return rule.ID == match.RuleID })
		if index < 0 {
			return nil, ErrOperationDenied
		}
		rule := policy.Rules[index]
		hit := operationRuleHitView{TargetCount: len(match.DeviceIDs)}
		switch rule.Scope {
		case OperationGlobal:
			hit.ScopeLabel = "全局规则"
		case OperationDeviceNode:
			allowed, err := operationNodeReadable(ctx, tx, actor, rule)
			if err != nil {
				return nil, err
			}
			if !allowed {
				restricted = true
				continue
			}
			if organization.nodes == nil {
				organization, err = readOperationOrganization(ctx, tx, nil)
				if err != nil {
					return nil, err
				}
			}
			if node := organization.nodes[rule.NodeID]; node != nil {
				hit.ScopeLabel = "组织节点 · " + node.node.Name
			}
		case OperationProtectedSet:
			index := slices.IndexFunc(policy.Sets, func(set OperationProtectionSet) bool { return set.ID == rule.ProtectionSetID })
			if index < 0 {
				return nil, ErrOperationDenied
			}
			set := policy.Sets[index]
			allowed := true
			for _, member := range set.Members {
				allowed, err = operationMemberReadable(ctx, tx, actor, member)
				if err != nil {
					return nil, err
				}
				if !allowed {
					break
				}
			}
			if !allowed {
				restricted = true
				continue
			}
			hit.ScopeLabel = "保护集 · " + set.Name
		}
		hits = append(hits, hit)
	}
	if restricted {
		hits = append(hits, operationRuleHitView{})
	}
	return hits, nil
}
