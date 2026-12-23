package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func configPreviewParameter(v store.TerminalConfigParameter) any {
	switch {
	case v.Text != nil:
		return *v.Text
	case v.Number != nil:
		return *v.Number
	default:
		return nil
	}
}

func (srv *Server) configPreviewView(ctx context.Context, actor store.TerminalConfigActor, p principal,
	preview store.TerminalConfigPreview) map[string]any {
	spec := preview.Spec
	rows := make([]map[string]any, 0, len(spec.Targets))
	for _, t := range spec.Targets {
		state := t.State
		if state == "QUEUED" {
			state = "READY"
		}
		row := map[string]any{"device_id": t.DeviceID, "platform": t.Platform,
			"status": state, "reason": t.Reason, "baseline_sha256": hex.EncodeToString(t.BaselineSHA256),
			"target_sha256": hex.EncodeToString(t.TargetSHA256), "skipped_keys": t.SkippedKeys}
		if t.State == "QUEUED" && spec.Kind == configKindRuntime {
			before := make(map[string]any, len(t.BaselineParameters))
			for _, v := range t.BaselineParameters {
				before[v.Key] = configPreviewParameter(v)
			}
			params := make([]map[string]any, 0, len(t.Parameters))
			for _, v := range t.Parameters {
				params = append(params, map[string]any{"key": v.Key,
					"before": before[v.Key], "after": configPreviewParameter(v)})
			}
			row["parameters"] = params
		}
		if spec.Kind == configKindBusiness {
			lines, cause := srv.previewBusinessDiff(ctx, actor, p, spec, t)
			row["diff_reason"] = cause
			if cause == "" {
				row["diff"] = lines
				row["diff_baseline_sha256"], row["diff_target_sha256"] = row["baseline_sha256"], row["target_sha256"]
			}
		}
		rows = append(rows, row)
	}
	return map[string]any{"preview_id": preview.ID, "preview_sha256": hex.EncodeToString(preview.RequestSHA256),
		"expires_at": preview.ExpiresAt, "kind": spec.Kind, "task_id": preview.TaskID, "used_at": preview.UsedAt,
		"targets": rows}
}

func (srv *Server) previewBusinessDiff(ctx context.Context, actor store.TerminalConfigActor, p principal,
	spec store.TerminalConfigPreviewSpec, t store.TerminalConfigPreviewTarget) ([]terminalConfigDiffLine, string) {
	if spec.Binding == nil || t.State != "QUEUED" || !terminalConfigDigest(t.BaselineSHA256) {
		return nil, "observation_unavailable"
	}
	fact, err := srv.configDevice(ctx, p, t.DeviceID)
	if err != nil {
		return nil, "original_unavailable"
	}
	targetKey := store.TerminalConfigTargetKey(spec)
	previousID, err := srv.terminalConfig.db.FindTerminalConfigBaselineArtifact(ctx, actor, t.DeviceID, targetKey, t.BaselineSHA256)
	if err != nil || previousID == "" {
		return nil, "baseline_not_approved"
	}
	b := spec.Binding
	old, original, err := srv.configArtifact(ctx, p, previousID, b.Platform, b.RelativePath, fact.labels)
	if err != nil {
		return nil, "original_unavailable"
	}
	fresh, candidate, err := srv.configArtifact(ctx, p, spec.ArtifactID, b.Platform, b.RelativePath, fact.labels)
	if err != nil || !bytes.Equal(decodeConfigSHA(fresh.SHA256), t.TargetSHA256) {
		return nil, "original_unavailable"
	}
	return terminalConfigTextDiff(t.BaselineSHA256, decodeConfigSHA(old.SHA256), t.TargetSHA256, original, candidate)
}

func writeConfigTargets(w http.ResponseWriter, page store.TerminalConfigTargetPage, writable bool,
	q store.TerminalConfigListQuery, err error) {
	if err != nil {
		writeConfigError(w, err)
		return
	}
	items := make([]map[string]any, 0, len(page.Items))
	for _, t := range page.Items {
		canRollback := writable && t.CanRollback && t.RollbackUntil != nil && time.Now().Before(*t.RollbackUntil)
		items = append(items, map[string]any{
			"device_id": t.DeviceID, "state": t.State, "phase": t.Phase, "reason": t.Reason, "error_code": t.ErrorCode,
			"row_version": strconv.FormatUint(t.RowVersion, 10), "can_rollback": canRollback,
			"original_command_id": t.OriginalCommandID, "attempt_id": t.AttemptID, "updated_at": t.UpdatedAt,
			"baseline_sha256": hex.EncodeToString(t.BaselineSHA256), "target_sha256": hex.EncodeToString(t.TargetSHA256),
			"backup_sha256": hex.EncodeToString(t.BackupSHA256), "observed_sha256": hex.EncodeToString(t.ObservedSHA256),
			"rollback_until": t.RollbackUntil,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": page.Total, "page": q.Page, "page_size": q.PageSize})
}

func writeConfigAudit(w http.ResponseWriter, page store.TerminalConfigAuditPage, q store.TerminalConfigListQuery, err error) {
	if err != nil {
		writeConfigError(w, err)
		return
	}
	items := make([]map[string]any, 0, len(page.Items))
	for _, a := range page.Items {
		items = append(items, map[string]any{
			"audit_id": strconv.FormatInt(a.ID, 10), "device_id": a.DeviceID, "attempt_id": a.AttemptID,
			"actor_kind": a.ActorKind, "actor_id": a.ActorID, "action": a.Action, "reason": a.Reason,
			"before_state": a.BeforeState, "after_state": a.AfterState, "occurred_at": a.OccurredAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": page.Total, "page": q.Page, "page_size": q.PageSize})
}
