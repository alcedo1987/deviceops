package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
)

func (s *PGStore) createJarvisAgentInterruptTx(ctx context.Context, tx *sql.Tx, scope JarvisAgentDraftContext, draft JarvisAgentDraft) (JarvisAgentGovernanceLink, error) {
	var empty JarvisAgentGovernanceLink
	reason := strings.TrimSpace(draft.Reason)
	if draft.Kind != JarvisRecoveryReboot || !utf8.ValidString(reason) || reason == "" || len(reason) > 280 ||
		strings.ContainsFunc(reason, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) ||
		len(draft.EvidenceRefs) == 0 || len(draft.EvidenceRefs) > 8 || device.IsTaskLabDevice(scope.DeviceID) {
		return empty, ErrJarvisInput
	}
	allowed := make(map[string]bool, len(scope.ApprovedEvidenceRefs))
	for _, ref := range scope.ApprovedEvidenceRefs {
		allowed[ref] = true
	}
	for _, ref := range draft.EvidenceRefs {
		if !allowed[ref] || ref == "" || len(ref) > 128 {
			return empty, ErrJarvisInput
		}
		delete(allowed, ref)
	}
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM jarvis.runs r JOIN jarvis.threads t ON t.id=r.thread_id
		JOIN fleet.devices d ON d.id=r.target_device_id JOIN fleet.device_enrollments e ON e.device_id=d.id AND e.status='active'
		WHERE r.id=$1 AND t.id=$2 AND t.owner_user_id=$3 AND t.deleted_at IS NULL AND t.archived_at IS NULL
		  AND r.intent='draft_recovery' AND r.target_device_id=$4 AND r.state='INVESTIGATING'
		  AND r.deadline>clock_timestamp())`, scope.RunID, scope.ThreadID, scope.Actor.UserID, scope.DeviceID).Scan(&valid)
	if err != nil {
		return empty, err
	}
	if !valid {
		return empty, ErrJarvisConflict
	}
	job, err := createJarvisRecoveryTx(ctx, tx, scope.DeviceID, draft.Kind, reason, scope.Actor.UserID, 15*time.Minute, draft.EvidenceRefs)
	if err != nil {
		return empty, err
	}
	incidentID := uuid.NewString()
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.incidents
		(id,device_id,title,summary,created_by,updated_by,recovery_id)
		VALUES ($1,$2,$3,$4,$5,$5,$6)`, incidentID, scope.DeviceID, "Agent 调查起草的恢复提案", reason, scope.Actor.UserID, job.ID)
	if err != nil {
		return empty, err
	}
	return JarvisAgentGovernanceLink{IncidentID: incidentID, RecoveryID: job.ID, InterruptRevision: scope.Revision}, nil
}

// Callers already have access to the governance entity. This answer does not
// expose a thread identifier and remains true after its thread is soft deleted.
func (s *PGStore) JarvisAgentGovernanceOrigin(ctx context.Context, entityType, id string) (bool, error) {
	var column string
	switch entityType {
	case "incident":
		column = "incident_id"
	case "recovery":
		column = "recovery_id"
	default:
		return false, ErrJarvisInput
	}
	var linked bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jarvis.governance_links WHERE `+column+`=$1)`, id).Scan(&linked)
	return linked, err
}
