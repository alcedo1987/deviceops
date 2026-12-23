package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

// JarvisRemoteSelectionActive rechecks the latest completed remote turn under
// current query and remote authority. Only the returned boolean leaves storage.
func (s *PGStore) JarvisRemoteSelectionActive(ctx context.Context, actor JarvisAgentActor, threadID string, ordinal int64, allowClarify bool) (bool, error) {
	turn, _, err := s.activeJarvisRemoteSelection(ctx, actor, threadID, ordinal, allowClarify)
	return err == nil && turn.ID != "", err
}

// JarvisRemoteSelectionPlan restricts the latest stored selection to one
// target while preserving every constraint needed by the reporting reader.
func (s *PGStore) JarvisRemoteSelectionPlan(ctx context.Context, actor JarvisAgentActor, threadID string, ordinal int64,
	deviceID string,
) (string, jarvisquery.AuthzQueryPlan, error) {
	turn, scope, err := s.activeJarvisRemoteSelection(ctx, actor, threadID, ordinal, false)
	if err != nil {
		return "", jarvisquery.AuthzQueryPlan{}, err
	}
	if turn.ID == "" {
		return "", jarvisquery.AuthzQueryPlan{}, ErrJarvisAgentConflict
	}
	query := *turn.Query
	for _, filter := range query.Filters {
		if filter.Field == "device_id" {
			if filter.Value != deviceID {
				return "", jarvisquery.AuthzQueryPlan{}, ErrJarvisAgentConflict
			}
			plan, err := jarvisquery.NewPlan(query, scope)
			return turn.ID, plan, err
		}
	}
	query.Filters = append(query.Filters, jarvisquery.Filter{Field: "device_id", Op: "eq", Value: deviceID})
	plan, err := jarvisquery.NewPlan(query, scope)
	if errors.Is(err, jarvisquery.ErrInvalidPlan) {
		return "", jarvisquery.AuthzQueryPlan{}, ErrJarvisAgentConflict
	}
	return turn.ID, plan, err
}

func (s *PGStore) activeJarvisRemoteSelection(ctx context.Context, actor JarvisAgentActor, threadID string, ordinal int64,
	allowClarify bool,
) (JarvisConsoleTurn, jarvisquery.Scope, error) {
	var turn JarvisConsoleTurn
	var scope jarvisquery.Scope
	if !canonicalAccountUUID(threadID) || ordinal < 1 || ordinal > jarvisConsoleMaxJSNumber {
		return turn, scope, ErrJarvisAgentInvalid
	}
	tx, current, err := s.readJarvisConsoleTx(ctx, actor, threadID)
	if err != nil {
		return turn, scope, err
	}
	defer tx.Rollback()
	var latest bool
	err = tx.QueryRowContext(ctx, `SELECT next_ordinal=$2::bigint+1 AND archived_at IS NULL AND deleted_at IS NULL
		FROM jarvis.threads WHERE id=$1`, threadID, ordinal).Scan(&latest)
	if err != nil || !latest {
		return turn, scope, err
	}
	stored, err := jarvisConsoleTurnAt(ctx, tx, threadID, ordinal)
	if errors.Is(err, sql.ErrNoRows) {
		return turn, scope, nil
	}
	if err != nil {
		return turn, scope, err
	}
	candidate, err := stored.presentationWithLatest(ctx, tx, current, 0)
	if err != nil {
		return turn, scope, err
	}
	if candidate.Masked || candidate.Status != "completed" || candidate.Query == nil || !candidate.Query.RemoteSelection ||
		(candidate.Kind != "remote_select" && !(allowClarify && candidate.Kind == "clarify")) {
		return turn, scope, nil
	}
	return candidate, current.scope, tx.Commit()
}
