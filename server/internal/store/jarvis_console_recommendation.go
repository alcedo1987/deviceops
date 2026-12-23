package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

type jarvisConsoleCollectionsKey struct{}

// WithJarvisConsoleCollections enables new collection sources and derived
// actions. Existing V2 sources are always read and checked, including rollback.
func WithJarvisConsoleCollections(ctx context.Context, enabled bool) context.Context {
	return context.WithValue(ctx, jarvisConsoleCollectionsKey{}, enabled)
}

func jarvisConsoleCollectionsEnabled(ctx context.Context) bool {
	enabled, _ := ctx.Value(jarvisConsoleCollectionsKey{}).(bool)
	return enabled
}

func (in JarvisConsoleTurnInput) validRecommendation() bool {
	if in.RecommendationID == "" {
		return true
	}
	if in.Kind != "query" || in.ParentOrdinal <= 0 || in.Text != "" || in.OptionID != "" ||
		!jarvisquery.IsDeviceRecommendationID(in.RecommendationID) {
		return false
	}
	if len(in.Parameters) == 0 {
		return true
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(in.Parameters, &fields) != nil || fields == nil {
		return false
	}
	for _, name := range []string{"option_id", "clear_field", "requery", "organization"} {
		if _, exists := fields[name]; exists {
			return false
		}
	}
	return true
}

func (s storedJarvisConsoleTurn) storedExplanationRecommendations() []jarvisquery.DeviceRecommendation {
	if _, ok := s.explanationSourceOrdinal(); !ok {
		return nil
	}
	var display struct {
		Explanation *struct {
			Recommendations []jarvisquery.DeviceRecommendation `json:"recommendations"`
		} `json:"explanation"`
	}
	if json.Unmarshal(s.meta.Display, &display) != nil || display.Explanation == nil || len(display.Explanation.Recommendations) > 2 {
		return nil
	}
	actions := display.Explanation.Recommendations
	for i, action := range actions {
		if label := jarvisquery.DeviceRecommendationLabel(action.ID); label == "" || action.Label != label || i > 0 && action.ID == actions[0].ID {
			return nil
		}
	}
	return actions
}

func (s storedJarvisConsoleTurn) hasRecommendations() bool {
	return len(s.storedExplanationRecommendations()) > 0
}

func (s storedJarvisConsoleTurn) pinsExplanationSource(source storedJarvisConsoleTurn, current jarvisConsoleAuthorization) bool {
	_, _, ok := source.collectionContextTurn(current)
	return ok && s.meta.Sources.matchesCollection(*source.meta.CollectionClaim)
}

func jarvisConsoleDraftAfter(ctx context.Context, tx *sql.Tx, threadID string, before int64) (int64, error) {
	var ordinal int64
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(after_ordinal),0)
		FROM jarvis.action_drafts WHERE thread_id=$1 AND after_ordinal<$2`, threadID, before).Scan(&ordinal)
	return ordinal, err
}

func jarvisConsoleCanRecommend(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization, threadID string) bool {
	writer := current.threadAuthority
	if writer.action == "agent.thread.write" {
		return true
	}
	var err error
	writer.rbac, err = ReadRBACNodeProjectionTx(ctx, tx, writer.actor.UserID, "agent.thread.write")
	if err != nil || !writer.rbac.Allowed() || writer.rbac.Version != current.version {
		return false
	}
	// A scoped write grant must also cover this owner's thread targets.
	_, err = jarvisAgentThreadTx(ctx, tx, writer, threadID, false)
	return err == nil
}

func (s storedJarvisConsoleTurn) presentationWithRecommendations(ctx context.Context, tx *sql.Tx, threadID string,
	current jarvisConsoleAuthorization, latest int64,
) (JarvisConsoleTurn, error) {
	turn, err := s.presentationWithLatest(ctx, tx, current, latest)
	if err != nil || turn.Masked || turn.Status != "completed" {
		return turn, err
	}
	s.projectFeedback(ctx, tx, threadID, current, latest > 0, &turn)
	enabled := jarvisConsoleCollectionsEnabled(ctx)
	sourceOrdinal, isExplanation := s.explanationSourceOrdinal()
	recommendations := s.storedExplanationRecommendations()
	if !isExplanation && enabled {
		item, sources, ok := s.collectionContextTurn(current)
		if ok {
			switch err := sources.recheck(ctx, tx, current); err {
			case nil:
				recommendations = jarvisquery.ProjectDeviceRecommendations(item)
			case ErrJarvisDatasetForbidden, ErrRBACPolicyUnavailable:
				// Keep the authorized historical card when only reuse is forbidden.
			default:
				return JarvisConsoleTurn{}, err
			}
		}
		if len(recommendations) > 0 {
			display := make(map[string]json.RawMessage)
			if len(turn.Display) != 0 && json.Unmarshal(turn.Display, &display) != nil {
				return turn, nil
			}
			if display == nil {
				display = make(map[string]json.RawMessage)
			}
			display["recommendations"], _ = json.Marshal(recommendations)
			turn.Display, _ = json.Marshal(display)
			sourceOrdinal = turn.Ordinal
		}
	}
	if len(recommendations) == 0 {
		return turn, nil
	}
	active := false
	if enabled && turn.Ordinal == latest && jarvisConsoleCanRecommend(ctx, tx, current, threadID) {
		draft, err := jarvisConsoleDraftAfter(ctx, tx, threadID, latest+1)
		if err != nil {
			return JarvisConsoleTurn{}, err
		}
		active = sourceOrdinal > draft
	}
	turn.RecommendationActive = &active
	return turn, nil
}

type jarvisConsoleRecommendedQuery struct {
	query        jarvisquery.Query
	label        string
	sources      *jarvisConsoleDependencies
	organization *jarvisquery.Organization
}

func resolveJarvisConsoleRecommendation(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization,
	thread JarvisAgentThread, ordinal int64, in JarvisConsoleTurnInput,
) (jarvisConsoleRecommendedQuery, error) {
	var out jarvisConsoleRecommendedQuery
	parent, err := jarvisConsoleTurnAt(ctx, tx, thread.ID, in.ParentOrdinal)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrJarvisAgentNotFound
	}
	if err != nil {
		return out, err
	}
	if err := parent.datasetError(current); err != nil {
		return out, err
	}
	if err := parent.meta.Sources.recheck(ctx, tx, current); err != nil {
		return out, err
	}
	visible, err := parent.presentationWithLatest(ctx, tx, current, 0)
	if err != nil {
		return out, err
	}
	if visible.Masked {
		return out, ErrJarvisDatasetForbidden
	}
	if parent.turn.Status != "completed" {
		return out, ErrJarvisAgentConflict
	}

	source := parent
	sourceOrdinal, isExplanation := parent.explanationSourceOrdinal()
	if isExplanation {
		if !parent.meta.Sources.provesCollection(sourceOrdinal) {
			return out, ErrJarvisDatasetForbidden
		}
		source, err = jarvisConsoleTurnAt(ctx, tx, thread.ID, sourceOrdinal)
		if errors.Is(err, sql.ErrNoRows) {
			return out, ErrJarvisDatasetForbidden
		}
		if err != nil {
			return out, err
		}
	}
	if source.visible(current).Masked {
		return out, ErrJarvisDatasetForbidden
	}
	item, dependencies, ok := source.collectionContextTurn(current)
	if isExplanation || source.meta.CollectionClaim != nil {
		if !ok {
			return out, ErrJarvisDatasetForbidden
		}
		if err := dependencies.recheck(ctx, tx, current); err != nil {
			return out, err
		}
	}
	if thread.Archived || in.ParentOrdinal != ordinal-1 || !jarvisConsoleCollectionsEnabled(ctx) {
		return out, ErrJarvisAgentConflict
	}
	draft, err := jarvisConsoleDraftAfter(ctx, tx, thread.ID, ordinal)
	if err != nil {
		return out, err
	}
	if source.turn.Ordinal <= draft {
		return out, ErrJarvisAgentConflict
	}
	if !ok {
		return out, ErrJarvisAgentInvalid
	}

	publications := jarvisquery.ProjectDeviceRecommendations(item)
	if isExplanation {
		publications = parent.storedExplanationRecommendations()
	}
	if !slices.ContainsFunc(publications, func(action jarvisquery.DeviceRecommendation) bool { return action.ID == in.RecommendationID }) {
		return out, ErrJarvisAgentInvalid
	}
	query, ok := buildJarvisConsoleRecommendation(*item.Query, in.RecommendationID)
	if !ok {
		return out, ErrJarvisAgentInvalid
	}
	plan, err := jarvisquery.NewPlan(query, current.scope)
	if err != nil {
		return out, ErrJarvisDatasetForbidden
	}
	if isExplanation {
		dependencies, err = dependencies.merge(parent.meta.Sources)
		if err != nil {
			return out, err
		}
	}
	return jarvisConsoleRecommendedQuery{
		query: plan.Query(), label: jarvisquery.DeviceRecommendationLabel(in.RecommendationID),
		sources: dependencies, organization: item.Organization,
	}, nil
}

func buildJarvisConsoleRecommendation(source jarvisquery.Query, id string) (jarvisquery.Query, bool) {
	query := source
	query.Filters = slices.Clone(source.Filters)
	query.GroupBy = nil
	query.Action = jarvisquery.List
	query.Limit = jarvisquery.DefaultLimit
	switch id {
	case jarvisquery.RecommendationDeviceList:
	case jarvisquery.RecommendationUnknownPlatformList:
		if index := slices.IndexFunc(query.Filters, func(f jarvisquery.Filter) bool { return f.Field == "platform" }); index >= 0 {
			if query.Filters[index].Value != "unknown" {
				return jarvisquery.Query{}, false
			}
		} else {
			query.Filters = append(query.Filters, jarvisquery.Filter{Field: "platform", Op: "eq", Value: "unknown"})
		}
	case jarvisquery.RecommendationDeviceListMore:
		if source.Action != jarvisquery.List || source.Limit >= jarvisquery.MaxLimit {
			return jarvisquery.Query{}, false
		}
		query.Limit = jarvisquery.MaxLimit
	case jarvisquery.RecommendationDeviceStatusSummary:
		query.Action = jarvisquery.Aggregate
		query.GroupBy = []string{"status"}
	default:
		return jarvisquery.Query{}, false
	}
	return query, true
}
