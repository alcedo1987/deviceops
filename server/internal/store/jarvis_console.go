package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/google/uuid"
)

var ErrJarvisDatasetForbidden = errors.New("Jarvis dataset not authorized")

const (
	JarvisDatasetForbidden   = "DATASET_FORBIDDEN"
	JarvisDatasetUnavailable = "UNAVAILABLE"
)

type JarvisConsoleTurnInput struct {
	RequestID        string
	Text             string
	Kind             string
	ParentOrdinal    int64
	Parameters       json.RawMessage
	OptionID         string `json:",omitempty"`
	RecommendationID string `json:",omitempty"`
}

type JarvisConsoleCompletion struct {
	Kind, Status, DatasetID, Action, AuditStatus string
	Query                                        *jarvisquery.Query
	Result, Display, TokenUsage                  json.RawMessage
	Planner                                      jarvisquery.PlannerAudit
	ObservedAt                                   *time.Time
	Elapsed                                      time.Duration
	RequiresRemote                               bool
	DatasetFailure                               string
	Clarification                                *jarvisquery.Clarification
	ClarificationReply                           bool
	Sources                                      JarvisConsoleSources
	ContextDeviceIDs                             []string
	CollectionCapture                            JarvisConsoleCollectionCapture
	Observation                                  *jarvisquery.ObservationV1
}

type JarvisConsoleTurn struct {
	ID                   string                     `json:"id"`
	Ordinal              int64                      `json:"ordinal"`
	ParentOrdinal        int64                      `json:"parent_ordinal,omitempty"`
	Kind                 string                     `json:"turn_kind"`
	Status               string                     `json:"status"`
	UserInput            string                     `json:"user_input,omitempty"`
	Query                *jarvisquery.Query         `json:"normalized_query,omitempty"`
	DatasetID            string                     `json:"dataset_id,omitempty"`
	Result               json.RawMessage            `json:"result_payload,omitempty"`
	Display              json.RawMessage            `json:"display,omitempty"`
	ObservedAt           *time.Time                 `json:"observed_at,omitempty"`
	RunID                string                     `json:"run_id,omitempty"`
	CreatedAt            time.Time                  `json:"created_at"`
	CompletedAt          *time.Time                 `json:"completed_at,omitempty"`
	Masked               bool                       `json:"masked,omitempty"`
	ClarificationActive  bool                       `json:"clarification_active,omitempty"`
	RecommendationActive *bool                      `json:"recommendation_active,omitempty"`
	FeedbackAllowed      *bool                      `json:"feedback_allowed,omitempty"`
	FeedbackValue        string                     `json:"feedback_value,omitempty"`
	Observation          *jarvisquery.ObservationV1 `json:"-"`
	ObservationDiscarded bool                       `json:"-"`
	DatasetFailure       string                     `json:"-"`
	ClarificationReply   bool                       `json:"-"`
}

type JarvisConsoleAdmission struct {
	Turn                       JarvisConsoleTurn
	Previous                   *JarvisConsoleTurn
	PreviousSources            JarvisConsoleSources
	Replay                     bool
	Scope                      jarvisquery.Scope
	AllowRemote                bool
	ClarificationQuery         *jarvisquery.Query
	RecommendationQuery        *jarvisquery.Query
	RecommendationOrganization *jarvisquery.Organization
	Sources                    JarvisConsoleSources
}

type JarvisConsoleTurnPage struct {
	Items      []JarvisConsoleTurn `json:"items"`
	NextBefore int64               `json:"next_before,omitempty"`
}

type jarvisConsoleDisclosureKey struct{}
type jarvisConsoleRemoteKey struct{}

// WithJarvisConsoleRemoteAuthority can narrow the store's remote projection
// after an independent native remote gateway check.
func WithJarvisConsoleRemoteAuthority(ctx context.Context, allowed bool) context.Context {
	return context.WithValue(ctx, jarvisConsoleRemoteKey{}, allowed)
}

type JarvisConsoleModuleAccess struct {
	Allowed, Unavailable bool
}

type jarvisConsoleModuleKey struct{}
type jarvisConsoleModules struct{ release, monitor JarvisConsoleModuleAccess }

func WithJarvisConsoleModules(ctx context.Context, release, monitor JarvisConsoleModuleAccess) context.Context {
	return context.WithValue(ctx, jarvisConsoleModuleKey{}, jarvisConsoleModules{release, monitor})
}

type jarvisConsoleDisclosure struct{ device, organization bool }

func WithJarvisConsoleDisclosure(ctx context.Context, device, organization bool) context.Context {
	return context.WithValue(ctx, jarvisConsoleDisclosureKey{}, jarvisConsoleDisclosure{device, organization})
}

// Only one-way fingerprints are persisted. Every disclosure uses the current
// explicit action and selector projection independently of these stamps.
type jarvisConsoleScopeSnapshot struct {
	Device       string `json:"device_authority"`
	Organization string `json:"organization_authority"`
	Remote       string `json:"remote_authority,omitempty"`
	Release      string `json:"release_authority,omitempty"`
	Monitor      string `json:"monitor_authority,omitempty"`
}

type jarvisConsoleMeta struct {
	jarvisquery.PlannerAudit
	Scope              jarvisConsoleScopeSnapshot    `json:"scope_snapshot"`
	Display            json.RawMessage               `json:"display,omitempty"`
	Organization       bool                          `json:"requires_organization,omitempty"`
	RequiresRemote     bool                          `json:"requires_remote,omitempty"`
	RequiresRelease    bool                          `json:"requires_release,omitempty"`
	RequiresMonitor    bool                          `json:"requires_monitor,omitempty"`
	DatasetFailure     string                        `json:"dataset_failure,omitempty"`
	Clarification      *jarvisquery.Clarification    `json:"clarification,omitempty"`
	ClarificationReply bool                          `json:"clarification_reply,omitempty"`
	Withheld           bool                          `json:"withheld,omitempty"`
	Sources            *jarvisConsoleDependencies    `json:"context_sources,omitempty"`
	ContextDeviceIDs   *[]string                     `json:"context_device_ids,omitempty"`
	CollectionClaim    *jarvisConsoleCollectionClaim `json:"collection_claim_v2,omitempty"`
	Observation        json.RawMessage               `json:"observation_v1,omitempty"`
	Feedback           json.RawMessage               `json:"feedback_v1,omitempty"`
}

type jarvisConsoleClarifyDisplay struct {
	Kind    string                            `json:"clarify_kind"`
	Message string                            `json:"message,omitempty"`
	Choices []jarvisquery.ClarificationChoice `json:"choices,omitempty"`
	Options []json.RawMessage                 `json:"options,omitempty"`
}

type parsedJarvisConsoleClarifyDisplay struct {
	jarvisConsoleClarifyDisplay
	fields map[string]json.RawMessage
}

func parseJarvisConsoleClarifyDisplay(raw json.RawMessage) (parsedJarvisConsoleClarifyDisplay, error) {
	var display parsedJarvisConsoleClarifyDisplay
	if len(raw) == 0 {
		return display, nil
	}
	if err := json.Unmarshal(raw, &display.jarvisConsoleClarifyDisplay); err != nil {
		return display, err
	}
	err := json.Unmarshal(raw, &display.fields)
	return display, err
}

type jarvisConsoleAuthorization struct {
	threadAuthority                        jarvisAgentAuthority
	version                                int64
	snapshot                               jarvisConsoleScopeSnapshot
	scope                                  jarvisquery.Scope
	organization, remote, release, monitor RBACNodeProjection
	releaseUnavailable, monitorUnavailable bool
}

func jarvisConsoleVersion(ctx context.Context, tx *sql.Tx) (int64, error) {
	var version int64
	err := tx.QueryRowContext(ctx, "SELECT authz_version FROM iam.rbac_authority WHERE id=1").Scan(&version)
	if err == nil && version <= 0 {
		err = ErrRBACPolicyUnavailable
	}
	return version, err
}

func jarvisProjectionFingerprint(projection RBACNodeProjection) string {
	if !projection.Allowed() {
		return ""
	}
	return hex.EncodeToString(projection.Digest[:])
}

func jarvisConsoleQueryAuthority(ctx context.Context, tx *sql.Tx, a jarvisAgentAuthority) (jarvisConsoleAuthorization, error) {
	device := a.deviceScope
	current := jarvisConsoleAuthorization{version: a.rbac.Version, threadAuthority: a}
	var err error
	disclosure, disclosed := ctx.Value(jarvisConsoleDisclosureKey{}).(jarvisConsoleDisclosure)
	if !disclosed || disclosure.device {
		current.scope = jarvisquery.Scope{Global: device.Global, Nodes: device.Nodes}
		current.snapshot.Device = jarvisProjectionFingerprint(device)
	}
	if !disclosed || disclosure.organization {
		current.organization, err = ReadRBACNodeProjectionTx(ctx, tx, a.actor.UserID, "device.organization.read")
		if err != nil {
			return current, err
		}
		current.snapshot.Organization = jarvisProjectionFingerprint(current.organization)
	}
	if allowed, restricted := ctx.Value(jarvisConsoleRemoteKey{}).(bool); !restricted || allowed {
		current.remote, err = ReadRBACNodeProjectionTx(ctx, tx, a.actor.UserID, "remote_desktop.session.manage")
		if err != nil {
			return current, err
		}
		current.snapshot.Remote = jarvisProjectionFingerprint(current.remote)
	}
	modules, supplied := ctx.Value(jarvisConsoleModuleKey{}).(jarvisConsoleModules)
	if !supplied || (modules.release.Allowed && !modules.release.Unavailable) {
		current.release, err = ReadRBACNodeProjectionTx(ctx, tx, a.actor.UserID, "release.read")
		current.releaseUnavailable = err != nil
	} else {
		current.releaseUnavailable = modules.release.Unavailable
	}
	if !supplied || (modules.monitor.Allowed && !modules.monitor.Unavailable) {
		current.monitor, err = ReadRBACNodeProjectionTx(ctx, tx, a.actor.UserID, "device.monitor.read")
		current.monitorUnavailable = err != nil
	} else {
		current.monitorUnavailable = modules.monitor.Unavailable
	}
	current.snapshot.Release = jarvisProjectionFingerprint(current.release)
	current.snapshot.Monitor = jarvisProjectionFingerprint(current.monitor)
	return current, nil
}

func (c jarvisConsoleScopeSnapshot) includes(old jarvisConsoleScopeSnapshot, needsOrg, needsRemote bool) bool {
	return old.Device != "" && c.Device == old.Device &&
		(!needsOrg || old.Organization != "" && c.Organization == old.Organization) &&
		(!needsRemote || old.Remote != "" && c.Remote == old.Remote)
}

type storedJarvisConsoleTurn struct {
	turn    JarvisConsoleTurn
	version int64
	hash    []byte
	meta    jarvisConsoleMeta
}

const jarvisConsoleTurnFields = `id::text,ordinal,COALESCE(parent_ordinal,0),turn_kind,status,user_input,
	normalized_query,COALESCE(dataset_id,''),result_payload,observed_at,COALESCE(run_id::text,''),
	created_at,completed_at,actor_authz_version,request_sha256,meta`

func scanJarvisConsoleTurn(row configScanner) (storedJarvisConsoleTurn, error) {
	var entry storedJarvisConsoleTurn
	t := &entry.turn
	var query, result, meta []byte
	err := row.Scan(&t.ID, &t.Ordinal, &t.ParentOrdinal, &t.Kind, &t.Status, &t.UserInput, &query,
		&t.DatasetID, &result, &t.ObservedAt, &t.RunID, &t.CreatedAt, &t.CompletedAt,
		&entry.version, &entry.hash, &meta)
	if err != nil {
		return entry, err
	}
	if len(query) > 0 {
		if err := json.Unmarshal(query, &t.Query); err != nil {
			return entry, err
		}
	}
	if err := json.Unmarshal(meta, &entry.meta); err != nil {
		return entry, err
	}
	t.Result = result
	t.Display = entry.meta.Display
	t.DatasetFailure = entry.meta.DatasetFailure
	t.ClarificationReply = entry.meta.ClarificationReply
	return entry, nil
}

func (s storedJarvisConsoleTurn) needsOrganization(display parsedJarvisConsoleClarifyDisplay) bool {
	return s.meta.Organization || display.Kind == "organization" || len(display.Options) > 0 ||
		s.meta.Sources != nil && s.meta.Sources.RequiresOrganization ||
		s.turn.Query != nil && slices.ContainsFunc(s.turn.Query.Filters, func(f jarvisquery.Filter) bool {
			return f.Field == "org_node_id" || f.Field == "project_id"
		})
}

func (s storedJarvisConsoleTurn) needsRemote() bool {
	return s.meta.RequiresRemote || s.turn.Kind == "remote_select" || s.turn.Query != nil && s.turn.Query.RemoteSelection
}

func (s storedJarvisConsoleTurn) datasetRequirements() (release, monitor bool) {
	return s.meta.RequiresRelease || s.turn.DatasetID == jarvisquery.DatasetDeliveryOutcomes ||
			s.meta.Sources != nil && s.meta.Sources.RequiresRelease,
		s.meta.RequiresMonitor || s.turn.DatasetID == jarvisquery.DatasetDeviceHealth || s.turn.DatasetID == jarvisquery.DatasetFaultEvents ||
			s.meta.Sources != nil && s.meta.Sources.RequiresMonitor
}

func (s storedJarvisConsoleTurn) datasetError(current jarvisConsoleAuthorization) error {
	release, monitor := s.datasetRequirements()
	if release && current.releaseUnavailable || monitor && current.monitorUnavailable {
		return ErrRBACPolicyUnavailable
	}
	if release && (current.snapshot.Release == "" || current.snapshot.Release != s.meta.Scope.Release) ||
		monitor && (current.snapshot.Monitor == "" || current.snapshot.Monitor != s.meta.Scope.Monitor) {
		return ErrJarvisDatasetForbidden
	}
	return nil
}

func (s storedJarvisConsoleTurn) isDatasetTurn() bool {
	release, monitor := s.datasetRequirements()
	return !s.needsRemote() && (release || monitor || s.turn.DatasetID != "" || s.meta.Sources != nil)
}

func (s storedJarvisConsoleTurn) visible(current jarvisConsoleAuthorization) JarvisConsoleTurn {
	t := s.turn
	if t.Kind == "ops_run" {
		if len(t.Result) != 0 {
			var payload map[string]json.RawMessage
			if json.Unmarshal(t.Result, &payload) == nil {
				if raw, ok := payload["operation_candidate"]; ok {
					t.Result = nil
					var candidate struct {
						Verb OperationVerb `json:"verb"`
					}
					if t.Status == "completed" && json.Unmarshal(raw, &candidate) == nil {
						kind := operationKindForVerb(candidate.Verb)
						if kind != "" && kind != OperationReboot {
							// The operation service checks the candidate's
							// target and object scope on preview.
							t.Result, _ = json.Marshal(map[string]OperationKind{"operation_candidate_kind": kind})
						}
					}
				}
			}
		}
		return t
	}
	var display parsedJarvisConsoleClarifyDisplay
	var displayErr error
	if t.Kind == "clarify" {
		display, displayErr = parseJarvisConsoleClarifyDisplay(s.meta.Display)
	}
	needsOrg, needsRemote := s.needsOrganization(display), s.needsRemote()
	if displayErr == nil && !s.meta.Withheld && s.datasetError(current) == nil && current.scope.Allowed() && current.snapshot.Device != "" &&
		(!needsOrg || current.snapshot.Organization != "") &&
		(!needsRemote || current.snapshot.Remote != "") &&
		(current.version == s.version || current.snapshot.includes(s.meta.Scope, needsOrg, needsRemote)) {
		if s.meta.Clarification != nil && !s.meta.Clarification.NeedsTaskID() && s.meta.Scope.Remote != "" && current.snapshot.Remote == "" {
			message, choices := s.meta.Clarification.Display(false)
			t.Display, _ = json.Marshal(jarvisConsoleClarifyDisplay{Kind: "intent", Message: message, Choices: choices})
		} else if t.Kind == "clarify" && t.Status == "completed" && s.meta.Clarification == nil && len(display.Options) > 0 {
			// Project the old organization card while preserving its other wire fields.
			if _, typed := display.fields["clarify_kind"]; !typed {
				display.fields["clarify_kind"] = json.RawMessage(`"organization"`)
				t.Display, _ = json.Marshal(display.fields)
			}
		}
		return t
	}
	// Whole-card masking covers lists as well as aggregates so historical
	// totals, filtered organization names and the original request cannot leak.
	return t.masked()
}

func (t JarvisConsoleTurn) masked() JarvisConsoleTurn {
	return JarvisConsoleTurn{ID: t.ID, Ordinal: t.Ordinal, Kind: t.Kind, Status: t.Status,
		CreatedAt: t.CreatedAt, CompletedAt: t.CompletedAt, Masked: true, DatasetFailure: t.DatasetFailure}
}

func (s storedJarvisConsoleTurn) visibleWithLatest(current jarvisConsoleAuthorization, latest int64) JarvisConsoleTurn {
	turn := s.visible(current)
	turn.ClarificationActive = !turn.Masked && turn.Ordinal == latest && turn.Kind == "clarify" && turn.Status == "completed" && s.meta.Clarification != nil && !s.meta.Clarification.NeedsTaskID()
	return turn
}

func jarvisConsoleOrdinalTx(ctx context.Context, tx *sql.Tx, threadID string) (int64, error) {
	var ordinal int64
	err := tx.QueryRowContext(ctx, `UPDATE jarvis.threads SET next_ordinal=next_ordinal+1,updated_at=clock_timestamp()
		WHERE id=$1 RETURNING next_ordinal-1`, threadID).Scan(&ordinal)
	return ordinal, err
}

func latestJarvisConsoleOrdinal(ctx context.Context, tx *sql.Tx, threadID string) (int64, error) {
	var ordinal int64
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN archived_at IS NULL AND deleted_at IS NULL
		THEN next_ordinal-1 ELSE 0 END FROM jarvis.threads WHERE id=$1`, threadID).Scan(&ordinal)
	return ordinal, err
}

func (s storedJarvisConsoleTurn) presentation(ctx context.Context, tx *sql.Tx, threadID string, current jarvisConsoleAuthorization) (JarvisConsoleTurn, error) {
	var latest int64
	_, explanation := s.explanationSourceOrdinal()
	if s.meta.Clarification != nil || s.meta.CollectionClaim != nil || s.hasRecommendations() ||
		explanation && jarvisConsoleFeedbackEnabled(ctx) {
		var err error
		latest, err = latestJarvisConsoleOrdinal(ctx, tx, threadID)
		if err != nil {
			return JarvisConsoleTurn{}, err
		}
	}
	return s.presentationWithRecommendations(ctx, tx, threadID, current, latest)
}

func (s storedJarvisConsoleTurn) presentationWithLatest(ctx context.Context, tx *sql.Tx, current jarvisConsoleAuthorization, latest int64) (JarvisConsoleTurn, error) {
	turn := s.visibleWithLatest(current, latest)
	if turn.Masked {
		return turn, nil
	}
	dependencies := s.meta.Sources
	if s.turn.Status == "completed" && s.turn.Kind == "query" && s.turn.DatasetID == jarvisquery.DatasetDevices && s.turn.Query == nil {
		sourceOrdinal, ok := s.explanationSourceOrdinal()
		if !ok || !dependencies.provesCollection(sourceOrdinal) {
			return turn.masked(), nil
		}
		source, err := scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `SELECT `+jarvisConsoleTurnFields+
			` FROM jarvis.turns WHERE thread_id=(SELECT thread_id FROM jarvis.turns WHERE id=$1) AND ordinal=$2`, s.turn.ID, sourceOrdinal))
		if errors.Is(err, sql.ErrNoRows) {
			return turn.masked(), nil
		}
		if err != nil {
			return JarvisConsoleTurn{}, err
		}
		if !s.pinsExplanationSource(source, current) {
			return turn.masked(), nil
		}
	} else if current.version != s.version && s.turn.Kind != "ops_run" {
		// Binding digests alone miss device moves. Demand a complete proof
		// of the result's objects before any previously authorized disclosure.
		if s.turn.Query == nil {
			return turn.masked(), nil
		}
		_, proven, valid := s.contextTurn(current)
		if !valid {
			return turn.masked(), nil
		}
		dependencies = proven
	}
	err := dependencies.recheck(ctx, tx, current)
	if errors.Is(err, ErrJarvisDatasetForbidden) || errors.Is(err, ErrRBACPolicyUnavailable) {
		return turn.masked(), nil
	}
	return turn, err
}

func (s storedJarvisConsoleTurn) resolveClarification(current jarvisConsoleAuthorization, optionID string) (jarvisquery.Query, string, error) {
	if s.turn.Kind != "clarify" || s.turn.Status != "completed" || s.meta.Clarification == nil {
		return jarvisquery.Query{}, "", ErrJarvisAgentConflict
	}
	if s.visible(current).Masked {
		return jarvisquery.Query{}, "", ErrJarvisAgentForbidden
	}
	var display jarvisConsoleClarifyDisplay
	if err := json.Unmarshal(s.meta.Display, &display); err != nil || display.Kind != "intent" {
		return jarvisquery.Query{}, "", ErrJarvisAgentInvalid
	}
	for _, choice := range display.Choices {
		if choice.OptionID == optionID {
			query, err := s.meta.Clarification.Resolve(optionID, current.snapshot.Remote != "")
			if errors.Is(err, jarvisquery.ErrRemoteForbidden) || errors.Is(err, jarvisquery.ErrForbidden) {
				return jarvisquery.Query{}, "", ErrJarvisAgentForbidden
			}
			if err != nil {
				return jarvisquery.Query{}, "", ErrJarvisAgentInvalid
			}
			return query, choice.Label, nil
		}
	}
	return jarvisquery.Query{}, "", ErrJarvisAgentInvalid
}

func (s *PGStore) AdmitJarvisConsoleTurn(ctx context.Context, actor JarvisAgentActor, threadID string, in JarvisConsoleTurnInput) (JarvisConsoleAdmission, error) {
	var out JarvisConsoleAdmission
	if in.Kind == "" {
		in.Kind = "query"
	}
	if !canonicalAccountUUID(threadID) || !canonicalAccountUUID(in.RequestID) ||
		!jarvisAgentText(in.Text, 8192) || (strings.TrimSpace(in.Text) == "" && in.ParentOrdinal == 0) ||
		(in.Kind != "query" && in.Kind != "remote_select") || in.ParentOrdinal < 0 ||
		in.ParentOrdinal > jarvisConsoleMaxJSNumber || len(in.Parameters) > 16384 ||
		in.OptionID != "" && (in.ParentOrdinal == 0 || in.Kind != "query" || len(in.OptionID) > 64) ||
		!in.validRecommendation() {
		return out, ErrJarvisAgentInvalid
	}
	hash, err := configHash(in)
	if err != nil {
		return out, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, true)
	if err != nil {
		return out, err
	}
	thread, err := jarvisAgentThreadTx(ctx, tx, a, threadID, true)
	if err != nil {
		return out, err
	}
	current, err := jarvisConsoleQueryAuthority(ctx, tx, a)
	if err != nil {
		return out, err
	}
	if current.snapshot.Device == "" {
		if in.Kind == "query" && in.OptionID == "" {
			return out, ErrJarvisDatasetForbidden
		}
		return out, ErrJarvisAgentForbidden
	}
	// Bind planner capabilities to the authority snapshot stored with the turn.
	out.Scope = current.scope
	out.AllowRemote = current.snapshot.Remote != ""
	existing, err := scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `SELECT `+jarvisConsoleTurnFields+
		` FROM jarvis.turns WHERE thread_id=$1 AND request_id=$2`, threadID, in.RequestID))
	if err == nil {
		if !bytes.Equal(existing.hash, hash) {
			return out, ErrJarvisAgentConflict
		}
		switch existing.meta.DatasetFailure {
		case JarvisDatasetForbidden:
			return out, ErrJarvisDatasetForbidden
		case JarvisDatasetUnavailable:
			return out, ErrRBACPolicyUnavailable
		}
		if err := existing.datasetError(current); err != nil {
			return out, err
		}
		if existing.turn.Status == "failed" && existing.meta.PlannerAudit.FallbackReason == jarvisquery.PermissionDenied {
			if existing.needsRemote() {
				return out, ErrJarvisAgentForbidden
			}
			return out, ErrJarvisDatasetForbidden
		}
		out.Turn, err = existing.presentation(ctx, tx, threadID, current)
		if err != nil {
			return out, err
		}
		if out.Turn.Masked && existing.isDatasetTurn() && in.OptionID == "" {
			return JarvisConsoleAdmission{}, ErrJarvisDatasetForbidden
		}
		if in.OptionID != "" && out.Turn.Masked {
			return JarvisConsoleAdmission{}, ErrJarvisAgentForbidden
		}
		out.Replay = true
		return out, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if thread.Archived && in.OptionID == "" && in.RecommendationID == "" {
		return out, ErrJarvisAgentConflict
	}
	var legacy bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jarvis.runs WHERE thread_id=$1 AND request_id=$2)`, threadID, in.RequestID).Scan(&legacy)
	if err != nil || legacy {
		if legacy {
			err = ErrJarvisAgentConflict
		}
		return out, err
	}
	ordinal, err := jarvisConsoleOrdinalTx(ctx, tx, threadID)
	if err != nil {
		return out, err
	}
	priorOrdinal := ordinal - 1
	if in.ParentOrdinal != 0 {
		priorOrdinal = in.ParentOrdinal
	}
	if ordinal > jarvisConsoleMaxJSNumber || in.OptionID == "" && in.RecommendationID == "" && priorOrdinal >= ordinal {
		return out, ErrJarvisAgentInvalid
	}
	acceptedText, acceptedKind := in.Text, in.Kind
	if in.RecommendationID != "" {
		planned, err := resolveJarvisConsoleRecommendation(ctx, tx, current, thread, ordinal, in)
		if err != nil {
			return out, err
		}
		out.Sources = JarvisConsoleSources{deps: planned.sources}
		out.RecommendationQuery = &planned.query
		out.RecommendationOrganization = planned.organization
		acceptedText = planned.label
	} else if priorOrdinal > 0 {
		previous, err := jarvisConsoleTurnAt(ctx, tx, threadID, priorOrdinal)
		if err == nil {
			visible, err := previous.presentationWithLatest(ctx, tx, current, 0)
			if err != nil {
				return out, err
			}
			if in.OptionID != "" {
				if visible.Masked {
					return out, ErrJarvisAgentForbidden
				}
				query, label, err := previous.resolveClarification(current, in.OptionID)
				if err != nil {
					return out, err
				}
				if thread.Archived || priorOrdinal != ordinal-1 {
					return out, ErrJarvisAgentConflict
				}
				out.ClarificationQuery = &query
				acceptedText = label
				if query.RemoteSelection {
					acceptedKind = "remote_select"
				}
			}
			out.Previous = &visible
			if !visible.Masked {
				out.PreviousSources = JarvisConsoleSources{deps: previous.meta.Sources}
				if in.ParentOrdinal > 0 {
					out.Sources = out.PreviousSources
				}
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return out, err
		} else if in.OptionID != "" {
			return out, ErrJarvisAgentConflict
		} else if in.ParentOrdinal > 0 {
			return out, ErrJarvisAgentNotFound
		}
	}
	meta, err := json.Marshal(jarvisConsoleMeta{Scope: current.snapshot, ClarificationReply: in.OptionID != "", Sources: out.Sources.deps})
	if err != nil {
		return out, err
	}
	inserted, err := scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `INSERT INTO jarvis.turns
		(id,thread_id,ordinal,parent_ordinal,request_id,request_sha256,turn_kind,user_input,actor_authz_version,meta)
		VALUES ($1,$2,$3,NULLIF($4::bigint,0),$5,$6,$7,$8,$9,$10) RETURNING `+jarvisConsoleTurnFields,
		uuid.NewString(), threadID, ordinal, in.ParentOrdinal, in.RequestID, hash, acceptedKind, acceptedText, current.version, string(meta)))
	if err != nil {
		return out, err
	}
	out.Turn = inserted.turn
	return out, tx.Commit()
}

func jarvisConsoleTurnAt(ctx context.Context, tx *sql.Tx, threadID string, ordinal int64) (storedJarvisConsoleTurn, error) {
	return scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `SELECT `+jarvisConsoleTurnFields+
		` FROM jarvis.turns WHERE thread_id=$1 AND ordinal=$2`, threadID, ordinal))
}

const jarvisConsoleMaxJSNumber = int64(1<<53 - 1)
const jarvisConsolePageBytes = 512 << 10

func (s *PGStore) readJarvisConsoleTx(ctx context.Context, actor JarvisAgentActor, threadID string) (*sql.Tx, jarvisConsoleAuthorization, error) {
	var out jarvisConsoleAuthorization
	if !canonicalAccountUUID(threadID) {
		return nil, out, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, out, err
	}
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err == nil {
		_, err = jarvisAgentThreadTx(ctx, tx, a, threadID, false)
	}
	if err == nil {
		out, err = jarvisConsoleQueryAuthority(ctx, tx, a)
	}
	if err != nil {
		tx.Rollback()
		return nil, out, err
	}
	return tx, out, nil
}

func (s *PGStore) GetJarvisConsoleTurn(ctx context.Context, actor JarvisAgentActor, threadID string, ordinal int64) (JarvisConsoleTurn, error) {
	if ordinal < 1 || ordinal > jarvisConsoleMaxJSNumber {
		return JarvisConsoleTurn{}, ErrJarvisAgentInvalid
	}
	tx, current, err := s.readJarvisConsoleTx(ctx, actor, threadID)
	if err != nil {
		return JarvisConsoleTurn{}, err
	}
	defer tx.Rollback()
	entry, err := jarvisConsoleTurnAt(ctx, tx, threadID, ordinal)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	if err != nil {
		return JarvisConsoleTurn{}, err
	}
	turn, err := entry.presentation(ctx, tx, threadID, current)
	if err != nil {
		return JarvisConsoleTurn{}, err
	}
	return turn, tx.Commit()
}

func (s *PGStore) ListJarvisConsoleTurns(ctx context.Context, actor JarvisAgentActor, threadID string, before int64, limit int) (JarvisConsoleTurnPage, error) {
	page := JarvisConsoleTurnPage{Items: []JarvisConsoleTurn{}}
	if limit == 0 {
		limit = 20
	}
	if before < 0 || before > jarvisConsoleMaxJSNumber || limit < 1 || limit > 20 {
		return page, ErrJarvisAgentInvalid
	}
	tx, current, err := s.readJarvisConsoleTx(ctx, actor, threadID)
	if err != nil {
		return page, err
	}
	defer tx.Rollback()
	var latest int64
	if before == 0 || jarvisConsoleCollectionsEnabled(ctx) || jarvisConsoleFeedbackEnabled(ctx) {
		latest, err = latestJarvisConsoleOrdinal(ctx, tx, threadID)
		if err != nil {
			return page, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+jarvisConsoleTurnFields+
		` FROM jarvis.turns WHERE thread_id=$1 AND ($2::bigint=0 OR ordinal<$2)
		ORDER BY ordinal DESC LIMIT $3`, threadID, before, limit+1)
	if err != nil {
		return page, err
	}
	entries, err := readJarvisConsoleEntries(rows)
	if err != nil {
		return page, err
	}
	budget := jarvisConsolePageBytes
	for _, entry := range entries {
		turn, err := entry.presentationWithRecommendations(ctx, tx, threadID, current, latest)
		if err != nil {
			return page, err
		}
		raw, err := json.Marshal(turn)
		if err != nil {
			return page, err
		}
		if len(page.Items) == limit || len(page.Items) > 0 && len(raw)+1 > budget {
			page.NextBefore = page.Items[len(page.Items)-1].Ordinal
			break
		}
		budget -= len(raw) + 1
		page.Items = append(page.Items, turn)
	}
	slices.Reverse(page.Items)
	return page, tx.Commit()
}

func (s *PGStore) CompleteJarvisConsoleTurn(ctx context.Context, actor JarvisAgentActor, threadID, turnID string, in JarvisConsoleCompletion) (JarvisConsoleTurn, error) {
	var out JarvisConsoleTurn
	if !canonicalAccountUUID(threadID) || !canonicalAccountUUID(turnID) ||
		(in.Kind != "query" && in.Kind != "clarify" && in.Kind != "remote_select") ||
		(in.Status != "completed" && in.Status != "failed") ||
		(in.DatasetID != "" && !jarvisquery.KnownDataset(in.DatasetID)) ||
		(in.Query != nil && in.Query.DatasetID != in.DatasetID) ||
		(in.DatasetFailure != "" && (in.Status != "failed" ||
			in.DatasetFailure != JarvisDatasetForbidden && in.DatasetFailure != JarvisDatasetUnavailable)) ||
		(in.Planner != (jarvisquery.PlannerAudit{}) && !in.Planner.Valid()) ||
		(in.AuditStatus != "" && (in.DatasetID == "" || !slices.Contains([]string{jarvisquery.Aggregate, jarvisquery.List, jarvisquery.Lookup}, in.Action))) {
		return out, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// A worker finishing an admitted request can record a masked terminal
	// outcome after the actor loses write or device scope. Public writes still
	// require write scope when the pending row is first admitted.
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err != nil {
		return out, err
	}
	thread, err := jarvisAgentThreadTx(ctx, tx, a, threadID, true)
	if err != nil {
		return out, err
	}
	current, err := jarvisConsoleQueryAuthority(ctx, tx, a)
	if err != nil {
		return out, err
	}
	existing, err := scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `SELECT `+jarvisConsoleTurnFields+
		` FROM jarvis.turns WHERE thread_id=$1 AND id=$2 FOR UPDATE`, threadID, turnID))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	if err != nil {
		return out, err
	}
	requiresRemote := in.RequiresRemote || existing.turn.Kind == "remote_select" && in.Kind == "clarify"
	var clarifyDisplay parsedJarvisConsoleClarifyDisplay
	if in.Kind == "clarify" {
		clarifyDisplay, err = parseJarvisConsoleClarifyDisplay(in.Display)
		if err != nil {
			return out, ErrJarvisAgentInvalid
		}
	}
	if in.Clarification != nil {
		expectedKind := "intent"
		if in.Clarification.NeedsTaskID() {
			expectedKind = "release_task"
		}
		if in.Kind != "clarify" || in.Status != "completed" || in.Query != nil || in.DatasetID != "" ||
			len(in.Result) != 0 || in.ObservedAt != nil || existing.meta.ClarificationReply || in.ClarificationReply || !in.Clarification.Valid() ||
			clarifyDisplay.Kind != expectedKind || len(clarifyDisplay.Options) != 0 || requiresRemote && !in.Clarification.RemoteSelection {
			return out, ErrJarvisAgentInvalid
		}
		requiresRemote = requiresRemote || in.Clarification.RemoteSelection
		message, choices := in.Clarification.Display(existing.meta.Scope.Remote != "")
		if message == "" || message != clarifyDisplay.Message || !slices.Equal(choices, clarifyDisplay.Choices) ||
			len(choices) == 0 && expectedKind == "intent" {
			return out, ErrJarvisAgentInvalid
		}
		in.Display, _ = json.Marshal(jarvisConsoleClarifyDisplay{Kind: expectedKind, Message: message, Choices: choices})
	} else if clarifyDisplay.Kind == "intent" || clarifyDisplay.Kind == "release_task" || len(clarifyDisplay.Choices) != 0 {
		return out, ErrJarvisAgentInvalid
	}
	if existing.turn.Kind == "ops_run" ||
		existing.turn.Kind == "remote_select" && in.Kind != "remote_select" &&
			(in.Kind != "clarify" || in.Clarification == nil && (in.Query == nil || !in.Query.RemoteSelection)) {
		return out, ErrJarvisAgentInvalid
	}
	if existing.turn.Status != "pending" {
		turn, err := existing.presentation(ctx, tx, threadID, current)
		if err != nil {
			return out, err
		}
		return turn, tx.Commit()
	}
	existing.turn.Query, existing.turn.Kind, existing.turn.DatasetID = in.Query, in.Kind, in.DatasetID
	existing.turn.Status = in.Status
	existing.meta.Display = in.Display
	explanationOrdinal, isExplanation := existing.explanationSourceOrdinal()
	deps, sourceErr := existing.meta.Sources.merge(in.Sources.deps)
	if sourceErr == nil {
		existing.meta.Sources = deps
		sourceErr = deps.recheck(ctx, tx, current)
		if isExplanation && !deps.provesCollection(explanationOrdinal) {
			sourceErr = ErrJarvisDatasetForbidden
		}
	}
	existing.meta.Organization = existing.needsOrganization(clarifyDisplay)
	existing.meta.RequiresRemote = requiresRemote || existing.meta.RequiresRemote
	existing.meta.RequiresRelease, existing.meta.RequiresMonitor = existing.datasetRequirements()
	existing.meta.RequiresRelease = existing.meta.RequiresRelease || in.Clarification != nil && in.Clarification.NeedsTaskID()
	if sourceErr == nil && in.Status == "completed" && current.version != existing.version && !isExplanation {
		candidate := existing
		candidate.turn.Result, candidate.turn.ObservedAt, candidate.turn.Display = in.Result, in.ObservedAt, in.Display
		candidate.meta.Display = in.Display
		candidate.meta.ContextDeviceIDs = jarvisConsoleAggregateProof(in)
		if candidate.turn.Query == nil {
			sourceErr = ErrJarvisDatasetForbidden
		} else if _, proof, ok := candidate.contextTurn(current); !ok {
			sourceErr = ErrJarvisDatasetForbidden
		} else {
			sourceErr = proof.recheck(ctx, tx, current)
		}
	}
	if in.DatasetFailure == "" {
		if sourceErr == nil {
			sourceErr = existing.datasetError(current)
		}
		switch sourceErr {
		case ErrRBACPolicyUnavailable:
			in.DatasetFailure = JarvisDatasetUnavailable
		case ErrJarvisDatasetForbidden:
			in.DatasetFailure = JarvisDatasetForbidden
		case nil:
		default:
			return out, sourceErr
		}
	} else if sourceErr != nil && sourceErr != ErrRBACPolicyUnavailable && sourceErr != ErrJarvisDatasetForbidden {
		return out, sourceErr
	}
	if in.DatasetFailure != "" || existing.visible(current).Masked {
		if in.DatasetFailure == "" && in.AuditStatus != "UNAVAILABLE" && existing.isDatasetTurn() && !in.ClarificationReply {
			in.DatasetFailure = JarvisDatasetForbidden
		}
		existing.meta.DatasetFailure = in.DatasetFailure
		existing.meta.Withheld = true
		in.Status, in.Kind, in.Query, in.Result, in.Display, in.TokenUsage, in.ObservedAt = "failed", existing.turn.Kind, nil, nil, nil, nil, nil
		in.Clarification = nil
		if in.AuditStatus != "" {
			if in.DatasetFailure == JarvisDatasetUnavailable {
				in.AuditStatus = "UNAVAILABLE"
			} else {
				in.AuditStatus = "FORBIDDEN"
			}
		}
	}
	query, err := json.Marshal(in.Query)
	if err != nil {
		return out, err
	}
	if in.Query == nil {
		query = nil
	}
	if !jarvisConsoleObject(in.Display, 32768) || !jarvisConsoleObject(in.TokenUsage, 2048) {
		return out, ErrJarvisAgentInvalid
	}
	resultFits := jarvisConsoleObject(in.Result, 131072)
	if resultFits && len(in.Result) > 0 {
		// JSONB canonicalization can add spaces and expand numbers. Check the
		// same stored representation used by the migration's byte constraint.
		if err := tx.QueryRowContext(ctx, `SELECT octet_length(($1::jsonb)::text) <= 131072`, string(in.Result)).Scan(&resultFits); err != nil {
			return out, err
		}
	}
	if !resultFits {
		in.Status, in.Result, in.ObservedAt = "failed", nil, nil
		in.Display = json.RawMessage(`{"error_code":"QUERY_RESULT_TOO_LARGE","message":"查询结果超出保存上限，请缩小查询范围。"}`)
		if in.AuditStatus != "" {
			in.AuditStatus = "RESULT_TOO_LARGE"
		}
	}
	existing.meta.Display = in.Display
	existing.meta.Clarification = in.Clarification
	existing.meta.ClarificationReply = existing.meta.ClarificationReply || in.ClarificationReply
	existing.meta.PlannerAudit = in.Planner
	if in.Status == "completed" {
		existing.meta.ContextDeviceIDs = jarvisConsoleAggregateProof(in)
		existing.meta.CollectionClaim, err = jarvisConsoleCollectionProof(ctx, tx, current, existing.turn.Ordinal, in)
		if err != nil {
			return out, err
		}
	}
	observation := prepareJarvisConsoleObservation(ctx, thread, current, existing, in, isExplanation, sourceErr)
	existing.meta.Observation = nil
	meta, err := json.Marshal(existing.meta)
	if err != nil {
		return out, ErrJarvisAgentInvalid
	}
	finished, err := scanJarvisConsoleTurn(tx.QueryRowContext(ctx, `UPDATE jarvis.turns SET turn_kind=$3,
		status=$4,normalized_query=$5,dataset_id=NULLIF($6,''),result_payload=$7,observed_at=$8,
		token_usage=$9,meta=CASE WHEN jsonb_typeof($11::jsonb)='object'
			AND octet_length(($11::jsonb)::text)<=$12
			THEN jsonb_set($10::jsonb,'{observation_v1}',$11::jsonb,true)
			ELSE $10::jsonb END,completed_at=clock_timestamp()
		WHERE thread_id=$1 AND id=$2 AND status='pending' RETURNING `+jarvisConsoleTurnFields,
		threadID, turnID, in.Kind, in.Status, jarvisConsoleJSON(query), in.DatasetID, jarvisConsoleJSON(in.Result),
		in.ObservedAt, jarvisConsoleJSON(in.TokenUsage), string(meta), jarvisConsoleJSON(observation), jarvisquery.MaxObservationBytes))
	if err != nil {
		return out, err
	}
	if in.AuditStatus != "" {
		if err := appendJarvisQueryAudit(ctx, tx, "console", actor.UserID, turnID, in.DatasetID, in.Action, in.AuditStatus, in.Elapsed); err != nil {
			return out, err
		}
	}
	turn, err := finished.presentation(ctx, tx, threadID, current)
	if err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	turn.Observation = parseJarvisConsoleObservation(finished.meta.Observation)
	turn.ObservationDiscarded = in.Observation != nil && turn.Observation == nil
	return turn, nil
}

func jarvisConsoleObject(raw json.RawMessage, limit int) bool {
	if len(raw) == 0 {
		return true
	}
	var object map[string]json.RawMessage
	if len(raw) > limit || json.Unmarshal(raw, &object) != nil || object == nil {
		return false
	}
	if data, ok := object["rows"]; ok {
		var rows []json.RawMessage
		if json.Unmarshal(data, &rows) != nil || rows == nil || len(rows) > 100 {
			return false
		}
	}
	return true
}

func jarvisConsoleJSON(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}

func (s *PGStore) ExpireJarvisConsoleTurns(ctx context.Context, age time.Duration, limit int) error {
	if age <= 0 || limit < 1 || limit > 500 || age.Milliseconds() > math.MaxInt32 {
		return ErrJarvisAgentInvalid
	}
	_, err := s.db.ExecContext(ctx, `WITH expired AS (
		SELECT id FROM jarvis.turns WHERE status='pending' AND turn_kind<>'ops_run'
		AND created_at <= clock_timestamp() - $1 * interval '1 millisecond'
		ORDER BY created_at,id LIMIT $2 FOR UPDATE SKIP LOCKED)
		UPDATE jarvis.turns t SET status='failed',completed_at=clock_timestamp(),
		meta=jsonb_set(jsonb_set(t.meta,'{display}',
			'{"error_code":"QUERY_INTERRUPTED","message":"查询已超时或服务已重启，请重新发送。"}'::jsonb),
			'{observation_v1}','{"v":1,"delivery_route":"interrupted"}'::jsonb)
		FROM expired WHERE t.id=expired.id AND t.status='pending'`, age.Milliseconds(), limit)
	return err
}
