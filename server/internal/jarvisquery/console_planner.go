package jarvisquery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var ErrUnplannable = errors.New("unable to plan a current-device query")

const (
	PlannerModel         = "model"
	PlannerFastPath      = "fast_path"
	PlannerReplay        = "replay"
	PlannerClarifyChoice = "clarify_choice"
	PlannerRejected      = "rejected"

	NoFallback        = "none"
	ModelUnconfigured = "model_unconfigured"
	ModelUnavailable  = "model_unavailable"
	ModelTimeout      = "model_timeout"
	ModelInvalid      = "model_invalid_output"
	UnsupportedQuery  = "unsupported_question"
	PermissionDenied  = "forbidden"

	OriginExplicit             = "explicit"
	OriginInherited            = "inherited"
	OriginReplaced             = "replaced"
	maxPlanInput               = 8 << 10
	maxPlannerTime             = 6 * time.Second
	maxMultiDatasetPlannerTime = 10 * time.Second
)

// Planner turns input and an authoritative previous query into a new query.
// Resolve OrganizationName under the current actor before calling NewPlan.
type Planner interface {
	Plan(context.Context, PlanInput) (PlannedQuery, error)
}

type PlanInput struct {
	Input                      string
	Scope                      Scope
	AllowOrganization          bool
	AllowRemote                bool
	AllowRelease               bool
	AllowMonitor               bool
	AllowClarification         bool
	RequireRemote              bool
	PreviousClarificationReply bool
	Previous                   *Query
	PreviousOrganization       *Organization
	Replay                     bool
	ClearField                 string
	Refresh                    func(context.Context) (PlanningAuthority, error)
	UseThreadContext           bool
	question                   consoleQuestion
	initialAuthority           *PlanningAuthority
	contextBinding             threadBinding
	requestedDataset           string
	deliveryTaskID             string
	intentText                 string
	explicitDeviceFilters      []Filter
	observation                *ObservationV1
	contextBlock               string
}

func (in PlanInput) allowsDataset(id string) bool {
	switch id {
	case DatasetDevices:
		return in.Scope.Allowed()
	case DatasetDeliveryOutcomes:
		return in.Scope.Allowed() && in.AllowRelease
	case DatasetDeviceHealth, DatasetFaultEvents:
		return in.Scope.Allowed() && in.AllowMonitor
	}
	return false
}

type Condition struct {
	Filter
	Origin string `json:"origin"`
}

type PlannedQuery struct {
	PlannerAudit
	Query                  Query
	OrganizationName       string
	Organization           *Organization
	Conditions             []Condition
	Rejection              QueryRejection
	Clarification          *Clarification
	Explanation            *DeviceExplanation
	ContinuesClarification bool
	ContextOrdinals        []int64
	UsesCollection         bool // ContextOrdinals require collection proofs instead of individual object proofs.
	Usage                  TokenUsage
	orgOrigin              string
	observation            ObservationV1 // Used when an early failure has no legacy audit.
}

func (p PlannedQuery) Observation() ObservationV1 {
	if p.observation.Version != 0 {
		return p.observation
	}
	return p.PlannerAudit.Observation()
}

type PlannerAudit struct {
	Source           string `json:"planner_source,omitempty"`
	FallbackReason   string `json:"fallback_reason,omitempty"`
	FirstRejectStage string `json:"first_reject_stage,omitempty"`
	FirstRejectCode  string `json:"first_reject_code,omitempty"`
	RejectStage      string `json:"reject_stage,omitempty"`
	RejectCode       string `json:"reject_code,omitempty"`
	DatasetID        string `json:"dataset_id,omitempty"`
	ModelCalls       int    `json:"model_calls,omitempty"`
	SearchCalls      int    `json:"search_calls,omitempty"`
	QueryCalls       int    `json:"query_calls,omitempty"`
	RepairAttempts   int    `json:"repair_attempts,omitempty"`
	Normalized       bool   `json:"normalized,omitempty"`
	LatencyMS        int    `json:"latency_ms,omitempty"`
	ModelName        string `json:"model_name,omitempty"`
	observation      ObservationV1
}

// Observation is a copy of the private observer record. Older planner
// producers may only have supplied the existing latency field.
func (a PlannerAudit) Observation() ObservationV1 {
	if a.observation.Version == 0 {
		return ObservationV1{Version: 1, PlanningMS: a.LatencyMS}
	}
	return a.observation
}

func (a PlannerAudit) Valid() bool {
	if o := a.observation; o != (ObservationV1{}) {
		if !o.Valid() || o.explanationMode() && (a.ModelCalls > 1 || a.SearchCalls != 0 || a.RepairAttempts != 0) {
			return false
		}
	}
	// Step 1 records only persisted total model calls and repairs.
	legacy := a.DatasetID == "" && a.SearchCalls == 0 && a.QueryCalls == 0
	validCalls := a.SearchCalls >= 0 && a.SearchCalls <= 1 && a.QueryCalls >= 0 && a.QueryCalls <= 1 &&
		a.ModelCalls == a.SearchCalls+a.QueryCalls+a.RepairAttempts && (a.RepairAttempts == 0 || a.QueryCalls == 1)
	if legacy {
		validCalls = a.ModelCalls >= 0 && a.ModelCalls <= maxModelCalls && (a.RepairAttempts == 0 || a.ModelCalls == 2)
	}
	return slices.Contains([]string{PlannerModel, PlannerFastPath, PlannerReplay, PlannerClarifyChoice, PlannerRejected}, a.Source) &&
		slices.Contains([]string{NoFallback, ModelUnconfigured, ModelUnavailable, ModelTimeout, ModelInvalid, UnsupportedQuery, PermissionDenied}, a.FallbackReason) &&
		validPlannerRejection(a.FirstRejectStage, a.FirstRejectCode) && validPlannerRejection(a.RejectStage, a.RejectCode) &&
		validCalls && a.RepairAttempts >= 0 && a.RepairAttempts <= 1 && a.LatencyMS >= 0 &&
		(a.DatasetID == "" || KnownDataset(a.DatasetID)) &&
		(a.ModelName == "" || validValue(a.ModelName, 128))
}

func validPlannerRejection(stage, code string) bool {
	switch stage {
	case "":
		return code == ""
	case "transport":
		return slices.Contains([]string{"http_non_200", "network_error", "timeout"}, code)
	case "decode":
		return slices.Contains([]string{"refusal", "missing_tool_call", "multi_tool_call", "invalid_json", "finish_reason", "unknown_tool", "invalid_tool_call"}, code)
	case "schema", "plan":
		return slices.Contains([]string{"unknown_field", "invalid_enum", "conflicting_fields", "invalid_group_by", "invalid_limit", "missing_lookup_key", "null_required_field", "invalid_type", "invalid_plan", "constraint_mismatch", contextNotGrounded, "FORBIDDEN"}, code)
	default:
		return false
	}
}

func (a *PlannerAudit) reject(stage, code string) {
	if a.FirstRejectCode == "" {
		a.FirstRejectStage, a.FirstRejectCode = stage, code
	}
	a.RejectStage, a.RejectCode = stage, code
}

type QueryRejection string

const (
	rejectHistoricalTrend     QueryRejection = "historical_trend"
	rejectCrossDataset        QueryRejection = "cross_dataset"
	rejectUnsupportedFilter   QueryRejection = "unsupported_filter"
	rejectAmbiguous           QueryRejection = "ambiguous"
	rejectMissingDevice       QueryRejection = "missing_device_target"
	rejectMissingCollection   QueryRejection = "missing_collection_result"
	rejectMonitoringOperation QueryRejection = "unsupported_monitoring_operation"
)

// Message is selected by the server from the controlled rejection enum.
func (r QueryRejection) Message() string {
	switch r {
	case rejectHistoricalTrend:
		return "当前查询无法回答历史趋势、变化对比或在线率问题。"
	case rejectCrossDataset:
		return "无法同时查询这些数据，请将问题拆成单个数据集的查询。"
	case rejectUnsupportedFilter:
		return "当前设备查询不支持这个筛选条件，请改用设备名称、平台、状态或可见组织。"
	case rejectAmbiguous:
		return "无法确定所需的设备查询，请明确要查看的设备范围和条件。"
	case rejectMissingDevice:
		return "无法确定要查询哪一台设备，请在问题中注明「设备 ID：…」或「设备名称：…」。"
	case rejectMissingCollection:
		return "请先查询设备汇总或明细，再询问该结果。"
	case rejectMonitoringOperation:
		return "当前仅支持查询结构化故障事件及最新健康快照，无法预测故障或提供修复方案。"
	default:
		return ""
	}
}

func rejectedConsoleQuery(reason QueryRejection, usage TokenUsage) PlannedQuery {
	return PlannedQuery{PlannerAudit: PlannerAudit{Source: PlannerRejected, FallbackReason: UnsupportedQuery}, Rejection: reason, Usage: usage}
}

func forbiddenConsoleQuery(audit PlannerAudit, usage TokenUsage, err error) (PlannedQuery, error) {
	audit.Source, audit.FallbackReason = PlannerRejected, PermissionDenied
	audit.reject("plan", "FORBIDDEN")
	return PlannedQuery{PlannerAudit: audit, Usage: usage}, err
}

// WithOrganization binds a node resolved by the native device organization
// reader. All executable plans still go through NewPlan with the current scope.
func (p PlannedQuery) WithOrganization(org Organization) PlannedQuery {
	p.Query = cloneQuery(p.Query)
	p.Conditions = slices.Clone(p.Conditions)
	p.Query.Filters = withoutOrganization(p.Query.Filters)
	if p.orgOrigin == "" {
		p.orgOrigin = OriginExplicit
	}
	p.Conditions = slices.DeleteFunc(p.Conditions, func(c Condition) bool { return organizationField(c.Field) })
	for _, filter := range []Filter{{"project_id", "eq", org.ProjectID}, {"org_node_id", "eq", org.OrgNodeID}} {
		p.Query.Filters = append(p.Query.Filters, filter)
		p.Conditions = append(p.Conditions, Condition{Filter: filter, Origin: p.orgOrigin})
	}
	p.OrganizationName = ""
	org.OrgPath = slices.Clone(org.OrgPath)
	p.Organization = &org
	return p
}

type consolePlanner struct {
	caller    ToolCaller
	retriever Retriever
}

func NewConsolePlanner(caller ToolCaller, retrievers ...Retriever) Planner {
	var retriever Retriever = NewBM25FallbackRetriever("embedding_disabled")
	if len(retrievers) > 0 && retrievers[0] != nil {
		retriever = retrievers[0]
	}
	return &consolePlanner{caller: caller, retriever: retriever}
}

func (p *consolePlanner) Plan(ctx context.Context, in PlanInput) (out PlannedQuery, err error) {
	started := time.Now()
	observation := ObservationV1{Version: 1, PreflightCode: "pass", ContextBinding: "none", ContextBlock: "none",
		RetrievalCode: "not_requested", FirstAnswer: "not_called", RepairResult: "not_attempted"}
	in.observation = &observation
	defer func() {
		observation.PlanningMS = int(time.Since(started).Milliseconds())
		if out.Source != "" {
			out.LatencyMS = observation.PlanningMS
		}
		if out.Query.DatasetID != "" {
			out.DatasetID = out.Query.DatasetID
		} else if out.Source != "" && out.DatasetID == "" {
			out.DatasetID = in.requestedDataset
		}
		out.UsesCollection = in.contextBinding.collection != nil && len(out.ContextOrdinals) > 0
		observation.finishPlan(in, out, err)
		if out.PlannerAudit == (PlannerAudit{}) {
			out.observation = observation
		} else {
			out.PlannerAudit.observation = observation
		}
	}()
	if err := ctx.Err(); err != nil {
		return PlannedQuery{}, err
	}
	validInput := false
	if !in.Replay && in.ClearField == "" {
		in.Input = strings.TrimSpace(in.Input)
		validInput = in.Input != "" && len(in.Input) <= maxPlanInput && utf8.ValidString(in.Input) &&
			strings.IndexFunc(in.Input, func(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune("\t\n\r", r) }) < 0
		if validInput {
			in.question = analyzeConsoleQuestion(in.Input)
		}
		if err := in.refreshAuthority(ctx); err != nil {
			if errors.Is(err, ErrForbidden) {
				return forbiddenConsoleQuery(PlannerAudit{DatasetID: in.question.requestedDataset()}, TokenUsage{}, err)
			}
			return PlannedQuery{}, err
		}
	}
	if !in.Scope.Allowed() {
		return forbiddenConsoleQuery(PlannerAudit{}, TokenUsage{}, ErrForbidden)
	}
	if in.RequireRemote && !in.AllowRemote {
		return forbiddenConsoleQuery(PlannerAudit{}, TokenUsage{}, ErrRemoteForbidden)
	}
	if in.Replay || in.ClearField != "" {
		replayed, err := replayConsoleQuery(in)
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrRemoteForbidden) {
			return forbiddenConsoleQuery(PlannerAudit{}, TokenUsage{}, err)
		}
		return replayed, err
	}
	if !validInput {
		observation.PreflightCode = "invalid_input"
		return PlannedQuery{}, ErrUnplannable
	}
	if colloquialRemoteChooser(in.Input) {
		in.RequireRemote, in.AllowClarification = true, false
		in.Previous, in.PreviousOrganization = nil, nil
	}
	if in.question.monitoring.scopedRange || in.question.faultInventory && in.question.ref.kind == noThreadReference {
		in.Previous, in.PreviousOrganization = nil, nil
	}
	if in.Previous != nil {
		if _, err := NewPlan(*in.Previous, in.Scope); err != nil || in.Previous.DatasetID != DatasetDevices ||
			hasOrganization(in.Previous.Filters) && (!in.AllowOrganization || in.PreviousOrganization == nil) {
			in.Previous = nil
			in.PreviousOrganization = nil
		}
	}
	catalog := ConsoleCatalog(in.Scope, in.AllowRemote, in.AllowRelease, in.AllowMonitor)
	if len(catalog) == 0 {
		return forbiddenConsoleQuery(PlannerAudit{}, TokenUsage{}, ErrForbidden)
	}
	if !in.AllowOrganization {
		for i := range catalog {
			catalog[i].Fields = slices.DeleteFunc(catalog[i].Fields, organizationField)
		}
	}

	// Evaluate the user's question independently of the proposed tool call.
	// Explicit names and IDs are data slots and may contain trend keywords.
	question := in.question
	entities, entityFilters := question.entities, question.filters
	remaining, dataset, ref := question.remaining, question.dataset, question.ref
	in.requestedDataset, in.intentText = dataset, remaining
	in.explicitDeviceFilters = entityFilters
	knownRejection := question.unsupported
	if knownRejection == "" {
		if question.mixed {
			knownRejection = rejectCrossDataset
		} else {
			knownRejection = datasetQualifierRejection(remaining, dataset)
		}
	}
	if !question.valid {
		observation.PreflightCode = "invalid_entity_slot"
		knownRejection = rejectAmbiguous
	}
	if knownRejection != "" {
		return rejectedConsoleQuery(knownRejection, TokenUsage{}), ErrUnplannable
	}
	if in.RequireRemote && (question.explain || question.collection != nil) {
		return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
	}
	if dataset != "" {
		if !in.allowsDataset(dataset) {
			return forbiddenConsoleQuery(PlannerAudit{DatasetID: dataset}, TokenUsage{}, ErrForbidden)
		}
		if entities.Organization != "" || in.RequireRemote {
			return rejectedConsoleQuery(rejectCrossDataset, TokenUsage{}), ErrUnplannable
		}
	}
	if question.collectionNeedsTarget {
		return rejectedConsoleQuery(rejectMissingDevice, TokenUsage{}), ErrUnplannable
	}
	if !in.UseThreadContext {
		switch {
		case question.explain:
			in.blockObservation("no_anchor")
			return rejectedConsoleQuery(rejectMissingCollection, TokenUsage{}), ErrUnplannable
		case ref.kind == threadAmbiguousDevices, ref.kind == threadCollection, ref.explicitDevice() && (dataset != "" || question.faultDetail):
			in.blockObservation("ambiguous_ref")
			return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
		case ref.kind == threadImplicitDevice:
			in.blockObservation("no_anchor")
			return rejectedConsoleQuery(rejectMissingDevice, TokenUsage{}), ErrUnplannable
		}
	} else {
		bound, resolveErr := in.bindThreadContext()
		if resolveErr != nil {
			return PlannedQuery{}, resolveErr
		}
		if !bound && ref.kind != threadReleaseTask {
			if question.explain {
				return rejectedConsoleQuery(rejectMissingCollection, TokenUsage{}), ErrUnplannable
			}
			if ref.kind == threadImplicitDevice {
				return rejectedConsoleQuery(rejectMissingDevice, TokenUsage{}), ErrUnplannable
			}
			return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
		}
		if dataset == DatasetDeviceHealth && in.contextBinding.deviceID == "" &&
			!slices.ContainsFunc(entityFilters, func(f Filter) bool { return f.Op == "eq" && lookupField(f) }) {
			return rejectedConsoleQuery(rejectMissingDevice, TokenUsage{}), ErrUnplannable
		}
		if id := in.contextBinding.deviceID; id != "" && (entities.Organization != "" ||
			slices.ContainsFunc(entityFilters, func(f Filter) bool { return lookupField(f) && f != (Filter{"device_id", "eq", id}) })) {
			return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
		}
	}
	if question.collection != nil {
		if plan, err := planCollectionQuery(in); err == nil {
			return plan, nil
		}
		observation.PreflightCode = "collection_conflict"
		return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
	}
	if dataset == DatasetDeliveryOutcomes {
		in.deliveryTaskID = explicitReleaseTaskID(remaining)
		if in.deliveryTaskID == "" {
			in.deliveryTaskID = in.contextBinding.taskID
		}
		if in.deliveryTaskID == "" && releaseTaskReference(remaining) {
			if in.AllowClarification {
				return PlannedQuery{
					PlannerAudit:  PlannerAudit{Source: PlannerFastPath, FallbackReason: NoFallback, DatasetID: dataset},
					Clarification: &Clarification{Reason: missingTask, MissingField: "task_id"},
				}, nil
			}
			return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
		}
	}
	if _, explicit, followUp := followUpPhrase(in.Input); in.Previous == nil && in.contextBinding.ordinal == 0 && explicit && followUp {
		return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
	}
	if entities.Organization != "" && !in.AllowOrganization {
		return forbiddenConsoleQuery(PlannerAudit{}, TokenUsage{}, ErrForbidden)
	}
	parsed := parseDevicePhrase(remaining, entityFilters)
	in.RequireRemote = in.RequireRemote || parsed != nil && parsed.remote
	if in.RequireRemote && in.contextBinding.ordinal > 0 {
		return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
	}
	if dataset != "" && in.RequireRemote {
		return rejectedConsoleQuery(rejectCrossDataset, TokenUsage{}), ErrUnplannable
	}
	if in.RequireRemote && !in.AllowRemote {
		return forbiddenConsoleQuery(PlannerAudit{}, TokenUsage{}, ErrRemoteForbidden)
	}
	if in.PreviousClarificationReply && isClarificationFollowUp(in.Input, parsed) {
		in.AllowClarification = false
	}
	bareEnum, bareRecognized := enumAliases[strings.ToLower(strings.Trim(remaining, " \t\r\n?!？！。"))]
	barePlatform := bareRecognized && bareEnum.Field == "platform" && len(entityFilters) == 0 && entities.Organization == ""
	noGoal := parsed != nil && !parsed.remote && entities.Organization == "" && len(parsed.filters) == 0 && len(parsed.groups) == 0 &&
		(parsed.unrecognized == "" && (!parsed.device || parsed.action == "") ||
			parsed.unrecognized == "异常" && !parsed.device && parsed.action == List)
	ambiguousStatus := parsed != nil && parsed.action == Aggregate && parsed.unrecognized == "异常" && entities.Organization == ""
	if dataset == "" && in.contextBinding.ordinal == 0 && (barePlatform || noGoal || ambiguousStatus) {
		if clarification := localClarification(in, parsed, entities.Organization, true); clarification != nil {
			return PlannedQuery{
				PlannerAudit:  PlannerAudit{Source: PlannerFastPath, FallbackReason: NoFallback},
				Clarification: clarification,
			}, nil
		}
		return rejectedConsoleQuery(rejectAmbiguous, TokenUsage{}), ErrUnplannable
	}
	fallbackReason := ModelUnconfigured
	var model PlannedQuery
	if p.caller != nil {
		plannerTime := maxPlannerTime
		if !question.explain && distinctDatasets(catalog) > 1 {
			plannerTime = maxMultiDatasetPlannerTime
		}
		modelCtx, cancel := context.WithTimeout(ctx, plannerTime)
		model, err = p.planWithTools(modelCtx, in, catalog)
		timeout := errors.Is(err, context.DeadlineExceeded) || errors.Is(modelCtx.Err(), context.DeadlineExceeded)
		cancel()
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrRemoteForbidden) {
			return forbiddenConsoleQuery(model.PlannerAudit, model.Usage, err)
		}
		var refreshErr *planningRefreshError
		if errors.As(err, &refreshErr) {
			model.Source, model.FallbackReason = PlannerRejected, ModelUnavailable
			return model, err
		}
		if question.explain && model.ModelCalls > 0 {
			// Revalidate outside the model deadline before accepting its reply
			// or rendering a fallback from the same historical facts.
			if refreshErr := in.refreshAuthority(ctx); refreshErr != nil {
				if errors.Is(refreshErr, ErrForbidden) {
					return forbiddenConsoleQuery(model.PlannerAudit, model.Usage, refreshErr)
				}
				audit := model.PlannerAudit
				audit.Source, audit.FallbackReason = PlannerRejected, ModelUnavailable
				return PlannedQuery{PlannerAudit: audit, Usage: model.Usage}, refreshErr
			}
		}
		if err == nil && !timeout {
			if model.Rejection != "" && (question.explain || !exactPlatformCount(parsed, entities.Organization)) {
				return model, ErrUnplannable
			}
			if model.Explanation != nil || question.explain && model.Query.DatasetID != "" {
				return model, nil
			}
			if model.Clarification != nil {
				if bindClarification(in, parsed, entities.Organization, model.Clarification) {
					return model, nil
				}
			} else if preservesRemoteQuery(in, parsed, entities.Organization, model) &&
				preservesPlatformCount(parsed, entities.Organization, model) {
				return model, nil
			}
			model.PlannerAudit.reject("plan", "constraint_mismatch")
			if model.RepairAttempts > 0 {
				observation.RepairResult = "failed"
			}
			err = ErrInvalidPlan
		}
		switch {
		case timeout:
			fallbackReason = ModelTimeout
			model.PlannerAudit.reject("transport", "timeout")
		case errors.Is(err, errInvalidToolReply), errors.Is(err, ErrInvalidPlan):
			fallbackReason = ModelInvalid
		default:
			fallbackReason = ModelUnavailable
		}
	}
	if err := ctx.Err(); err != nil {
		audit := model.PlannerAudit
		audit.Source, audit.FallbackReason = PlannerRejected, fallbackReason
		return PlannedQuery{PlannerAudit: audit, Usage: model.Usage}, err
	}
	if question.explain && in.contextBinding.collection != nil {
		anchor := *in.contextBinding.collection
		explanation := resolveDeviceExplanation(anchor, in.Input, "", "")
		audit := model.PlannerAudit
		audit.Source, audit.FallbackReason, audit.DatasetID = PlannerFastPath, fallbackReason, DatasetDevices
		return PlannedQuery{PlannerAudit: audit, Explanation: explanation,
			Usage: model.Usage, ContextOrdinals: []int64{anchor.Ordinal}}, nil
	}
	// Cross-dataset and positional resolution must preserve the exact server
	// selector. The only grounded fallback is the existing deterministic
	// same-dataset refinement of already-validated filters.
	if (in.contextBinding.ordinal > 0 && !in.contextBinding.inherit) || model.RejectCode == contextNotGrounded {
		model.Source, model.FallbackReason = PlannerRejected, fallbackReason
		return PlannedQuery{PlannerAudit: model.PlannerAudit, Usage: model.Usage}, ErrUnplannable
	}
	if dataset == "" {
		out, err = p.fastPlan(ctx, in, catalog)
	} else {
		err = ErrUnplannable
	}
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrRemoteForbidden) {
		return forbiddenConsoleQuery(model.PlannerAudit, model.Usage, err)
	}
	if err == nil && !preservesRemoteQuery(in, parsed, entities.Organization, out) {
		out, err = PlannedQuery{}, ErrUnplannable
	}
	if dataset == "" && errors.Is(err, ErrUnplannable) && in.contextBinding.ordinal == 0 {
		if clarification := localClarification(in, parsed, entities.Organization, false); clarification != nil {
			out, err = PlannedQuery{Clarification: clarification}, nil
		}
	}
	out.PlannerAudit = model.PlannerAudit
	out.Source = PlannerFastPath
	out.FallbackReason = fallbackReason
	if dataset != "" && out.DatasetID == "" {
		out.DatasetID = dataset
	}
	out.Usage = model.Usage
	out.ContextOrdinals = model.ContextOrdinals
	if err == nil && in.contextBinding.inherit && len(out.ContextOrdinals) == 0 {
		out.ContextOrdinals = []int64{in.contextBinding.ordinal}
	}
	return out, err
}

func planCollectionQuery(in PlanInput) (PlannedQuery, error) {
	bound, parsed := in.contextBinding.collection, in.question.collection
	if bound == nil || in.Previous == nil || parsed == nil {
		return PlannedQuery{}, ErrInvalidPlan
	}
	for _, proposed := range parsed.filters {
		if slices.ContainsFunc(in.Previous.Filters, func(previous Filter) bool {
			return previous.Field == proposed.Field && previous != proposed
		}) {
			return PlannedQuery{}, ErrInvalidPlan
		}
	}
	q := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: parsed.action,
		Filters: parsed.filters, GroupBy: parsed.groups}
	if q.Action == "" {
		q.Action = in.Previous.Action
	}
	if q.Action == in.Previous.Action {
		q.Limit = in.Previous.Limit
		if len(q.GroupBy) == 0 {
			q.GroupBy = in.Previous.GroupBy
		}
	}
	plan, err := makeConsoleQuery(q, "", true, in, PlannerFastPath)
	if err != nil {
		return PlannedQuery{}, err
	}
	plan.ContextOrdinals = []int64{bound.Ordinal}
	return plan, nil
}

func preservesRemoteQuery(in PlanInput, parsed *parsedPhrase, organization string, plan PlannedQuery) bool {
	if !in.RequireRemote {
		return true
	}
	if !plan.Query.RemoteSelection || parsed == nil ||
		organization != "" && plan.OrganizationName != organization {
		return false
	}
	if colloquialRemoteChooser(in.Input) {
		return plan.Organization == nil && plan.OrganizationName == "" &&
			slices.Equal(plan.Query.Filters, []Filter{{"status", "eq", "online"}})
	}
	return !slices.ContainsFunc(parsed.filters, func(filter Filter) bool {
		return !slices.Contains(plan.Query.Filters, filter)
	})
}

// An exact platform count must preserve the stated filters and grouping even
// when the provider returns a structurally valid plan with different scope.
func preservesPlatformCount(parsed *parsedPhrase, organization string, model PlannedQuery) bool {
	if !exactPlatformCount(parsed, organization) {
		return true
	}
	return model.Query.Action == Aggregate && !model.Query.RemoteSelection && model.OrganizationName == "" && model.Organization == nil &&
		len(model.Query.Filters) == len(parsed.filters) &&
		!slices.ContainsFunc(parsed.filters, func(filter Filter) bool { return !slices.Contains(model.Query.Filters, filter) }) &&
		slices.Equal(model.Query.GroupBy, parsed.groups)
}

func exactPlatformCount(parsed *parsedPhrase, organization string) bool {
	return parsed != nil && parsed.action == Aggregate && !parsed.remote && !parsed.lookup && parsed.unrecognized == "" &&
		organization == "" && slices.ContainsFunc(parsed.filters, platformField) && (parsed.device || parsed.deviceUnit)
}

// RefineRemoteSelection applies a recognized filter edit to the immediately
// preceding remote selection's query shape. The caller supplies fresh native
// authority and the authorized prior query. No prior result or model is used.
// A recognized failure must not fall through to general-purpose planning.
func RefineRemoteSelection(in PlanInput) (PlannedQuery, bool, error) {
	phrase, prefix, followUp := followUpPhrase(in.Input)
	if in.Previous == nil || !in.Previous.RemoteSelection || !prefix || !followUp {
		return PlannedQuery{}, false, nil
	}
	question := analyzeConsoleQuestion(in.Input)
	if !question.valid || question.mixed || question.explain || question.ref.kind != threadSameDataset {
		return PlannedQuery{}, false, nil
	}
	if !in.AllowRemote {
		return PlannedQuery{}, true, ErrRemoteForbidden
	}
	if in.Previous.DatasetID != DatasetDevices || in.Previous.DatasetVersion != DatasetVersion {
		return PlannedQuery{}, true, ErrInvalidPlan
	}
	prior, err := NewPlan(*in.Previous, in.Scope)
	if err != nil {
		return PlannedQuery{}, true, err
	}
	parsed, organization := parseConsoleRefinement(phrase, true)
	if parsed == nil || parsed.action == Aggregate || len(parsed.groups) != 0 {
		return PlannedQuery{}, true, ErrUnplannable
	}
	previous := prior.Query()
	// Replacing a selector requires a fresh selector of that kind. Silently
	// dropping it would broaden the prior shortlist.
	if (hasOrganization(previous.Filters) && organization == "") ||
		(slices.ContainsFunc(previous.Filters, lookupField) && !slices.ContainsFunc(parsed.filters, lookupField)) {
		return PlannedQuery{}, true, ErrUnplannable
	}
	previous.Filters = slices.DeleteFunc(previous.Filters, func(f Filter) bool {
		return f.Field != "platform" && f.Field != "status"
	})
	in.Previous, in.PreviousOrganization = &previous, nil
	next := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, Filters: parsed.filters, RemoteSelection: true}
	plan, err := makeConsoleQuery(next, organization, true, in, PlannerFastPath)
	return plan, true, err
}

func parseConsoleRefinement(phrase string, allowBareOrganization bool) (*parsedPhrase, string) {
	var intent Intent
	var filters []Filter
	remaining, valid := extractEntities(phrase, &intent, &filters)
	if !valid || unsupportedQuestion(remaining) {
		return nil, ""
	}
	parsed := parseDevicePhrase(remaining, filters)
	if parsed == nil || parsed.remote {
		return nil, ""
	}
	if allowBareOrganization && parsed.unrecognized != "" &&
		len(parsed.filters) == 0 && parsed.action == "" && intent.Organization == "" {
		name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(remaining), "的"))
		if bareOrganization(name) {
			intent.Organization = name
			parsed.unrecognized = ""
		}
	}
	if parsed.unrecognized != "" || (len(parsed.filters) == 0 && intent.Organization == "") {
		return nil, ""
	}
	return parsed, intent.Organization
}

func (p *consolePlanner) fastPlan(ctx context.Context, in PlanInput, catalog []CatalogEntry) (PlannedQuery, error) {
	if in.question.faultInventory && in.question.ref.kind == noThreadReference {
		return faultInventoryPlan(in)
	}
	if followUp, prefix, ok := followUpPhrase(in.Input); ok {
		remote := in.Previous != nil && in.Previous.RemoteSelection
		if parsed, organization := parseConsoleRefinement(followUp, remote && prefix); parsed != nil && (prefix || parsed.action == "") {
			if in.Previous == nil {
				return PlannedQuery{}, ErrUnplannable
			}
			query := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: parsed.action, Filters: parsed.filters, GroupBy: parsed.groups, RemoteSelection: remote}
			return makeConsoleQuery(query, organization, true, in, PlannerFastPath)
		}
		if prefix {
			return PlannedQuery{}, ErrUnplannable
		}
	}
	if in.contextBinding.inherit {
		return PlannedQuery{}, ErrUnplannable
	}
	input := in.Input
	switch strings.TrimRight(input, "。？！?!") {
	case "全部在线", "全部在线设备", "所有在线设备":
		input = "有多少台在线设备"
	}
	intent, err := ResolveIntent(ctx, observedRetriever{retriever: p.retriever, observation: in.observation}, input, catalog)
	if err == nil && intent.Query == nil {
		return PlannedQuery{}, ErrUnplannable
	}
	if err != nil {
		return PlannedQuery{}, err
	}
	return makeConsoleQuery(*intent.Query, intent.Organization, false, in, PlannerFastPath)
}

func faultInventoryPlan(in PlanInput) (PlannedQuery, error) {
	inherit := in.question.ref.kind == threadSameDataset
	action := List
	if inherit {
		if in.Previous == nil {
			return PlannedQuery{}, ErrUnplannable
		}
		action = in.Previous.Action
	}
	query := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: action,
		Filters: []Filter{{"status", "eq", "error"}}}
	return makeConsoleQuery(query, "", inherit, in, PlannerFastPath)
}

func followUpPhrase(input string) (phrase string, explicitPrefix, ok bool) {
	input = strings.TrimFunc(input, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("。？！?!，,、", r)
	})
	for _, marker := range []string{"那么", "改成", "换成", "只看", "换"} {
		if rest, ok := strings.CutPrefix(input, marker); ok {
			return strings.TrimSpace(rest), true, true
		}
	}
	if rest, ok := strings.CutPrefix(input, "那"); ok {
		trimmed := strings.TrimSpace(rest)
		token := prefixWord(strings.ToLower(trimmed), phraseTokens)
		if _, enum := enumAliases[token]; enum || rest != trimmed {
			return trimmed, true, true
		}
	}
	if rest, ok := strings.CutSuffix(input, "呢"); ok {
		return strings.TrimSpace(rest), false, true
	}
	return "", false, false
}

func makeConsoleQuery(delta Query, organizationName string, inherit bool, in PlanInput, source string) (PlannedQuery, error) {
	if organizationName != "" && (!in.AllowOrganization || !validValue(organizationName, 256)) {
		return PlannedQuery{}, ErrForbidden
	}
	if delta.RemoteSelection && !in.AllowRemote {
		return PlannedQuery{}, ErrRemoteForbidden
	}
	if inherit && (in.Previous == nil || in.Previous.RemoteSelection != delta.RemoteSelection ||
		in.Previous.DatasetID != delta.DatasetID || in.Previous.DatasetVersion != delta.DatasetVersion) {
		return PlannedQuery{}, ErrInvalidPlan
	}
	if hasOrganization(delta.Filters) {
		// Organization identifiers originate only in a trusted query result.
		return PlannedQuery{}, ErrInvalidPlan
	}
	query := cloneQuery(delta)
	query.Filters = nil
	out := PlannedQuery{Query: query, OrganizationName: organizationName, ContinuesClarification: inherit && in.PreviousClarificationReply,
		PlannerAudit: PlannerAudit{Source: source, FallbackReason: NoFallback}, orgOrigin: OriginExplicit}
	if inherit {
		if out.Query.Action == "" {
			out.Query.Action = in.Previous.Action
		}
		if organizationName == "" {
			out.Organization = in.PreviousOrganization
		} else if hasOrganization(in.Previous.Filters) {
			out.orgOrigin = OriginReplaced
		}
		for _, filter := range in.Previous.Filters {
			if !organizationField(filter.Field) || organizationName == "" {
				out.Conditions = append(out.Conditions, Condition{Filter: filter, Origin: OriginInherited})
			}
		}
	}
	// Validate the raw model delta before its fields can override inherited data.
	if _, err := NewPlan(Query{
		DatasetID:      query.DatasetID,
		DatasetVersion: query.DatasetVersion,
		Action:         validationAction(out.Query.Action),
		Filters:        delta.Filters,
		Metrics:        query.Metrics,
		GroupBy:        query.GroupBy,
		Limit:          query.Limit,
	}, in.Scope); err != nil {
		return PlannedQuery{}, err
	}
	for _, filter := range delta.Filters {
		setCondition(&out.Conditions, filter)
	}
	return finishConsoleQuery(out, in.Scope)
}

func validationAction(action string) string {
	// Lookup may inherit its required exact ID/name. Validate that requirement
	// over the full query instead of the partial delta.
	if action == Lookup {
		return List
	}
	return action
}

func replayConsoleQuery(in PlanInput) (PlannedQuery, error) {
	if in.Previous == nil {
		return PlannedQuery{}, ErrUnplannable
	}
	q := cloneQuery(*in.Previous)
	if q.DatasetID != DatasetDevices {
		return PlannedQuery{}, ErrInvalidPlan
	}
	if _, err := NewPlan(q, in.Scope); err != nil {
		return PlannedQuery{}, err
	}
	out := PlannedQuery{Query: q, Organization: in.PreviousOrganization, ContinuesClarification: in.PreviousClarificationReply,
		PlannerAudit: PlannerAudit{Source: PlannerReplay, FallbackReason: NoFallback}, orgOrigin: OriginExplicit}
	if in.ClearField != "" {
		clearOrganization := in.ClearField == "organization" || organizationField(in.ClearField)
		matched := false
		for _, f := range q.Filters {
			matched = matched || f.Field == in.ClearField || clearOrganization && organizationField(f.Field)
		}
		if !matched {
			return PlannedQuery{}, ErrInvalidPlan
		}
		q.Filters = slices.DeleteFunc(q.Filters, func(f Filter) bool {
			return f.Field == in.ClearField || clearOrganization && organizationField(f.Field)
		})
		if clearOrganization {
			out.Organization = nil
		}
		if q.Action == Lookup && !slices.ContainsFunc(q.Filters, lookupField) {
			q.Action = List
		}
	}
	if q.RemoteSelection {
		if !in.AllowRemote {
			return PlannedQuery{}, ErrRemoteForbidden
		}
		if in.ClearField == "status" {
			return PlannedQuery{}, ErrInvalidPlan
		}
	}
	if hasOrganization(q.Filters) && (!in.AllowOrganization || out.Organization == nil) {
		return PlannedQuery{}, ErrForbidden
	}
	out.Query = q
	for _, f := range q.Filters {
		out.Conditions = append(out.Conditions, Condition{Filter: f, Origin: OriginExplicit})
	}
	return finishConsoleQuery(out, in.Scope)
}

func finishConsoleQuery(out PlannedQuery, scope Scope) (PlannedQuery, error) {
	q := out.Query
	q.Filters = make([]Filter, 0, len(out.Conditions))
	for _, c := range out.Conditions {
		q.Filters = append(q.Filters, c.Filter)
	}
	if q.Action == Aggregate && len(q.GroupBy) == 0 && !slices.ContainsFunc(q.Filters, platformField) {
		q.GroupBy = []string{"platform"}
	}
	if q.RemoteSelection {
		online := Filter{Field: "status", Op: "eq", Value: "online"}
		if !setFilter(&q.Filters, online) || slices.Contains(q.Filters, Filter{Field: "platform", Op: "eq", Value: "unknown"}) {
			return PlannedQuery{}, ErrInvalidPlan
		}
		if !slices.ContainsFunc(out.Conditions, func(c Condition) bool { return c.Field == "status" }) {
			out.Conditions = append(out.Conditions, Condition{Filter: online, Origin: OriginExplicit})
		}
		q.Action, q.Limit, q.GroupBy = List, RemoteLimit, nil
	}
	plan, err := NewPlan(q, scope)
	if err != nil {
		return PlannedQuery{}, err
	}
	out.Query = plan.Query()
	return out, nil
}

func setCondition(conditions *[]Condition, f Filter) {
	for i, previous := range *conditions {
		if previous.Field == f.Field {
			origin := OriginExplicit
			if previous.Filter != f {
				origin = OriginReplaced
			}
			(*conditions)[i] = Condition{Filter: f, Origin: origin}
			return
		}
	}
	*conditions = append(*conditions, Condition{Filter: f, Origin: OriginExplicit})
}

func hasOrganization(filters []Filter) bool {
	return slices.ContainsFunc(filters, func(f Filter) bool { return organizationField(f.Field) })
}

func withoutOrganization(filters []Filter) []Filter {
	return slices.DeleteFunc(filters, func(f Filter) bool { return organizationField(f.Field) })
}

func organizationField(field string) bool {
	return field == "project_id" || field == "org_node_id" || field == "org_path"
}

func lookupField(f Filter) bool { return f.Field == "device_id" || f.Field == "name" }

func platformField(f Filter) bool { return f.Field == "platform" }
