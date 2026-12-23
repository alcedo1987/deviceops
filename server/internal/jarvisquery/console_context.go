package jarvisquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	MaxContextTurns = 6
	MaxContextBytes = 4096
)

// ErrPlanningContextChanged stops the current planning attempt instead of
// replaying messages assembled using a superseded authority snapshot.
var ErrPlanningContextChanged = errors.New("planning authority or context changed")

var errPlanningContextSize = fmt.Errorf("planning context exceeds budget: %w", ErrPlanningContextChanged)

// ContextTurn contains only facts projected by the server from a revalidated
// prior turn. DeviceIDs are ordered and only supplied for a complete result.
// Query is internal and is never serialized into the window.
type ContextTurn struct {
	Ordinal        int64              `json:"ordinal"`
	DatasetID      string             `json:"dataset_id"`
	DatasetVersion int                `json:"dataset_version"`
	Action         string             `json:"action"`
	DeviceIDs      []string           `json:"device_ids,omitempty"`
	TaskIDs        []string           `json:"task_ids,omitempty"`
	Filters        []Filter           `json:"filters,omitempty"`
	Summary        *CollectionSummary `json:"summary,omitempty"`
	Query          *Query             `json:"-"`
	Organization   *Organization      `json:"-"`
}

// ContextWindow is in ordinal order, oldest first.
type ContextWindow []ContextTurn

// ModelJSON counts the exact UTF-8 JSON bytes used for model context and
// rejects malformed windows without truncating structured values.
func (w ContextWindow) ModelJSON() ([]byte, error) {
	if len(w) > MaxContextTurns {
		return nil, errPlanningContextSize
	}
	var last int64
	wire := slices.Clone(w)
	for i, turn := range w {
		if turn.Ordinal <= last || !KnownDataset(turn.DatasetID) || turn.DatasetVersion != DatasetVersion ||
			!slices.Contains([]string{List, Lookup, Aggregate}, turn.Action) ||
			turn.Action == Aggregate && len(turn.DeviceIDs) != 0 ||
			len(turn.DeviceIDs) > MaxLimit || len(turn.TaskIDs) > MaxLimit ||
			turn.DatasetID != DatasetDeliveryOutcomes && len(turn.TaskIDs) != 0 {
			return nil, ErrPlanningContextChanged
		}
		for _, id := range turn.DeviceIDs {
			if !validValue(id, 100) {
				return nil, ErrPlanningContextChanged
			}
		}
		for _, id := range turn.TaskIDs {
			if !validReportingFilter(Filter{"task_id", "eq", id}) {
				return nil, ErrPlanningContextChanged
			}
		}
		for _, f := range turn.Filters {
			if !safeContextFilter(f) {
				return nil, ErrPlanningContextChanged
			}
		}
		if turn.Summary != nil {
			if !turn.validCollectionSummary() {
				return nil, ErrPlanningContextChanged
			}
			projected := turn
			projected.DeviceIDs = nil
			raw, err := json.Marshal(projected)
			if err != nil {
				return nil, ErrPlanningContextChanged
			}
			if len(raw) > MaxCollectionContextBytes {
				return nil, errPlanningContextSize
			}
			wire[i] = projected
		}
		last = turn.Ordinal
	}
	if len(w) == 0 {
		return []byte("[]"), nil
	}
	data, err := json.Marshal(wire)
	if err != nil {
		return nil, ErrPlanningContextChanged
	}
	if len(data) > MaxContextBytes {
		return nil, errPlanningContextSize
	}
	return data, nil
}

func (turn ContextTurn) validCollectionSummary() bool {
	if turn.DatasetID != DatasetDevices || turn.Ordinal > MaxCollectionCount || len(turn.TaskIDs) != 0 ||
		turn.Summary == nil || !turn.Summary.Valid(turn.Action) ||
		turn.Summary.HasMore != nil && *turn.Summary.HasMore && len(turn.DeviceIDs) != 0 ||
		len(turn.Filters) > 2 {
		return false
	}
	fields := make(map[string]bool, len(turn.Filters))
	for _, f := range turn.Filters {
		if f.Field != "platform" && f.Field != "status" || fields[f.Field] {
			return false
		}
		fields[f.Field] = true
	}
	return true
}

func safeContextFilter(f Filter) bool {
	switch f.Field {
	case "platform", "status":
		return validFilter(f)
	case "device_status", "outcome", "outcome_status", "severity", "fault_type", "resolved":
		return validReportingFilter(f)
	}
	return false
}

// PlanningAuthority is obtained using current server-side authority. Refresh
// must release any database transaction before returning.
type PlanningAuthority struct {
	Scope
	AllowOrganization      bool
	AllowRemote            bool
	AllowRelease           bool
	AllowMonitor           bool
	Window                 ContextWindow
	DraftAfterOrdinal      int64
	BlockedContextOrdinal  int64
	BlockedReleaseOrdinal  int64
	BlockedImplicitOrdinal int64
	ContextBlock           string // Optional fixed code for the store's most recent blocker.
	ContextSkipped         int    // Number of omitted entries observed by the store.
}

type planningRefreshError struct{ cause error }

func (e *planningRefreshError) Error() string { return e.cause.Error() }
func (e *planningRefreshError) Unwrap() error { return e.cause }

func (in *PlanInput) refreshAuthority(ctx context.Context) error {
	if in.Refresh == nil {
		return nil
	}
	if in.observation != nil {
		started := time.Now()
		in.observation.AuthorityChecks++
		defer func() { in.observation.AuthorityMS += int(time.Since(started).Milliseconds()) }()
	}
	current, err := in.Refresh(ctx)
	if err != nil {
		if current.ContextBlock != "" && current.ContextBlock != "none" && validObservationContextBlock(current.ContextBlock) {
			in.blockObservation(current.ContextBlock)
		} else if errors.Is(err, ErrForbidden) || errors.Is(err, ErrRemoteForbidden) {
			in.blockObservation("scope_changed")
		} else {
			in.blockObservation("authority_unavailable")
		}
		return &planningRefreshError{err}
	}
	if !current.Scope.Allowed() {
		in.blockObservation("scope_changed")
		return &planningRefreshError{ErrForbidden}
	}
	if in.RequireRemote && !current.AllowRemote {
		in.blockObservation("scope_changed")
		return &planningRefreshError{ErrRemoteForbidden}
	}
	if in.observation != nil && in.UseThreadContext && in.question.needsThreadContext() {
		in.observation.ContextSkipped = current.ContextSkipped
		if validObservationContextBlock(current.ContextBlock) {
			in.contextBlock = current.ContextBlock
		}
	}
	// Observation counters never participate in authorization or drift checks.
	current.ContextBlock, current.ContextSkipped = "", 0
	current.Scope = current.Scope.clone()
	if in.UseThreadContext && in.question.needsThreadContext() {
		current.Window = cloneContextWindow(current.Window)
		if current.DraftAfterOrdinal > 0 {
			current.Window = slices.DeleteFunc(current.Window, func(turn ContextTurn) bool {
				return turn.Ordinal <= current.DraftAfterOrdinal
			})
		}
	} else {
		current.Window = nil
		current.DraftAfterOrdinal = 0
		current.BlockedContextOrdinal = 0
		current.BlockedReleaseOrdinal = 0
	}
	if !in.UseThreadContext || !in.question.usesClarificationBarrier() {
		current.BlockedImplicitOrdinal = 0
	}
	if in.initialAuthority != nil && !reflect.DeepEqual(current, *in.initialAuthority) {
		switch in.contextBlock {
		case "authz_version_changed", "organization_denied", "authority_unavailable":
			in.blockObservation(in.contextBlock)
		default:
			in.blockObservation("scope_changed")
		}
		switch {
		case in.requestedDataset == DatasetDeliveryOutcomes && !current.AllowRelease,
			(in.requestedDataset == DatasetDeviceHealth || in.requestedDataset == DatasetFaultEvents) && !current.AllowMonitor:
			return &planningRefreshError{ErrForbidden}
		default:
			return &planningRefreshError{ErrPlanningContextChanged}
		}
	}
	in.Scope = current.Scope
	in.AllowOrganization, in.AllowRemote = current.AllowOrganization, current.AllowRemote
	in.AllowRelease, in.AllowMonitor = current.AllowRelease, current.AllowMonitor
	in.initialAuthority = &current
	return nil
}

func cloneContextWindow(w ContextWindow) ContextWindow {
	if len(w) == 0 {
		return nil
	}
	w = slices.Clone(w)
	for i := range w {
		turn := &w[i]
		turn.DeviceIDs = slices.Clone(turn.DeviceIDs)
		turn.TaskIDs = slices.Clone(turn.TaskIDs)
		turn.Filters = slices.Clone(turn.Filters)
		if turn.Summary != nil {
			turn.Summary = turn.Summary.Clone()
		}
		if turn.Query != nil {
			q := cloneQuery(*turn.Query)
			turn.Query = &q
		}
		if turn.Organization != nil {
			o := *turn.Organization
			o.OrgPath = slices.Clone(o.OrgPath)
			turn.Organization = &o
		}
	}
	return w
}

type threadReferenceKind uint8

const (
	noThreadReference threadReferenceKind = iota
	threadDevicePosition
	threadSingleDevice
	threadImplicitDevice
	threadAmbiguousDevices
	threadReleaseTask
	threadSameDataset
	threadCollection
)

type threadReference struct {
	kind     threadReferenceKind
	position int
}

func (ref threadReference) explicitDevice() bool {
	return ref.kind == threadDevicePosition || ref.kind == threadSingleDevice
}

type threadBinding struct {
	ordinal        int64
	dataset        string
	deviceID       string
	taskID         string
	inherit        bool
	position       int
	implicitAction string // required action on implicit monitoring follow-ups only
	collection     *ContextTurn
}

const contextNotGrounded = "context_not_grounded"

var positionalDevice = regexp.MustCompile(`第\s*([0-9０-９]+|[零〇一二两三四五六七八九十]+)\s*[台部]`)

var explicitDeviceReference = func() *regexp.Regexp {
	pattern := regexp.MustCompile(positionalDevice.String() +
		`|\b(?:first|second|third) device\b|首台|首部` +
		`|那台|这台|该设备|此设备|同一台|同一设备|刚才那台|刚才那部|它的|\b(?:that|same) device\b` +
		`|(它们|它們|这些设备|那些设备|上述设备|前面那些|这些|那些|这批设备|那批设备|\b(?:those|these) devices\b|其中|刚才那|上一条的)`)
	// One phrase may contain a shorter ambiguity marker, e.g. 刚才那台.
	pattern.Longest()
	return pattern
}()

func parseExplicitDeviceRefs(lowerRemaining string) threadReference {
	matches := explicitDeviceReference.FindAllStringSubmatch(lowerRemaining, 2)
	if len(matches) == 0 {
		return threadReference{}
	}
	if len(matches) > 1 {
		return threadReference{kind: threadAmbiguousDevices}
	}
	if matches[0][2] != "" {
		return threadReference{kind: threadCollection}
	}
	match := matches[0]
	if match[1] != "" {
		return threadReference{kind: threadDevicePosition, position: devicePosition(match[1])}
	}
	switch match[0] {
	case "first device", "首台", "首部":
		return threadReference{kind: threadDevicePosition, position: 1}
	case "second device":
		return threadReference{kind: threadDevicePosition, position: 2}
	case "third device":
		return threadReference{kind: threadDevicePosition, position: 3}
	default:
		return threadReference{kind: threadSingleDevice}
	}
}

// NeedsThreadContext prevents independent questions from scanning or exposing
// historical objects. The same classifier is used to resolve the reference.
func NeedsThreadContext(input string) bool {
	return analyzeConsoleQuestion(input).needsThreadContext()
}

func releaseTaskReference(input string) bool {
	return mentionsAny(strings.ToLower(input), "本次", "这次", "此次", "这批", "this release", "this upgrade", "task_id", "任务 id", "任务编号")
}

func contextReference(input, remaining, dataset string, explicit threadReference, monitoring monitoringPhrase) threadReference {
	if dataset == "" && colloquialRemoteChooser(input) {
		return threadReference{}
	}
	release := dataset == DatasetDeliveryOutcomes && explicitReleaseTaskID(remaining) == "" && releaseTaskReference(remaining)
	if explicit.kind != noThreadReference {
		if release {
			// Two separately implicit selectors cannot be resolved by
			// dropping either the release task or the device constraint.
			return threadReference{kind: threadAmbiguousDevices}
		}
		return explicit
	}
	if release {
		return threadReference{kind: threadReleaseTask}
	}
	if monitoring.implicit && monitoring.dataset == dataset {
		return threadReference{kind: threadImplicitDevice}
	}
	if phrase, explicit, ok := followUpPhrase(input); ok && dataset == "" {
		parsed := parseDevicePhrase(phrase, nil)
		if explicit || parsed == nil || parsed.action == "" || !parsed.device && !parsed.deviceUnit {
			return threadReference{kind: threadSameDataset}
		}
	}
	return threadReference{}
}

func devicePosition(value string) int {
	value = strings.Map(func(r rune) rune {
		if r >= '０' && r <= '９' {
			return r - '０' + '0'
		}
		return r
	}, value)
	if n, err := strconv.Atoi(value); err == nil {
		return n
	}
	digit := func(s string) int {
		runes := []rune(s)
		if len(runes) != 1 {
			return -1
		}
		if runes[0] == '两' {
			return 2
		}
		return slices.Index([]rune("零一二三四五六七八九"), runes[0])
	}
	if tens, units, ok := strings.Cut(value, "十"); ok {
		t, u := 1, 0
		if tens != "" {
			t = digit(tens)
		}
		if units != "" {
			u = digit(units)
		}
		if t > 0 && u >= 0 {
			return t*10 + u
		}
		return 0
	}
	return digit(value)
}

func (in *PlanInput) bindThreadContext() (bool, error) {
	ref, dataset := in.question.ref, in.question.dataset
	in.Previous, in.PreviousOrganization = nil, nil
	if ref.kind == noThreadReference && !in.question.explain {
		return true, nil
	}
	if ref.kind == threadAmbiguousDevices {
		in.blockObservation("ambiguous_ref")
		return false, nil
	}
	if in.initialAuthority == nil {
		in.blockObservation("no_anchor")
		return false, nil
	}
	w := in.initialAuthority.Window
	raw, err := w.ModelJSON()
	if err != nil {
		if errors.Is(err, errPlanningContextSize) {
			in.blockObservation("context_bytes")
		} else {
			in.blockObservation("no_legacy_proof")
		}
		return false, err
	}
	in.observeContext(w, raw)
	for _, entry := range w {
		if !in.allowsDataset(entry.DatasetID) {
			in.blockObservation("scope_changed")
			return false, ErrPlanningContextChanged
		}
	}
	if len(w) == 0 {
		in.blockAbsentAnchor()
		return false, nil
	}
	anchor := w[len(w)-1]
	if ref.kind == threadReleaseTask {
		i := len(w) - 1
		for i >= 0 && w[i].DatasetID != DatasetDeliveryOutcomes {
			i--
		}
		if i < 0 {
			in.blockAbsentAnchor()
			return false, nil
		}
		anchor = w[i]
	}
	blocked := in.initialAuthority.BlockedContextOrdinal
	if ref.kind == threadReleaseTask {
		blocked = in.initialAuthority.BlockedReleaseOrdinal
	}
	if in.question.usesClarificationBarrier() {
		blocked = max(blocked, in.initialAuthority.BlockedImplicitOrdinal)
	}
	if anchor.Ordinal <= in.initialAuthority.DraftAfterOrdinal {
		in.blockObservation("draft_barrier")
		return false, nil
	}
	if anchor.Ordinal <= blocked {
		if in.question.usesClarificationBarrier() && blocked == in.initialAuthority.BlockedImplicitOrdinal {
			in.blockObservation("clarification_barrier")
		} else if in.contextBlock != "" && in.contextBlock != "none" {
			in.blockObservation(in.contextBlock)
		} else {
			in.blockObservation("failed_turn_barrier")
		}
		return false, nil
	}
	if dataset == "" {
		dataset = DatasetDevices
	}
	binding := threadBinding{ordinal: anchor.Ordinal, dataset: dataset}
	switch ref.kind {
	case threadImplicitDevice:
		if anchor.Action == Aggregate || len(anchor.DeviceIDs) != 1 {
			in.blockPosition(anchor)
			return false, nil
		}
		binding.deviceID, binding.position = anchor.DeviceIDs[0], 1
		binding.implicitAction = List
		if dataset == DatasetDeviceHealth {
			binding.implicitAction = Lookup
		}
	case threadDevicePosition, threadSingleDevice:
		if anchor.Action == Aggregate {
			in.blockObservation("aggregate_position")
			return false, nil
		}
		pos := ref.position
		if ref.kind == threadSingleDevice && len(anchor.DeviceIDs) == 1 {
			pos = 1
		}
		if pos < 1 || pos > len(anchor.DeviceIDs) {
			in.blockPosition(anchor)
			return false, nil
		}
		binding.deviceID, binding.position = anchor.DeviceIDs[pos-1], pos
	case threadReleaseTask:
		if len(anchor.TaskIDs) != 1 {
			in.blockObservation("no_legacy_proof")
			return false, nil
		}
		binding.taskID = anchor.TaskIDs[0]
	case threadSameDataset, threadCollection, noThreadReference:
		if anchor.DatasetID != DatasetDevices || anchor.Query == nil || anchor.Query.DatasetID != anchor.DatasetID ||
			anchor.Query.DatasetVersion != anchor.DatasetVersion || anchor.Query.Action != anchor.Action || anchor.Query.RemoteSelection {
			in.blockObservation("no_legacy_proof")
			return false, nil
		}
		sealed, err := NewPlan(*anchor.Query, in.Scope)
		if err != nil {
			in.blockObservation("no_legacy_proof")
			return false, nil
		}
		q := sealed.Query()
		if in.question.explain || ref.kind == threadCollection {
			anchor.Query = &q
			if !explanationAnchorValid(anchor) {
				in.blockObservation("no_legacy_proof")
				return false, nil
			}
			binding.collection = &anchor
		}
		if hasOrganization(q.Filters) {
			org := anchor.Organization
			if !in.AllowOrganization || org == nil ||
				!slices.Contains(q.Filters, Filter{"project_id", "eq", org.ProjectID}) ||
				!slices.Contains(q.Filters, Filter{"org_node_id", "eq", org.OrgNodeID}) {
				in.blockObservation("organization_denied")
				return false, nil
			}
			in.PreviousOrganization = org
		}
		in.Previous = &q
		binding.inherit = true
	}
	in.contextBinding = binding
	if in.observation != nil {
		switch {
		case binding.deviceID != "":
			in.observation.ContextBinding = "single_device"
		case binding.taskID != "":
			in.observation.ContextBinding = "release_task"
		case in.question.explain:
			in.observation.ContextBinding = "collection_explain"
		case in.question.collection != nil && in.question.collection.action == List:
			in.observation.ContextBinding = "collection_list"
		case binding.inherit:
			in.observation.ContextBinding = "collection_refine"
		}
	}
	return true, nil
}

func (in PlanInput) observeContext(window ContextWindow, wire []byte) {
	if in.observation != nil && len(window) != 0 {
		in.observation.ContextTurns, in.observation.ContextBytes = len(window), len(wire)
	}
}

func (in PlanInput) blockObservation(reason string) {
	if in.observation != nil {
		in.observation.ContextBinding, in.observation.ContextBlock = "blocked", reason
	}
}

func (in PlanInput) blockAbsentAnchor() {
	switch {
	case in.question.usesClarificationBarrier() && in.initialAuthority.BlockedImplicitOrdinal > 0:
		in.blockObservation("clarification_barrier")
	case in.contextBlock != "" && in.contextBlock != "none":
		in.blockObservation(in.contextBlock)
	case in.initialAuthority.DraftAfterOrdinal > 0:
		in.blockObservation("draft_barrier")
	case in.initialAuthority.BlockedContextOrdinal > 0 || in.initialAuthority.BlockedReleaseOrdinal > 0:
		in.blockObservation("failed_turn_barrier")
	default:
		in.blockObservation("no_anchor")
	}
}

func (in PlanInput) blockPosition(anchor ContextTurn) {
	switch {
	case anchor.Action == Aggregate:
		in.blockObservation("aggregate_position")
	case anchor.Summary != nil && anchor.Summary.HasMore != nil && *anchor.Summary.HasMore:
		in.blockObservation("truncated_position")
	default:
		in.blockObservation("no_legacy_proof")
	}
}

func contextPlanFailure() *plannerToolError {
	return &plannerToolError{stage: "plan", code: contextNotGrounded, cause: ErrInvalidPlan}
}

// The tool does not accept provenance from the model. These fields are only
// ever supplied by the server, and an attempted override cannot be repaired.
func (in PlanInput) checkContextEnvelope(name, raw string) *plannerToolError {
	scopedRange := in.question.monitoring.scopedRange
	if (!in.UseThreadContext && !scopedRange) || len(raw) > maxToolArgumentSize {
		return nil
	}
	if !json.Valid([]byte(raw)) {
		return nil // Normal decoding reports invalid JSON.
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return nil // Normal decoding requires an object.
	}
	binding := in.contextBinding
	chooser := colloquialRemoteChooser(in.Input)
	standaloneFault := scopedRange || name == queryFaultsTool && in.requestedDataset == DatasetFaultEvents && binding.ordinal == 0
	fields := make(map[string]json.RawMessage)
	inheritSeen := false
	implicitSeen := make(map[string]bool, 2)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		var value json.RawMessage
		if err != nil || !ok || decoder.Decode(&value) != nil {
			return nil
		}
		fields[key] = value
		// Check every occurrence before the ordinary decoder normalizes the
		// object, so a subsequent false or null cannot conceal an override.
		folded := strings.ToLower(foldJSONKey(key))
		if binding.implicitAction != "" && (folded == "action" || folded == "device_id") {
			if implicitSeen[folded] {
				return contextPlanFailure()
			}
			implicitSeen[folded] = true
		}
		switch {
		case folded == "inherit_previous":
			if inheritSeen || (hasNonNullToolValue(value) && !bytes.Equal(bytes.TrimSpace(value), []byte("false")) &&
				(!binding.inherit || name != queryDevicesTool)) {
				return contextPlanFailure()
			}
			inheritSeen = true
		case strings.HasPrefix(folded, "source"), strings.HasPrefix(folded, "context"),
			strings.HasPrefix(folded, "previous"), strings.HasPrefix(folded, "provenance"),
			strings.HasPrefix(folded, "thread"), strings.HasPrefix(folded, "ordinal"),
			strings.HasPrefix(folded, "parent"), strings.HasPrefix(folded, "dependenc"),
			strings.HasPrefix(folded, "lineage"), strings.HasPrefix(folded, "window"),
			strings.HasPrefix(folded, "draft"), strings.HasPrefix(folded, "confirm"),
			strings.HasPrefix(folded, "preview"), strings.HasPrefix(folded, "proposal"),
			folded == "after_ordinal", folded == "snapshot_sha256", folded == "authority_sha256",
			strings.HasPrefix(folded, "requires_"):
			return contextPlanFailure()
		}
		if !hasNonNullToolValue(value) {
			continue
		}
		if standaloneFault && !in.validStandaloneFaultSelector(folded, value) {
			return contextPlanFailure()
		}
		switch folded {
		case "name_eq", "name_contains", "organization_name":
			if chooser || binding.deviceID != "" {
				return contextPlanFailure()
			}
		case "device_id", "platform":
			if chooser {
				return contextPlanFailure()
			}
		}
	}
	if standaloneFault && !in.hasStandaloneFaultSelectors(fields) {
		return contextPlanFailure()
	}
	if binding.ordinal == 0 || name == rejectQueryTool || name == searchDatasetTool {
		return nil
	}
	if queryToolDataset(name) != binding.dataset || binding.inherit && string(fields["inherit_previous"]) != "true" {
		return contextPlanFailure()
	}
	if binding.implicitAction != "" {
		var action string
		if json.Unmarshal(fields["action"], &action) != nil || action != binding.implicitAction {
			return contextPlanFailure()
		}
	}
	if binding.inherit {
		for _, key := range []string{"device_id", "name_eq", "name_contains", "organization_name"} {
			var value string
			if rawValue := fields[key]; rawValue != nil && json.Unmarshal(rawValue, &value) == nil &&
				value != "" && !strings.Contains(in.Input, value) {
				return contextPlanFailure()
			}
		}
	}
	if binding.deviceID != "" {
		var id string
		if json.Unmarshal(fields["device_id"], &id) != nil || id != binding.deviceID {
			return contextPlanFailure()
		}
	}
	if binding.taskID != "" {
		var id string
		if json.Unmarshal(fields["task_id"], &id) != nil || strings.ToLower(id) != binding.taskID {
			return contextPlanFailure()
		}
	}
	return nil
}

// A scoped, standalone fault question cannot acquire an object selector
// from the model. A selector explicitly supplied by the user must be kept.
func (in PlanInput) validStandaloneFaultSelector(key string, raw json.RawMessage) bool {
	var filter Filter
	switch key {
	case "device_id":
		filter.Field, filter.Op = "device_id", "eq"
	case "name_eq":
		filter.Field, filter.Op = "name", "eq"
	case "name_contains":
		filter.Field, filter.Op = "name", "contains"
	case "organization_name":
		return false
	default:
		return true
	}
	return json.Unmarshal(raw, &filter.Value) == nil && slices.Contains(in.explicitDeviceFilters, filter)
}

func (in PlanInput) hasStandaloneFaultSelectors(fields map[string]json.RawMessage) bool {
	for _, filter := range in.explicitDeviceFilters {
		key := "device_id"
		if filter.Field == "name" {
			key = "name_eq"
			if filter.Op == "contains" {
				key = "name_contains"
			}
		}
		var value string
		if json.Unmarshal(fields[key], &value) != nil || value != filter.Value {
			return false
		}
	}
	return true
}

func hasNonNullToolValue(raw json.RawMessage) bool {
	value := bytes.TrimSpace(raw)
	return len(value) != 0 && !bytes.Equal(value, []byte("null"))
}

func (in PlanInput) modelContextWindow() ContextWindow {
	w := in.initialAuthority.Window
	if bound := in.contextBinding.collection; bound != nil {
		return ContextWindow{*bound}
	}
	if in.contextBinding.implicitAction == "" && !slices.ContainsFunc(w, func(turn ContextTurn) bool {
		return turn.Summary != nil
	}) {
		return w
	}
	if in.contextBinding.implicitAction == "" && in.contextBinding.deviceID == "" {
		// Keep the legacy task/filter representation. The numeric summary has
		// a separate binding and is never projected into a different request.
		w = slices.Clone(w)
		for i := range w {
			if w[i].Summary != nil {
				w[i].Summary = nil
				w[i].DeviceIDs = nil
			}
		}
		return w
	}
	// Implicit resolution can only bind to the latest eligible singleton.
	// Project a fresh entry for the provider and keep the complete authority
	// snapshot intact so each subsequent call still detects any drift.
	anchor := w[len(w)-1]
	return ContextWindow{{
		Ordinal: anchor.Ordinal, DatasetID: anchor.DatasetID, DatasetVersion: anchor.DatasetVersion,
		Action: anchor.Action, DeviceIDs: []string{in.contextBinding.deviceID},
	}}
}

func (w ContextWindow) ordinals() []int64 {
	ordinals := make([]int64, len(w))
	for i := range w {
		ordinals[i] = w[i].Ordinal
	}
	return ordinals
}
