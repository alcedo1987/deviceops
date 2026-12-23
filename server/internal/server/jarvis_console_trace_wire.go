package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

var jarvisTraceIntegerKeys = [...]string{
	"jarvis.observation.version", "jarvis.model_calls", "jarvis.authority_checks",
	"jarvis.planning_bucket_ms", "jarvis.provider_bucket_ms",
}

// This is an independent wire allowlist, not a serialization of ObservationV1.
// New observation codes are not exported until deliberately added here.
var jarvisTraceEnums = [...]struct {
	key    string
	values []string // index zero = optional field absent
}{
	{"jarvis.preflight", []string{"", "pass", "invalid_input", "invalid_entity_slot", "historical_trend", "cross_dataset", "unsupported_filter", "monitoring_operation", "permission_denied", "remote_forbidden", "ambiguous_target", "missing_device", "collection_conflict", "clarification_required"}},
	{"jarvis.context_binding", []string{"", "none", "collection_refine", "collection_list", "collection_explain", "single_device", "release_task", "blocked"}},
	{"jarvis.context_block", []string{"", "none", "no_anchor", "ambiguous_ref", "no_legacy_proof", "aggregate_position", "truncated_position", "draft_barrier", "failed_turn_barrier", "clarification_barrier", "lineage_budget", "context_bytes", "scope_changed", "organization_denied", "authz_version_changed", "authority_unavailable"}},
	{"jarvis.retrieval", []string{"", "hybrid_hit", "embed_timeout", "embed_error", "embed_invalid", "below_floor", "bm25_only", "canceled", "not_requested"}},
	{"jarvis.first_answer", []string{"", "not_called", "ok", "rejected", "transport_error"}},
	{"jarvis.repair", []string{"", "not_attempted", "recovered", "failed"}},
	{"jarvis.decision", []string{"", "query", "template_a", "model_b", "reject", "rule_fallback"}},
	{"jarvis.delivery", []string{"", "query", "template_a", "model_b", "safe_fallback", "reject", "interrupted"}},
	{"jarvis.guard", []string{"", jarvisquery.ExplanationNumberMismatch, jarvisquery.ExplanationEntityDenied, jarvisquery.ExplanationIntentDenied, jarvisquery.ExplanationFormatInvalid, "invalid_envelope", "template_inapplicable", "source_lost"}},
}

type jarvisTraceRecord struct {
	accepted time.Time
	ints     [len(jarvisTraceIntegerKeys)]uint16
	enums    [len(jarvisTraceEnums)]uint8
}

func projectJarvisTrace(event TraceEvent) (jarvisTraceRecord, bool) {
	if event.Version != 1 || event.ModelCalls < 0 || event.ModelCalls > 3 ||
		event.AuthorityChecks < 0 || event.AuthorityChecks > 8 ||
		event.PlanningBucketMS != jarvisDurationBucket(event.PlanningBucketMS) ||
		event.ProviderBucketMS != jarvisDurationBucket(event.ProviderBucketMS) {
		return jarvisTraceRecord{}, false
	}
	record := jarvisTraceRecord{
		ints: [len(jarvisTraceIntegerKeys)]uint16{uint16(event.Version), uint16(event.ModelCalls), uint16(event.AuthorityChecks), uint16(event.PlanningBucketMS), uint16(event.ProviderBucketMS)},
	}
	for i, value := range [...]string{
		event.Preflight, event.ContextBinding, event.ContextBlock, event.Retrieval, event.FirstAnswer,
		event.Repair, event.Decision, event.Delivery, event.Guard,
	} {
		index := slices.Index(jarvisTraceEnums[i].values, value)
		if index < 0 {
			return jarvisTraceRecord{}, false
		}
		record.enums[i] = uint8(index)
	}
	return record, true
}

type jarvisOTLPValue struct {
	String string `json:"stringValue,omitempty"`
	Int    string `json:"intValue,omitempty"`
}

type jarvisOTLPAttribute struct {
	Key   string          `json:"key"`
	Value jarvisOTLPValue `json:"value"`
}

type jarvisOTLPResource struct {
	Attributes []jarvisOTLPAttribute `json:"attributes"`
}

type jarvisOTLPScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jarvisOTLPSpan struct {
	TraceID           string                `json:"traceId"`
	SpanID            string                `json:"spanId"`
	Name              string                `json:"name"`
	Kind              int                   `json:"kind"`
	StartTimeUnixNano string                `json:"startTimeUnixNano"`
	EndTimeUnixNano   string                `json:"endTimeUnixNano"`
	Attributes        []jarvisOTLPAttribute `json:"attributes"`
}

type jarvisOTLPScopeSpans struct {
	Scope jarvisOTLPScope  `json:"scope"`
	Spans []jarvisOTLPSpan `json:"spans"`
}

type jarvisOTLPResourceSpans struct {
	Resource   jarvisOTLPResource     `json:"resource"`
	ScopeSpans []jarvisOTLPScopeSpans `json:"scopeSpans"`
}

type jarvisOTLPRequest struct {
	ResourceSpans []jarvisOTLPResourceSpans `json:"resourceSpans"`
}

var errJarvisTraceRequestSize = errors.New("Jarvis trace batch over size limit")

func encodeJarvisTraceBatch(batch []jarvisTraceRecord) ([]byte, int, error) {
	if len(batch) > jarvisTraceBatchSize {
		return nil, 0, errJarvisTraceRequestSize
	}
	spans := make([]jarvisOTLPSpan, 0, len(batch))
	for _, record := range batch {
		var ids [24]byte
		if _, err := io.ReadFull(rand.Reader, ids[:]); err != nil ||
			[16]byte(ids[:16]) == [16]byte{} || [8]byte(ids[16:]) == [8]byte{} {
			continue
		}
		attrs := make([]jarvisOTLPAttribute, 0, len(record.ints)+len(record.enums))
		for i, value := range record.ints {
			attrs = append(attrs, jarvisOTLPAttribute{
				Key: jarvisTraceIntegerKeys[i], Value: jarvisOTLPValue{Int: strconv.FormatUint(uint64(value), 10)},
			})
		}
		for i, value := range record.enums {
			if value != 0 {
				attrs = append(attrs, jarvisOTLPAttribute{
					Key: jarvisTraceEnums[i].key, Value: jarvisOTLPValue{String: jarvisTraceEnums[i].values[value]},
				})
			}
		}
		timestamp := strconv.FormatInt(record.accepted.Unix()*int64(time.Second), 10)
		spans = append(spans, jarvisOTLPSpan{
			TraceID: hex.EncodeToString(ids[:16]), SpanID: hex.EncodeToString(ids[16:]),
			Name: "jarvis.console.terminal", Kind: 1,
			StartTimeUnixNano: timestamp, EndTimeUnixNano: timestamp, Attributes: attrs,
		})
	}
	if len(spans) == 0 {
		return nil, 0, nil
	}
	data, err := json.Marshal(jarvisOTLPRequest{ResourceSpans: []jarvisOTLPResourceSpans{{
		Resource: jarvisOTLPResource{Attributes: []jarvisOTLPAttribute{{
			Key: "service.name", Value: jarvisOTLPValue{String: "deviceops-terminal-agent"},
		}}},
		ScopeSpans: []jarvisOTLPScopeSpans{{
			Scope: jarvisOTLPScope{Name: "deviceops.jarvis.console", Version: "1.0.0"},
			Spans: spans,
		}},
	}}})
	if err != nil {
		return nil, 0, err
	}
	if len(data) > jarvisTraceMaxRequest {
		return nil, 0, errJarvisTraceRequestSize
	}
	return data, len(spans), nil
}

// Only the OTLP ExportTraceServiceResponse fields are recognized. Failure to
// interpret any response leaves delivery unconfirmed; nothing is logged.
func decodeJarvisTraceResponse(raw []byte, batchSize int) (int, bool) {
	if len(raw) > jarvisTraceMaxResponse || !utf8.Valid(raw) || !json.Valid(raw) {
		return 0, false
	}
	fields, ok := jarvisTraceJSONFields(raw, "partialSuccess")
	if !ok {
		return 0, false
	}
	partial, ok := fields["partialSuccess"]
	if !ok {
		return 0, true
	}
	fields, ok = jarvisTraceJSONFields(partial, "rejectedSpans", "errorMessage")
	if !ok {
		return 0, false
	}
	if message, present := fields["errorMessage"]; present && message[0] != '"' {
		return 0, false
	}
	value, present := fields["rejectedSpans"]
	if !present {
		return 0, true
	}
	// OTLP JSON emits int64 as a decimal string; equivalent JSON numbers
	// are also accepted for a collector's nonnegative integral count.
	var digits string
	if value[0] == '"' {
		if err := json.Unmarshal(value, &digits); err != nil {
			return 0, false
		}
	} else {
		digits = string(value)
	}
	parsed, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || parsed > uint64(batchSize) {
		return 0, false
	}
	return int(parsed), true
}

// A duplicate field, a non-object, or any unrecognized field is malformed
// for this small whitelist. json.Valid on the outer envelope excludes trailing
// input and ensures each RawMessage is a valid, non-empty JSON value.
func jarvisTraceJSONFields(raw []byte, allowed ...string) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, len(allowed))
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || !slices.Contains(allowed, key) {
			return nil, false
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		fields[key] = value
	}
	return fields, true
}
