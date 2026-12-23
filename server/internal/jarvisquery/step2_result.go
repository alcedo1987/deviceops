package jarvisquery

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

//go:embed step2_result_schema.json
var step2ResultSchemaJSON []byte

type step2ValueSchema struct {
	Kind     string   `json:"kind"`
	Label    string   `json:"label"`
	Unit     string   `json:"unit"`
	Nullable bool     `json:"nullable"`
	Values   []string `json:"values"`
	MaxBytes int      `json:"max_bytes"`
}

type step2DatasetSchema struct {
	Version         int      `json:"version"`
	List            []string `json:"list"`
	Lookup          []string `json:"lookup"`
	AmbiguousLookup []string `json:"ambiguous_lookup"`
	Metrics         []string `json:"metrics"`
	RowKey          []string `json:"row_key"`
	RowTotal        string   `json:"row_total"`
}

type step2ProjectionSchema struct {
	MaxListRows    int                           `json:"max_list_rows"`
	MaxGroupRows   int                           `json:"max_group_rows"`
	MaxResultBytes int                           `json:"max_result_bytes"`
	Fields         map[string]step2ValueSchema   `json:"fields"`
	Datasets       map[string]step2DatasetSchema `json:"datasets"`
}

var step2ResultSchema = func() step2ProjectionSchema {
	var schema step2ProjectionSchema
	if err := json.Unmarshal(step2ResultSchemaJSON, &schema); err != nil {
		panic(err)
	}
	return schema
}()

func Step2MaxGroupRows() int { return step2ResultSchema.MaxGroupRows }

// Step2ResultFields gives the canonical order for a validated reporting plan.
func Step2ResultFields(query Query, ambiguousLookup bool) []string {
	dataset := step2ResultSchema.Datasets[query.DatasetID]
	switch query.Action {
	case List:
		return slices.Clone(dataset.List)
	case Lookup:
		if ambiguousLookup {
			return slices.Clone(dataset.AmbiguousLookup)
		}
		return slices.Clone(dataset.Lookup)
	case Aggregate:
		return append(slices.Clone(query.GroupBy), query.Metrics...)
	default:
		return nil
	}
}

func Step2ResultColumns(fields []string) []Column {
	columns := make([]Column, len(fields))
	for i, name := range fields {
		field := step2ResultSchema.Fields[name]
		columns[i] = Column{Field: name, Label: field.Label, Unit: field.Unit}
	}
	return columns
}

type step2ResultPayload struct {
	QueryID        string                       `json:"query_id"`
	DatasetID      string                       `json:"dataset_id"`
	DatasetVersion int                          `json:"dataset_version"`
	MetricVersion  int                          `json:"metric_version"`
	Status         string                       `json:"result_status"`
	ObservedAt     string                       `json:"observed_at"`
	Filters        []json.RawMessage            `json:"filters"`
	Totals         map[string]json.RawMessage   `json:"totals"`
	Columns        []json.RawMessage            `json:"columns"`
	Rows           []map[string]json.RawMessage `json:"rows"`
	HasMore        *bool                        `json:"has_more"`
}

const step2MaxSafeInteger = int64(1<<53 - 1)

// ValidateStep2Result checks both fresh and persisted DTOs against the
// authorized plan and the same projection schema consumed by the browser.
func ValidateStep2Result(raw json.RawMessage, query Query, queryID string) bool {
	dataset, ok := step2ResultSchema.Datasets[query.DatasetID]
	if !ok || query.DatasetVersion != dataset.Version || !step2UUID(queryID) || !utf8.Valid(raw) {
		return false
	}
	plan, err := NewPlan(query, Scope{Global: true})
	if err != nil {
		return false
	}
	query = plan.Query()
	for _, filter := range query.Filters {
		if strings.ContainsFunc(filter.Value, step2DisallowedText) || reportingTimeField(filter.Field) && !step2Date(filter.Value) {
			return false
		}
	}

	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || compact.Len() > step2ResultSchema.MaxResultBytes {
		return false
	}
	if !step2ExactObject(compact.Bytes(), "query_id", "dataset_id", "dataset_version", "metric_version", "result_status",
		"observed_at", "filters", "totals", "columns", "rows", "has_more") {
		return false
	}
	var result step2ResultPayload
	if json.Unmarshal(compact.Bytes(), &result) != nil || result.QueryID != queryID || result.DatasetID != query.DatasetID ||
		result.DatasetVersion != query.DatasetVersion || result.MetricVersion != MetricVersion ||
		result.Status != "READY" || !step2Date(result.ObservedAt) || !step2FiltersMatch(result.Filters, query.Filters) ||
		result.Columns == nil || result.Rows == nil || result.HasMore == nil {
		return false
	}

	metrics := dataset.Metrics
	if query.Action == Aggregate {
		metrics = query.Metrics
	}
	if len(result.Totals) != len(metrics) {
		return false
	}
	totals, ok := step2Counts(result.Totals, metrics)
	if !ok {
		return false
	}
	fields := Step2ResultFields(query, query.Action == Lookup && totals[dataset.RowTotal] > 1)
	if !step2ColumnsMatch(result.Columns, Step2ResultColumns(fields)) {
		return false
	}
	if query.Action == Aggregate {
		return step2ValidGroupResult(result, query, fields, totals)
	}
	count := int64(len(result.Rows))
	return len(result.Rows) <= min(query.Limit, step2ResultSchema.MaxListRows) &&
		count <= totals[dataset.RowTotal] && *result.HasMore == (count < totals[dataset.RowTotal]) &&
		step2ValidRows(result.Rows, fields, dataset.RowKey)
}

func step2ExactObject(raw []byte, keys ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(keys) {
		return false
	}
	for _, field := range keys {
		if _, ok := object[field]; !ok {
			return false
		}
	}
	return true
}

func step2FiltersMatch(filters []json.RawMessage, expected []Filter) bool {
	if filters == nil || len(filters) != len(expected) {
		return false
	}
	for i, raw := range filters {
		var filter Filter
		if !step2ExactObject(raw, "field", "op", "value") || json.Unmarshal(raw, &filter) != nil || filter != expected[i] {
			return false
		}
	}
	return true
}

func step2ColumnsMatch(columns []json.RawMessage, expected []Column) bool {
	if len(columns) != len(expected) {
		return false
	}
	for i, raw := range columns {
		want := expected[i]
		keys := []string{"field", "label"}
		if want.Unit != "" {
			keys = append(keys, "unit")
		}
		var column Column
		if !step2ExactObject(raw, keys...) || json.Unmarshal(raw, &column) != nil || column != want {
			return false
		}
	}
	return true
}

func step2ValidGroupResult(result step2ResultPayload, query Query, fields []string, totals map[string]int64) bool {
	if *result.HasMore || len(result.Rows) > step2ResultSchema.MaxGroupRows {
		return false
	}
	if len(query.GroupBy) == 0 {
		return len(result.Rows) == 0
	}
	if !step2ValidRows(result.Rows, fields, query.GroupBy) {
		return false
	}
	sums := make(map[string]int64, len(query.Metrics))
	for _, row := range result.Rows {
		counts, ok := step2Counts(row, query.Metrics)
		if !ok {
			return false
		}
		for metric, count := range counts {
			if count == 0 || count > totals[metric] {
				return false
			}
			sums[metric] += count
		}
	}
	for metric, total := range totals {
		if query.DatasetID == DatasetDeliveryOutcomes && metric == DeviceCount {
			// A device can occur in more than one group without being counted
			// more than once in the total.
			if sums[metric] < total {
				return false
			}
		} else if sums[metric] != total {
			return false
		}
	}
	return true
}

func step2Counts(values map[string]json.RawMessage, metrics []string) (map[string]int64, bool) {
	counts := make(map[string]int64, len(metrics))
	for _, metric := range metrics {
		var count *int64
		if json.Unmarshal(values[metric], &count) != nil || count == nil || *count < 0 || *count > step2MaxSafeInteger {
			return nil, false
		}
		counts[metric] = *count
	}
	deliveries, hasDeliveries := counts[OutcomeCount]
	return counts, !hasDeliveries || counts[DeviceCount] <= deliveries
}

func step2ValidRows(rows []map[string]json.RawMessage, fields, keyFields []string) bool {
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if len(row) != len(fields) {
			return false
		}
		for _, name := range fields {
			if value, ok := row[name]; !ok || !step2ResultSchema.Fields[name].valid(value) {
				return false
			}
		}

		values := make([]any, len(keyFields))
		for i, name := range keyFields {
			if json.Unmarshal(row[name], &values[i]) != nil {
				return false
			}
		}
		key, err := json.Marshal(values)
		if err != nil || seen[string(key)] {
			return false
		}
		seen[string(key)] = true
	}
	return true
}

func (f step2ValueSchema) valid(value json.RawMessage) bool {
	if bytes.Equal(value, []byte("null")) {
		return f.Nullable
	}
	switch f.Kind {
	case "boolean":
		return bytes.Equal(value, []byte("true")) || bytes.Equal(value, []byte("false"))
	case "integer", "count":
		var n int64
		return json.Unmarshal(value, &n) == nil && n <= step2MaxSafeInteger && n >= -step2MaxSafeInteger &&
			(f.Kind != "count" || n >= 0)
	case "number":
		var n float64
		return json.Unmarshal(value, &n) == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
	}
	var s string
	if json.Unmarshal(value, &s) != nil {
		return false
	}
	switch f.Kind {
	case "time":
		return step2Date(s)
	case "uuid":
		return step2UUID(s)
	case "enum":
		return slices.Contains(f.Values, s)
	case "id", "text":
		return len(s) <= f.MaxBytes && !strings.ContainsFunc(s, step2DisallowedText) &&
			(f.Kind != "id" || s != "" && s == strings.TrimSpace(s))
	default:
		return false
	}
}

func step2DisallowedText(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
}

var step2DateFormat = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func step2Date(value string) bool {
	if !step2DateFormat.MatchString(value) {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && t.Year() >= 1 && t.Year() <= 9999
}

func step2UUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == value
}
