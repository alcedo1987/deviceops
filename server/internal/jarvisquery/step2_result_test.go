package jarvisquery

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestStep2DeliveryResultCounts(t *testing.T) {
	queryID := uuid.NewString()
	query := Query{
		DatasetID: DatasetDeliveryOutcomes, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{Field: "task_id", Op: "eq", Value: uuid.NewString()}},
		GroupBy: []string{"outcome_status"}, Metrics: []string{OutcomeCount, DeviceCount},
	}
	for _, test := range []struct {
		name   string
		want   bool
		change func(*Result)
	}{
		{"device may appear in several groups", true, nil},
		{"aggregate rejects outcome sum disagreement", false, func(r *Result) { r.Totals[OutcomeCount] = 4 }},
		{"aggregate cannot omit groups", false, func(r *Result) { r.Rows = r.Rows[:1] }},
		{"aggregate rejects group larger than unique total", false, func(r *Result) { r.Rows[0][DeviceCount] = 3 }},
		{"aggregate rejects duplicate group", false, func(r *Result) { r.Rows[0]["outcome_status"] = "installed" }},
		{"aggregate rejects unknown total", false, func(r *Result) { r.Totals["extra"] = 2 }},
		{"aggregate rejects lookahead", false, func(r *Result) { r.HasMore = true }},
		{"aggregate rejects private row data", false, func(r *Result) { r.Rows[0]["storage_path"] = "/private" }},
		{"aggregate rejects inconsistent normalized filters", false, func(r *Result) { r.Filters[0].Value = uuid.NewString() }},
		{"aggregate rejects missing filters", false, func(r *Result) { r.Filters = nil }},
		{"aggregate rejects unbound query ID", false, func(r *Result) { r.QueryID = uuid.NewString() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := Result{
				QueryID: queryID, DatasetID: query.DatasetID, DatasetVersion: DatasetVersion, MetricVersion: MetricVersion,
				ResultStatus: "READY", ObservedAt: time.Now().UTC(), Filters: append([]Filter{}, query.Filters...),
				Totals:  map[string]int64{OutcomeCount: 3, DeviceCount: 2},
				Columns: Step2ResultColumns(Step2ResultFields(query, false)),
				Rows: []map[string]any{
					{"outcome_status": "downloaded", OutcomeCount: 1, DeviceCount: 1},
					{"outcome_status": "installed", OutcomeCount: 1, DeviceCount: 1},
					{"outcome_status": "install_failed", OutcomeCount: 1, DeviceCount: 1},
				},
			}
			if test.change != nil {
				test.change(&result)
			}
			raw, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			if got := ValidateStep2Result(raw, query, queryID); got != test.want {
				t.Fatalf("valid=%t want=%t", got, test.want)
			}
		})
	}
}

func TestStep2HealthAmbiguousResult(t *testing.T) {
	queryID := uuid.NewString()
	query := Query{
		DatasetID: DatasetDeviceHealth, DatasetVersion: DatasetVersion, Action: Lookup, Limit: 1,
		Filters: []Filter{{Field: "name", Op: "eq", Value: "共享设备"}}, Metrics: []string{DeviceCount},
	}
	row := map[string]any{"device_id": "fixture-a", "device_name": "共享设备"}
	result := Result{
		QueryID: queryID, DatasetID: query.DatasetID, DatasetVersion: DatasetVersion, MetricVersion: MetricVersion,
		ResultStatus: "READY", ObservedAt: time.Now().UTC(), Filters: query.Filters,
		Totals: map[string]int64{DeviceCount: 2}, Columns: Step2ResultColumns(Step2ResultFields(query, true)),
		Rows: []map[string]any{row}, HasMore: true,
	}
	verify := func(want bool) {
		t.Helper()
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if got := ValidateStep2Result(raw, query, queryID); got != want {
			t.Fatalf("valid=%t want=%t", got, want)
		}
	}
	verify(true)
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{`"query_id"`, `"Query_ID":"opaque","query_id"`},
		{`"field":"name"`, `"Field":"opaque","field":"name"`},
		{`"label":"设备 ID"`, `"Label":"opaque","label":"设备 ID"`},
		{`"label":"设备 ID"`, `"unit":null,"label":"设备 ID"`},
	} {
		modified := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, modified) || ValidateStep2Result(modified, query, queryID) {
			t.Fatalf("accepted unexpected DTO attributes %s", change[1])
		}
	}
	row["device_name"] = "伪造\u202e"
	verify(false)
	row["device_name"] = "共享设备"
	row["cpu_percent"] = 100
	verify(false)
	delete(row, "cpu_percent")
	result.HasMore = false
	verify(false)
}
