package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

func TestJarvisCollectionDependenciesVersionAndBounds(t *testing.T) {
	claim := jarvisConsoleCollectionClaim{Ordinal: 1, DatasetID: jarvisquery.DatasetDevices,
		DatasetVersion: jarvisquery.DatasetVersion, MetricVersion: jarvisquery.MetricVersion,
		AuthzVersion: 3, DeviceAuthority: strings.Repeat("a", 64)}
	base := &jarvisConsoleDependencies{Version: 1, DeviceIDs: []string{"bounded-synthetic-device"}}
	v2 := &jarvisConsoleDependencies{Version: 2, CollectionClaims: []jarvisConsoleCollectionClaim{claim}}
	merged, err := base.merge(v2)
	if err != nil || !base.valid() || !v2.valid() || merged.Version != 2 || !merged.provesCollection(1) || merged.provesCollection(2) {
		t.Fatalf("invalid V1/V2 source merge: %+v err=%v", merged, err)
	}
	t.Run("deduplicates exactly", func(t *testing.T) {
		same, err := merged.merge(v2)
		if err != nil || len(same.CollectionClaims) != 1 {
			t.Fatalf("repeated proof inflated union: %+v (%v)", same, err)
		}
	})
	t.Run("rejects conflicting source", func(t *testing.T) {
		conflict := claim
		conflict.AuthzVersion++
		if _, err := merged.merge(&jarvisConsoleDependencies{Version: 2, CollectionClaims: []jarvisConsoleCollectionClaim{conflict}}); !errors.Is(err, ErrJarvisDatasetForbidden) {
			t.Fatalf("conflicting provenance got %v", err)
		}
	})
	t.Run("fails closed for unsupported versions and oversize", func(t *testing.T) {
		bad := *v2
		bad.Version = 3
		if bad.valid() || bad.provesCollection(1) {
			t.Fatalf("unknown provenance version passed")
		}
		bad.Version = 2
		bad.CollectionClaims = nil
		for i := 0; i <= jarvisConsoleCollectionLimit; i++ {
			claim.Ordinal = int64(i + 1)
			bad.CollectionClaims = append(bad.CollectionClaims, claim)
		}
		if bad.valid() {
			t.Fatalf("too many collection sources passed")
		}
	})
}

func TestJarvisCollectionSummaryResultFitAndVocabulary(t *testing.T) {
	t.Run("claim creation and recheck use the same action and filter eligibility", func(t *testing.T) {
		for _, tc := range []struct {
			action, field string
			want          bool
		}{
			{jarvisquery.Aggregate, "device_id", false},
			{jarvisquery.Aggregate, "name", false},
			{jarvisquery.List, "device_id", false},
			{jarvisquery.List, "name", true},
		} {
			query := jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices,
				DatasetVersion: jarvisquery.DatasetVersion, Action: tc.action,
				Filters: []jarvisquery.Filter{{Field: tc.field, Op: "eq", Value: "synthetic-identifier"}}}
			_, _, eligible := jarvisCollectionQuery(query)
			if matches := (jarvisConsoleCollectionClaim{}).matches(query); matches != tc.want || eligible != tc.want {
				t.Fatalf("%s %s eligibility=%t and matches=%t, want %t", tc.action, tc.field, eligible, matches, tc.want)
			}
		}
	})
	t.Run("bounded all-unknown aggregate without identities", func(t *testing.T) {
		q := jarvisquery.Query{Action: jarvisquery.Aggregate, GroupBy: []string{"platform"}}
		result := jarvisquery.Result{Totals: map[string]int64{jarvisquery.DeviceCount: 1096},
			Rows: []map[string]any{{"platform": "unknown", "device_count": json.Number("1096")}}}
		summary := jarvisCollectionSummary(q, result, false)
		if summary == nil || summary.Platform["unknown"] != 1096 || len(summary.Platform) != 5 {
			t.Fatalf("bad grouped summary: %+v", summary)
		}
		result.Rows[0]["platform"] = "free form organization"
		if summary := jarvisCollectionSummary(q, result, false); summary != nil {
			t.Fatalf("unexpected enum passed: %+v", summary)
		}
	})
	t.Run("list shown is the final stored row count", func(t *testing.T) {
		for _, tc := range []struct {
			total, shown, limit int
			truncation          string
		}{{39, 20, 20, jarvisquery.TruncationQueryLimit},
			{39, 4, 50, jarvisquery.TruncationPayloadBudget},
			{39, 4, 20, jarvisquery.TruncationBoth},
			{0, 0, 50, ""}} {
			result := jarvisquery.Result{Totals: map[string]int64{jarvisquery.DeviceCount: int64(tc.total)},
				Rows: make([]map[string]any, tc.shown)}
			q := jarvisquery.Query{Action: jarvisquery.List, Limit: tc.limit}
			summary := jarvisCollectionSummary(q, result, tc.shown < tc.total)
			if summary == nil || *summary.Shown != int64(tc.shown) || summary.Truncation != tc.truncation || len(summary.Platform) != 0 {
				t.Fatalf("unexpected list summary %+v for %+v", summary, tc)
			}
		}
	})
}
