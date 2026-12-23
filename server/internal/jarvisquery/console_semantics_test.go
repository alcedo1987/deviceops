package jarvisquery

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestConsolePlatformCountKeepsExactScope(t *testing.T) {
	for _, test := range []struct {
		name      string
		tool      string
		arguments string
		source    string
		code      string
	}{
		{"model", queryDevicesTool, `{"action":"aggregate","platform":"android"}`, PlannerModel, ""},
		{"missing platform", queryDevicesTool, `{"action":"aggregate"}`, PlannerFastPath, "constraint_mismatch"},
		{"added status", queryDevicesTool, `{"action":"aggregate","platform":"android","status":"online"}`, PlannerFastPath, "constraint_mismatch"},
		{"changed platform", queryDevicesTool, `{"action":"aggregate","platform":"windows"}`, PlannerFastPath, "constraint_mismatch"},
		{"mistaken rejection", rejectQueryTool, `{"reason":"ambiguous"}`, PlannerFastPath, "constraint_mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				calls++
				return syntheticToolReply(test.tool, test.arguments), nil
			}))
			got, err := planner.Plan(t.Context(), PlanInput{Input: "Android有多少台?", Scope: Scope{Global: true}})
			if err != nil || calls != 1 || got.Source != test.source || got.RejectCode != test.code || !got.PlannerAudit.Valid() {
				t.Fatalf("planning result: %+v, calls=%d, err=%v", got, calls, err)
			}
			if got.Query.Action != Aggregate || !slices.Equal(got.Query.Filters, []Filter{{"platform", "eq", "android"}}) ||
				len(got.Query.GroupBy) != 0 || !slices.Equal(got.Query.Metrics, []string{DeviceCount}) {
				t.Fatalf("model widened or changed device count: %+v", got.Query)
			}
		})
	}
}

func TestConsoleVersionPrecheckPreservesRemoteDeviceID(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(remoteDevicesTool, `{"device_id":"WIN11-POS-01"}`), nil
	}))
	got, err := planner.Plan(t.Context(), PlanInput{Input: "连上 WIN11-POS-01", Scope: Scope{Global: true}, AllowRemote: true})
	if err != nil || got.Source != PlannerModel || !got.Query.RemoteSelection ||
		!slices.Contains(got.Query.Filters, Filter{"device_id", "eq", "WIN11-POS-01"}) {
		t.Fatalf("device identifier was treated as an OS-version filter: %+v, %v", got, err)
	}
}

func TestConsoleFollowUpRequiresPreviousQuery(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		t.Fatal("a follow-up without a prior query must not reach the model")
		return ToolReply{}, nil
	}))
	got, err := planner.Plan(t.Context(), PlanInput{Input: "那 Linux 呢？", Scope: Scope{Global: true}})
	if !errors.Is(err, ErrUnplannable) || got.Rejection != rejectAmbiguous || got.Query.DatasetID != "" || got.ModelCalls != 0 {
		t.Fatalf("planned an orphan follow-up: %+v, %v", got, err)
	}
}
