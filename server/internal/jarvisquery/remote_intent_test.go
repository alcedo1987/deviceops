package jarvisquery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestHybridRetrieverResolveColloquialIntent(t *testing.T) {
	catalog := AuthorizedCatalog(Scope{Global: true}, true, true)
	embedded := 0
	h, err := NewHybridRetriever(t.Context(), EmbedderFunc(func(_ context.Context, inputs []string) ([][]float64, error) {
		embedded++
		vectors := make([][]float64, 0, len(inputs))
		for _, input := range inputs {
			switch {
			case strings.Contains(input, "当前终端库存"), input == "还有多少机子连着网", input == "哪些终端罢工了":
				vectors = append(vectors, []float64{1, 0, 0})
			case strings.Contains(input, "人工发起远程桌面选台"), input == "帮我连一下那台平板屏幕":
				vectors = append(vectors, []float64{0, 1, 0})
			default:
				vectors = append(vectors, []float64{0, 0, 1})
			}
		}
		return vectors, nil
	}), catalog)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		input  string
		action string
		status string
		remote bool
	}{
		{"还有多少机子连着网", Aggregate, "online", false},
		{"哪些终端罢工了", List, "error", false},
		{"帮我连一下那台平板屏幕", List, "online", true},
	} {
		t.Run(tt.input, func(t *testing.T) {
			got, err := ResolveIntent(t.Context(), h, tt.input, catalog)
			if err != nil || got.Query == nil || got.Remote != tt.remote || got.Query.RemoteSelection != tt.remote ||
				got.Query.Action != tt.action || !slices.Contains(got.Query.Filters, Filter{"status", "eq", tt.status}) {
				t.Fatalf("expected an executable constrained intent, got %+v, %v", got, err)
			}
			if tt.remote && (got.Query.Limit != RemoteLimit || len(got.Query.Filters) != 1) {
				t.Fatalf("unresolved screen reference guessed a device or platform: %+v", got.Query)
			}
			if _, err := NewPlan(*got.Query, Scope{Global: true}); err != nil {
				t.Fatalf("semantically retrieved intent failed plan validation: %v", err)
			}
		})
	}
	before := embedded
	got, err := ResolveIntent(t.Context(), h, "对比华东和华南上周在线率谁下降得更快", catalog)
	if err != nil || got.Query != nil || got.Target != "" || embedded != before {
		t.Fatalf("complex analytics bypassed hard stop: %+v, calls=%d, err=%v", got, embedded, err)
	}
	viewer := AuthorizedCatalog(Scope{Global: true}, false, false)
	got, err = ResolveIntent(t.Context(), h, "帮我连一下那台平板屏幕", viewer)
	if got.Remote || got.Query != nil {
		t.Fatalf("viewer obtained a semantic remote intent: %+v, %v", got, err)
	}

	t.Run("console class-only picker ignores prior turns and proposed IDs", func(t *testing.T) {
		const input, privateID = "帮我连一下那台平板屏幕", "synthetic-prior-tablet-id"
		if NeedsThreadContext(input) {
			t.Fatal("class-only screen request loaded thread history")
		}
		prev := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
			Filters: []Filter{{"device_id", "eq", privateID}}}
		in := PlanInput{
			Input: input, UseThreadContext: true, Previous: &prev,
			Refresh: func(context.Context) (PlanningAuthority, error) {
				return PlanningAuthority{
					Scope: Scope{Global: true}, AllowRemote: true,
					Window: ContextWindow{{Ordinal: 4, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion,
						Action: List, DeviceIDs: []string{privateID}, Query: &prev}},
				}, nil
			},
		}
		for _, tc := range []struct {
			name, reason string
			caller       ToolCaller
			calls        int
		}{
			{name: "hybrid fallback", reason: ModelUnconfigured},
			{name: "forged model selector is terminal", reason: ModelInvalid, calls: 1,
				caller: ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
					for _, message := range messages {
						if message.Role == "assistant" || strings.Contains(message.Content, privateID) {
							t.Fatal("picker exposed its prior objects to the model")
						}
					}
					return syntheticToolReply(remoteDevicesTool, `{"device_id":"`+privateID+`","platform":"android"}`), nil
				})},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out, err := NewConsolePlanner(tc.caller, h).Plan(t.Context(), in)
				if tc.calls > 0 {
					if !errors.Is(err, ErrUnplannable) || out.Query.DatasetID != "" || out.Source != PlannerRejected ||
						out.RejectCode != contextNotGrounded || out.ModelCalls != tc.calls || out.RepairAttempts != 0 {
						t.Fatalf("forged remote target reached execution or fallback: %+v, %v", out, err)
					}
					return
				}
				if err != nil || !out.Query.RemoteSelection || out.Query.Action != List || out.Query.Limit != RemoteLimit ||
					!slices.Equal(out.Query.Filters, []Filter{{"status", "eq", "online"}}) || len(out.ContextOrdinals) != 0 ||
					out.Source != PlannerFastPath || out.FallbackReason != tc.reason || out.ModelCalls != tc.calls {
					t.Fatalf("expected the unbound online picker, got %+v, %v", out, err)
				}
			})
		}
		in.Refresh, in.Scope = nil, Scope{Global: true}
		out, err := NewConsolePlanner(nil, h).Plan(t.Context(), in)
		if !errors.Is(err, ErrRemoteForbidden) || out.Query.DatasetID != "" || out.ModelCalls != 0 {
			t.Fatalf("missing remote capability passed through colloquial chooser: %+v, %v", out, err)
		}
		for _, contextual := range []string{"连接第一台", "帮我连一下第一台平板屏幕", "帮我连一下那台平板屏幕并看它的告警"} {
			if !NeedsThreadContext(contextual) {
				t.Fatalf("contextual input bypassed S1: %q", contextual)
			}
		}
	})
}
