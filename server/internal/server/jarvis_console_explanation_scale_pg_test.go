//go:build integration

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

type collectionScaleReader struct {
	jarvisBuddyReader
	durations []time.Duration
}

func (r *collectionScaleReader) Execute(ctx context.Context, plan jarvisquery.AuthzQueryPlan, requestID string) (jarvisquery.Result, error) {
	started := time.Now()
	result, err := r.jarvisBuddyReader.Execute(ctx, plan, requestID)
	r.durations = append(r.durations, time.Since(started))
	return result, err
}

func TestJarvisConsoleExplanationScalePostgres(t *testing.T) {
	for _, deviceCount := range []int64{39, 1000} {
		t.Run(fmt.Sprintf("devices_%d", deviceCount), func(t *testing.T) {
			f := collectionBrowserFixture(t)
			w1aPGAssert(t, f.db, "scale test uses isolated PostgreSQL 18.3", `SELECT
				current_setting('server_version_num')='180003' AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''`)
			if deviceCount > 39 {
				addCollectionFixtureDevices(t, f, 39, int(deviceCount)-1)
			}

			const aggregateInput = "东区有多少台设备？"
			var calls int
			var stubDuration time.Duration
			f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
				func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
					started := time.Now()
					defer func() { stubDuration += time.Since(started) }()
					calls++
					switch messages[len(messages)-1].Content {
					case aggregateInput:
						return contextFixtureReply("query_devices_current", `{"action":"aggregate","organization_name":"东区","group_by":["platform"]}`), nil
					case collectionWhy:
						return collectionToolReply(collectionWhy, ""), nil
					default:
						return jarvisquery.ToolReply{}, fmt.Errorf("unexpected fixture question")
					}
				})))
			reporting := &collectionScaleReader{jarvisBuddyReader: f.server.jarvisBuddy}
			f.server.jarvisBuddy = reporting
			pg := f.server.store.(*store.PGStore)
			readPost := func(path, question string) (store.JarvisConsoleTurn, time.Duration) {
				t.Helper()
				body := jarvisTestJSON(t, jarvisConsoleRequest{
					RequestID: uuid.NewString(), Intent: "query", Text: question,
				})
				request := w1aPGRequest(http.MethodPost, path+"/queries", string(body), f.cookie)
				started := time.Now()
				response := w1aPGServe(f.handler, request)
				elapsed := time.Since(started)
				var turn store.JarvisConsoleTurn
				jarvisTestRead(t, w1aPGResponse(t, response, http.StatusOK), &turn)
				return turn, elapsed
			}

			const warmups = 2
			const samples = 20
			s1Samples := make([]time.Duration, 0, samples)
			explanationSamples := make([]time.Duration, 0, samples)
			for i := range warmups + samples {
				thread, path := f.thread(t)
				beforeM3 := len(reporting.durations)
				anchor, _ := readPost(path, aggregateInput)
				var result jarvisquery.Result
				if anchor.Status != "completed" || anchor.Query == nil || anchor.Query.Action != jarvisquery.Aggregate ||
					!slices.ContainsFunc(anchor.Query.Filters, func(f jarvisquery.Filter) bool { return f.Field == "org_node_id" }) ||
					json.Unmarshal(anchor.Result, &result) != nil || result.Totals[jarvisquery.DeviceCount] != deviceCount ||
					len(reporting.durations) != beforeM3+1 {
					t.Fatalf("scoped aggregate did not reach M3 with %d devices: %s %s", deviceCount, anchor.Result, anchor.Display)
				}
				var window jarvisquery.ContextWindow
				request := w1aPGRequest(http.MethodPost, path+"/queries", "", f.cookie)
				started := time.Now()
				err := f.server.withJarvisConsoleAccess(t.Context(), request, thread, true, func(ctx context.Context, access jarvisConsoleAccess) error {
					if access.scope.Global || !access.organization {
						return fmt.Errorf("fixture did not exercise restricted organization authority")
					}
					if err := access.checkDataset(jarvisquery.DatasetDevices); err != nil {
						return err
					}
					verified, err := pg.JarvisConsoleContext(ctx, access.actor, thread, anchor.Ordinal+1)
					window = verified.Window
					return err
				})
				s1Duration := time.Since(started)
				if err != nil {
					t.Fatalf("S1 recheck: %v", err)
				}
				if len(window) != 1 || window[0].Ordinal != anchor.Ordinal || window[0].Summary == nil || window[0].Summary.Total != deviceCount ||
					len(window[0].DeviceIDs) != 0 || window[0].Summary.Platform["unknown"] != deviceCount {
					t.Fatalf("S1 lost summary or exported contributors for %d devices: %+v", deviceCount, window)
				}
				modelData, err := window.ModelJSON()
				if err != nil || len(modelData) > jarvisquery.MaxContextBytes || strings.Contains(string(modelData), "东区") {
					t.Fatalf("S1 model window is invalid or includes a private selector: %v (%d bytes)", err, len(modelData))
				}

				beforeCalls, beforeStub := calls, stubDuration
				explanation, elapsed := readPost(path, collectionWhy)
				nonModelDuration := elapsed - (stubDuration - beforeStub)
				var display jarvisConsoleDisplay
				if explanation.Status != "completed" || explanation.Query != nil || len(explanation.Result) != 0 ||
					json.Unmarshal(explanation.Display, &display) != nil || display.Explanation == nil ||
					display.Explanation.SourceOrdinal != anchor.Ordinal || !strings.Contains(display.Message, fmt.Sprint(deviceCount)) ||
					calls != beforeCalls+1 || len(reporting.durations) != beforeM3+1 {
					t.Fatalf("explanation did not reuse its scoped source with a single scripted call: %s", explanation.Display)
				}
				if i >= warmups {
					s1Samples = append(s1Samples, s1Duration)
					explanationSamples = append(explanationSamples, nonModelDuration)
				}
			}
			reportCollectionScaleSamples(t, "M3", reporting.durations[warmups:], 0)
			reportCollectionScaleSamples(t, "S1", s1Samples, 100*time.Millisecond)
			reportCollectionScaleSamples(t, "explanation_http_non_model", explanationSamples, 250*time.Millisecond)
		})
	}
}

func reportCollectionScaleSamples(t *testing.T, phase string, samples []time.Duration, maxP95 time.Duration) {
	t.Helper()
	slices.Sort(samples)
	p50 := samples[(len(samples)+1)/2-1]
	p95 := samples[(95*len(samples)+99)/100-1]
	t.Logf("phase=%s samples=%d p50=%s p95=%s", phase, len(samples), p50, p95)
	if maxP95 > 0 && p95 > maxP95 {
		t.Errorf("%s p95 %s exceeds %s", phase, p95, maxP95)
	}
}
