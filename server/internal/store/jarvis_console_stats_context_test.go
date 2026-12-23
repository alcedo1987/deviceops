package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

func TestJarvisConsoleStatsPhraseSignals(t *testing.T) {
	start := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
	for _, scenario := range []struct {
		name       string
		deliveries []string
		votes      []string
		want       string
	}{
		{
			name:       "fewer than three rows",
			deliveries: []string{"safe_fallback", "safe_fallback"},
		},
		{
			name:       "fallback takes precedence at exact quarter",
			deliveries: []string{"safe_fallback", "model_b", "model_b", "query"},
			votes:      []string{"not_helpful", "not_helpful", "helpful", ""},
			want:       "safe_fallback_high",
		},
		{
			name:       "eligible negative feedback beats B deliveries",
			deliveries: []string{"model_b", "model_b", "model_b"},
			votes:      []string{"not_helpful", "not_helpful", "helpful"},
			want:       "not_helpful_high",
		},
		{
			name:       "feedback denominator ignores missing and invalid votes",
			deliveries: []string{"model_b", "model_b", "query", "query"},
			votes:      []string{"not_helpful", "not_helpful", "", "canary-invalid-vote"},
			want:       "b_delivery_high",
		},
		{
			name:       "B choice is not B delivery",
			deliveries: []string{"template_a", "template_a", "query"},
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			buckets := jarvisConsoleStatsBuckets{collectPhraseSignals: true}
			for i, delivery := range scenario.deliveries {
				obs := jarvisquery.ObservationV1{Version: 1, PhraseVersion: 2, PhraseKey: "result_freshness",
					DecisionRoute: "model_b", DeliveryRoute: delivery, PreviousCardContext: "summary"}
				var vote string
				if i < len(scenario.votes) {
					vote = scenario.votes[i]
				}
				buckets.add(obs, fmt.Sprintf("signal-fixture-owner-%d", i), fmt.Sprintf("signal-fixture-thread-%d", i), start, vote)
			}
			report := buckets.report(JarvisConsoleStatsDay, start, start.AddDate(0, 0, 1), JarvisConsoleStatsStandard)
			if len(report.PhraseBuckets) != 1 || report.PhraseBuckets[0].Signal != scenario.want {
				t.Fatalf("got %+v, expected signal %q", report.PhraseBuckets, scenario.want)
			}
			if report.PhraseBuckets[0].PhraseKey != "result_freshness" || report.PhraseBuckets[0].PhraseVersion != 2 ||
				report.PhraseBuckets[0].PreviousCardContext["summary"] != len(scenario.deliveries) {
				t.Fatalf("incorrect bucket identity or context: %+v", report.PhraseBuckets)
			}
		})
	}
}

func TestJarvisConsoleStatsPhraseVocabularyCap(t *testing.T) {
	start := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
	buckets := jarvisConsoleStatsBuckets{collectPhraseSignals: true}
	legacy := jarvisquery.ObservationV1{Version: 1, PhraseVersion: 1, PhraseKey: "platform_unknown",
		DecisionRoute: "model_b", DeliveryRoute: "model_b"}
	next := legacy
	next.PhraseVersion, next.PreviousCardContext = 2, "list"
	for _, obs := range []jarvisquery.ObservationV1{legacy, legacy, next, next} {
		buckets.add(obs, "same-owner", "same-thread", start, "")
	}
	buckets.add(next, "same-owner", "same-thread", start.AddDate(0, 0, 1), "")
	for _, version := range []int{1, 2, 1, 2} {
		buckets.add(jarvisquery.ObservationV1{Version: 1, PhraseVersion: version, PhraseKey: "unclassified",
			DecisionRoute: "model_b", DeliveryRoute: "safe_fallback", PreviousCardContext: "none"},
			"same-owner", "same-thread", start, "")
	}
	report := buckets.report(JarvisConsoleStatsWeek, start, start.AddDate(0, 0, 7), JarvisConsoleStatsStandard)
	if len(report.PhraseBuckets) != 2 || report.PhraseBuckets[0].PhraseVersion != 1 || report.PhraseBuckets[1].PhraseVersion != 2 ||
		report.PhraseBuckets[0].Count != 2 || report.PhraseBuckets[1].Count != 2 ||
		report.PhraseBuckets[1].Signal != "" || report.PhraseBuckets[1].PreviousCardContext["list"] != 2 ||
		len(report.PhraseBuckets[0].PreviousCardContext) != 0 ||
		report.Unclassified == nil || *report.Unclassified != 3 {
		t.Fatalf("bucket versions were merged, bypassed caps or lost totals: %+v", report)
	}
}

func TestJarvisConsoleStatsStrictContextPublication(t *testing.T) {
	start := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 1)
	obs := jarvisquery.ObservationV1{Version: 1, PhraseVersion: 2, PhraseKey: "platform_unknown",
		DecisionRoute: "model_b", DeliveryRoute: "safe_fallback", PreviousCardContext: "summary"}
	buckets := jarvisConsoleStatsBuckets{collectPhraseSignals: true}
	add := func(b *jarvisConsoleStatsBuckets, value jarvisquery.ObservationV1, prefix string, first, count int) {
		t.Helper()
		for i := first; i < first+count; i++ {
			b.add(value, fmt.Sprintf("private-canary-account-%d", i%5), fmt.Sprintf("private-canary-thread-%s-%d", prefix, i), start, "")
		}
	}
	add(&buckets, obs, "captured", 0, 10)
	add(&buckets, jarvisquery.ObservationV1{PreviousCardContext: "list"}, "aggregate-list", 0, 10)
	add(&buckets, jarvisquery.ObservationV1{PreviousCardContext: "summary"}, "aggregate-summary", 0, 1)
	report := buckets.report(JarvisConsoleStatsDay, start, end, JarvisConsoleStatsStrict)
	if len(report.PhraseBuckets) != 1 || report.PhraseBuckets[0].PreviousCardContext["summary"] != 10 ||
		report.PhraseBuckets[0].Signal != "" || len(report.PreviousCardContext) != 0 {
		t.Fatalf("strict projection exposed the residual group or lost an eligible bucket: %+v", report)
	}
	add(&buckets, jarvisquery.ObservationV1{PreviousCardContext: "summary"}, "aggregate-summary", 1, 9)
	report = buckets.report(JarvisConsoleStatsDay, start, end, JarvisConsoleStatsStrict)
	if report.PreviousCardContext["summary"] != 20 || report.PreviousCardContext["list"] != 10 ||
		report.Coverage == nil || report.Coverage.Schema != 1 || len(report.Coverage.Entries) != 1 ||
		report.Coverage.Entries[0].TemplateID != "platform_unknown" {
		t.Fatalf("eligible context or coverage missing: %+v", report)
	}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), "private-canary") || strings.Contains(string(raw), `"signal"`) {
		t.Fatalf("private values leaked: %s, %v", raw, err)
	}

	var incomplete jarvisConsoleStatsBuckets
	add(&incomplete, obs, "captured", 0, 10)
	obs.PreviousCardContext = ""
	add(&incomplete, obs, "legacy", 0, 1)
	report = incomplete.report(JarvisConsoleStatsDay, start, end, JarvisConsoleStatsStrict)
	if len(report.PhraseBuckets) != 1 || len(report.PhraseBuckets[0].PreviousCardContext) != 0 ||
		len(report.PreviousCardContext) != 0 {
		t.Fatalf("strict report exposed a small historical complement: %+v", report)
	}

	var classified jarvisConsoleStatsBuckets
	obs.PreviousCardContext = "summary"
	add(&classified, obs, "classified", 0, 10)
	obs.PhraseKey = "unclassified"
	add(&classified, obs, "unclassified", 0, 10)
	report = classified.report(JarvisConsoleStatsDay, start, end, JarvisConsoleStatsStrict)
	if len(report.PhraseBuckets) != 1 || report.Unclassified == nil || *report.Unclassified != 10 {
		t.Fatalf("strict report lost the defined unclassified total: %+v", report)
	}
	add(&classified, jarvisquery.ObservationV1{}, "unrecorded", 0, 1)
	report = classified.report(JarvisConsoleStatsDay, start, end, JarvisConsoleStatsStrict)
	if report.Unclassified != nil {
		t.Fatalf("strict unclassified total revealed a small complement: %+v", report)
	}
}
