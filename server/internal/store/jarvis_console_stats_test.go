package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

func TestJarvisConsoleStatsPrivacy(t *testing.T) {
	done := time.Date(2026, time.December, 7, 10, 0, 0, 0, time.UTC)
	window := JarvisConsoleStatsWeek
	observation := (jarvisquery.ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "model_b"}).
		WithQuestion("为什么都是未上报？")
	if phrase, ok := jarvisquery.ObservationPhrase(observation.PhraseKey, observation.PhraseVersion); !ok || phrase == "" {
		t.Fatalf("invalid positive fixture phrase: %+v", observation)
	}
	var buckets jarvisConsoleStatsBuckets
	for account := range 4 {
		for thread := range 5 {
			buckets.add(observation, fmt.Sprintf("fixture-owner-%d", account), fmt.Sprintf("fixture-thread-%d-%d", account, thread), done, "")
		}
	}
	if got := buckets.report(window, done, done.AddDate(0, 0, 7), JarvisConsoleStatsStrict).PhraseBuckets; len(got) != 0 {
		t.Fatalf("four independent accounts were enough: %+v", got)
	}
	buckets.add(observation, "fixture-owner-4", "fixture-thread-four", done, "")
	report := buckets.report(window, done, done.AddDate(0, 0, 7), JarvisConsoleStatsStrict)
	if len(report.PhraseBuckets) != 1 || report.PhraseBuckets[0].Count != 13 {
		t.Fatalf("expected daily account caps and threshold: %+v", report.PhraseBuckets)
	}
	data, err := json.Marshal(report)
	if err != nil || strings.Contains(string(data), "fixture-owner") || strings.Contains(string(data), "fixture-thread") {
		t.Fatalf("report exposed internal identity: %+v, %v", report, err)
	}

	var smallThreads jarvisConsoleStatsBuckets
	for account := range 5 {
		smallThreads.add(observation, fmt.Sprintf("fixture-owner-%d", account), fmt.Sprintf("fixture-thread-%d", account), done, "")
	}
	if got := smallThreads.report(window, done, done.AddDate(0, 0, 7), JarvisConsoleStatsStrict).PhraseBuckets; len(got) != 0 {
		t.Fatalf("fewer than ten distinct threads were enough: %+v", got)
	}

	// The subtotal must not expose a suppressed complement by subtraction.
	if got := reportStatsDimension(map[string]int{"major": 20, "rare": 1}, 21, JarvisConsoleStatsStrict); len(got) != 0 {
		t.Fatalf("suppressed remainder can be reconstructed: %+v", got)
	}
	if got := reportStatsRate(20, 21, JarvisConsoleStatsStrict); got != nil {
		t.Fatalf("rate exposes its rare complement: %+v", got)
	}
	if got := reportStatsRate(0, 20, JarvisConsoleStatsStrict); got == nil || got.Denominator != 20 || got.Numerator != 0 {
		t.Fatalf("a true zero should have a valid denominator: %+v", got)
	}
}

func TestJarvisConsoleStatsStandardMode(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want JarvisConsoleStatsPrivacyMode
	}{{"", JarvisConsoleStatsStandard}, {"0", JarvisConsoleStatsStandard},
		{"1", JarvisConsoleStatsStrict}, {" 0", JarvisConsoleStatsStrict}, {"false", JarvisConsoleStatsStrict}} {
		t.Setenv(jarvisStatsStrictPrivacyEnv, tc.env)
		if got := jarvisConsoleStatsPrivacyMode(); got != tc.want {
			t.Fatalf("deployment setting %q yielded %q, want %q", tc.env, got, tc.want)
		}
	}
	done := time.Date(2026, time.December, 7, 10, 0, 0, 0, time.UTC)
	end := done.AddDate(0, 0, 7)
	observation := (jarvisquery.ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "model_b"}).
		WithQuestion("为什么都是未上报？")
	for _, count := range []int{0, 1, 4, 5} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			var buckets jarvisConsoleStatsBuckets
			for range count {
				buckets.add(observation, "fixture-owner", "fixture-thread", done, "helpful")
			}
			standard := buckets.report(JarvisConsoleStatsWeek, done, end, JarvisConsoleStatsStandard)
			strict := buckets.report(JarvisConsoleStatsWeek, done, end, JarvisConsoleStatsStrict)
			if standard.PrivacyMode != JarvisConsoleStatsStandard || strict.PrivacyMode != JarvisConsoleStatsStrict {
				t.Fatalf("response modes = %q and %q", standard.PrivacyMode, strict.PrivacyMode)
			}
			if standard.Total == nil || *standard.Total != count || standard.BDelivered == nil || *standard.BDelivered != count ||
				standard.BSafeFallback == nil || *standard.BSafeFallback != 0 || standard.ZeroModelFallback == nil || *standard.ZeroModelFallback != 0 {
				t.Fatalf("standard report lost literal counts: %+v", standard)
			}
			if len(standard.Feedback) != 2 || standard.Feedback["helpful"] != count || standard.Feedback["not_helpful"] != 0 {
				t.Fatalf("standard report lost a known feedback count: %+v", standard.Feedback)
			}
			if count == 0 {
				if standard.BShare != nil || standard.GuardRate != nil || len(standard.PhraseBuckets) != 0 {
					t.Fatalf("standard manufactured a ratio or phrase for zero samples: %+v", standard)
				}
			} else if standard.BShare == nil || standard.BShare.Numerator != count || standard.BShare.Denominator != count ||
				standard.GuardRate == nil || standard.GuardRate.Numerator != 0 || standard.GuardRate.Denominator != count ||
				standard.DecisionRoutes["model_b"] != count || len(standard.PhraseBuckets) != 1 ||
				standard.PhraseBuckets[0].Count != min(count, jarvisStatsDailyAccountCap) {
				t.Fatalf("standard lost the real rates, counts or daily cap: %+v", standard)
			}
			if len(strict.PhraseBuckets) != 0 || count < 5 && (strict.Total != nil || strict.BShare != nil ||
				strict.BDelivered != nil || len(strict.DecisionRoutes) != 0) ||
				count == 5 && (strict.Total == nil || *strict.Total != 5 || strict.DecisionRoutes["model_b"] != 5) {
				t.Fatalf("strict report changed threshold behavior: %+v", strict)
			}
		})
	}
	dimension := map[string]int{"major": 20, "rare": 1}
	if got := reportStatsDimension(dimension, 21, JarvisConsoleStatsStandard); got["major"] != 20 || got["rare"] != 1 {
		t.Fatalf("standard dimension suppressed a complement: %+v", got)
	}
	if got := reportStatsRate(20, 21, JarvisConsoleStatsStandard); got == nil || got.Numerator != 20 || got.Denominator != 21 {
		t.Fatalf("standard rate suppressed a complement: %+v", got)
	}
	var week jarvisConsoleStatsBuckets
	for range 4 {
		week.add(observation, "fixture-owner", "fixture-thread", done, "")
		week.add(observation, "fixture-owner", "fixture-thread", done.AddDate(0, 0, 1), "")
	}
	got := week.report(JarvisConsoleStatsWeek, done, end, JarvisConsoleStatsStandard).PhraseBuckets
	if len(got) != 1 || got[0].Count != 6 {
		t.Fatalf("standard account cap did not reset for a new UTC day: %+v", got)
	}
}

func TestJarvisConsoleStatsWindowsAndCache(t *testing.T) {
	now := time.Date(2026, time.December, 13, 3, 30, 0, 0, time.FixedZone("east", 8*3600))
	start, end := jarvisConsoleStatsBounds(now, JarvisConsoleStatsDay, 0)
	if !start.Equal(time.Date(2026, time.December, 11, 0, 0, 0, 0, time.UTC)) || !end.Equal(start.AddDate(0, 0, 1)) {
		t.Fatalf("day is not the last UTC calendar day: %s..%s", start, end)
	}
	olderDay, _ := jarvisConsoleStatsBounds(now, JarvisConsoleStatsDay, 29)
	if !olderDay.Equal(time.Date(2026, time.November, 12, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("last selectable day is incorrect: %s", olderDay)
	}
	start, end = jarvisConsoleStatsBounds(now, JarvisConsoleStatsWeek, 0)
	if !start.Equal(time.Date(2026, time.November, 30, 0, 0, 0, 0, time.UTC)) || !end.Equal(start.AddDate(0, 0, 7)) {
		t.Fatalf("week is not the last UTC ISO week: %s..%s", start, end)
	}
	var cache jarvisConsoleStatsCache
	report := JarvisConsoleStats{Window: JarvisConsoleStatsWeek, Start: start, End: end,
		PrivacyMode: JarvisConsoleStatsStrict, DecisionRoutes: map[string]int{"model_b": 10}}
	strictKey := jarvisConsoleStatsCacheKey{window: report.Window, start: start, privacyMode: JarvisConsoleStatsStrict}
	standardKey := jarvisConsoleStatsCacheKey{window: report.Window, start: start, privacyMode: JarvisConsoleStatsStandard}
	cache.put(report, 4)
	if _, ok := cache.get(standardKey, 4); ok {
		t.Fatal("a standard request hit the strict cache")
	}
	report.PrivacyMode = JarvisConsoleStatsStandard
	report.DecisionRoutes["model_b"] = 4
	cache.put(report, 4)
	standard, ok := cache.get(standardKey, 4)
	if !ok || standard.PrivacyMode != JarvisConsoleStatsStandard || standard.DecisionRoutes["model_b"] != 4 {
		t.Fatalf("standard cache entry was lost or crossed modes: %+v", standard)
	}
	fresh, ok := cache.get(strictKey, 4)
	if !ok || fresh.DecisionRoutes["model_b"] != 10 {
		t.Fatalf("cache did not reproduce the report: %+v", fresh)
	}
	fresh.DecisionRoutes["model_b"] = 99
	second, ok := cache.get(strictKey, 4)
	if !ok || second.DecisionRoutes["model_b"] != 10 {
		t.Fatal("callers can mutate the cached report")
	}
	if _, ok := cache.get(strictKey, 5); ok {
		t.Fatal("cached observation crossed authority version")
	}
}

func TestJarvisConsolePrivateNamespacesStrict(t *testing.T) {
	for _, bad := range []string{
		`{"v":1,"delivery_route":"interrupted","error":"canary-private-message"}`,
		`{"v":1,"decision_route":"model_b","delivery_route":"model_b","phrase_version":1,"phrase_key":"canary-private-phrase"}`,
		`{"v":2,"delivery_route":"interrupted"}`,
	} {
		if parseJarvisConsoleObservation([]byte(bad)) != nil {
			t.Fatal("unsafe observation namespace accepted")
		}
	}
	if got := parseJarvisConsoleObservation([]byte(`{"v":1,"delivery_route":"interrupted"}`)); got == nil || got.DeliveryRoute != "interrupted" {
		t.Fatalf("valid sweep description unrecognized: %+v", got)
	}
	if _, ok := parseJarvisConsoleFeedback([]byte(`{"value":"helpful","recorded_at":"2026-12-10T01:00:00Z"}`)); !ok {
		t.Fatal("valid feedback unrecognized")
	}
	for _, bad := range []string{
		`{"value":"helpful","recorded_at":"2026-12-10T01:00:00Z","note":"canary-private-comment"}`,
		`{"value":"helpful"}`,
		`{"value":"unexpected","recorded_at":"2026-12-10T01:00:00Z"}`,
	} {
		if _, ok := parseJarvisConsoleFeedback([]byte(bad)); ok {
			t.Fatal("unsafe feedback namespace accepted")
		}
	}
}

func TestJarvisConsoleFeedbackRequiresDisplayableExplanation(t *testing.T) {
	entry := storedJarvisConsoleTurn{turn: JarvisConsoleTurn{
		Ordinal: 2, Kind: "query", Status: "completed", DatasetID: jarvisquery.DatasetDevices,
	}}
	for _, tc := range []struct {
		display string
		allowed bool
	}{
		{`{"message":"说明内容","explanation":{"schema_version":1,"source_ordinal":1}}`, true},
		{`{"message":"说明内容","explanation":{"schema_version":1,"source_ordinal":1,"recommendations":[]}}`, true},
		{`{"explanation":{"schema_version":1,"source_ordinal":1}}`, false},
		{`{"message":"内容\n","explanation":{"schema_version":1,"source_ordinal":1}}`, false},
		{`{"message":"说明内容","explanation":{"schema_version":1,"source_ordinal":1,"recommendations":null}}`, false},
		{`{"message":"说明内容","explanation":{"schema_version":1,"source_ordinal":1,"recommendations":[{"id":"invalid","label":"标签"}]}}`, false},
	} {
		entry.meta.Display = json.RawMessage(tc.display)
		if got := entry.acceptsFeedback(); got != tc.allowed {
			t.Fatalf("feedback eligibility for %s: got %v, want %v", tc.display, got, tc.allowed)
		}
	}
}
