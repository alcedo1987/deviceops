//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisConsoleObservationHTTPPostgres(t *testing.T) {
	f := collectionBrowserFixture(t)
	t.Setenv(jarvisConsoleFeedbackEnv, "")
	const requestCanary = "SLICEC_QUERY_CANARY"
	const toolCanary = "DEV-9841762"
	const errorCanary = "SLICEC_PROVIDER_ERROR_CANARY"
	const question = "未上报设备占比怎么算？ " + requestCanary
	const failQuestion = "平台字段统计口径是什么意思？"
	var trace collectedJarvisTrace
	f.server.jarvisTraceSink = &trace
	logs := new(bytes.Buffer)
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			switch messages[len(messages)-1].Content {
			case question:
				return collectionToolReply(question, "未上报设备包括 "+toolCanary+"。"), nil
			case failQuestion:
				return jarvisquery.ToolReply{}, errors.New(errorCanary)
			default:
				return collectionToolReply(collectionTotal, ""), nil
			}
		})))
	thread, path := f.thread(t)
	ask := func(req jarvisConsoleRequest) store.JarvisConsoleTurn {
		t.Helper()
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, f.post(t, path, req, http.StatusOK), &turn)
		return turn
	}
	anchor := ask(jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: collectionTotal})
	req := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: question}
	explanation := ask(req)
	var display jarvisConsoleDisplay
	if json.Unmarshal(explanation.Display, &display) != nil || display.Explanation == nil || display.Explanation.SourceOrdinal != anchor.Ordinal ||
		explanation.FeedbackAllowed != nil || len(trace) != 2 || trace[1].Decision != "model_b" || trace[1].Delivery != "safe_fallback" || trace[1].Guard != "entity_not_allowed" {
		t.Fatalf("completion did not emit its guarded decision exactly once, trace=%+v", trace)
	}
	if replay := ask(req); replay.ID != explanation.ID || len(trace) != 2 {
		t.Fatal("request UUID replay re-emitted terminal observation")
	}
	var anchorContext, explanationContext string
	if err := f.db.QueryRowContext(t.Context(), `SELECT
		coalesce((SELECT meta->'observation_v1'->>'previous_card_context' FROM jarvis.turns WHERE id=$1),''),
		coalesce((SELECT meta->'observation_v1'->>'previous_card_context' FROM jarvis.turns WHERE id=$2),'')`,
		anchor.ID, explanation.ID).Scan(&anchorContext, &explanationContext); err != nil ||
		anchorContext != "none" || explanationContext != "summary" {
		t.Fatalf("observation did not record only the authorized card class: anchor=%q explanation=%q err=%v",
			anchorContext, explanationContext, err)
	}
	_ = ask(jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: failQuestion})
	feedbackPath := fmt.Sprintf("%s/turns/%d/feedback", path, explanation.Ordinal)
	request := func(method, target, body string, cookie *http.Cookie, code int) []byte {
		t.Helper()
		w := w1aPGExpect(t, f.handler, w1aPGRequest(method, target, body, cookie), code)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("private Console data was cacheable: %s", target)
		}
		return w.Body.Bytes()
	}
	request(http.MethodPut, feedbackPath, `{"value":"helpful"}`, f.cookie, http.StatusNotFound)
	t.Setenv(jarvisConsoleFeedbackEnv, "1")
	request(http.MethodPut, feedbackPath, `{"value":"helpful","note":"text"}`, f.cookie, http.StatusBadRequest)
	viewer := w1aPGLogin(t, f.handler, f.data.Users["viewer"], "Synthetic-Jarvis-Context-Only")
	request(http.MethodPut, feedbackPath, `{"value":"helpful"}`, viewer, http.StatusForbidden)
	for range 2 {
		request(http.MethodPut, feedbackPath, `{"value":"helpful"}`, f.cookie, http.StatusOK)
	}
	conflict := request(http.MethodPut, feedbackPath, `{"value":"not_helpful"}`, f.cookie, http.StatusConflict)
	if !bytes.Contains(conflict, []byte(`"value":"helpful"`)) {
		t.Fatal("conflict failed to return the owner's existing vote")
	}
	history := request(http.MethodGet, fmt.Sprintf("%s/turns/%d", path, explanation.Ordinal), "", f.cookie, http.StatusOK)
	if !bytes.Contains(history, []byte(`"feedback_allowed":true`)) || !bytes.Contains(history, []byte(`"feedback_value":"helpful"`)) ||
		bytes.Contains(history, []byte("observation_v1")) {
		t.Fatal("private observation leaked or the owner's vote did not round-trip")
	}
	t.Setenv(jarvisConsoleFeedbackEnv, "")
	history = request(http.MethodGet, fmt.Sprintf("%s/turns/%d", path, explanation.Ordinal), "", f.cookie, http.StatusOK)
	if bytes.Contains(history, []byte("feedback_")) {
		t.Fatal("disabled feedback projected vote data")
	}
	stats := jarvisAgentRoot + "/stats"
	request(http.MethodGet, stats, "", f.cookie, http.StatusForbidden)
	admin := w1aPGLogin(t, f.handler, f.data.Users["admin"], "Synthetic-Jarvis-Context-Only")
	request(http.MethodGet, stats, "", admin, http.StatusForbidden)
	grantJarvisFixtureRole(t, f.db, f.data.Users["operator"], "", "", store.RBACActionJarvisStatsRead)
	request(http.MethodGet, stats+"?window=day&user_id=invalid", "", f.cookie, http.StatusBadRequest)
	request(http.MethodGet, stats+"?window=week&offset=29", "", f.cookie, http.StatusBadRequest)
	request(http.MethodGet, stats+"?window=day&offset=29", "", f.cookie, http.StatusOK)
	report := request(http.MethodGet, stats+"?window=day", "", f.cookie, http.StatusOK)
	request(http.MethodGet, stats+"?window=day", "", viewer, http.StatusForbidden)
	var metas string
	if err := f.db.QueryRowContext(t.Context(), `SELECT string_agg((meta->'observation_v1')::text,' ')
		FROM jarvis.turns WHERE thread_id=$1`, thread).Scan(&metas); err != nil {
		t.Fatal(err)
	}
	traceJSON, err := json.Marshal(trace)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range [][]byte{report, []byte(metas), logs.Bytes(), traceJSON} {
		for _, sensitive := range []string{requestCanary, toolCanary, errorCanary, f.data.DeviceID, thread} {
			if bytes.Contains(view, []byte(sensitive)) {
				t.Fatal("private fixture value entered observation, statistics, logs, or trace")
			}
		}
	}
}

func TestJarvisConsoleStatsHTTPPostgres(t *testing.T) {
	const statsView = recoveryPreviewPath + "?view=agent-stats"
	const chatView = recoveryPreviewPath + "?view=agent"
	const statsAPI = jarvisAgentRoot + "/stats?window=day"
	const password = "Synthetic-Jarvis-Context-Only"
	const privacyEnv = "JARVIS_STATS_STRICT_PRIVACY"
	f := newJarvisContextFixture(t)
	threadID, _ := f.thread(t)
	admin := w1aPGLogin(t, f.handler, f.data.Users["admin"], password)
	auditorID := f.data.Users["profileOnly"]
	grantJarvisFixtureRole(t, f.db, auditorID, "", "", store.RBACActionJarvisStatsRead)
	auditor := w1aPGLogin(t, f.handler, auditorID, password)

	status := func(path string, cookie *http.Cookie, code int) {
		t.Helper()
		w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, path, "", cookie), code)
	}
	status(chatView, f.cookie, http.StatusOK)
	status(statsView, f.cookie, http.StatusForbidden)
	status(statsView, admin, http.StatusForbidden)
	status(statsAPI, f.cookie, http.StatusForbidden)
	status(statsAPI, admin, http.StatusForbidden)
	status(chatView, auditor, http.StatusForbidden)
	status(jarvisAgentRoot+"/threads", auditor, http.StatusForbidden)
	page := w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, statsView, "", auditor), http.StatusOK)
	if body := page.Body.Bytes(); !bytes.Contains(body, []byte(`name="deviceops-agent-chat"`)) ||
		bytes.Contains(body, []byte("privacy_mode")) || bytes.Contains(body, []byte("JARVIS_STATS_STRICT_PRIVACY")) {
		t.Fatal("the statistics page missed its PG Agent marker or embedded server privacy settings")
	}
	status(statsView+"&tab=day", auditor, http.StatusNotFound)
	status(statsView+"&offset=1", auditor, http.StatusNotFound)
	status(statsAPI+"&privacy_mode=standard", auditor, http.StatusBadRequest)
	status(statsAPI, nil, http.StatusUnauthorized)
	crossOrigin := w1aPGRequest(http.MethodGet, statsAPI, "", auditor)
	crossOrigin.Header.Set("Origin", "https://cross-origin.invalid")
	crossOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
	w1aPGExpect(t, f.handler, crossOrigin, http.StatusForbidden)
	bearer := w1aPGRequest(http.MethodGet, statsAPI, "", auditor)
	bearer.Header.Set("Authorization", "Bearer synthetic-stats-api")
	w1aPGExpect(t, f.handler, bearer, http.StatusUnauthorized)

	report := func(path string) store.JarvisConsoleStats {
		t.Helper()
		w := w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, path, "", auditor), http.StatusOK)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("private statistics are externally cacheable")
		}
		var out store.JarvisConsoleStats
		jarvisTestRead(t, w, &out)
		return out
	}
	// The fixture's latest complete day has one accepted long-tail observation.
	w1aPGExec(t, f.db, `INSERT INTO jarvis.turns
		(id,thread_id,ordinal,turn_kind,status,request_id,request_sha256,actor_authz_version,completed_at,meta)
		VALUES (gen_random_uuid(),$1,1,'query','completed',gen_random_uuid(),decode(repeat('a',64),'hex'),1,
			date_trunc('day',now(),'UTC')-interval '12 hours',
			'{"observation_v1":{"v":1,"decision_route":"model_b","delivery_route":"model_b","phrase_version":1,"phrase_key":"platform_unknown"}}')`,
		threadID)
	t.Setenv(privacyEnv, "")
	if got := report(statsAPI); got.PrivacyMode != store.JarvisConsoleStatsStandard || got.Total == nil || *got.Total != 1 ||
		got.BDelivered == nil || *got.BDelivered != 1 || got.BSafeFallback == nil || *got.BSafeFallback != 0 ||
		len(got.PhraseBuckets) != 1 || got.PhraseBuckets[0].Count != 1 {
		t.Fatalf("standard projection: %+v", got)
	}
	if got := report(statsAPI + "&offset=2"); got.Total == nil || *got.Total != 0 || got.BShare != nil {
		t.Fatalf("standard empty-window projection: %+v", got)
	}
	t.Setenv(privacyEnv, "1")
	if got := report(statsAPI); got.PrivacyMode != store.JarvisConsoleStatsStrict || got.Total != nil ||
		got.BDelivered != nil || got.BSafeFallback != nil || len(got.PhraseBuckets) != 0 {
		t.Fatalf("strict mode received warm standard data: %+v", got)
	}
	t.Setenv(privacyEnv, "invalid")
	if got := report(statsAPI); got.PrivacyMode != store.JarvisConsoleStatsStrict || got.Total != nil {
		t.Fatalf("invalid deployment privacy did not fail closed: %+v", got)
	}
	t.Setenv(privacyEnv, "0")
	if got := report(statsAPI); got.PrivacyMode != store.JarvisConsoleStatsStandard || got.Total == nil || *got.Total != 1 {
		t.Fatalf("switching back got stale strict data: %+v", got)
	}

	// A separate complete UTC day exercises an actual scan past the DB budget.
	w1aPGExec(t, f.db, `INSERT INTO jarvis.turns
		(id,thread_id,ordinal,turn_kind,status,request_id,request_sha256,actor_authz_version,completed_at,meta)
		SELECT gen_random_uuid(),$1,n+1,'query','completed',gen_random_uuid(),decode(repeat('b',64),'hex'),1,
			date_trunc('day',now(),'UTC')-interval '36 hours',
			'{"observation_v1":{"v":1,"decision_route":"query","delivery_route":"query"}}'::jsonb
		FROM generate_series(1,10001) n`, threadID)
	budgetPath := statsAPI + "&offset=1"
	w := w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, budgetPath, "", auditor), http.StatusServiceUnavailable)
	var unavailable map[string]string
	jarvisTestRead(t, w, &unavailable)
	if len(unavailable) != 3 || unavailable["error"] != "UNAVAILABLE" || unavailable["reason"] != "stats_budget" ||
		unavailable["message"] == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("budget response lost its compatibility envelope: %s", w.Body.String())
	}
	status(budgetPath, admin, http.StatusForbidden)

	const rawCanary = "SLICE2_PRIVATE_ORIGINAL_CANARY"
	w1aPGExec(t, f.db, `INSERT INTO jarvis.turns
		(id,thread_id,ordinal,turn_kind,status,request_id,request_sha256,user_input,actor_authz_version,completed_at,meta)
		SELECT gen_random_uuid(),$1,20000+n,'query','completed',gen_random_uuid(),decode(repeat('c',64),'hex'),$2,1,
			date_trunc('day',now(),'UTC')-interval '84 hours',jsonb_build_object('observation_v1',observation)
		FROM (VALUES
			(1,'{"v":1,"decision_route":"model_b","delivery_route":"safe_fallback","phrase_version":2,"phrase_key":"result_freshness","previous_card_context":"summary"}'::jsonb),
			(2,'{"v":1,"decision_route":"model_b","delivery_route":"model_b","phrase_version":2,"phrase_key":"result_freshness","previous_card_context":"summary"}'::jsonb),
			(3,'{"v":1,"decision_route":"model_b","delivery_route":"model_b","phrase_version":2,"phrase_key":"result_freshness","previous_card_context":"list"}'::jsonb),
			(4,'{"v":1,"decision_route":"model_b","delivery_route":"model_b","phrase_version":2,"phrase_key":"unclassified","previous_card_context":"none"}'::jsonb),
			(5,'{"v":1,"decision_route":"model_b","delivery_route":"model_b","phrase_version":1,"phrase_key":"platform_unknown"}'::jsonb)
		) AS fixtures(n, observation)`, threadID, rawCanary)
	const slice2Path = statsAPI + "&offset=3"
	standard := report(slice2Path)
	if standard.Unclassified == nil || *standard.Unclassified != 1 || standard.PreviousCardContext["summary"] != 2 ||
		standard.PreviousCardContext["list"] != 1 || standard.PreviousCardContext["none"] != 1 ||
		len(standard.PhraseBuckets) != 2 || standard.PhraseBuckets[0].PhraseKey != "result_freshness" ||
		standard.PhraseBuckets[0].PhraseVersion != 2 || standard.PhraseBuckets[0].Signal != "safe_fallback_high" ||
		standard.PhraseBuckets[0].PreviousCardContext["summary"] != 2 ||
		standard.PhraseBuckets[1].PhraseVersion != 1 || len(standard.PhraseBuckets[1].PreviousCardContext) != 0 ||
		standard.Coverage == nil || standard.Coverage.Schema != 1 || standard.Coverage.CatalogRevision < 1 ||
		len(standard.Coverage.Entries) != 2 {
		t.Fatalf("standard Slice 2 typed redacted statistics lost vocabulary, context or precedence: %+v", standard)
	}
	t.Setenv(privacyEnv, "1")
	strict := report(slice2Path)
	if strict.PrivacyMode != store.JarvisConsoleStatsStrict || strict.Unclassified != nil ||
		len(strict.PreviousCardContext) != 0 || len(strict.PhraseBuckets) != 0 || strict.Coverage != nil {
		t.Fatalf("strict Slice 2 read exposed under-threshold data or a warm standard response: %+v", strict)
	}
	for _, response := range []store.JarvisConsoleStats{standard, strict} {
		raw, err := json.Marshal(response)
		if err != nil || bytes.Contains(raw, []byte(rawCanary)) || bytes.Contains(raw, []byte(threadID)) ||
			bytes.Contains(raw, []byte("actor_authz_version")) || bytes.Contains(raw, []byte("user_input")) {
			t.Fatalf("redacted Slice 2 report exposed private fixture attributes: %v", err)
		}
	}

	f.server.DisableJarvisAgentChat()
	status(statsView, auditor, http.StatusForbidden)
	status(statsAPI, auditor, http.StatusNotFound)
}
