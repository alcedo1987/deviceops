package server

import (
	"context"
	"errors"
	"log/slog"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	jarvisOTELEndpointEnv   = "JARVIS_OTEL_ENDPOINT"
	jarvisOTELAuthHeaderEnv = "JARVIS_OTEL_AUTH_HEADER"
)

// TraceSink is the nonblocking handoff for optional, bounded OTLP export.
// Implementations must drop on backpressure and must not retry inline.
type TraceSink interface{ TryRecord(TraceEvent) }

// TraceEvent is an allowlisted projection. It carries neither query text nor
// any correlation or identity derived from the browser, stored turn or model.
type TraceEvent struct {
	Version, ModelCalls, AuthorityChecks, PlanningBucketMS, ProviderBucketMS int
	Preflight, ContextBinding, ContextBlock, Retrieval, FirstAnswer, Repair  string
	Decision, Delivery, Guard                                                string
}

type noopJarvisTraceSink struct{}

func (noopJarvisTraceSink) TryRecord(TraceEvent) {}

var (
	jarvisConsoleEvents = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "jarvis_console_events_total", Help: "Jarvis Console event counts by bounded stage and outcome.",
	}, []string{"stage", "outcome"})
	jarvisConsoleStageDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name: "jarvis_console_stage_duration_seconds", Help: "Time spent in a Jarvis Console stage.",
		Buckets: []float64{.005, .01, .025, .05, .1, .18, .25, .5, 1, 2, 5, 12, 18},
	}, []string{"stage"})
)

func recordJarvisAdmissionRejection(err error) {
	code := "unavailable"
	switch {
	case errors.Is(err, errJarvisAgentLogin), errors.Is(err, store.ErrAuthTokenNotFound):
		code = "unauthenticated"
	case errors.Is(err, store.ErrJarvisAgentForbidden), errors.Is(err, store.ErrJarvisDatasetForbidden):
		code = "permission_denied"
	case errors.Is(err, store.ErrJarvisAgentConflict):
		code = "conflict"
	case errors.Is(err, store.ErrJarvisAgentNotFound):
		code = "not_found"
	case errors.Is(err, store.ErrJarvisAgentInvalid), errors.Is(err, errJarvisAgentSize), errors.Is(err, errJarvisAgentReadTimeout):
		code = "invalid_input"
	}
	jarvisConsoleEvents.WithLabelValues("admission", code).Inc()
}

func jarvisTerminalObservation(result store.JarvisConsoleCompletion, question string, prior *store.JarvisConsoleTurn) jarvisquery.ObservationV1 {
	o := result.Planner.Observation()
	if result.Observation != nil {
		o = *result.Observation
	}
	if o.PreflightCode == "" {
		o.PreflightCode = "pass"
		if result.Planner.FallbackReason == jarvisquery.PermissionDenied {
			o.PreflightCode = "permission_denied"
		}
	}
	if o.DecisionRoute == "" {
		o.DecisionRoute = "query"
		if result.Status == "failed" || result.Kind == "clarify" {
			o.DecisionRoute = "reject"
		}
	}
	if result.Status == "failed" || result.Kind == "clarify" {
		o.DeliveryRoute = "reject"
	} else if o.DeliveryRoute == "" {
		o.DeliveryRoute = "query"
	}
	if o.RetrievalCode == "" {
		o.RetrievalCode = "not_requested"
	}
	if o.FirstAnswer == "" {
		o.FirstAnswer = "not_called"
	}
	if o.RepairResult == "" {
		o.RepairResult = "not_attempted"
	}
	o.PreviousCardContext = jarvisPreviousCardContext(prior)
	if o.PhraseVersion == 0 {
		o = o.WithQuestion(question)
	}
	return o
}

// The admission has already reapplied current visibility to the selected
// prior turn. Only the shape of a visible result card is retained.
func jarvisPreviousCardContext(prior *store.JarvisConsoleTurn) string {
	if prior == nil || prior.Masked || prior.Kind != "query" || prior.Status != "completed" ||
		prior.Query == nil || len(prior.Result) == 0 || prior.ObservedAt == nil {
		return "none"
	}
	switch prior.Query.Action {
	case jarvisquery.Aggregate:
		return "summary"
	case jarvisquery.List:
		return "list"
	default:
		return "none"
	}
}

func jarvisDurationBucket(ms int) int {
	for _, bound := range [...]int{0, 5, 10, 25, 50, 100, 180, 250, 500, 1000, 2000, 5000, 12_000, 18_000} {
		if ms <= bound {
			return bound
		}
	}
	return 60_000
}

func (srv *Server) recordJarvisTerminal(ctx context.Context, turn store.JarvisConsoleTurn, audit jarvisquery.PlannerAudit) {
	if turn.ObservationDiscarded {
		jarvisConsoleEvents.WithLabelValues("observation", "discarded").Inc()
	}
	o := turn.Observation
	if o == nil || !o.Valid() {
		return
	}
	modelCalls := 0
	if audit.Valid() {
		modelCalls = audit.ModelCalls
	}
	for _, event := range [...]struct{ stage, outcome string }{
		{"preflight", o.PreflightCode}, {"context_binding", o.ContextBinding}, {"context_block", o.ContextBlock},
		{"retrieval", o.RetrievalCode}, {"retrieval_detail", o.RetrievalDetail}, {"first_answer", o.FirstAnswer}, {"repair", o.RepairResult},
		{"decision", o.DecisionRoute}, {"delivery", o.DeliveryRoute}, {"guard", o.GuardCode}, {"template", o.TemplateID},
	} {
		if event.outcome != "" {
			jarvisConsoleEvents.WithLabelValues(event.stage, event.outcome).Inc()
		}
	}
	for _, step := range [...]struct {
		stage    string
		ms       int
		observed bool
	}{
		{"planning", o.PlanningMS, true}, {"provider", o.ProviderMS, modelCalls > 0},
		{"authority", o.AuthorityMS, o.AuthorityChecks > 0}, {"retrieval", o.RetrievalMS, o.RetrievalCode != "not_requested" && o.RetrievalCode != ""},
		{"embedding", o.EmbeddingMS, o.EmbeddingCalled},
	} {
		if step.observed {
			jarvisConsoleStageDuration.WithLabelValues(step.stage).Observe(float64(step.ms) / 1000)
		}
	}
	slog.InfoContext(ctx, "JARVIS_CONSOLE_OBSERVED", "preflight_code", o.PreflightCode,
		"context_binding", o.ContextBinding, "context_block", o.ContextBlock, "context_turns", o.ContextTurns,
		"context_bytes", o.ContextBytes, "context_skipped", o.ContextSkipped, "authority_checks", o.AuthorityChecks,
		"authority_ms", o.AuthorityMS, "retrieval_code", o.RetrievalCode, "retrieval_detail", o.RetrievalDetail,
		"retrieval_ms", o.RetrievalMS, "embedding_ms", o.EmbeddingMS, "first_answer", o.FirstAnswer, "repair_result", o.RepairResult,
		"planning_ms", o.PlanningMS, "provider_ms", o.ProviderMS, "usage_reported", o.UsageReported, "total_tokens", o.TotalTokens,
		"decision_route", o.DecisionRoute, "delivery_route", o.DeliveryRoute, "template_id", o.TemplateID, "guard_code", o.GuardCode)
	if sink := srv.currentJarvisTraceSink(); sink != nil {
		sink.TryRecord(TraceEvent{
			Version: 1, ModelCalls: modelCalls, AuthorityChecks: o.AuthorityChecks,
			PlanningBucketMS: jarvisDurationBucket(o.PlanningMS), ProviderBucketMS: jarvisDurationBucket(o.ProviderMS),
			Preflight: o.PreflightCode, ContextBinding: o.ContextBinding, ContextBlock: o.ContextBlock, Retrieval: o.RetrievalCode,
			FirstAnswer: o.FirstAnswer, Repair: o.RepairResult, Decision: o.DecisionRoute, Delivery: o.DeliveryRoute, Guard: o.GuardCode,
		})
	}
}
