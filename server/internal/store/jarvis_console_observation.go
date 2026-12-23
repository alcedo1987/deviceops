package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

func parseJarvisConsoleObservation(raw []byte) *jarvisquery.ObservationV1 {
	var observation jarvisquery.ObservationV1
	if !decodeJarvisConsoleNamespace(raw, jarvisquery.MaxObservationBytes, &observation) || !observation.Valid() {
		return nil
	}
	return &observation
}

func prepareJarvisConsoleObservation(ctx context.Context, thread JarvisAgentThread, current jarvisConsoleAuthorization,
	entry storedJarvisConsoleTurn, in JarvisConsoleCompletion, explanation bool, sourceErr error) []byte {
	if in.Observation == nil || !in.Observation.Valid() {
		return nil
	}
	observation := *in.Observation
	if in.Status == "failed" {
		observation.DeliveryRoute = "reject"
		if observation.GuardCode == "" && (errors.Is(sourceErr, ErrJarvisDatasetForbidden) ||
			errors.Is(sourceErr, ErrRBACPolicyUnavailable)) && (explanation || entry.meta.Sources != nil) {
			observation.GuardCode = "source_lost"
		}
	}
	// Admission checked owner write authority. Count eligibility at the
	// terminal edge only while that admitted version is still current.
	observation.FeedbackEligible = in.Status == "completed" && explanation && !thread.Archived &&
		jarvisConsoleFeedbackEnabled(ctx) && current.version == entry.version && entry.acceptsFeedback()
	if !observation.Valid() {
		return nil
	}
	// Completion also checks PostgreSQL's canonical bytes before attaching
	// this optional object to the durable turn.
	data, _ := json.Marshal(observation)
	return data
}
