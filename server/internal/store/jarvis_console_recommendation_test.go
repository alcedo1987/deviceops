package store

import (
	"encoding/json"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
)

func TestMaskedJarvisTurnClearsRecommendationProjection(t *testing.T) {
	active := true
	turn := JarvisConsoleTurn{
		ID: "fixture", Ordinal: 3, ParentOrdinal: 2, Kind: "query", Status: "completed", UserInput: "fixture input",
		Query: &jarvisquery.Query{}, DatasetID: jarvisquery.DatasetDevices, Result: []byte(`{"fixture":1}`),
		Display: []byte(`{"recommendations":[{"id":"device_list","label":"fixture"}]}`), RecommendationActive: &active,
	}
	out := turn.masked()
	if !out.Masked || out.ID != turn.ID || out.Ordinal != turn.Ordinal || out.Kind != turn.Kind || out.Status != turn.Status ||
		out.ParentOrdinal != 0 || out.RecommendationActive != nil || out.UserInput != "" || out.Query != nil ||
		out.DatasetID != "" || len(out.Display) != 0 || len(out.Result) != 0 {
		t.Fatalf("masked turn exposed coordination fields or data: %+v", out)
	}
}

func TestJarvisRecommendationActionValidation(t *testing.T) {
	for _, field := range []string{"option_id", "clear_field", "requery", "organization"} {
		t.Run(field, func(t *testing.T) {
			in := JarvisConsoleTurnInput{Kind: "query", ParentOrdinal: 2, RecommendationID: jarvisquery.RecommendationDeviceList}
			if !in.validRecommendation() {
				t.Fatal("valid recommendation was rejected")
			}
			in.Parameters = json.RawMessage(`{"` + field + `":null}`)
			if in.validRecommendation() {
				t.Fatal("a second action field was accepted")
			}
		})
	}
}
