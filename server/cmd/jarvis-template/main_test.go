package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJarvisTemplateCommand(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"validate"}, &output); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := run([]string{"scaffold", "--key", "result_freshness", "--version", "2"}, &output); err != nil {
		t.Fatal(err)
	}
	var draft map[string]any
	if err := json.Unmarshal(output.Bytes(), &draft); err != nil || draft["draft"] != true ||
		draft["copy"] != "" || len(draft["matches"].([]any)) != 0 {
		t.Fatalf("scaffold is not an inert draft: %s", output.Bytes())
	}
	file := filepath.Join(t.TempDir(), "draft.json")
	if err := os.WriteFile(file, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"validate", "--templates", file}, &output); err == nil {
		t.Fatal("draft passed the runtime configuration validator")
	}
	stats := filepath.Join(t.TempDir(), "stats.json")
	if err := os.WriteFile(stats, []byte(`{"schema":"jarvis.stats.candidates.v1","window":"day",
		"start":"2026-12-09T00:00:00Z","end":"2026-12-10T00:00:00Z",
		"candidates":[{"phrase_key":"result_freshness","phrase_version":2,"count":1,"previous_card_context":{"none":1}}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := run([]string{"candidate", "--stats", stats}, &output); err != nil ||
		!strings.Contains(output.String(), `"result_freshness"`) || !strings.Contains(output.String(), `"none": 1`) {
		t.Fatalf("candidate command: %v %s", err, output.String())
	}
}
