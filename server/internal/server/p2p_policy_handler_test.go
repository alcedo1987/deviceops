package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestP2PPolicySelectorOptionsAPI(t *testing.T) {
	mock := store.NewMockStore()
	if err := mock.UpsertLabelKey(t.Context(), store.LabelKey{Key: "site", Kind: store.LabelKindDimension, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := mock.UpsertLabelValue(t.Context(), store.LabelValue{Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertLabelValue: %v", err)
	}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/ops/p2p/selector-options")
	if err != nil {
		t.Fatalf("GET selector-options: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var payload struct {
		SelectorOptions []store.P2PPolicySelectorOption `json:"selector_options"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(payload.SelectorOptions) != 1 ||
		payload.SelectorOptions[0].Key != "site" ||
		!payload.SelectorOptions[0].Controlled ||
		len(payload.SelectorOptions[0].Values) != 1 ||
		payload.SelectorOptions[0].Values[0] != "hospital-a" {
		t.Fatalf("selector options = %+v", payload.SelectorOptions)
	}
}

func TestP2PPolicyImportAPIYAML(t *testing.T) {
	mock := store.NewMockStore()
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
	defer ts.Close()

	body := bytes.NewBufferString(`
policies:
  - name: imported
    priority: 3
    network: any
    enabled: true
    selectors:
      - key: site
        value: A
    config:
      max_upload_kbps: 128
`)
	resp, err := http.Post(ts.URL+"/api/v1/ops/p2p/policies/import", "application/x-yaml", body)
	if err != nil {
		t.Fatalf("POST import: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var result store.P2PPolicyImportResult
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if result.Created != 1 || len(result.Policies) != 1 || result.Policies[0].Name != "imported" {
		t.Fatalf("import result = %+v", result)
	}
}

func TestP2PResolveAPIReturnsSelectorPreview(t *testing.T) {
	mock := store.NewMockStore()
	if err := mock.UpsertLabelKey(t.Context(), store.LabelKey{Key: "site", Kind: store.LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := mock.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "A"}); err != nil {
		t.Fatalf("UpsertDeviceLabel: %v", err)
	}
	if _, err := mock.CreateP2PPolicy(t.Context(), store.P2PPolicy{
		Name:      "site-a",
		Priority:  1,
		Network:   "any",
		Enabled:   true,
		Selectors: []store.P2PPolicySelector{{Key: "site", Value: "A"}},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy: %v", err)
	}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/ops/p2p/resolve/DEV-001")
	if err != nil {
		t.Fatalf("GET resolve: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var preview store.P2PPolicyResolvePreview
	if err := json.NewDecoder(resp.Body).Decode(&preview); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if preview.DeviceID != "DEV-001" || len(preview.Policies) != 1 ||
		!preview.Policies[0].Applied || !preview.Policies[0].SelectorMatches[0].Matched {
		t.Fatalf("preview = %+v", preview)
	}
}
