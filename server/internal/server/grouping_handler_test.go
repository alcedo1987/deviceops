package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestGroupingAPIRejectsUnknownControlledValue(t *testing.T) {
	mock := store.NewMockStore()
	if err := mock.UpsertLabelKey(t.Context(), store.LabelKey{Key: "customer", Kind: store.LabelKindDimension, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := mock.UpsertLabelValue(t.Context(), store.LabelValue{Key: "customer", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertLabelValue: %v", err)
	}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
	defer ts.Close()

	body := bytes.NewBufferString(`{"key":"customer","value":"hospital-b"}`)
	resp, err := http.Post(ts.URL+"/api/v1/ops/grouping/devices/DEV-001/labels", "application/json", body)
	if err != nil {
		t.Fatalf("POST label: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	var payload map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload["error"] != "CONTROLLED_VALUE_REJECTED" {
		t.Fatalf("error = %v, want CONTROLLED_VALUE_REJECTED", payload["error"])
	}
}

func TestPhase1GroupingCookieRoutes(t *testing.T) {
	f, h, cli := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	const key = "phase1-fixture-label"
	if err := f.store.UpsertLabelKey(t.Context(), store.LabelKey{Key: key, Kind: store.LabelKindDimension, Controlled: true}); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"saved", "batch", "cli"} {
		if err := f.store.UpsertLabelValue(t.Context(), store.LabelValue{Key: key, Value: value}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/v1/ops/grouping/devices/" + dashboardReleaseDeviceA
	const valid = `{"key":"phase1-fixture-label","value":"saved"}`
	batch := `{"device_ids":["` + dashboardReleaseDeviceA + `"],"key":"phase1-fixture-label","value":"batch"}`
	for _, tc := range []struct{ path, body string }{
		{path + "/labels", valid},
		{dashboardGroupingBatchLabelPath, batch},
	} {
		for _, role := range []string{"viewer", "operator", "scoped", "empty"} {
			w := fileACLSend(h, dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, cookies[role]))
			p001Status(t, w, http.StatusForbidden)
			if w.Header().Get(managementWriteHeader) != "" {
				t.Fatalf("%s advertised write ability for %s", role, tc.path)
			}
		}
		p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, nil)), http.StatusUnauthorized)
		for _, header := range []string{"Origin", "Sec-Fetch-Site"} {
			r := dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, cookies["admin"])
			r.Header.Del(header)
			p001Status(t, fileACLSend(h, r), http.StatusForbidden)
		}
		cross := dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, cookies["admin"])
		cross.Header.Set("Sec-Fetch-Site", "same-site")
		p001Status(t, fileACLSend(h, cross), http.StatusForbidden)
		wrongOrigin := dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, cookies["admin"])
		wrongOrigin.Header.Set("Origin", "http://other.test")
		p001Status(t, fileACLSend(h, wrongOrigin), http.StatusForbidden)
	}

	// These legacy grouping endpoints are outside the exact Cookie allowlist.
	p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, "/api/v1/ops/grouping/label-keys", "", cookies["admin"])), http.StatusUnauthorized)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodDelete, path+"/labels/"+key, "", cookies["admin"])), http.StatusUnauthorized)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodPost, "/api/v1/ops/grouping/devices/not-found/labels", valid, cookies["admin"])), http.StatusNotFound)

	get := func(role string) *httptest.ResponseRecorder {
		return fileACLSend(h, dashboardReleaseRequest(http.MethodGet, path, "", cookies[role]))
	}
	w := get("scoped")
	p001Status(t, w, http.StatusOK)
	if strings.Contains(w.Body.String(), key) || w.Header().Get(managementWriteHeader) != "" {
		t.Fatalf("denied writes changed state or permission: %s", w.Body)
	}
	p001Status(t, get("empty"), http.StatusForbidden)
	p001Status(t, get("viewer"), http.StatusOK)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, "/api/v1/ops/grouping/devices/"+dashboardReleaseDeviceB, "", cookies["scoped"])), http.StatusNotFound)

	w = fileACLSend(h, dashboardReleaseRequest(http.MethodPost, path+"/labels", valid, cookies["admin"]))
	p001Status(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `"saved":true`) {
		t.Fatalf("single grouping: %s", w.Body)
	}
	w = fileACLSend(h, dashboardReleaseRequest(http.MethodPost, dashboardGroupingBatchLabelPath, batch, cookies["admin"]))
	p001Status(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `"matched":1`) || !strings.Contains(w.Body.String(), `"updated":1`) {
		t.Fatalf("batch grouping: %s", w.Body)
	}
	for _, tc := range []struct{ path, body string }{
		{path + "/labels", strings.Replace(valid, "saved", "unknown", 1)},
		{dashboardGroupingBatchLabelPath, strings.Replace(batch, `"value":"batch"`, `"value":"unknown"`, 1)},
	} {
		w := fileACLSend(h, dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, cookies["admin"]))
		p001Status(t, w, http.StatusBadRequest)
		if !strings.Contains(w.Body.String(), `"error":"CONTROLLED_VALUE_REJECTED"`) {
			t.Fatalf("controlled value: %s", w.Body)
		}
	}
	w = get("admin")
	p001Status(t, w, http.StatusOK)
	if w.Header().Get(managementWriteHeader) != "1" || !strings.Contains(w.Body.String(), `"value":"batch"`) {
		t.Fatalf("grouping refresh: %s, write=%q", w.Body, w.Header().Get(managementWriteHeader))
	}

	const cliAdmin = "phase1-grouping-fixture"
	if err := f.store.CreateToken(store.AuthToken{
		TokenHash: hashBearerToken(cliAdmin), UserID: "stage3-admin", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, body string }{
		{path + "/labels", strings.Replace(valid, "saved", "cli", 1)},
		{dashboardGroupingBatchLabelPath, strings.Replace(batch, `"value":"batch"`, `"value":"cli"`, 1)},
	} {
		r := dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, nil)
		r.Header.Del("Origin")
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Set("Authorization", "Bearer "+cli)
		p001Status(t, fileACLSend(h, r), http.StatusForbidden)
		r = dashboardReleaseRequest(http.MethodPost, tc.path, tc.body, nil)
		r.Header.Del("Origin")
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Set("Authorization", "Bearer "+cliAdmin)
		p001Status(t, fileACLSend(h, r), http.StatusOK)
	}
	r := dashboardReleaseRequest(http.MethodGet, path, "", nil)
	r.Header.Set("Authorization", "Bearer "+cli)
	w = fileACLSend(h, r)
	p001Status(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `"value":"cli"`) {
		t.Fatalf("legacy grouping refresh: %s", w.Body)
	}
}
