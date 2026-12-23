package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScopedReport(t *testing.T) {
	const id = "x-test-fixture"
	const path = "/dashboard/extensions/" + id
	const page = recoveryPreviewPath + "?view=" + id
	const marker = "deviceops-" + id
	calls := 0
	received := -1
	RegisterDeviceReport(DeviceReport{ID: id, Permission: id + ".read", Summarize: func(values []string) map[string]int {
		calls++
		received = len(values)
		return map[string]int{"visible": received}
	}})
	t.Cleanup(func() { delete(reports, id); delete(consoleViewTabs, id) })
	t.Setenv("DEVICEOPS_REPORTS", "")
	f, h, _ := stage3Fixture(t, false, true)
	cookies := stage3Cookies(t, f.store)
	get := func(h http.Handler, url, role string) *httptest.ResponseRecorder {
		return fileACLSend(h, dashboardReleaseRequest("GET", url, "", cookies[role]))
	}
	deny := func(h http.Handler, role string) {
		t.Helper()
		for _, url := range []string{page, path} {
			w := get(h, url, role)
			if w.Code < 400 || strings.Contains(w.Body.String(), marker) {
				t.Fatalf("unexpected %s %d for %s", url, w.Code, role)
			}
		}
	}
	deny(h, "admin")
	t.Setenv("DEVICEOPS_REPORTS", id)
	f, h, _ = stage3Fixture(t, false, true)
	cookies = stage3Cookies(t, f.store)
	t.Setenv("DEVICEOPS_REPORT_GRANTS", id+".read=stage3-scoped")
	deny(h, "admin")
	if calls != 0 {
		t.Fatal("ran without an independent grant")
	}
	w := get(h, page, "scoped")
	if w.Code != 200 || !strings.Contains(w.Body.String(), marker) {
		t.Fatalf("missing report metadata %d", w.Code)
	}
	w = get(h, path, "scoped")
	if w.Code != 200 || calls != 1 || received < 1 {
		t.Fatalf("scoped status %d, received %d", w.Code, received)
	}
	limited := received
	t.Setenv("DEVICEOPS_REPORT_GRANTS", id+".read=stage3-admin")
	deny(h, "scoped")
	w = get(h, path, "admin")
	if w.Code != 200 || received <= limited {
		t.Fatalf("scope not applied %d vs %d", received, limited)
	}
	t.Setenv("DEVICEOPS_REPORTS", "")
	deny(h, "admin")
}
