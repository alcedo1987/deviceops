package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRemoteDesktopJarvisSelectionReference(t *testing.T) {
	const dashboard = "/api/v1/ops/remote-desktop/sessions"
	const legacy = "/api/v1/remote-desktop/sessions"
	const thread = "12345678-0000-4000-8000-123456789abc"
	for _, tc := range []struct {
		name, path, ref, errorCode string
		status                     int
	}{
		{"invalid thread", dashboard, `{"thread_id":"sample","ordinal":1}`, "BAD_REQUEST", http.StatusBadRequest},
		{"zero ordinal", dashboard, `{"thread_id":"` + thread + `","ordinal":0}`, "BAD_REQUEST", http.StatusBadRequest},
		{"unsafe browser ordinal", dashboard, `{"thread_id":"` + thread + `","ordinal":9007199254740992}`, "BAD_REQUEST", http.StatusBadRequest},
		{"legacy API cannot use Jarvis references", legacy, `{"thread_id":"` + thread + `","ordinal":1}`, "BAD_REQUEST", http.StatusBadRequest},
		{"unavailable selector is stale without a device read", dashboard, `{"thread_id":"` + thread + `","ordinal":1}`, "SELECTION_STALE", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// An unbound server also proves these branches finish before touching
			// device records or attempting to create a preflight session.
			srv := &Server{}
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(
				`{"device_id":"synthetic","entry":"dashboard","selection":`+tc.ref+`}`))
			w := httptest.NewRecorder()
			srv.handleRemoteDesktopInitiate(w, r)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.errorCode) {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), tc.status, tc.errorCode)
			}
		})
	}
}
