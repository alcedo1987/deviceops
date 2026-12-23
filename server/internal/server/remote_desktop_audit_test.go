package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type remoteDesktopAuditFailureStore struct {
	*managementTestStore
}

func (s *remoteDesktopAuditFailureStore) ListRemoteDesktopAudit(context.Context, string, int, int) ([]store.RemoteDesktopSession, int, error) {
	return nil, 0, errors.New("synthetic private database failure")
}

func TestPhase1RemoteDesktopAudit(t *testing.T) {
	f := newManagementFixture(t, false)
	cookies := dashboardReleaseTestSessions(t, f.store)
	auditPath := func(id string) string {
		return dashboardDevicesPath + "/" + id + "/" + dashboardRemoteDesktopAuditResource
	}
	endpoint := auditPath(dashboardReleaseDeviceA)
	request := func(router http.Handler, role, method, path string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := dashboardReleaseRequest(method, path, "", cookies[role])
		for _, change := range edit {
			change(r)
		}
		w := fileACLSend(router, r)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("unexpected audit headers for %s %s: %v", method, path, w.Header())
		}
		return w
	}
	get := func(role, path string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
		return request(f.router, role, http.MethodGet, path, edit...)
	}
	decode := func(w *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid audit response: %v: %s", err, w.Body.String())
		}
		return body
	}
	checkError := func(w *httptest.ResponseRecorder, status int, code string) {
		t.Helper()
		p001Status(t, w, status)
		if body := decode(w); body["error"] != code {
			t.Fatalf("error = %v, want %s", body["error"], code)
		}
	}
	checkPage := func(w *httptest.ResponseRecorder, page, size, total, count int) []any {
		t.Helper()
		p001Status(t, w, http.StatusOK)
		body := decode(w)
		items, ok := body["sessions"].([]any)
		if len(body) != 4 || !ok || len(items) != count || body["page"] != float64(page) ||
			body["page_size"] != float64(size) || body["total"] != float64(total) {
			t.Fatalf("unexpected audit page %d/%d (%d, %d): %v", page, size, total, count, body)
		}
		return items
	}

	now := time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)
	confirmed, ended, expiry, duration := now.Add(-10*time.Second), now, now.Add(time.Minute), int64(10000)
	sessionID := func(i int) string { return fmt.Sprintf("10000000-0000-4000-8000-%012d", i) }
	seed := func(row store.RemoteDesktopSession) {
		t.Helper()
		row.InitiatorUserID = "synthetic-private-actor-id"
		row.InitiatorUsername = "synthetic-private-actor-name"
		row.ClientIP = "192.0.2.99"
		row.LabelScopeJSON = `[{"key":"private-scope","value":"synthetic-private-scope"}]`
		row.ExpiresAt = &expiry
		row.RenewCount = 3
		row.LastRenewedAt = &confirmed
		row.TakeoverBySession = "synthetic-private-takeover-session"
		if err := f.store.CreateRemoteDesktopSession(t.Context(), row); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{5, 0, 11, 2, 4, 6, 9, 8, 10, 3, 1, 7} {
		row := store.RemoteDesktopSession{ID: sessionID(i), DeviceID: dashboardReleaseDeviceA,
			Entry: "dashboard", Status: store.RemoteDesktopStatusPending, StartedAt: now.Add(-time.Duration(i+1) * time.Minute),
			CreatedAt: now.Add(time.Duration(min(i, 10)) * time.Minute)}
		switch i {
		case 11:
			row.Entry, row.Status, row.EndReason = "chat", store.RemoteDesktopStatusEnded, store.RemoteDesktopReasonManual
			row.ConfirmedAt, row.EndedAt, row.DurationMs = &confirmed, &ended, &duration
		case 10:
			row.EndReason = "synthetic-private-internal-connection-error"
		}
		seed(row)
	}
	seed(store.RemoteDesktopSession{ID: sessionID(13), DeviceID: dashboardReleaseDeviceB,
		Entry: "dashboard", Status: store.RemoteDesktopStatusPending, StartedAt: now, CreatedAt: now})

	// Each permitted role sees the same safe projection of the visible device.
	{
		for _, role := range []string{"admin", "operator", "viewer"} {
			w := get(role, endpoint)
			rows := checkPage(w, 1, 10, 12, 10)
			for i, value := range rows {
				row := value.(map[string]any)
				if len(row) != 8 || row["id"] != sessionID(11-i) {
					t.Fatalf("%s: incorrect row %d: %v", role, i, row)
				}
				for _, key := range []string{"entry", "status", "started_at", "confirmed_at", "ended_at", "duration_ms", "end_reason"} {
					if _, ok := row[key]; !ok {
						t.Fatalf("%s: missing audit field %s: %v", role, key, row)
					}
				}
			}
			first, second := rows[0].(map[string]any), rows[1].(map[string]any)
			if first["entry"] != "chat" || first["status"] != "ended" || first["end_reason"] != "manual" ||
				first["started_at"] != now.Add(-12*time.Minute).Format(time.RFC3339) ||
				first["confirmed_at"] != confirmed.Format(time.RFC3339) || first["ended_at"] != ended.Format(time.RFC3339) ||
				first["duration_ms"] != float64(duration) || second["end_reason"] != "unknown" ||
				second["confirmed_at"] != nil || second["ended_at"] != nil || second["duration_ms"] != nil ||
				strings.Contains(w.Body.String(), "synthetic-private") || strings.Contains(w.Body.String(), "192.0.2.99") {
				t.Fatalf("%s: invalid or sensitive audit projection: %s", role, w.Body.String())
			}
		}
		rows := checkPage(get("viewer", endpoint+"?page=2&page_size=10"), 2, 10, 12, 2)
		if rows[0].(map[string]any)["id"] != sessionID(1) || rows[1].(map[string]any)["id"] != sessionID(0) {
			t.Fatalf("incorrect audit rows on second page: %v", rows)
		}
		checkPage(get("viewer", endpoint+"?page_size=20"), 1, 20, 12, 12)
		checkPage(get("viewer", endpoint+"?page_size=50"), 1, 50, 12, 12)
		maxPage := int(^uint(0) >> 1)
		checkPage(get("viewer", endpoint+"?page="+strconv.Itoa(maxPage)), maxPage, 10, 12, 0)
		checkPage(get("viewer", auditPath(dashboardReleaseDeviceA2)), 1, 10, 0, 0)
		checkPage(get("admin", auditPath(dashboardReleaseDeviceB)), 1, 10, 1, 1)
	}

	// The route is Cookie-only and hides devices outside the session scope.
	{
		for _, role := range []string{"", "expired", "share"} {
			checkError(get(role, endpoint), http.StatusUnauthorized, "UNAUTHORIZED")
		}
		const cli = "synthetic-audit-cli-token"
		if err := f.store.CreateToken(store.AuthToken{TokenHash: hashBearerToken(cli), UserID: "fixture-release-admin",
			ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		checkError(get("admin", endpoint, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cli) }),
			http.StatusUnauthorized, "UNAUTHORIZED")
		checkError(request(f.router, "admin", http.MethodPost, endpoint), http.StatusUnauthorized, "UNAUTHORIZED")
		checkError(get("ungranted", endpoint), http.StatusForbidden, "FORBIDDEN")
		checkError(get("viewer", endpoint, func(r *http.Request) { r.Header.Set("Origin", "https://other.test") }),
			http.StatusForbidden, "CROSS_ORIGIN")
		checkError(get("viewer", endpoint, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }),
			http.StatusForbidden, "CROSS_ORIGIN")
		for _, role := range []string{"operator", "viewer"} {
			hidden := get(role, auditPath(dashboardReleaseDeviceB))
			unknown := get(role, auditPath("unknown-device"))
			checkError(hidden, http.StatusNotFound, "DEVICE_NOT_FOUND")
			checkError(unknown, http.StatusNotFound, "DEVICE_NOT_FOUND")
			if hidden.Body.String() != unknown.Body.String() {
				t.Fatalf("%s can distinguish missing and hidden devices", role)
			}
		}
	}

	// Invalid queries and storage failures return only public error details.
	{
		for _, query := range []string{"page=0", "page=-1", "page=", "page=abc", "page_size=1", "page_size=", "page_size=100",
			"page=1&page=2", "page_size=10&page_size=20", "device_id=other", "page=%", "page=1;unknown=2", "page=" + strconv.FormatUint(^uint64(0), 10)} {
			checkError(get("viewer", endpoint+"?"+query), http.StatusBadRequest, "INVALID_TARGET")
		}
		st := &remoteDesktopAuditFailureStore{f.store}
		f.srv.store = st
		router := f.srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(f.srv), st))
		w := request(router, "viewer", http.MethodGet, endpoint)
		checkError(w, http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE")
		if strings.Contains(w.Body.String(), "synthetic private database failure") {
			t.Fatalf("storage details leaked: %s", w.Body.String())
		}
	}
}
