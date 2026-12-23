//go:build integration

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestRBACStep4AuthorityEventsPG(t *testing.T) {
	db := pgtest.Open(t)
	pg := store.NewPGStore(db)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()

	const password = "Synthetic-Step4C-Authority-Only"
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", password)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	first := NewServer(pg, nil, w1aPGOrigin)
	second := NewServer(pg, nil, w1aPGOrigin)
	handlers := make([]http.Handler, 0, 2)
	for _, srv := range []*Server{first, second} {
		srv.EnableUnifiedDashboard()
		srv.StartRBACAuthorityEvents(ctx)
		handlers = append(handlers, srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg)))
	}
	cookie := w1aPGLogin(t, handlers[0], "admin", password)
	for _, tc := range []struct {
		name   string
		target string
		change func(*http.Request)
		want   int
	}{
		{"no cookie", authorityEventsPath, func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		{"mixed bearer", authorityEventsPath, func(r *http.Request) { r.Header.Set("Authorization", "Bearer fixture") }, 401},
		{"cross origin", authorityEventsPath, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		{"query", authorityEventsPath + "?version=1", nil, 404},
		{"noncanonical", "/api/v1/ops/auth/../auth/authority-events", nil, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := w1aPGRequest(http.MethodGet, tc.target, "", cookie)
			if tc.change != nil {
				tc.change(r)
			}
			w1aPGExpect(t, handlers[0], r, tc.want)
		})
	}

	type subscription struct {
		scanner        *bufio.Scanner
		first          int64
		firstOperation int64
	}
	nextVersion := func(scanner *bufio.Scanner, eventName, key string) (int64, error) {
		for scanner.Scan() {
			line := scanner.Text()
			if line != "event: "+eventName {
				continue
			}
			if !scanner.Scan() {
				return 0, fmt.Errorf("authority data missing: %w", scanner.Err())
			}
			var event map[string]string
			if data, ok := strings.CutPrefix(scanner.Text(), "data: "); !ok {
				return 0, fmt.Errorf("invalid version frame %q", scanner.Text())
			} else if err := json.Unmarshal([]byte(data), &event); err != nil {
				return 0, err
			}
			if len(event) != 1 || event[key] == "" {
				return 0, fmt.Errorf("unexpected event fields in %s", eventName)
			}
			if !scanner.Scan() || scanner.Text() != "" {
				return 0, fmt.Errorf("event separator missing: %w", scanner.Err())
			}
			return strconv.ParseInt(event[key], 10, 64)
		}
		return 0, fmt.Errorf("authority stream ended: %w", scanner.Err())
	}

	streams := make([]subscription, 0, 4)
	for _, h := range handlers {
		ts := httptest.NewServer(h)
		t.Cleanup(ts.Close)
		for range 2 {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+authorityEventsPath, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(cookie)
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { resp.Body.Close() })
			if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" ||
				resp.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("authority stream response: %s %v", resp.Status, resp.Header)
			}
			scanner := bufio.NewScanner(resp.Body)
			version, err := nextVersion(scanner, "authority", "authz_version")
			if err != nil || version <= 0 {
				t.Fatalf("initial authority event: version=%d err=%v", version, err)
			}
			operation, err := nextVersion(scanner, "operation", "operation_event_version")
			if err != nil || operation <= 0 {
				t.Fatalf("initial operation event: %d %v", operation, err)
			}
			streams = append(streams, subscription{scanner, version, operation})
		}
	}
	// Holding the exclusive Scope lease proves both that subscribers do not
	// hold leases and that the poll reads a version without acquiring one.
	var changed int64
	held, unlock := context.WithTimeout(ctx, 4*time.Second)
	defer unlock()
	if err := pg.WithScopeAuthorityContext(held, true, func(held context.Context) {
		if err := db.QueryRowContext(held, "UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1 RETURNING authz_version").Scan(&changed); err != nil {
			t.Fatal(err)
		}
		for _, stream := range streams {
			version, err := nextVersion(stream.scanner, "authority", "authz_version")
			if err != nil || version != changed || version <= stream.first {
				t.Fatalf("fan-out authority event: version=%d initial=%d expected=%d err=%v", version, stream.first, changed, err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	var operation int64
	if err := db.QueryRowContext(ctx, `UPDATE ops.operation_event_head SET operation_event_version=operation_event_version+1 WHERE id=1 RETURNING operation_event_version`).Scan(&operation); err != nil {
		t.Fatal(err)
	}
	for _, stream := range streams {
		value, err := nextVersion(stream.scanner, "operation", "operation_event_version")
		if err != nil || value != operation || value <= stream.firstOperation {
			t.Fatalf("cross-instance operation refresh: %d %v (want %d)", value, err, operation)
		}
	}
	view := w1aPGExpect(t, handlers[1], w1aPGRequest(http.MethodGet, dashboardWhoamiPath, "", cookie), 200)
	var projected struct {
		Version string `json:"authz_version"`
		Events  bool   `json:"authority_events"`
	}
	jarvisTestRead(t, view, &projected)
	if projected.Version != strconv.FormatInt(changed, 10) || !projected.Events {
		t.Fatalf("second instance whoami did not converge to SSE notification: %+v", projected)
	}
	first.rbacEvents.publish(0, 0)
	for _, stream := range streams[:2] {
		if stream.scanner.Scan() || stream.scanner.Err() != nil {
			t.Fatalf("unavailable authority must close subscriptions: %q (%v)", stream.scanner.Text(), stream.scanner.Err())
		}
	}
	cancel()
}
