//go:build integration

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisAgentBrowserPG(t *testing.T) {
	db := pgtest.Open(t)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "Synthetic-Agent-Browser-Bootstrap")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	st := store.NewPGStore(db)
	cookie := func(id, role, scope, kind, value string) *http.Cookie {
		t.Helper()
		if err := st.CreateUser(store.User{ID: id, Username: id, Role: role, ScopeMode: scope,
			PasswordHash: "synthetic-unused-password"}); err != nil {
			t.Fatal(err)
		}
		raw := strings.Repeat(value, 64)
		if err := st.CreateHumanLoginToken(t.Context(), store.AuthToken{UserID: id, TokenHash: hashDashboardAuthToken(raw),
			ExpiresAt: time.Now().Add(time.Hour), SessionKind: kind}, "synthetic-unused-password"); err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	admin := cookie("agent-browser-admin", "admin", store.ScopeGlobal, store.AuthSessionBrowser, "a")
	viewer := cookie("agent-browser-viewer", "viewer", store.ScopeGlobal, store.AuthSessionBrowser, "b")
	cli := cookie("agent-browser-cli", "admin", store.ScopeGlobal, store.AuthSessionCLI, "c")
	const operatorID, deviceID, labelKey, labelValue = "agent-browser-operator", "agent-browser-device", "region", "fixture"
	operator := cookie(operatorID, "operator", store.ScopeRestricted, store.AuthSessionBrowser, "d")
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES ($1,'Synthetic fixture','fixture','','online',NOW(),'fixture','{}',NOW(),'{}')`, deviceID)
	const project = "agent-browser-fixture"
	if err := st.UpsertLabelKey(t.Context(), store.LabelKey{Key: labelKey, Kind: store.LabelKindDimension, Controlled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProject(t.Context(), store.Project{ID: project, DisplayName: project, Dimensions: []string{labelKey}}); err != nil {
		t.Fatal(err)
	}
	node, _, err := st.RegisterOrganizationPathWithLeafValue(t.Context(), project, []store.LabelValue{{Key: labelKey, Value: labelValue}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: deviceID, Key: labelKey, Value: labelValue, Source: store.LabelSourceManual}); err != nil {
		t.Fatal(err)
	}
	read := []string{"agent.thread.read", "device.read", "agent.tool.read"}
	write := append(append([]string{}, read...), "agent.thread.write", "agent.run.cancel", "device.monitor.read", "governance.read")
	grantJarvisFixtureRole(t, db, "agent-browser-admin", "", "", write...)
	grantJarvisFixtureRole(t, db, "agent-browser-viewer", "", "", read...)
	role := grantJarvisFixtureRole(t, db, operatorID, project, node.ID, write...)
	srv := NewServer(st, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	server := httptest.NewServer(srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st)))
	defer server.Close()
	client := server.Client()
	client.Timeout = 7 * time.Second
	send := func(method, target, body string, session *http.Cookie, edit func(*http.Request)) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, server.URL+target, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if method != http.MethodGet {
			r.Header.Set("Origin", server.URL)
			r.Header.Set("Content-Type", "application/json")
		}
		if session != nil {
			r.AddCookie(session)
		}
		if edit != nil {
			edit(r)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	expect := func(resp *http.Response, code int) []byte {
		t.Helper()
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != code {
			t.Fatalf("Agent HTTP status %d want %d (read error %v)", resp.StatusCode, code, err)
		}
		return body
	}
	threads := jarvisAgentRoot + "/threads"
	expect(send("GET", threads, "", admin, nil), http.StatusNotFound)
	srv.EnableJarvisAgentChat()
	expect(send("GET", threads, "", nil, nil), http.StatusUnauthorized)
	expect(send("GET", threads, "", cli, nil), http.StatusForbidden)
	expect(send("GET", threads, "", admin, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }), http.StatusForbidden)
	expect(send("GET", threads, "", admin, func(r *http.Request) { r.SetBasicAuth("synthetic", "synthetic") }), http.StatusUnauthorized)
	makeThread := func(session *http.Cookie) store.JarvisAgentThread {
		t.Helper()
		body := expect(send("POST", threads, `{"request_id":"`+uuid.NewString()+`","title":"Synthetic review"}`, session, nil), http.StatusCreated)
		var thread store.JarvisAgentThread
		if err := json.Unmarshal(body, &thread); err != nil || !jarvisUUID(thread.ID) || thread.Revision != 1 {
			t.Fatalf("unexpected thread response: %v", err)
		}
		return thread
	}
	expect(send("POST", threads, `{"request_id":"`+uuid.NewString()+`"}`, viewer, nil), http.StatusForbidden)
	thread := makeThread(admin)
	threadPath := threads + "/" + thread.ID
	expect(send("GET", threadPath, "", viewer, nil), http.StatusNotFound)
	expect(send("POST", threadPath+"/turns",
		`{"request_id":"`+uuid.NewString()+`","expected_revision":1,"text":"Draft only","intent":"draft_recovery"}`, admin, nil), http.StatusBadRequest)

	makeRun := func(threadID, device string, session *http.Cookie) store.JarvisAgentRun {
		t.Helper()
		body := expect(send("POST", threads+"/"+threadID+"/turns",
			`{"request_id":"`+uuid.NewString()+`","expected_revision":1,"text":"synthetic-private-human-input","device_id":"`+device+`"}`, session, nil), http.StatusAccepted)
		var run store.JarvisAgentRun
		if err := json.Unmarshal(body, &run); err != nil || !jarvisUUID(run.ID) || run.LastEventID != run.ID+":1" {
			t.Fatalf("unexpected run response: %v", err)
		}
		return run
	}
	openStream := func(path string, session *http.Cookie, cursor string) (*http.Response, *bufio.Reader) {
		t.Helper()
		resp := send("GET", path+"/stream", "", session, func(r *http.Request) {
			if cursor != "" {
				r.Header.Set("Last-Event-ID", cursor)
			}
		})
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Accel-Buffering") != "no" ||
			resp.Header.Get("Cache-Control") != "no-store, no-transform" ||
			resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" {
			resp.Body.Close()
			t.Fatalf("invalid SSE handshake, status %d", resp.StatusCode)
		}
		reader := bufio.NewReader(resp.Body)
		if ready, err := reader.ReadString('\n'); err != nil || ready != ": ready\n" {
			resp.Body.Close()
			t.Fatalf("missing SSE acknowledgement: %v", err)
		}
		return resp, reader
	}
	run := makeRun(thread.ID, "", admin)
	runPath := threadPath + "/runs/" + run.ID
	cursorError := expect(send("GET", runPath+"/stream", "", admin, func(r *http.Request) {
		r.Header.Set("Last-Event-ID", run.ID+":99")
	}), http.StatusConflict)
	if !strings.Contains(string(cursorError), "CURSOR_RESET") {
		t.Fatal("ahead cursor did not receive CURSOR_RESET")
	}
	first, reader := openStream(runPath, admin, "")
	line, err := reader.ReadString('\n')
	if err != nil || line != "\n" {
		first.Body.Close()
		t.Fatalf("invalid SSE separator: %v", err)
	}
	if frameID, err := reader.ReadString('\n'); err != nil || frameID != "id: "+run.LastEventID+"\n" {
		first.Body.Close()
		t.Fatalf("SSE did not replay the first committed event: %v", err)
	}
	first.Body.Close()

	continued, reader := openStream(runPath, admin, run.LastEventID)
	defer continued.Body.Close()
	expect(send("POST", runPath+"/cancel", `{"expected_revision":1}`, admin, nil), http.StatusOK)
	body, err := io.ReadAll(reader)
	if err != nil || !strings.Contains(string(body), "event: terminal\n") ||
		strings.Contains(string(body), "id: "+run.LastEventID+"\n") || strings.Contains(string(body), "synthetic-private-human-input") {
		t.Fatalf("cancel/resumed stream did not return only the new terminal event: %v", err)
	}

	another := makeThread(admin)
	review := makeRun(another.ID, "", admin)
	reviewPath := threads + "/" + another.ID + "/runs/" + review.ID
	held, reader := openStream(reviewPath, admin, review.LastEventID)
	defer held.Body.Close()
	expect(send("POST", dashboardLogoutPath, "", admin, func(r *http.Request) { r.Header.Set("Accept", "application/json") }), http.StatusNoContent)
	remaining, err := io.ReadAll(reader)
	if err != nil || strings.Contains(string(remaining), "event:") {
		t.Fatalf("logout failed to close held SSE promptly: %v", err)
	}
	expect(send("GET", threads, "", admin, nil), http.StatusUnauthorized)

	scoped := makeThread(operator)
	scopedRun := makeRun(scoped.ID, deviceID, operator)
	scopedPath := threads + "/" + scoped.ID + "/runs/" + scopedRun.ID
	scopedStream, reader := openStream(scopedPath, operator, scopedRun.LastEventID)
	defer scopedStream.Body.Close()
	mutationCtx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	var revokeErr error
	if err := st.WithScopeAuthorityContext(mutationCtx, true, func(held context.Context) {
		tx, err := db.BeginTx(held, nil)
		if err != nil {
			revokeErr = err
			return
		}
		defer tx.Rollback()
		if _, err = tx.ExecContext(held, `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2`, operatorID, role); err == nil {
			_, err = tx.ExecContext(held, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
		}
		if err == nil {
			err = tx.Commit()
		}
		revokeErr = err
	}); err != nil || revokeErr != nil {
		t.Fatalf("held SSE impeded Scope revocation: %v / %v", err, revokeErr)
	}
	remaining, err = io.ReadAll(reader)
	if err != nil || strings.Contains(string(remaining), "event:") {
		t.Fatalf("Scope revocation did not close scoped SSE promptly: %v", err)
	}
}
