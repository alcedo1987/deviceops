//go:build integration

package server

import (
	"database/sql"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func jarvisBuddyTestPools(t *testing.T, fixture *sql.DB) (*sql.DB, *store.JarvisQueryReader) {
	t.Helper()
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, fixture, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	reader, err := store.OpenJarvisQueryReader(t.Context(), pgtest.RoleDSN(t, fixture, "deviceops_ro"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	if err := reader.ValidateDatabase(t.Context(), store.NewPGStore(app)); err != nil {
		t.Fatal(err)
	}
	return app, reader
}

func TestJarvisBuddyPostgres(t *testing.T) {
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	const password = "Synthetic-Jarvis-Buddy-Only"
	pg := store.NewPGStore(app)
	fixture := seedPhase1Browser(t, db, pg, password, os.Getenv("FILE_STORAGE_DIR"))
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisBuddy(reader)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	admin := w1aPGLogin(t, handler, fixture.Users["admin"], password)
	operator := w1aPGLogin(t, handler, fixture.Users["operator"], password)
	unscoped := w1aPGLogin(t, handler, fixture.Users["profileOnly"], password)

	invoke := func(cookie *http.Cookie, code int, body string) jarvisBuddyReply {
		t.Helper()
		r := w1aPGRequest(http.MethodPost, jarvisBuddyPath, body, cookie)
		w := w1aPGExpect(t, handler, r, code)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing no-store")
		}
		var out jarvisBuddyReply
		if code == http.StatusOK {
			jarvisTestRead(t, w, &out)
		}
		return out
	}
	assertResult := func(out jarvisBuddyReply, delivery string, total int64) {
		t.Helper()
		if out.Delivery != delivery || out.Target != "devices" || out.Result == nil || out.Result.ResultStatus != "READY" ||
			out.Result.Totals["device_count"] != total || !jarvisUUID(out.Result.QueryID) ||
			out.Result.ObservedAt.IsZero() || out.Result.DatasetVersion != 1 || out.Result.MetricVersion != 1 {
			t.Fatalf("unexpected quick query: %+v (%+v)", out, out.Result)
		}
	}
	invoke(nil, http.StatusUnauthorized, `{"input":"有多少台设备在线"}`)
	invoke(unscoped, http.StatusForbidden, `{"input":"有多少台设备在线"}`)
	crossOrigin := w1aPGRequest(http.MethodPost, jarvisBuddyPath, `{"input":"有多少台设备在线"}`, admin)
	crossOrigin.Header.Set("Origin", "https://cross-origin.invalid")
	w1aPGExpect(t, handler, crossOrigin, http.StatusForbidden)

	all := invoke(admin, http.StatusOK, `{"input":"有多少台设备在线"}`)
	assertResult(all, "auto_navigate", 2)
	assertResult(invoke(operator, http.StatusOK, `{"input":"有多少台设备在线","editing":true}`), "suggest_button", 1)
	assertResult(invoke(admin, http.StatusOK, `{"input":"帮我搜一下有多少台 windwos 设备在线","editing":true}`), "auto_navigate", 2)
	zero := invoke(admin, http.StatusOK, `{"input":"有多少台安卓设备在线"}`)
	assertResult(zero, "auto_navigate", 0)
	if !strings.Contains(zero.Message, "0 台") {
		t.Fatal("zero device count was omitted")
	}
	org := invoke(admin, http.StatusOK, `{"input":"东区有多少设备在线"}`)
	assertResult(org, "auto_navigate", 1)
	lookup := invoke(admin, http.StatusOK, `{"input":"查找设备ID：phase1-fixture-a"}`)
	assertResult(lookup, "auto_navigate", 1)
	if len(lookup.Result.Rows) != 1 || lookup.Result.Rows[0]["device_id"] != fixture.DeviceID {
		t.Fatalf("lookup rows %+v", lookup.Result.Rows)
	}
	remote := invoke(admin, http.StatusOK, `{"input":"我想远程操作一台安卓设备"}`)
	if remote.Delivery != "open_remote_picker" || remote.Result != nil {
		t.Fatalf("unexpected remote response %+v", remote)
	}
	handoff := invoke(admin, http.StatusOK, `{"input":"对比华东和华南上周在线率谁下降得更快"}`)
	if handoff.Delivery != "handoff_to_console" || handoff.Result != nil {
		t.Fatalf("unexpected handoff %+v", handoff)
	}
	w1aPGAssert(t, db, "audit records the returned query ID and only minimal observed outcome", `
		SELECT count(*)=1 FROM jarvis.query_audit WHERE query_id=$1 AND entry='buddy'
		AND user_id=$2 AND action='aggregate' AND dataset_id='devices.current' AND result_status='READY'`,
		all.Result.QueryID, fixture.Users["admin"])
	w1aPGAssert(t, db, "only query attempts wrote audit and no Buddy history was created", `
		SELECT (SELECT count(*)=7 FROM jarvis.query_audit)
		AND NOT EXISTS (SELECT FROM jarvis.threads)
		AND NOT EXISTS (SELECT FROM jarvis.turns)
		AND (SELECT count(*)=1 AND bool_and(status='ended') FROM ops.remote_desktop_sessions)`)
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	invoke(admin, http.StatusServiceUnavailable, `{"input":"有多少台设备在线"}`)
	w1aPGAssert(t, db, "unavailable reporting pool is audited without returning a zero", `
		SELECT count(*)=1 FROM jarvis.query_audit WHERE result_status='UNAVAILABLE' AND entry='buddy'`)
}
