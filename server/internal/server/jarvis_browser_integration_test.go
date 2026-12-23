//go:build integration

package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

func testBusinessJarvisBrowser(t *testing.T, db *sql.DB, st *store.PGStore, deviceID, batchID string) {
	t.Helper()
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome with DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER=1")
	}

	if err := st.SetRateLimitConfig(t.Context(), store.RateLimitConfig{}); err != nil {
		t.Fatal(err)
	}
	const password = "Synthetic-Jarvis-Chrome-Only"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE iam.users SET password_hash=$1 WHERE id LIKE 'jarvis-%' OR id=$2`, string(hash), store.RBACProtectedUserID); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(store.User{ID: "jarvis-global-viewer", Username: "jarvis-global-viewer", Role: "viewer",
		ScopeMode: store.ScopeGlobal, PasswordHash: string(hash)}); err != nil {
		t.Fatal(err)
	}
	grantJarvisFixtureRole(t, db, "jarvis-global-viewer", "", "", "device.read", "device.monitor.read", "governance.read")
	grantJarvisFixtureRole(t, db, "jarvis-viewer", "jarvis-fixture", store.OrganizationNodeID("jarvis-fixture",
		[]store.LabelValue{{Key: "jarvis-fixture-site", Value: "A"}}), "governance.read")

	// Compress the synthetic Canary observation window. Its signed evidence and
	// the persisted install/telemetry must still pass the real handler and store.
	simulateObservation := func(r *http.Request, captured *httptest.ResponseRecorder) error {
		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, jarvisBusinessRoot+"/canary/") ||
			!strings.HasSuffix(r.URL.Path, "/advance") || captured.Code != 200 {
			return nil
		}
		var plan store.JarvisCanary
		if err := json.Unmarshal(captured.Body.Bytes(), &plan); err != nil {
			return err
		}
		if plan.State == "PASSED" {
			_, err := db.ExecContext(r.Context(), `UPDATE fleet.devices SET last_heartbeat=NOW()-interval '5 minutes' WHERE id=$1`, deviceID)
			return err
		}
		if plan.State != "OBSERVING" {
			return nil
		}
		for _, fixture := range []struct {
			sql string
			id  string
		}{
			{`UPDATE jarvis.canary_plans SET observing_at=NOW()-interval '2 minutes' WHERE id=$1`, plan.ID},
			{`UPDATE delivery.release_batch_devices SET status='installed',installed_at=NOW()-interval '80 seconds' WHERE batch_id=$1`, batchID},
			{`INSERT INTO telemetry.device_telemetry_samples(device_id,received_at,source) VALUES($1,NOW()-interval '10 seconds','agent_report')`, deviceID},
		} {
			if _, err := db.ExecContext(r.Context(), fixture.sql, fixture.id); err != nil {
				return err
			}
		}
		return nil
	}

	off := NewServer(st, nil, "")
	off.EnableUnifiedDashboard()
	off.EnableRBACManagement()
	login := func(s *Server) http.Handler { return s.WithRecoveryNavigation(AuthMiddleware(SetupRouter(s), st)) }
	offHandler := login(off)
	offHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/advance") {
			offHandler.ServeHTTP(w, r)
			return
		}
		recorder := httptest.NewRecorder()
		offHandler.ServeHTTP(recorder, r)
		if err := simulateObservation(r, recorder); err != nil {
			t.Error(err)
			http.Error(w, "isolated Canary fixture failed", http.StatusInternalServerError)
			return
		}
		for k, v := range recorder.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	}))
	defer offHTTP.Close()

	on := NewServer(st, nil, "")
	on.EnableUnifiedDashboard()
	on.EnableRBACManagement()
	cert, roots, _ := jarvisFixtureTLS(t)
	clientCert, _, _ := jarvisFixtureClient(t, cert, deviceID)
	rpc, err := on.NewJarvisRecoveryGRPC(cert, roots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = rpc.Serve(listener) }()
	defer rpc.Stop()
	onHTTP := httptest.NewServer(login(on))
	defer onHTTP.Close()

	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientCert},
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		// Only record a synthetic receipt over the real wire. No platform
		// executor is installed in the test process.
		clientCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", deviceID, "x-device-token", "recovery-fixture-token",
			jarvisRebootStreamHeader, jarvisRebootStreamVersion))
		stream, err := v1.NewCommandServiceClient(conn).CommandStream(clientCtx, &v1.CommandStreamRequest{DeviceId: deviceID})
		if err != nil {
			result <- err
			return
		}
		cmd, err := stream.Recv()
		if err == nil {
			if cmd.GetCommandType() != "reboot" || cmd.GetPayloadJson() != store.JarvisRebootPayload {
				err = fmt.Errorf("unexpected browser dispatch command")
			} else {
				_, err = v1.NewDeviceServiceClient(conn).ReportCommandResult(clientCtx, &v1.CommandResult{
					DeviceId: deviceID, CommandId: cmd.GetCommandId(), Status: "scheduled",
				})
			}
		}
		result <- err
	}()
	cmd := exec.CommandContext(ctx, "node", "../../../web/jarvis-browser.mjs")
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+offHTTP.URL, "UI_FIXTURE_TLS_ORIGIN="+onHTTP.URL,
		"UI_FIXTURE_PASSWORD="+password)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("browser command did not reach the enrolled mTLS fixture")
	}
}
