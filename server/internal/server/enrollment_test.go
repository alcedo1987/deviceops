package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

func TestOpsEnrollmentListOmitsDeviceTokenIssuedByGRPC(t *testing.T) {
	st := store.NewMockStore()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now()
	const keyID, deviceID, shortCode = "list-key", "list-device", "LIST-0001"
	if err := st.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
		ID: keyID, SecretPlaintext: "fixture-secret", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("create installer key: %v", err)
	}

	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	v1.RegisterDeviceServiceServer(srv, NewDeviceGRPCServer(st, NewConnectionManager()))
	go func() { _ = srv.Serve(listener) }()
	defer srv.Stop()
	defer listener.Close()
	conn, err := grpc.NewClient("passthrough:///enrollment-test",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}))
	if err != nil {
		t.Fatalf("create gRPC client: %v", err)
	}
	defer conn.Close()
	client := v1.NewDeviceServiceClient(conn)
	resp, err := client.Enroll(ctx, &v1.EnrollRequest{
		DeviceId:                deviceID,
		HardwareFingerprintHash: "fixture-fingerprint",
		InstallerKeyId:          keyID,
		InstallerKeyProof:       store.InstallerKeyProof("fixture-secret", deviceID, "list-nonce", now),
		Nonce:                   "list-nonce",
		TimestampUnixSeconds:    now.Unix(),
		ShortCode:               shortCode,
		Platform:                "android",
		OsArch:                  "arm64",
	})
	if err != nil {
		t.Fatalf("device Enroll RPC: %v", err)
	}
	if !resp.GetAccepted() || resp.GetStatus() != v1.EnrollmentStatus_ENROLLMENT_STATUS_ACTIVE || resp.GetDeviceToken() == "" {
		t.Fatal("device Enroll RPC did not issue an active device token")
	}
	rows, err := st.ListEnrollments(ctx, store.EnrollmentFilter{DeviceID: deviceID})
	if err != nil || len(rows) != 1 || rows[0].DeviceToken != resp.GetDeviceToken() {
		t.Fatal("issued device token was not retained in the store")
	}

	handler := AuthMiddleware(SetupRouter(NewServer(st, nil, "")), st)
	const path = "/api/v1/ops/enrollments?status=active&device_id=" + deviceID
	for _, role := range []string{"admin", "operator", "viewer"} {
		t.Run(role, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+makeUserToken(t, st, "list-"+role, role, nil))
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("ops list HTTP status = %d, want 200", w.Code)
			}
			var list struct {
				Enrollments []map[string]json.RawMessage `json:"enrollments"`
				Total       int                          `json:"total"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.Total != 1 || len(list.Enrollments) != 1 {
				t.Fatal("ops list did not return the enrolled device")
			}
			row := list.Enrollments[0]
			if _, ok := row["DeviceToken"]; ok || bytes.Contains(w.Body.Bytes(), []byte(resp.GetDeviceToken())) {
				t.Fatal("ops list exposed the device token")
			}
			if string(row["DeviceID"]) != `"list-device"` || string(row["Status"]) != `"active"` ||
				string(row["ShortCode"]) != `"LIST-0001"` {
				t.Fatal("ops list did not preserve existing device, status and short code fields")
			}
		})
	}
	t.Run("anonymous", func(t *testing.T) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusUnauthorized || bytes.Contains(w.Body.Bytes(), []byte(resp.GetDeviceToken())) {
			t.Fatalf("anonymous ops list HTTP status = %d, want 401 without device token", w.Code)
		}
	})
}

func TestDeviceGRPCServerEnrollAutoPendingAndReplay(t *testing.T) {
	mock := store.NewMockStore()
	ctx := context.Background()
	if err := mock.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
		ID:              "grpc-auto",
		SecretPlaintext: "secret",
		ExpiresAt:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	srv := NewDeviceGRPCServer(mock, NewConnectionManager())
	ts := time.Now()
	resp, err := srv.Enroll(ctx, &v1.EnrollRequest{
		DeviceId:                "grpc-dev-1",
		HardwareFingerprintHash: "fp",
		InstallerKeyId:          "grpc-auto",
		InstallerKeyProof:       store.InstallerKeyProof("secret", "grpc-dev-1", "n1", ts),
		Nonce:                   "n1",
		TimestampUnixSeconds:    ts.Unix(),
		ShortCode:               "PAIR-0001",
		Hostname:                "grpc-host",
		Platform:                "linux",
		OsArch:                  "amd64",
		AgentVersion:            "test",
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.Status != v1.EnrollmentStatus_ENROLLMENT_STATUS_ACTIVE || !resp.Accepted || resp.DeviceToken == "" {
		t.Fatalf("Enroll response = %+v, want active token", resp)
	}
	replayTS := time.Now()
	replay, err := srv.Enroll(ctx, &v1.EnrollRequest{
		DeviceId:                "grpc-dev-2",
		HardwareFingerprintHash: "fp2",
		InstallerKeyId:          "grpc-auto",
		InstallerKeyProof:       store.InstallerKeyProof("secret", "grpc-dev-2", "n1", replayTS),
		Nonce:                   "n1",
		TimestampUnixSeconds:    replayTS.Unix(),
		ShortCode:               "PAIR-0002",
	})
	if err != nil {
		t.Fatalf("replay Enroll returned grpc error: %v", err)
	}
	if replay.Status != v1.EnrollmentStatus_ENROLLMENT_STATUS_REJECTED {
		t.Fatalf("replay response = %+v, want rejected", replay)
	}
}

func TestEnrollmentHTTPApproveRejectRevoke(t *testing.T) {
	mock := store.NewMockStore()
	ctx := context.Background()
	if err := mock.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
		ID:              "http-manual",
		SecretPlaintext: "secret",
		RequireApproval: true,
		ExpiresAt:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	enrollTS := time.Now()
	if _, err := mock.EnrollDevice(ctx, store.EnrollmentRequest{
		DeviceID:                "http-dev-1",
		HardwareFingerprintHash: "fp",
		InstallerKeyID:          "http-manual",
		InstallerKeyProof:       store.InstallerKeyProof("secret", "http-dev-1", "n-http", enrollTS),
		Nonce:                   "n-http",
		Timestamp:               enrollTS,
		ShortCode:               "HTTP-0001",
	}); err != nil {
		t.Fatalf("EnrollDevice: %v", err)
	}
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	defer ts.Close()
	adminToken := makeUserToken(t, mock, "enroll-admin", "admin", nil)

	code, body := enrollmentJSON(t, ts, http.MethodGet, "/api/v1/ops/enrollments?status=pending", adminToken, nil)
	if code != http.StatusOK || int(body["total"].(float64)) != 1 {
		t.Fatalf("list pending code=%d body=%v, want one pending", code, body)
	}
	code, body = enrollmentJSON(t, ts, http.MethodPost, "/api/v1/ops/enrollments/approve", adminToken, map[string]any{
		"device_ids": []string{"http-dev-1"},
	})
	if code != http.StatusOK || int(body["approved"].(float64)) != 1 {
		t.Fatalf("approve code=%d body=%v", code, body)
	}
	code, body = enrollmentJSON(t, ts, http.MethodPost, "/api/v1/ops/enrollments/http-dev-1/revoke", adminToken, map[string]any{
		"reason": "test",
	})
	if code != http.StatusOK || body["revoked"] != true {
		t.Fatalf("revoke code=%d body=%v", code, body)
	}
}

func enrollmentJSON(t *testing.T, ts *httptest.Server, method, path, token string, payload any) (int, map[string]any) {
	t.Helper()
	var body *bytes.Reader
	if payload == nil {
		body = bytes.NewReader(nil)
	} else {
		b, _ := json.Marshal(payload)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, ts.URL+path, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}
