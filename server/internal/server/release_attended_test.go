package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

const attendanceFixtureToken = "synthetic-attendance-credential"

type attendanceTestStream struct {
	captureCommandStream
	send func(*v1.Command) error
}

func (s *attendanceTestStream) Send(cmd *v1.Command) error { return s.send(cmd) }

type attendanceTestStore struct {
	*managementTestStore
	afterReserve func()
	finalizeErr  error
}

func (s *attendanceTestStore) ReserveReleaseAttendance(ctx context.Context, req store.ReleaseAttendanceReservation) (*store.ReleaseAttendedAttempt, error) {
	a, err := s.managementTestStore.ReserveReleaseAttendance(ctx, req)
	if err == nil && s.afterReserve != nil {
		s.afterReserve()
	}
	return a, err
}

func (s *attendanceTestStore) FinalizeReleaseAttendance(ctx context.Context, id, state, code string) (*store.ReleaseAttendedAttempt, error) {
	if s.finalizeErr != nil && state == store.ReleaseAttendanceAttending {
		return nil, s.finalizeErr
	}
	return s.managementTestStore.FinalizeReleaseAttendance(ctx, id, state, code)
}

func attendanceGRPCClient(t *testing.T, f managementFixture) v1.DeviceServiceClient {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	v1.RegisterDeviceServiceServer(server, NewDeviceGRPCServer(f.store, f.srv.connMgr))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	client, err := grpc.NewClient("passthrough:///synthetic-attendance",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return v1.NewDeviceServiceClient(client)
}

func TestPhase1AttendanceContract(t *testing.T) {
	const deviceID = dashboardReleaseDeviceA
	const batchID = managementDemoBatch
	batchPath := dashboardReleaseCreatePath + "/" + managementDemoTask + "/batches/" + batchID
	attendPath := batchPath + "/devices/" + deviceID + "/attend-install"
	legacyReportPath := "/api/v1/devices/" + deviceID + "/release_status"
	newFixture := func(t *testing.T) (managementFixture, func(string) *httptest.ResponseRecorder) {
		t.Helper()
		f := newManagementFixture(t, false)
		row := f.store.members[batchID][0]
		row.DownloadedBytes = 2048
		f.store.MockStore.SeedReleaseAttendanceForTest(*f.store.tasks[managementDemoTask], *f.store.batches[managementDemoTask][0], *row,
			&store.EnrollmentRecord{DeviceID: deviceID, Status: store.EnrollmentStatusActive, DeviceToken: attendanceFixtureToken})
		cookies := dashboardReleaseTestSessions(t, f.store)
		payload, err := json.Marshal(map[string]any{"revision": row.UpdatedAt, "attended_timeout_seconds": 3600})
		if err != nil {
			t.Fatal(err)
		}
		return f, func(role string) *httptest.ResponseRecorder {
			return fileACLSend(f.router, dashboardReleaseRequest(http.MethodPost, attendPath, string(payload), cookies[role]))
		}
	}

	assertState := func(t *testing.T, f managementFixture, wantRelease, wantAttempt string) {
		t.Helper()
		r, err := f.store.MockStore.GetReleaseBatchDevice(batchID, deviceID)
		if err != nil || r.Status != wantRelease || r.DownloadedBytes != 2048 {
			t.Fatalf("release=%+v error=%v want status %s and retained bytes", r, err, wantRelease)
		}
		a, err := f.store.GetReleaseAttendance(t.Context(), batchID, deviceID)
		if err != nil || a.State != wantAttempt {
			t.Fatalf("attempt=%+v error=%v want %s", a, err, wantAttempt)
		}
	}
	assertResponseAttendance := func(t *testing.T, response *httptest.ResponseRecorder, code int, state string) {
		t.Helper()
		p001Status(t, response, code)
		var body struct {
			Attendance struct {
				AttemptID           string `json:"attempt_id"`
				State               string `json:"state"`
				NeedsReconciliation bool   `json:"needs_reconciliation"`
			} `json:"attendance"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil ||
			body.Attendance.AttemptID == "" || body.Attendance.State != state ||
			body.Attendance.NeedsReconciliation != (state == store.ReleaseAttendanceDeliveryUnknown) {
			t.Fatalf("attendance response=%s error=%v want %s", response.Body, err, state)
		}
	}
	grpcReport := func(t *testing.T, client v1.DeviceServiceClient, md metadata.MD,
		file string, status v1.ReleaseDeviceStatus, message string, accepted bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(t.Context(), md), 5*time.Second)
		defer cancel()
		resp, err := client.ReportReleaseStatus(ctx, &v1.ReleaseStatusRequest{
			BatchId: batchID, DeviceId: deviceID, FileId: file, Status: status, ErrorMessage: message,
		})
		if err != nil || resp.GetAccepted() != accepted {
			t.Fatalf("gRPC report accepted=%v response=%v error=%v want accepted %v", resp.GetAccepted(), resp, err, accepted)
		}
	}
	valid := metadata.Pairs(deviceIDMetadataKey, deviceID, deviceTokenMetadataKey, attendanceFixtureToken)
	const installed = v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED
	const installFailed = v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED
	for _, tc := range []struct {
		name, releaseState, attemptState string
		status                           v1.ReleaseDeviceStatus
	}{
		{"verified installation", "installed", store.ReleaseAttendanceSucceeded, installed},
		{"verified install failure", "install_failed", store.ReleaseAttendanceFailed, installFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, start := newFixture(t)
			client := attendanceGRPCClient(t, f)
			file := f.store.tasks[managementDemoTask].FileID
			assertResponseAttendance(t, start("operator"), http.StatusOK, store.ReleaseAttendanceAttending)
			assertState(t, f, "needs_attended", store.ReleaseAttendanceAttending)
			if tc.status == installed {
				for _, c := range []struct {
					name string
					md   metadata.MD
					file string
				}{
					{"missing", nil, file},
					{"forged token", metadata.Pairs(deviceIDMetadataKey, deviceID, deviceTokenMetadataKey, "incorrect"), file},
					{"wrong identity", metadata.Pairs(deviceIDMetadataKey, "other", deviceTokenMetadataKey, attendanceFixtureToken), file},
					{"ambiguous token", metadata.Join(valid, metadata.Pairs(deviceTokenMetadataKey, attendanceFixtureToken)), file},
					{"ambiguous identity", metadata.Join(valid, metadata.Pairs(deviceIDMetadataKey, deviceID)), file},
					{"different file", valid, "other-file"}, {"empty file", valid, ""},
				} {
					t.Run(c.name, func(t *testing.T) {
						grpcReport(t, client, c.md, c.file, installed, "", false)
						assertState(t, f, "needs_attended", store.ReleaseAttendanceAttending)
					})
				}
				oldPayload := fmt.Sprintf(`{"batch_id":%q,"file_id":%q,"status":"installed"}`, batchID, file)
				rr := fileACLSend(SetupRouter(f.srv), httptest.NewRequest(http.MethodPost, legacyReportPath, strings.NewReader(oldPayload)))
				assertErrorCode(t, rr, http.StatusConflict, "ATTEND_EVIDENCE_REQUIRED")
				grpcReport(t, client, valid, file, installFailed, "NEEDS_ATTENDED: installer still active", true)
				grpcReport(t, client, valid, file, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED, "", true)
				cmd := f.stream.commands[0]
				res, err := client.ReportCommandResult(t.Context(), &v1.CommandResult{
					DeviceId: deviceID, CommandId: cmd.CommandId, Status: "success",
				})
				if err != nil || !res.GetAccepted() {
					t.Fatalf("command result: %v, %v", res, err)
				}
				assertState(t, f, "needs_attended", store.ReleaseAttendanceAttending)
			}
			grpcReport(t, client, valid, file, tc.status, "", true)
			assertState(t, f, tc.releaseState, tc.attemptState)
		})
	}

	t.Run("revoked enrollment", func(t *testing.T) {
		f, start := newFixture(t)
		assertResponseAttendance(t, start("admin"), http.StatusOK, store.ReleaseAttendanceAttending)
		if err := f.store.RevokeEnrollment(t.Context(), deviceID, "synthetic-admin", "test"); err != nil {
			t.Fatal(err)
		}
		grpcReport(t, attendanceGRPCClient(t, f), valid, f.store.tasks[managementDemoTask].FileID, installed, "", false)
		assertState(t, f, "needs_attended", store.ReleaseAttendanceAttending)
	})

	t.Run("ordinary release report", func(t *testing.T) {
		f, _ := newFixture(t)
		grpcReport(t, attendanceGRPCClient(t, f), nil, "", installed, "", true)
		row, err := f.store.MockStore.GetReleaseBatchDevice(batchID, deviceID)
		if err != nil || row.Status != "installed" || row.DownloadedBytes != 2048 {
			t.Fatalf("legacy release=%+v error=%v", row, err)
		}
	})

	t.Run("legacy entry remains closed during a native reservation", func(t *testing.T) {
		f, start := newFixture(t)
		entered, unblock := make(chan struct{}), make(chan struct{})
		defer close(unblock)
		var deliveries atomic.Int32
		f.srv.connMgr.Register(deviceID, &attendanceTestStream{send: func(*v1.Command) error {
			deliveries.Add(1)
			close(entered)
			<-unblock
			return nil
		}})
		result := make(chan *httptest.ResponseRecorder, 1)
		go func() { result <- start("admin") }()
		select {
		case <-entered:
		case early := <-result:
			t.Fatalf("first request failed before dispatch: %s", early.Body)
		case <-time.After(5 * time.Second):
			t.Fatal("first dispatch did not start")
		}
		otherCM := NewConnectionManager()
		otherCM.Register(deviceID, &attendanceTestStream{send: func(*v1.Command) error {
			deliveries.Add(1)
			return nil
		}})
		legacy, _ := strings.CutPrefix(attendPath, dashboardOpsCookiePath)
		req := asGlobalAdminRequest(httptest.NewRequest(http.MethodPost, "/api/v1"+legacy, nil))
		other := NewServer(f.store, otherCM, "")
		rr := fileACLSend(AuthMiddleware(SetupRouter(other), f.store), req)
		assertErrorCode(t, rr, http.StatusForbidden, "OPERATION_LEGACY_DISABLED")
		if deliveries.Load() != 1 {
			t.Fatalf("sent %d commands while reservation held", deliveries.Load())
		}
		unblock <- struct{}{}
		assertResponseAttendance(t, <-result, http.StatusOK, store.ReleaseAttendanceAttending)
	})

	t.Run("definitely unsent can retry", func(t *testing.T) {
		f, start := newFixture(t)
		testStore := &attendanceTestStore{managementTestStore: f.store, afterReserve: func() { f.srv.connMgr.Unregister(deviceID) }}
		f.srv.store = testStore
		assertErrorCode(t, start("admin"), http.StatusConflict, "PUSH_FAILED")
		assertState(t, f, "needs_attended", store.ReleaseAttendanceDispatchFailed)
		testStore.afterReserve = nil
		f.srv.connMgr.Register(deviceID, f.stream)
		assertResponseAttendance(t, start("admin"), http.StatusOK, store.ReleaseAttendanceAttending)
		if len(f.stream.commands) != 1 {
			t.Fatalf("sent %d commands", len(f.stream.commands))
		}
	})

	for _, tc := range []string{"ambiguous transport", "post-send CAS error"} {
		t.Run(tc, func(t *testing.T) {
			f, start := newFixture(t)
			var sent int
			f.srv.connMgr.Register(deviceID, &attendanceTestStream{send: func(*v1.Command) error {
				sent++
				if tc == "ambiguous transport" {
					return errors.New("synthetic transport error")
				}
				return nil
			}})
			if tc == "post-send CAS error" {
				f.srv.store = &attendanceTestStore{managementTestStore: f.store, finalizeErr: errors.New("synthetic CAS error")}
			}
			for range 2 {
				rr := start("admin")
				assertResponseAttendance(t, rr, http.StatusConflict, store.ReleaseAttendanceDeliveryUnknown)
				assertErrorCode(t, rr, http.StatusConflict, "ATTEND_DELIVERY_UNKNOWN")
			}
			assertState(t, f, "needs_attended", store.ReleaseAttendanceDeliveryUnknown)
			if sent != 1 {
				t.Fatalf("sent %d commands", sent)
			}
		})
	}

	t.Run("fast authoritative report wins CAS", func(t *testing.T) {
		f, start := newFixture(t)
		client := attendanceGRPCClient(t, f)
		f.srv.connMgr.Register(deviceID, &attendanceTestStream{send: func(*v1.Command) error {
			assertState(t, f, "needs_attended", store.ReleaseAttendanceDispatching)
			grpcReport(t, client, valid, f.store.tasks[managementDemoTask].FileID, installed, "", true)
			return nil
		}})
		assertResponseAttendance(t, start("admin"), http.StatusOK, store.ReleaseAttendanceSucceeded)
		assertState(t, f, "installed", store.ReleaseAttendanceSucceeded)
	})

	t.Run("expired dispatching remains fenced", func(t *testing.T) {
		f, start := newFixture(t)
		past := time.Now().Add(-2 * time.Hour)
		_, err := f.store.ReserveReleaseAttendance(t.Context(), store.ReleaseAttendanceReservation{
			TaskID: managementDemoTask, BatchID: batchID, DeviceID: deviceID, FileID: f.store.tasks[managementDemoTask].FileID,
			CommandID: "synthetic-expired-command", ActorID: "test-admin", ActorName: "test-admin",
			RequestedAt: past, ExpiresAt: past.Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		assertResponseAttendance(t, start("admin"), http.StatusConflict, store.ReleaseAttendanceDeliveryUnknown)
		assertState(t, f, "needs_attended", store.ReleaseAttendanceDispatching)
		if len(f.stream.commands) != 0 {
			t.Fatal("expired reservation allowed another command")
		}
	})
}
