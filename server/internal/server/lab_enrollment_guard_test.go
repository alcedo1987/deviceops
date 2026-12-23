package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func TestLabEnrollmentShortCodeAndCredentialRevocation(t *testing.T) {
	st := store.NewMockStore()
	seedEnrollmentDashboardData(t, st)
	const id = "win-pending-1"
	srv := NewServer(st, nil, "")
	_, install := LabEnrollmentOptions(st)
	install(srv)
	router := SetupRouter(srv)
	admin := &store.User{PrincipalKind: store.PrincipalHuman, ScopeMode: store.ScopeGlobal, Role: "admin", Username: "test-approver"}
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		out := httptest.NewRecorder()
		router.ServeHTTP(out, req.WithContext(withUser(req.Context(), admin)))
		return out
	}
	ctx := context.Background()
	guard := srv.labEnrollment
	checkCredential := func(ids, tokens []string, want codes.Code) {
		t.Helper()
		if got := status.Code(guard.validate(ctx, id, ids, tokens)); got != want {
			t.Fatalf("credential check = %s, want %s", got, want)
		}
	}
	const approve = "/api/v1/ops/enrollments/approve"
	for _, tt := range []struct {
		body string
		code int
	}{
		{`{"device_ids":["win-pending-1"]}`, 400},
		{`{"device_ids":["win-pending-1"],"short_code":"wrong"}`, 409},
		{`{"device_ids":["win-pending-1","another"],"short_code":"ABCD-1234"}`, 400},
	} {
		if out := post(approve, tt.body); out.Code != tt.code {
			t.Fatalf("invalid approval = %d, want %d", out.Code, tt.code)
		}
	}
	checkCredential([]string{id}, []string{"invalid"}, codes.Unauthenticated)
	correct := `{"device_ids":["win-pending-1"],"short_code":"ABCD-1234"}`
	if out := post(approve, correct); out.Code != 200 {
		t.Fatalf("approval = %d", out.Code)
	}
	if out := post(approve, correct); out.Code != 409 {
		t.Fatalf("repeat approval = %d", out.Code)
	}
	rows, err := st.ListEnrollments(ctx, store.EnrollmentFilter{DeviceID: id})
	if err != nil || len(rows) != 1 || rows[0].DeviceToken == "" {
		t.Fatal("active enrollment lacks a token")
	}
	token := rows[0].DeviceToken
	raw, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(raw), token) {
		t.Fatal("enrollment view exposes its credential")
	}
	checkCredential([]string{id}, []string{token}, codes.OK)
	checkCredential([]string{"other"}, []string{token}, codes.Unauthenticated)
	checkCredential([]string{id, id}, []string{token}, codes.Unauthenticated)
	checkCredential([]string{id}, []string{token, token}, codes.Unauthenticated)
	if out := post("/api/v1/ops/enrollments/"+id+"/revoke", `{"reason":"test"}`); out.Code != 200 {
		t.Fatalf("revoke = %d", out.Code)
	}
	checkCredential([]string{id}, []string{token}, codes.Unauthenticated)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+id+"/poll", nil)
	req.Header.Set("X-Device-ID", id)
	req.Header.Set("X-Device-Token", token)
	out := httptest.NewRecorder()
	router.ServeHTTP(out, req)
	if out.Code != 403 {
		t.Fatalf("revoked HTTP poll = %d", out.Code)
	}
}

func strictEnrollmentFixture(t *testing.T, st *store.MockStore) map[string]string {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	if err := st.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
		ID: "test-key", SecretPlaintext: "fixture", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	tokens := make(map[string]string)
	for _, id := range []string{"strict-a", "strict-b"} {
		result, err := st.EnrollDevice(ctx, store.EnrollmentRequest{
			DeviceID: id, HardwareFingerprintHash: id, InstallerKeyID: "test-key",
			Nonce: id, Timestamp: now, ShortCode: "LAB-0001",
			InstallerKeyProof: store.InstallerKeyProof("fixture", id, id, now),
		})
		if err != nil || result.DeviceToken == "" {
			t.Fatalf("fixture enrollment failed: %v", err)
		}
		tokens[id] = result.DeviceToken
	}
	return tokens
}

func newStrictCommand(t *testing.T, st store.Store, id string) device.Command {
	t.Helper()
	cmd := device.Command{
		ID: uuid.NewString(), CommandID: uuid.NewString(), DeviceID: id,
		CommandType: device.CommandTypeUpdateConfig, PayloadJSON: "{}",
		Status: device.CommandStatusPending, TimeoutSeconds: 15, IssuedAt: time.Now().UnixMilli(),
	}
	if err := st.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func TestStrictGRPCCommandReceipt(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	st := store.NewMockStore()
	tokens := strictEnrollmentFixture(t, st)
	cmd := newStrictCommand(t, st, "strict-a")
	undispatched := newStrictCommand(t, st, "strict-a")
	if _, err := st.ReserveStrictCommandDelivery(context.Background(), cmd.DeviceID, tokens[cmd.DeviceID], cmd.CommandID, cmd.PayloadJSON); err != nil {
		t.Fatal(err)
	}
	opts, install := LabEnrollmentOptions(st)
	srv := grpc.NewServer(opts...)
	cm := NewConnectionManager()
	RegisterServices(srv, st, cm)
	httpServer := NewServer(st, cm, "")
	install(httpServer)
	lis := bufconn.Listen(1024 * 1024)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///strict-test", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := v1.NewDeviceServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tests := []struct {
		name, caller, target, id, result, message string
		code                                      codes.Code
	}{
		{"missing credentials", "", "strict-a", cmd.CommandID, "success", "done", codes.Unauthenticated},
		{"wrong metadata device", "strict-b", "strict-a", cmd.CommandID, "success", "done", codes.Unauthenticated},
		{"wrong command owner", "strict-b", "strict-b", cmd.CommandID, "success", "done", codes.PermissionDenied},
		{"missing command", "strict-a", "strict-a", uuid.NewString(), "success", "done", codes.PermissionDenied},
		{"undispatched command", "strict-a", "strict-a", undispatched.CommandID, "success", "done", codes.FailedPrecondition},
		{"invalid status", "strict-a", "strict-a", cmd.CommandID, "sent", "done", codes.InvalidArgument},
		{"first receipt", "strict-a", "strict-a", cmd.CommandID, "success", "done", codes.OK},
		{"identical receipt", "strict-a", "strict-a", cmd.CommandID, "completed", "done", codes.OK},
		{"conflicting result", "strict-a", "strict-a", cmd.CommandID, "failed", "different", codes.FailedPrecondition},
		{"conflicting message", "strict-a", "strict-a", cmd.CommandID, "completed", "different", codes.FailedPrecondition},
	}
	var settled *device.Command
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rpcCtx := ctx
			if tc.caller != "" {
				rpcCtx = metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", tc.caller, "x-device-token", tokens[tc.caller]))
			}
			result, err := client.ReportCommandResult(rpcCtx, &v1.CommandResult{
				DeviceId: tc.target, CommandId: tc.id, Status: tc.result, Message: tc.message,
			})
			if status.Code(err) != tc.code || (tc.code == codes.OK && !result.GetAccepted()) {
				t.Fatalf("receipt status = %v, want %v", err, tc.code)
			}
			current, err := st.GetCommandByUUID(cmd.CommandID)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case settled != nil:
				if current.Status != settled.Status || current.ResultMessage != settled.ResultMessage ||
					!current.UpdatedAt.Equal(settled.UpdatedAt) || !current.ExecutedAt.Equal(*settled.ExecutedAt) {
					t.Fatal("settled receipt changed")
				}
			case tc.code == codes.OK:
				if current.Status != device.CommandStatusCompleted || current.ResultMessage != "done" || current.ExecutedAt == nil {
					t.Fatalf("unexpected terminal ledger row: %+v", current)
				}
				settled = current
			default:
				if current.Status != device.CommandStatusEffectUnknown || current.ExecutedAt != nil {
					t.Fatal("rejected receipt changed command")
				}
			}
		})
	}
	t.Run("ledger stream and auth header", func(t *testing.T) {
		waiting := undispatched
		rpcCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", waiting.DeviceID, "x-device-token", tokens[waiting.DeviceID]))
		stream, err := v1.NewCommandServiceClient(conn).CommandStream(rpcCtx, &v1.CommandStreamRequest{DeviceId: waiting.DeviceID})
		if err != nil {
			t.Fatal(err)
		}
		header, err := stream.Header()
		if got := header.Get("x-deviceops-stream-auth"); err != nil || len(got) != 1 || got[0] != "active" {
			t.Fatalf("strict stream auth header = %v, %v", got, err)
		}
		frame, err := stream.Recv()
		if err != nil || frame.GetCommandId() != waiting.CommandID || frame.GetDeviceId() != waiting.DeviceID {
			t.Fatalf("strict stream command = %+v, %v", frame, err)
		}
		if _, err := client.PushCommand(rpcCtx, frame); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("device direct push = %v", err)
		}
		if _, err := client.ReportReleaseStatus(rpcCtx, &v1.ReleaseStatusRequest{DeviceId: waiting.DeviceID}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("release reporting = %v", err)
		}
		replacement, err := v1.NewCommandServiceClient(conn).CommandStream(rpcCtx, &v1.CommandStreamRequest{DeviceId: waiting.DeviceID})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := replacement.Header(); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); status.Code(err) != codes.Aborted {
			t.Fatalf("replaced gRPC stream returned %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/enrollments/"+waiting.DeviceID+"/revoke", strings.NewReader(`{"reason":"fixture"}`))
		out := httptest.NewRecorder()
		SetupRouter(httpServer).ServeHTTP(out, req.WithContext(withUser(req.Context(), &store.User{PrincipalKind: store.PrincipalHuman, ScopeMode: store.ScopeGlobal, Role: "admin", Username: "fixture"})))
		if out.Code != http.StatusOK {
			t.Fatalf("strict revoke HTTP status = %d", out.Code)
		}
		if _, err := replacement.Recv(); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("revoked gRPC stream returned %v", err)
		}
	})
}

type strictReceiptWriteFailure struct{ store.Store }

func (strictReceiptWriteFailure) RecordStrictCommandReceipt(context.Context, string, string, string, string, string) error {
	return errors.New("synthetic store error")
}

func TestStrictCommandReceiptStoreError(t *testing.T) {
	g := &labEnrollmentGuard{store: strictReceiptWriteFailure{}}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-device-id", "strict-a", "x-device-token", "fixture"))
	resp, err := g.recordReceipt(ctx, &v1.CommandResult{
		CommandId: uuid.NewString(), DeviceId: "strict-a", Status: "completed",
	})
	if resp != nil || status.Code(err) != codes.Unavailable {
		t.Fatalf("store error was not returned to the device: %v, %v", resp, err)
	}
}

type strictReceiptStream struct {
	grpc.ServerStream
	ctx  context.Context
	send func(*v1.Command) error
}

func (s *strictReceiptStream) Context() context.Context     { return s.ctx }
func (s *strictReceiptStream) SendMsg(m any) error          { return s.send(m.(*v1.Command)) }
func (s *strictReceiptStream) SendHeader(metadata.MD) error { return nil }

func attachStrictTestStream(t *testing.T, g *labEnrollmentGuard, cm *ConnectionManager, id, token string, send func(*v1.Command) error) (*labCommandStream, grpc.ServerStreamingServer[v1.Command]) {
	t.Helper()
	parent := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-device-id", id, "x-device-token", token))
	ctx, stop := context.WithCancelCause(parent)
	guarded := &labCommandStream{
		guard: g, ctx: ctx, stop: stop, ServerStream: &strictReceiptStream{ctx: parent, send: send},
	}
	stream := &grpc.GenericServerStream[v1.CommandStreamRequest, v1.Command]{ServerStream: guarded}
	if err := guarded.attach(&v1.CommandStreamRequest{DeviceId: id}, cm, stream); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(guarded.detach)
	return guarded, stream
}

func TestStrictCommandDeliveryAndEarlyReceipt(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	st := store.NewMockStore()
	tokens := strictEnrollmentFixture(t, st)
	cmd := newStrictCommand(t, st, "strict-a")
	foreign := newStrictCommand(t, st, "strict-b")
	install := cmd
	install.ID, install.CommandID = uuid.NewString(), uuid.NewString()
	install.CommandType = device.CommandTypeUpgradeApp
	if err := st.CreateCommand(install); err != nil {
		t.Fatal(err)
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-device-id", cmd.DeviceID, "x-device-token", tokens[cmd.DeviceID]))
	g := &labEnrollmentGuard{store: st, streams: make(map[string]*labCommandStream)}
	cm := NewConnectionManager()
	var count int
	var first *device.Command
	_, stream := attachStrictTestStream(t, g, cm, cmd.DeviceID, tokens[cmd.DeviceID], func(frame *v1.Command) error {
		count++
		if frame.GetDeviceId() != cmd.DeviceID || frame.GetCommandId() != cmd.CommandID ||
			frame.GetTimeoutSeconds() != cmd.TimeoutSeconds {
			t.Fatalf("unexpected command sent: %v", frame)
		}
		response, err := g.unary(ctx, &v1.CommandResult{
			DeviceId: cmd.DeviceID, CommandId: cmd.CommandID, Status: "success", Message: "before sent",
		}, &grpc.UnaryServerInfo{FullMethod: v1.DeviceService_ReportCommandResult_FullMethodName}, nil)
		if err != nil || !response.(*v1.CommandResultResponse).GetAccepted() {
			t.Fatalf("early receipt: %v", err)
		}
		first, err = st.GetCommandByUUID(cmd.CommandID)
		return err
	})
	for _, frame := range []*v1.Command{
		{CommandId: uuid.NewString(), CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON},
		{CommandId: foreign.CommandID, CommandType: foreign.CommandType, PayloadJson: foreign.PayloadJSON},
		{CommandId: cmd.CommandID, CommandType: cmd.CommandType, PayloadJson: "changed"},
		{CommandId: install.CommandID, CommandType: install.CommandType, PayloadJson: install.PayloadJSON},
	} {
		if err := stream.Send(frame); !errors.Is(err, errStrictCommandNotDeliverable) || !cm.IsDeviceOnline(cmd.DeviceID) {
			t.Fatal("ineligible send was accepted or disconnected the stream")
		}
	}
	if cm.Send(cmd.DeviceID, &v1.Command{CommandId: cmd.CommandID, CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON}) {
		t.Fatal("internal direct send bypassed the strict backlog")
	}
	if count != 0 {
		t.Fatal("invalid frame reached transport")
	}
	commandServer := NewCommandGRPCServer(st, cm)
	if !commandServer.pushCommand(cmd.DeviceID, install, stream) || count != 0 {
		t.Fatal("unsupported queued command reached strict transport")
	}
	if !commandServer.pushCommand(cmd.DeviceID, cmd, stream) || count != 1 {
		t.Fatal("persisted command did not reach strict transport")
	}
	current, err := st.GetCommandByUUID(cmd.CommandID)
	if err != nil || current.Status != device.CommandStatusCompleted || current.ResultMessage != "before sent" ||
		current.SentAt != nil || !current.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("late sent write changed settled receipt: %+v, %v", current, err)
	}
	if err := stream.Send(&v1.Command{CommandId: cmd.CommandID, CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON}); !errors.Is(err, errStrictCommandNotDeliverable) {
		t.Fatalf("terminal command was eligible for delivery: %v", err)
	}
}

func TestStrictCommandHTTPAndLegacyCompatibility(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	st := store.NewMockStore()
	tokens := strictEnrollmentFixture(t, st)
	cmd := newStrictCommand(t, st, "strict-a")
	srv := NewServer(st, nil, "")
	_, install := LabEnrollmentOptions(st)
	install(srv)
	for _, endpoint := range []struct{ method, suffix, body string }{
		{http.MethodGet, "poll", ""},
		{http.MethodPost, "report", `{"command_id":"` + cmd.CommandID + `","status":"completed"}`},
		{http.MethodPost, "release_status", "{}"},
	} {
		t.Run(endpoint.suffix, func(t *testing.T) {
			req := httptest.NewRequest(endpoint.method, "/api/v1/devices/"+cmd.DeviceID+"/"+endpoint.suffix, strings.NewReader(endpoint.body))
			req.Header.Set("X-Device-ID", cmd.DeviceID)
			req.Header.Set("X-Device-Token", tokens[cmd.DeviceID])
			out := httptest.NewRecorder()
			SetupRouter(srv).ServeHTTP(out, req)
			if out.Code != 403 || !strings.Contains(out.Body.String(), "STRICT_GRPC_REQUIRED") {
				t.Fatalf("strict HTTP code = %d, body = %s", out.Code, out.Body.String())
			}
			if endpoint.suffix == "report" {
				row, err := st.GetCommandByUUID(cmd.CommandID)
				if err != nil || row.Status != device.CommandStatusPending || row.ExecutedAt != nil {
					t.Fatalf("strict HTTP report changed command: %+v, %v", row, err)
				}
			}
			legacy := httptest.NewRequest(endpoint.method, req.URL.Path, strings.NewReader(endpoint.body))
			out = httptest.NewRecorder()
			SetupRouter(NewServer(st, nil, "")).ServeHTTP(out, legacy)
			if out.Code != 200 || (endpoint.suffix == "poll" && !strings.Contains(out.Body.String(), cmd.CommandID)) {
				t.Fatalf("legacy HTTP code = %d, body = %s", out.Code, out.Body.String())
			}
		})
	}
	row, err := st.GetCommandByUUID(cmd.CommandID)
	if err != nil || row.Status != device.CommandStatusCompleted {
		t.Fatalf("legacy HTTP receipt was not applied: %+v, %v", row, err)
	}
	cm := NewConnectionManager()
	capture := &captureCommandStream{ctx: context.Background()}
	cm.Register(cmd.DeviceID, capture)
	direct := &v1.Command{DeviceId: cmd.DeviceID, CommandId: uuid.NewString(), CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON}
	if !cm.Send(cmd.DeviceID, direct) || len(capture.commands) != 1 {
		t.Fatal("legacy non-ledger direct delivery changed")
	}
	resp, err := NewDeviceGRPCServer(st, cm).ReportCommandResult(context.Background(), &v1.CommandResult{
		CommandId: direct.CommandId, Status: "success",
	})
	if err != nil || !resp.GetAccepted() {
		t.Fatalf("legacy non-ledger gRPC receipt changed: %v", err)
	}
}

// serve chains the setup interceptor after LabEnrollmentOptions when PostgreSQL
// is enabled. An idle authenticated client waits for the lab stream's header.
func TestStrictCommandStreamWithSetup(t *testing.T) {
	lab := &labCommandStream{}
	setup := &setupCommandStream{ServerStream: lab}
	rpc := &grpc.GenericServerStream[v1.CommandStreamRequest, v1.Command]{ServerStream: setup}
	if strictCommandStream(rpc) != lab {
		t.Fatal("setup wrapper hid the authenticated lab stream")
	}
	if rpc.ServerStream != setup {
		t.Fatal("setup wrapper must remain on the transport")
	}
	if err := rpc.Send(&v1.Command{CommandType: "download_ready"}); !errors.Is(err, errStrictCommandNotDeliverable) {
		t.Fatal("non-lab commands must remain blocked")
	}
	rpc.ServerStream = &setupCommandStream{ServerStream: &strictReceiptStream{}}
	if strictCommandStream(rpc) != nil {
		t.Fatal("ordinary setup stream classified as lab")
	}
}
