package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func awaitInFlight[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight operation did not finish")
		var zero T
		return zero
	}
}

func TestStrictStreamReplacementAndRevocationDuringSend(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	st := store.NewMockStore()
	token := strictEnrollmentFixture(t, st)["strict-a"]
	const id = "strict-a"
	g := &labEnrollmentGuard{store: st, streams: make(map[string]*labCommandStream)}
	cm := NewConnectionManager()
	csrv := NewCommandGRPCServer(st, cm)
	srv := NewServer(st, cm, "")
	srv.labEnrollment = g
	handler := SetupRouter(srv)

	started, release := make(chan *v1.Command, 1), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	old, oldStream := attachStrictTestStream(t, g, cm, id, token, func(cmd *v1.Command) error {
		started <- cmd
		<-release
		return io.ErrClosedPipe
	})
	unknown := newStrictCommand(t, st, id)
	queued := newStrictCommand(t, st, id)
	frame := func(cmd device.Command) *v1.Command {
		return &v1.Command{CommandId: cmd.CommandID, DeviceId: cmd.DeviceID, CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON}
	}
	oldSend := make(chan bool, 1)
	go func() { oldSend <- csrv.pushCommand(id, unknown, oldStream) }()
	if got := awaitInFlight(t, started); got.GetCommandId() != unknown.CommandID {
		t.Fatalf("unexpected blocked frame: %s", got.GetCommandId())
	}
	if row, err := st.GetCommandByUUID(unknown.CommandID); err != nil || row.Status != device.CommandStatusEffectUnknown {
		t.Fatalf("send began before durable reservation: %+v, %v", row, err)
	}

	newFrames := make(chan string, 2)
	releaseNext := make(chan struct{})
	defer func() {
		select {
		case <-releaseNext:
		default:
			close(releaseNext)
		}
	}()
	next, nextStream := attachStrictTestStream(t, g, cm, id, token, func(cmd *v1.Command) error {
		newFrames <- cmd.GetCommandId()
		<-releaseNext
		return nil
	})
	if status.Code(context.Cause(old.ctx)) != codes.Aborted {
		t.Fatal("old stream was not stopped at replacement")
	}
	old.detach()
	if !cm.IsDeviceOnline(id) {
		t.Fatal("old stream cleanup removed replacement")
	}
	if _, err := old.reserve(frame(queued)); status.Code(err) != codes.Aborted {
		t.Fatalf("old stream could reserve after replacement: %v", err)
	}
	if err := nextStream.Send(frame(unknown)); !errors.Is(err, errStrictCommandNotDeliverable) {
		t.Fatal("replacement resent the blocked command")
	}
	nextSend := make(chan bool, 1)
	go func() { nextSend <- csrv.pushCommand(id, queued, nextStream) }()
	if awaitInFlight(t, newFrames) != queued.CommandID {
		t.Fatal("replacement did not deliver fresh queued command")
	}

	revokeDone := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/enrollments/"+id+"/revoke", strings.NewReader(`{"reason":"fixture"}`))
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req.WithContext(withUser(req.Context(), &store.User{PrincipalKind: store.PrincipalHuman, ScopeMode: store.ScopeGlobal, Role: "admin", Username: "fixture"})))
		revokeDone <- out.Code
	}()
	if code := awaitInFlight(t, revokeDone); code != http.StatusOK {
		t.Fatalf("revocation while transport was blocked = %d", code)
	}
	if cm.IsDeviceOnline(id) || status.Code(context.Cause(next.ctx)) != codes.Unauthenticated {
		t.Fatal("revoked stream still current")
	}
	afterRevoke := newStrictCommand(t, st, id)
	if _, err := next.reserve(frame(afterRevoke)); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("post-revoke send status: %v", err)
	}
	if _, err := st.ReserveStrictCommandDelivery(context.Background(), id, token, afterRevoke.CommandID, afterRevoke.PayloadJSON); !errors.Is(err, store.ErrStrictEnrollmentInactive) {
		t.Fatalf("post-revoke storage reservation: %v", err)
	}
	close(release)
	close(releaseNext)
	if awaitInFlight(t, oldSend) {
		t.Fatal("blocked transport failure reported success")
	}
	awaitInFlight(t, nextSend)
	if len(newFrames) != 0 || len(started) != 0 {
		t.Fatal("unexpected frame reached a transport")
	}

	_, err := g.unary(next.ServerStream.Context(), &v1.CommandResult{
		DeviceId: id, CommandId: unknown.CommandID, Status: "completed", Message: "late after revoke",
	}, &grpc.UnaryServerInfo{FullMethod: v1.DeviceService_ReportCommandResult_FullMethodName}, nil)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("late revoked receipt was not rejected: %v", err)
	}
	for _, cmd := range []device.Command{unknown, queued} {
		row, err := st.GetCommandByUUID(cmd.CommandID)
		if err != nil || row.Status != device.CommandStatusEffectUnknown || row.ExecutedAt != nil {
			t.Fatalf("unknown effect did not remain for reconciliation: %+v, %v", row, err)
		}
	}
	row, err := st.GetCommandByUUID(afterRevoke.CommandID)
	if err != nil || row.Status != device.CommandStatusPending {
		t.Fatalf("new command advanced after revocation: %+v, %v", row, err)
	}
}

func TestStrictLostAckIsNotReplayedAndLateActiveAckReconciles(t *testing.T) {
	st := store.NewMockStore()
	token := strictEnrollmentFixture(t, st)["strict-a"]
	const id = "strict-a"
	g := &labEnrollmentGuard{store: st, streams: make(map[string]*labCommandStream)}
	cm := NewConnectionManager()
	var deliveries int
	send := func(*v1.Command) error { deliveries++; return nil }
	first, firstStream := attachStrictTestStream(t, g, cm, id, token, send)
	cmd := newStrictCommand(t, st, id)
	frame := &v1.Command{CommandId: cmd.CommandID, CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON}
	if err := firstStream.Send(frame); err != nil {
		t.Fatal(err)
	}
	first.detach()

	// A fresh guard and connection manager simulate loss of process memory.
	g = &labEnrollmentGuard{store: st, streams: make(map[string]*labCommandStream)}
	cm = NewConnectionManager()
	next, nextStream := attachStrictTestStream(t, g, cm, id, token, send)
	pending, err := st.GetPendingCommands(id)
	if err != nil || len(pending) != 0 || !errors.Is(nextStream.Send(frame), errStrictCommandNotDeliverable) || deliveries != 1 {
		t.Fatalf("missing ACK resulted in replay: pending=%v, deliveries=%d, err=%v", pending, deliveries, err)
	}
	result := &v1.CommandResult{DeviceId: id, CommandId: cmd.CommandID, Status: "completed", Message: "late active ACK"}
	info := &grpc.UnaryServerInfo{FullMethod: v1.DeviceService_ReportCommandResult_FullMethodName}
	if _, err := g.unary(next.ServerStream.Context(), result, info, nil); err != nil {
		t.Fatalf("late authenticated receipt did not settle: %v", err)
	}
	firstRow, err := st.GetCommandByUUID(cmd.CommandID)
	if err != nil || firstRow.Status != device.CommandStatusCompleted || firstRow.ExecutedAt == nil {
		t.Fatalf("unexpected settled row: %+v, %v", firstRow, err)
	}
	if _, err := g.unary(next.ServerStream.Context(), result, info, nil); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetCommandByUUID(cmd.CommandID)
	if err != nil || !got.UpdatedAt.Equal(firstRow.UpdatedAt) || !got.ExecutedAt.Equal(*firstRow.ExecutedAt) || deliveries != 1 {
		t.Fatalf("receipt replay changed first settlement: %+v, %v", got, err)
	}
}

func TestStrictReplacedStreamCannotRejectBacklog(t *testing.T) {
	st := store.NewMockStore()
	const id = "strict-a"
	token := strictEnrollmentFixture(t, st)[id]
	g := &labEnrollmentGuard{store: st, streams: make(map[string]*labCommandStream)}
	cm := NewConnectionManager()
	unexpectedSend := func(*v1.Command) error {
		t.Error("capability rejection attempted a transport write")
		return nil
	}
	old, _ := attachStrictTestStream(t, g, cm, id, token, unexpectedSend)
	queued := newStrictCommand(t, st, id)
	next, _ := attachStrictTestStream(t, g, cm, id, token, unexpectedSend)
	if old.rejectQueuedCommand(queued, capability.Action("update_config"), "stale deny") {
		t.Fatal("replaced stream was allowed to reject a command")
	}
	got, err := st.GetCommandByUUID(queued.CommandID)
	if err != nil || got.Status != device.CommandStatusPending {
		t.Fatalf("stale denial mutated backlog: %+v, %v", got, err)
	}
	if !next.rejectQueuedCommand(queued, capability.Action("update_config"), "current deny") {
		t.Fatal("current stream lost its capability gate")
	}
	got, err = st.GetCommandByUUID(queued.CommandID)
	if err != nil || got.Status != device.CommandStatusRejected {
		t.Fatalf("current denial did not settle backlog: %+v, %v", got, err)
	}
}
