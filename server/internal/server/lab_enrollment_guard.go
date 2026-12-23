package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const labDeviceService = "/terminal_agent.v1.DeviceService/"

const (
	deviceIDMetadataKey    = "x-device-id"
	deviceTokenMetadataKey = "x-device-token"
)

type labEnrollmentGuard struct {
	mu      sync.RWMutex
	store   store.Store
	streams map[string]*labCommandStream
}

// LabEnrollmentOptions only applies to the explicitly enabled local gateway.
func LabEnrollmentOptions(s store.Store) ([]grpc.ServerOption, func(*Server)) {
	guard := &labEnrollmentGuard{store: s, streams: make(map[string]*labCommandStream)}
	return []grpc.ServerOption{grpc.UnaryInterceptor(guard.unary), grpc.StreamInterceptor(guard.stream)},
		func(srv *Server) { srv.labEnrollment = guard }
}

func (g *labEnrollmentGuard) validate(ctx context.Context, id string, ids, tokens []string) error {
	if id == "" || len(ids) != 1 || ids[0] != id || len(tokens) != 1 || tokens[0] == "" {
		return status.Error(codes.Unauthenticated, "active enrollment credential required")
	}
	rows, err := g.store.ListEnrollments(ctx, store.EnrollmentFilter{
		DeviceID: id, Status: store.EnrollmentStatusActive, Limit: 1,
	})
	if err != nil {
		return status.Error(codes.Unavailable, "enrollment status unavailable")
	}
	if len(rows) != 1 || rows[0].DeviceID != id || rows[0].DeviceToken == "" ||
		subtle.ConstantTimeCompare([]byte(rows[0].DeviceToken), []byte(tokens[0])) != 1 {
		return status.Error(codes.Unauthenticated, "enrollment credential inactive or invalid")
	}
	return nil
}

func (g *labEnrollmentGuard) validateRPC(ctx context.Context, message any) error {
	device, ok := message.(interface{ GetDeviceId() string })
	if !ok {
		return status.Error(codes.Unauthenticated, "enrolled device required")
	}
	md, _ := metadata.FromIncomingContext(ctx)
	return g.validate(ctx, device.GetDeviceId(), md.Get(deviceIDMetadataKey), md.Get(deviceTokenMetadataKey))
}

func (g *labEnrollmentGuard) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if !strings.HasPrefix(info.FullMethod, labDeviceService) || info.FullMethod == v1.DeviceService_Enroll_FullMethodName {
		return handler(ctx, req)
	}
	if info.FullMethod == v1.DeviceService_PushCommand_FullMethodName {
		return nil, status.Error(codes.PermissionDenied, "device cannot enqueue commands")
	}
	if result, ok := req.(*v1.CommandResult); ok {
		return g.recordReceipt(ctx, result)
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if err := g.validateRPC(ctx, req); err != nil {
		return nil, err
	}
	if info.FullMethod == v1.DeviceService_ReportReleaseStatus_FullMethodName {
		return nil, status.Error(codes.PermissionDenied, "release reporting is disabled in strict enrollment mode")
	}
	return handler(context.WithValue(ctx, strictEnrollmentCommandContext{}, true), req)
}

type strictEnrollmentCommandContext struct{}

func (g *labEnrollmentGuard) recordReceipt(ctx context.Context, result *v1.CommandResult) (*v1.CommandResultResponse, error) {
	if result.GetTerminalFile() != nil {
		return nil, status.Error(codes.PermissionDenied, terminalFileCarrierRequired)
	}
	md, _ := metadata.FromIncomingContext(ctx)
	ids, tokens := md.Get(deviceIDMetadataKey), md.Get(deviceTokenMetadataKey)
	if result.GetDeviceId() == "" || len(ids) != 1 || ids[0] != result.GetDeviceId() || len(tokens) != 1 || tokens[0] == "" {
		return nil, status.Error(codes.Unauthenticated, "active enrollment credential required")
	}
	id, err := uuid.Parse(result.GetCommandId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid command ID")
	}
	outcome := strings.ToLower(strings.TrimSpace(result.GetStatus()))
	switch outcome {
	case "success", "ok":
		outcome = device.CommandStatusCompleted
	case device.CommandStatusCompleted, device.CommandStatusFailed, device.CommandStatusRejected, device.CommandStatusTimeout:
	default:
		return nil, status.Error(codes.InvalidArgument, "terminal command result required")
	}
	err = g.store.RecordStrictCommandReceipt(ctx, result.GetDeviceId(), tokens[0], id.String(), outcome, result.GetMessage())
	switch {
	case errors.Is(err, store.ErrStrictEnrollmentInactive):
		return nil, status.Error(codes.Unauthenticated, "device enrollment inactive")
	case errors.Is(err, store.ErrStrictCommandNotOwned):
		return nil, status.Error(codes.PermissionDenied, "command receipt target does not match enrollment")
	case errors.Is(err, store.ErrStrictCommandNotDispatched):
		return nil, status.Error(codes.FailedPrecondition, "command has not been authorized for delivery")
	case errors.Is(err, store.ErrStrictCommandSettled):
		return nil, status.Error(codes.FailedPrecondition, "command result conflicts with settled outcome")
	case err != nil:
		return nil, status.Error(codes.Unavailable, "command receipt could not be recorded")
	default:
		return &v1.CommandResultResponse{Accepted: true, Message: "ok"}, nil
	}
}

var errStrictCommandNotDeliverable = store.ErrStrictCommandNotDeliverable

// The isolated client only has a complete gRPC command-result contract for
// update_config. Install and reboot paths have deferred or HTTP receipts.
func strictCommandTypeAllowed(commandType string) bool {
	return commandType == device.CommandTypeUpdateConfig
}

type labCommandStream struct {
	grpc.ServerStream
	guard   *labEnrollmentGuard
	ctx     context.Context
	stop    context.CancelCauseFunc
	request *v1.CommandStreamRequest
	connMgr *ConnectionManager
	stream  grpc.ServerStreamingServer[v1.Command]
}

func (s *labCommandStream) Context() context.Context {
	return s.ctx
}

func strictCommandStream(stream grpc.ServerStreamingServer[v1.Command]) *labCommandStream {
	// The generated handler wraps the interceptor's stream in GenericServerStream.
	rpc, ok := stream.(*grpc.GenericServerStream[v1.CommandStreamRequest, v1.Command])
	if !ok {
		return nil
	}
	// SetupGRPCOptions wraps the lab interceptor on the PostgreSQL listener.
	// Inspect its delegate for identity only. Keep both interceptors on all I/O.
	inner := rpc.ServerStream
	if setup, ok := inner.(*setupCommandStream); ok {
		inner = setup.ServerStream
	}
	guarded, _ := inner.(*labCommandStream)
	return guarded
}

func (s *labCommandStream) attach(req *v1.CommandStreamRequest, cm *ConnectionManager, stream grpc.ServerStreamingServer[v1.Command]) error {
	if err := s.register(req, cm, stream); err != nil {
		return err
	}
	if err := context.Cause(s.ctx); err != nil {
		s.detach()
		return err
	}
	if err := s.SendHeader(metadata.Pairs("x-deviceops-stream-auth", "active")); err != nil {
		s.detach()
		return err
	}
	return nil
}

func (s *labCommandStream) register(req *v1.CommandStreamRequest, cm *ConnectionManager, stream grpc.ServerStreamingServer[v1.Command]) error {
	g := s.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.validateRPC(s.ctx, req); err != nil {
		return err
	}
	if old := g.streams[req.GetDeviceId()]; old != nil {
		old.detachLocked(status.Error(codes.Aborted, "command stream replaced"))
	}
	s.request, s.connMgr, s.stream = req, cm, stream
	g.streams[req.GetDeviceId()] = s
	cm.Register(req.GetDeviceId(), stream)
	return nil
}

func (s *labCommandStream) detachLocked(cause error) {
	s.stop(cause)
	id := s.request.GetDeviceId()
	if s.guard.streams[id] == s {
		delete(s.guard.streams, id)
		s.connMgr.unregisterStream(id, s.stream)
	}
}

func (s *labCommandStream) detach() {
	s.guard.mu.Lock()
	defer s.guard.mu.Unlock()
	s.detachLocked(context.Canceled)
}

func (g *labEnrollmentGuard) revoke(ctx context.Context, id, actor, reason string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.store.RevokeEnrollment(ctx, id, actor, reason); err != nil {
		return err
	}
	if s := g.streams[id]; s != nil {
		s.detachLocked(status.Error(codes.Unauthenticated, "device enrollment revoked"))
	}
	return nil
}

func (s *labCommandStream) checkEnrollment() error {
	s.guard.mu.RLock()
	defer s.guard.mu.RUnlock()
	if err := context.Cause(s.ctx); err != nil {
		return err
	}
	return s.guard.validateRPC(s.ctx, s.request)
}

func (s *labCommandStream) rejectQueuedCommand(cmd device.Command, action capability.Action, reason string) bool {
	g := s.guard
	g.mu.RLock()
	defer g.mu.RUnlock()
	// Replacement may have committed while capability facts were being read.
	if s.ctx.Err() != nil || g.streams[cmd.DeviceID] != s {
		return false
	}
	if err := g.validateRPC(s.ctx, s.request); err != nil {
		return false
	}
	if err := rejectCapabilityDeniedCommand(g.store, cmd, action, reason); err != nil {
		log.Printf("[CmdStream] strict capability rejection failed: command=%s err=%v", cmd.CommandID, err)
	}
	return true
}

func (s *labCommandStream) SendMsg(m any) error {
	command, ok := m.(*v1.Command)
	if !ok || isTerminalFileCommand(command) || isTerminalConfigCommand(command) || !strictCommandTypeAllowed(command.GetCommandType()) {
		return errStrictCommandNotDeliverable
	}
	row, err := s.reserve(command)
	if err != nil {
		return err
	}
	// Reservation has committed. The raw transport may block or fail and its
	// outcome cannot undo the reservation. No guard lock is held here.
	if err := context.Cause(s.ctx); err != nil {
		return err
	}
	return s.ServerStream.SendMsg(&v1.Command{
		CommandId: row.CommandID, DeviceId: row.DeviceID, CommandType: row.CommandType,
		PayloadJson: row.PayloadJSON, IssuedAt: row.IssuedAt, TimeoutSeconds: row.TimeoutSeconds,
	})
}

func (s *labCommandStream) reserve(command *v1.Command) (*device.Command, error) {
	g := s.guard
	g.mu.RLock()
	defer g.mu.RUnlock()
	if err := context.Cause(s.ctx); err != nil {
		return nil, err
	}
	deviceID := s.request.GetDeviceId()
	if g.streams[deviceID] != s {
		return nil, status.Error(codes.Aborted, "command stream is no longer current")
	}
	id, err := uuid.Parse(command.GetCommandId())
	if err != nil || (command.GetDeviceId() != "" && command.GetDeviceId() != deviceID) {
		return nil, errStrictCommandNotDeliverable
	}
	md, _ := metadata.FromIncomingContext(s.ctx)
	tokens := md.Get(deviceTokenMetadataKey)
	if len(tokens) != 1 {
		return nil, status.Error(codes.Unauthenticated, "active enrollment credential required")
	}
	if pg, ok := g.store.(*store.PGStore); ok {
		hasAuthority, err := pg.CommandHasAuthority(s.ctx, id.String())
		if err != nil {
			return nil, status.Error(codes.Unavailable, "command authority temporarily unavailable")
		}
		if hasAuthority {
			row, err := pg.InspectCommandDelivery(s.ctx, deviceID, tokens[0], id.String(), true, evaluateAuthorizedCommand)
			switch {
			case errors.Is(err, store.ErrStrictEnrollmentInactive):
				return nil, status.Error(codes.Unauthenticated, "device enrollment inactive")
			case err != nil:
				return nil, status.Error(codes.Unavailable, "command authority temporarily unavailable")
			case row == nil:
				return nil, errStrictCommandNotDeliverable
			default:
				return row, nil
			}
		}
	}

	row, err := g.store.ReserveStrictCommandDelivery(s.ctx, deviceID, tokens[0], id.String(), command.GetPayloadJson())
	switch {
	case errors.Is(err, store.ErrStrictEnrollmentInactive):
		return nil, status.Error(codes.Unauthenticated, "device enrollment inactive")
	case errors.Is(err, store.ErrStrictCommandNotDeliverable):
		return nil, errStrictCommandNotDeliverable
	case err != nil:
		return nil, status.Error(codes.Unavailable, "command reservation unavailable")
	default:
		return row, nil
	}
}

func (g *labEnrollmentGuard) stream(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	if info.FullMethod != v1.CommandService_CommandStream_FullMethodName {
		return handler(srv, stream)
	}
	ctx, stop := context.WithCancelCause(stream.Context())
	defer stop(context.Canceled)
	return handler(srv, &labCommandStream{ServerStream: stream, guard: g, ctx: ctx, stop: stop})
}

func (srv *Server) legacyDeviceCommandHTTP(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if srv.labEnrollment != nil {
			writeError(w, http.StatusForbidden, "STRICT_GRPC_REQUIRED", "严格模式只允许 gRPC 指令与回执")
			return
		}
		if srv.allowLegacySetupDeviceHTTP(w, r) {
			next(w, r)
		}
	}
}
