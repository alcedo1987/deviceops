package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type setupDeviceAuthority interface {
	AuthorizeSetupDevice(context.Context, string, string) (bool, bool, error)
	IsSetupDevice(context.Context, string) (bool, error)
	RecordSetupHeartbeat(context.Context, string, string, *device.DeviceCapability) error
}

func setupGenuineTLS(ctx context.Context, trustedListener bool) bool {
	if !trustedListener {
		return false
	}
	p, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	return ok && tlsInfo.State.HandshakeComplete
}

func setupGRPCMetadata(ctx context.Context, deviceID string) string {
	md, _ := metadata.FromIncomingContext(ctx)
	ids, tokens := md.Get(deviceIDMetadataKey), md.Get(deviceTokenMetadataKey)
	if len(ids) != 1 || ids[0] != deviceID || len(tokens) != 1 || tokens[0] == "" {
		return ""
	}
	return tokens[0]
}

func setupGRPCError(err error) error {
	switch {
	case errors.Is(err, store.ErrSetupLimit):
		return status.Error(codes.ResourceExhausted, "setup unavailable")
	case errors.Is(err, store.ErrSetupUnavailable), errors.Is(err, store.ErrSetupForbidden),
		errors.Is(err, store.ErrSetupInvalid), errors.Is(err, store.ErrSetupConflict):
		return status.Error(codes.PermissionDenied, "setup unavailable")
	default:
		return status.Error(codes.Unavailable, "setup unavailable")
	}
}

func authorizeSetupRPC(ctx context.Context, authority setupDeviceAuthority, id string, trustedListener bool) (bool, string, error) {
	if authority == nil || id == "" {
		return false, "", nil
	}
	if !setupGenuineTLS(ctx, trustedListener) {
		isSetup, err := authority.IsSetupDevice(ctx, id)
		if err != nil {
			return false, "", setupGRPCError(err)
		}
		if isSetup {
			return true, "", status.Error(codes.Unauthenticated, "setup requires authenticated TLS")
		}
		return false, "", nil
	}
	token := setupGRPCMetadata(ctx, id)
	isSetup, authorized, err := authority.AuthorizeSetupDevice(ctx, id, token)
	if err != nil {
		return false, "", setupGRPCError(err)
	}
	if isSetup && (!authorized || token == "") {
		return true, "", status.Error(codes.Unauthenticated, "setup requires active enrollment")
	}
	return isSetup, token, nil
}

// SetupGRPCOptions is installed on both public ordinary-device listeners.
// Only the listener configured with real server TLS passes trustedListener.
func SetupGRPCOptions(db store.Store, setup *store.SetupStore, trustedListener bool) []grpc.ServerOption {
	authority, _ := db.(setupDeviceAuthority)
	keyAuthority, _ := db.(interface {
		IsSetupInstallerKey(context.Context, string) (bool, error)
	})
	enrollmentLimiter := newEnrollmentLimiter()
	unary := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, run grpc.UnaryHandler) (any, error) {
		if enroll, ok := req.(*v1.EnrollRequest); ok {
			keyID := enroll.GetInstallerKeyId()
			if !store.IsSetupInstallerKey(keyID) || keyAuthority == nil {
				return run(ctx, req)
			}
			isSetup, err := keyAuthority.IsSetupInstallerKey(ctx, keyID)
			if err != nil {
				return nil, setupGRPCError(err)
			}
			if !isSetup {
				return run(ctx, req)
			}
			if setup == nil || !setupGenuineTLS(ctx, trustedListener) {
				return nil, status.Error(codes.Unauthenticated, "setup requires authenticated TLS")
			}
			if !enrollmentLimiter.allow(keyID, grpcPeerIP(ctx), time.Now()) {
				return nil, status.Error(codes.ResourceExhausted, "setup unavailable")
			}
			result, err := setup.Enroll(ctx, enrollmentRequest(ctx, enroll))
			if err != nil {
				return nil, setupGRPCError(err)
			}
			return enrollResponse(result), nil
		}
		if info.FullMethod == v1.DeviceService_ReportMoleTelemetry_FullMethodName {
			if !setupGenuineTLS(ctx, trustedListener) {
				return nil, status.Error(codes.Unauthenticated, "Mole requires authenticated TLS")
			}
			return run(context.WithValue(ctx, moleTrustedListenerKey{}, true), req)
		}
		if trustedListener && info.FullMethod == v1.DeviceService_PushCommand_FullMethodName {
			return nil, status.Error(codes.PermissionDenied, "device listener cannot enqueue commands")
		}
		msg, ok := req.(interface{ GetDeviceId() string })
		if !ok || !isOrdinarySetupDeviceRPC(info.FullMethod) {
			return run(ctx, req)
		}
		id := msg.GetDeviceId()
		isSetup, token, err := authorizeSetupRPC(ctx, authority, id, trustedListener)
		if err != nil {
			return nil, err
		}
		if beat, ok := req.(*v1.HeartbeatRequest); isSetup && ok {
			var capability *device.DeviceCapability
			if c := beat.GetCapability(); c != nil {
				capability = &device.DeviceCapability{FirmwareVersion: c.FirmwareVersion,
					ProtoVersion: c.ProtoVersion, SupportedFeatures: c.SupportedFeatures}
			}
			if err := authority.RecordSetupHeartbeat(ctx, id, token, capability); err != nil {
				return nil, setupGRPCError(err)
			}
			return &v1.HeartbeatResponse{
				HasPendingCommand: ordinaryCommandHint(ctx, db, id, token),
				ServerTime:        time.Now().UnixMilli(),
			}, nil
		}
		return run(ctx, req)
	}
	stream := func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, run grpc.StreamHandler) error {
		if info.FullMethod != v1.CommandService_CommandStream_FullMethodName || authority == nil {
			return run(srv, stream)
		}
		return run(srv, &setupCommandStream{ServerStream: stream, authority: authority, trustedListener: trustedListener})
	}
	return []grpc.ServerOption{grpc.ChainUnaryInterceptor(unary), grpc.ChainStreamInterceptor(stream)}
}

func isOrdinarySetupDeviceRPC(method string) bool {
	switch method {
	case v1.DeviceService_Heartbeat_FullMethodName, v1.DeviceService_ReportStatus_FullMethodName,
		v1.DeviceService_ReportEvent_FullMethodName, v1.DeviceService_ReportCommandResult_FullMethodName,
		v1.DeviceService_ReportReleaseStatus_FullMethodName, v1.DeviceService_PushCommand_FullMethodName:
		return true
	default:
		return false
	}
}

type setupCommandStream struct {
	grpc.ServerStream
	authority       setupDeviceAuthority
	trustedListener bool
	setupDeviceID   string
}

func (s *setupCommandStream) RecvMsg(message any) error {
	if err := s.ServerStream.RecvMsg(message); err != nil {
		return err
	}
	if req, ok := message.(*v1.CommandStreamRequest); ok {
		id := req.GetDeviceId()
		isSetup, _, err := authorizeSetupRPC(s.Context(), s.authority, id, s.trustedListener)
		if err != nil {
			return err
		}
		if isSetup {
			s.setupDeviceID = id
		}
	}
	return nil
}

func (s *setupCommandStream) SendMsg(message any) error {
	if s.setupDeviceID != "" {
		isSetup, _, err := authorizeSetupRPC(s.Context(), s.authority, s.setupDeviceID, s.trustedListener)
		if err != nil {
			return err
		}
		if !isSetup {
			return status.Error(codes.Unauthenticated, "setup enrollment unavailable")
		}
	}
	return s.ServerStream.SendMsg(message)
}

func (srv *Server) allowLegacySetupDeviceHTTP(w http.ResponseWriter, r *http.Request) bool {
	authority, ok := srv.store.(setupDeviceAuthority)
	if !ok {
		return true
	}
	isSetup, err := authority.IsSetupDevice(r.Context(), r.PathValue("device_id"))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "SETUP_UNAVAILABLE", "设备注册服务不可用")
		return false
	}
	if isSetup {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "此设备需要 TLS gRPC 连接")
		return false
	}
	return true
}
