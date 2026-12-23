package server

import (
	"context"
	"net/http"
	"strconv"
	"sync/atomic"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func deviceCarrierGetDevice(ctx context.Context, enrollment store.Store, id string) (*device.Device, error) {
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	defer cancel()
	if source, ok := enrollment.(interface {
		GetDeviceContext(context.Context, string) (*device.Device, error)
	}); ok {
		return source.GetDeviceContext(short, id)
	}
	return enrollment.GetDevice(id)
}

func newDeviceCarrierGRPCServer(maxFrame int, unaryMethod, streamMethod string, options ...grpc.ServerOption) *grpc.Server {
	return grpc.NewServer(append(options,
		grpc.MaxRecvMsgSize(maxFrame), grpc.MaxSendMsgSize(maxFrame), grpc.MaxConcurrentStreams(DeviceCarrierMaxConcurrentStreams),
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			if info.FullMethod != unaryMethod {
				return nil, status.Error(codes.Unimplemented, "RPC is unavailable on this device carrier")
			}
			return next(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
			if info.FullMethod != streamMethod {
				return status.Error(codes.Unimplemented, "RPC is unavailable on this device carrier")
			}
			return next(srv, stream)
		}),
	)...)
}

const (
	DeviceCarrierMaxConcurrentStreams = 32
	TerminalFileMaxFrame              = 64 << 10
	TerminalConfigMaxFrame            = 512 << 10
)

// DeviceCarrier routes only the device RPCs permitted on the shared mutual TLS
// listener. Each group has its own gRPC decoder, frame limits and lifetime.
type DeviceCarrier struct {
	terminalFile   atomic.Pointer[grpc.Server]
	terminalConfig atomic.Pointer[grpc.Server]
}

func NewDeviceCarrier(terminalFile *TerminalFilePullCarrier, terminalConfig *TerminalConfigCarrier) *DeviceCarrier {
	var fileRPC, configRPC *grpc.Server
	if terminalFile != nil {
		fileRPC = terminalFile.newGRPCServer()
	}
	if terminalConfig != nil {
		configRPC = terminalConfig.newGRPCServer()
	}
	return newDeviceCarrier(fileRPC, configRPC)
}

func newDeviceCarrier(terminalFile, terminalConfig *grpc.Server) *DeviceCarrier {
	carrier := &DeviceCarrier{}
	carrier.terminalFile.Store(terminalFile)
	carrier.terminalConfig.Store(terminalConfig)
	return carrier
}

func (c *DeviceCarrier) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.NegotiatedProtocol != "h2" ||
		len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "HTTP/2 mutual TLS required", http.StatusHTTPVersionNotSupported)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "gRPC requires POST", http.StatusMethodNotAllowed)
		return
	}
	contentType := r.Header.Values("Content-Type")
	if len(contentType) != 1 || !deviceCarrierGRPCContentType(contentType[0]) {
		http.Error(w, "gRPC content type required", http.StatusUnsupportedMediaType)
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.RequestURI != r.URL.Path {
		writeDeviceCarrierStatus(w, codes.Unimplemented)
		return
	}
	if !deviceCarrierIdentityEncoding(r.Header.Values("Grpc-Encoding")) ||
		!deviceCarrierIdentityEncoding(r.Header.Values("Content-Encoding")) {
		writeDeviceCarrierStatus(w, codes.Unimplemented)
		return
	}

	var rpc *grpc.Server
	switch r.URL.Path {
	case v1.DeviceService_ReportCommandResult_FullMethodName, v1.CommandService_CommandStream_FullMethodName:
		rpc = c.terminalFile.Load()
	case v1.TerminalConfigService_ReportConfigResult_FullMethodName, v1.TerminalConfigService_ConfigCommandStream_FullMethodName:
		rpc = c.terminalConfig.Load()
	}
	if rpc == nil {
		writeDeviceCarrierStatus(w, codes.Unimplemented)
		return
	}
	rpc.ServeHTTP(w, r)
}

func deviceCarrierGRPCContentType(raw string) bool {
	return raw == "application/grpc" || raw == "application/grpc+proto"
}

func deviceCarrierIdentityEncoding(values []string) bool {
	return len(values) == 0 || len(values) == 1 && values[0] == "identity"
}

func writeDeviceCarrierStatus(w http.ResponseWriter, code codes.Code) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Grpc-Status", strconv.FormatUint(uint64(code), 10))
	w.WriteHeader(http.StatusOK)
}

func (c *DeviceCarrier) HasServices() bool {
	return c.terminalFile.Load() != nil || c.terminalConfig.Load() != nil
}

// The ServeHTTP transport implements Stop but not the Drain required by
// GracefulStop. Withdraw a route before stopping its transport.
func (c *DeviceCarrier) StopTerminalFilePull() {
	if rpc := c.terminalFile.Swap(nil); rpc != nil {
		rpc.Stop()
	}
}

func (c *DeviceCarrier) StopTerminalConfig() {
	if rpc := c.terminalConfig.Swap(nil); rpc != nil {
		rpc.Stop()
	}
}

func (c *DeviceCarrier) Stop() {
	c.StopTerminalFilePull()
	c.StopTerminalConfig()
}
