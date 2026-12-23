package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type deviceCarrierFixture struct {
	addr   string
	client *tls.Config
	issue  func(*testing.T, string) tls.Certificate
}

func startDeviceCarrierFixture(t *testing.T, handler http.Handler) deviceCarrierFixture {
	return startDeviceCarrierFixtureWithLifetime(t, handler, time.Minute)
}

func startDeviceCarrierFixtureWithLifetime(t *testing.T, handler http.Handler, lifetime time.Duration) deviceCarrierFixture {
	t.Helper()
	authority := c4NewUploadCA(t)
	issue := func(t *testing.T, device string) tls.Certificate {
		t.Helper()
		return authority.issueWithLifetime(t, device, lifetime)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	srv := &http.Server{
		Handler: handler, Protocols: protocols, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: DeviceCarrierMaxConcurrentStreams},
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{issue(t, "")},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: authority.pool, NextProtos: []string{"h2"}},
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = srv.Close()
		select {
		case err := <-done:
			if err != http.ErrServerClosed {
				t.Errorf("shared HTTP/2 server closed with %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("shared HTTP/2 server did not stop")
		}
	})
	return deviceCarrierFixture{
		addr: listener.Addr().String(), client: &tls.Config{
			MinVersion: tls.VersionTLS12, ServerName: "terminal-files.test", RootCAs: authority.pool,
			Certificates: []tls.Certificate{issue(t, c4CarrierTestDevice)},
		},
		issue: issue,
	}
}

func (f deviceCarrierFixture) connect(t *testing.T) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(f.addr, grpc.WithTransportCredentials(credentials.NewTLS(f.client)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// The probe exposes decoder and encoder boundaries without business validation.
// Its gRPC instances are created by the same constructors as the live RPCs.
type deviceCarrierFrameProbe struct {
	v1.UnimplementedDeviceServiceServer
	v1.UnimplementedCommandServiceServer
	v1.UnimplementedTerminalConfigServiceServer
}

func (deviceCarrierFrameProbe) ReportCommandResult(context.Context, *v1.CommandResult) (*v1.CommandResultResponse, error) {
	return &v1.CommandResultResponse{Accepted: true}, nil
}

func (p deviceCarrierFrameProbe) ReportConfigResult(ctx context.Context, req *v1.CommandResult) (*v1.CommandResultResponse, error) {
	return p.ReportCommandResult(ctx, req)
}

func (deviceCarrierFrameProbe) CommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	size, _ := strconv.Atoi(req.GetDeviceId())
	if size < TerminalFileMaxFrame || size > TerminalConfigMaxFrame+1 {
		return status.Error(codes.InvalidArgument, "fixture frame size out of range")
	}
	return stream.Send(&v1.Command{PayloadJson: deviceCarrierPadding(size)})
}

func (p deviceCarrierFrameProbe) ConfigCommandStream(req *v1.CommandStreamRequest, stream grpc.ServerStreamingServer[v1.Command]) error {
	return p.CommandStream(req, stream)
}

func deviceCarrierPadding(size int) string { return strings.Repeat("x", size-4) }

func TestDeviceCarrierMTLSFrameLimitsBothDirections(t *testing.T) {
	probe := deviceCarrierFrameProbe{}
	c4 := newDeviceCarrierGRPCServer(TerminalFileMaxFrame,
		v1.DeviceService_ReportCommandResult_FullMethodName, v1.CommandService_CommandStream_FullMethodName)
	v1.RegisterDeviceServiceServer(c4, probe)
	v1.RegisterCommandServiceServer(c4, probe)
	c2 := newDeviceCarrierGRPCServer(TerminalConfigMaxFrame,
		v1.TerminalConfigService_ReportConfigResult_FullMethodName, v1.TerminalConfigService_ConfigCommandStream_FullMethodName)
	v1.RegisterTerminalConfigServiceServer(c2, probe)
	carrier := newDeviceCarrier(c4, c2)
	f := startDeviceCarrierFixture(t, carrier)
	conn := f.connect(t)
	t.Cleanup(carrier.Stop)
	fileClient := v1.NewDeviceServiceClient(conn)
	streamClient := v1.NewCommandServiceClient(conn)
	configClient := v1.NewTerminalConfigServiceClient(conn)

	for _, tc := range []struct {
		name   string
		limit  int
		report func(context.Context, *v1.CommandResult, ...grpc.CallOption) (*v1.CommandResultResponse, error)
		stream func(context.Context, *v1.CommandStreamRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[v1.Command], error)
	}{
		{"C4-64KiB", TerminalFileMaxFrame, fileClient.ReportCommandResult, streamClient.CommandStream},
		{"C2-512KiB", TerminalConfigMaxFrame, configClient.ReportConfigResult, configClient.ConfigCommandStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, frame := range []struct {
				name string
				size int
				want codes.Code
			}{{"exact", tc.limit, codes.OK}, {"one-byte-over", tc.limit + 1, codes.ResourceExhausted}} {
				t.Run(frame.name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
					defer cancel()
					req := &v1.CommandResult{Message: deviceCarrierPadding(frame.size)}
					if size := proto.Size(req); size != frame.size {
						t.Fatalf("fixture built %d want %d", size, frame.size)
					}
					response, err := tc.report(ctx, req)
					if status.Code(err) != frame.want || frame.want == codes.OK && !response.GetAccepted() {
						t.Fatalf("receive size %d: %v, want %v", frame.size, err, frame.want)
					}
					stream, err := tc.stream(ctx, &v1.CommandStreamRequest{DeviceId: strconv.Itoa(frame.size)})
					if err != nil {
						t.Fatal(err)
					}
					out, err := stream.Recv()
					if status.Code(err) != frame.want || frame.want == codes.OK && proto.Size(out) != frame.size {
						t.Fatalf("send size %d: %v, want %v", frame.size, err, frame.want)
					}
				})
			}
		})
	}
}

func TestDeviceCarrierCanonicalHTTP2Methods(t *testing.T) {
	probe := newDeviceCarrierGRPCServer(TerminalConfigMaxFrame,
		v1.TerminalConfigService_ReportConfigResult_FullMethodName, v1.TerminalConfigService_ConfigCommandStream_FullMethodName)
	v1.RegisterTerminalConfigServiceServer(probe, deviceCarrierFrameProbe{})
	router := newDeviceCarrier(nil, probe)
	f := startDeviceCarrierFixture(t, router)
	t.Cleanup(router.Stop)
	transport := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: f.client}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	method := v1.TerminalConfigService_ReportConfigResult_FullMethodName
	for _, tc := range []struct {
		name, verb, path, field, value string
		status                         int
		grpcStatus                     string
	}{
		{"exact", "POST", method, "", "", 200, "0"},
		{"missing-method", "POST", "/unregistered/service", "", "", 200, "12"},
		{"query", "POST", method + "?x=1", "", "", 200, "12"},
		{"empty-query", "POST", method + "?", "", "", 200, "12"},
		{"encoded-path", "POST", strings.Replace(method, "Report", "%52eport", 1), "", "", 200, "12"},
		{"repeated-slash", "POST", "/" + method, "", "", 200, "12"},
		{"dot-path", "POST", "/./" + method[1:], "", "", 200, "12"},
		{"grpc-gzip", "POST", method, "Grpc-Encoding", "gzip", 200, "12"},
		{"http-gzip", "POST", method, "Content-Encoding", "gzip", 200, "12"},
		{"wrong-content-type", "POST", method, "Content-Type", "application/json", 415, ""},
		{"get", "GET", method, "", "", 405, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tc.verb, "https://"+f.addr+tc.path, bytes.NewReader(make([]byte, 5)))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/grpc")
			if tc.field != "" {
				req.Header.Set(tc.field, tc.value)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if _, err := io.Copy(io.Discard, resp.Body); err != nil {
				t.Fatal(err)
			}
			statusValue := resp.Header.Get("Grpc-Status")
			if statusValue == "" {
				statusValue = resp.Trailer.Get("Grpc-Status")
			}
			if resp.ProtoMajor != 2 || resp.StatusCode != tc.status || statusValue != tc.grpcStatus {
				t.Fatalf("response = HTTP/%d %d gRPC %q", resp.ProtoMajor, resp.StatusCode, statusValue)
			}
		})
	}
}
