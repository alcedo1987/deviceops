package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestP202CAndroidAVDStreams(t *testing.T) {
	if os.Getenv("DEVICEOPS_P202C_ANDROID_SCRATCH") == "" {
		t.Skip("requires the isolated API 34 arm64 AVD and APK pair")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	db, err := labrecovery.Open(ctx, os.Getenv("DEVICEOPS_P202C_ANDROID_STREAM_PG_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var fresh bool
	err = db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses')='' AND NOT EXISTS (
		SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&fresh)
	if err != nil || !fresh {
		t.Fatalf("fresh Unix-only PG required (fresh=%v, err=%v)", fresh, err)
	}
	if err := store.InitSchema(db); err != nil {
		t.Fatal(err)
	}
	st := store.NewPGStore(db)
	var cipherKey [32]byte
	if _, err := rand.Read(cipherKey[:]); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", hex.EncodeToString(cipherKey[:]))
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	for n, scenario := range []struct {
		label, variant           string
		gateway, agent, admitted bool
	}{
		{"ordinary-default-off", "rollback", false, false, true},
		{"strict-explicit-on", "forward", true, true, true},
		{"strict-gateway-ordinary-agent", "rollback", true, false, false},
		{"ordinary-gateway-strict-agent", "forward", false, true, false},
	} {
		variant := scenario.variant
		t.Run(scenario.label, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			now := time.Now().Truncate(time.Second)
			id := fmt.Sprintf("and-%064x", n+1)
			key := id + "-key"
			const secret = "p202c-synthetic-installer"
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			check(st.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{ID: key, SecretPlaintext: secret, ExpiresAt: now.Add(time.Hour)}))
			enrollment, err := st.EnrollDevice(ctx, store.EnrollmentRequest{DeviceID: id, InstallerKeyID: key, HardwareFingerprintHash: "fixture", Nonce: "fixture", Timestamp: now, InstallerKeyProof: store.InstallerKeyProof(secret, id, "fixture", now), ShortCode: "P202C-NATIVE", Platform: "and", OSArch: "aarch64"})
			check(err)
			if enrollment.DeviceToken == "" {
				t.Fatal("no isolated enrollment")
			}
			commandID := fmt.Sprintf("8706d28f-4075-46ec-a957-%012d", n+1)
			check(st.CreateCommand(device.Command{ID: commandID, CommandID: commandID, DeviceID: id, CommandType: "update_config", Status: device.CommandStatusPending, PayloadJSON: `{}`, TimeoutSeconds: 25, IssuedAt: now.UnixMilli()}))
			ln, err := net.Listen("tcp4", "127.0.0.1:19090")
			check(err)
			var heartbeats, statusAccepts, streams, receipts, receiptAttempts, unaryDenied atomic.Int32
			options := []grpc.ServerOption{grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
				if info.FullMethod == v1.DeviceService_ReportCommandResult_FullMethodName {
					receiptAttempts.Add(1)
				}
				result, e := next(ctx, req)
				if status.Code(e) == codes.PermissionDenied || status.Code(e) == codes.Unauthenticated {
					unaryDenied.Add(1)
				}
				switch result := result.(type) {
				case *v1.HeartbeatResponse:
					if e == nil {
						heartbeats.Add(1)
					}
				case *v1.StatusReportResponse:
					if e == nil && result.GetAccepted() {
						statusAccepts.Add(1)
					}
				case *v1.CommandResultResponse:
					if e == nil && result.GetAccepted() && info.FullMethod == v1.DeviceService_ReportCommandResult_FullMethodName {
						receipts.Add(1)
					}
				}
				return result, e
			}), grpc.ChainStreamInterceptor(func(s any, stream grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
				streams.Add(1)
				return next(s, stream)
			})}
			if scenario.gateway {
				guard := &labEnrollmentGuard{store: st, streams: make(map[string]*labCommandStream)}
				options = append(options, grpc.ChainUnaryInterceptor(guard.unary), grpc.ChainStreamInterceptor(guard.stream))
			}
			srv := grpc.NewServer(options...)
			cm := NewConnectionManager()
			v1.RegisterDeviceServiceServer(srv, NewDeviceGRPCServer(st, cm))
			v1.RegisterCommandServiceServer(srv, NewCommandGRPCServer(st, cm))
			done := make(chan struct{})
			go func() { defer close(done); _ = srv.Serve(ln) }()
			defer func() { srv.Stop(); <-done }()
			config := map[string]string{
				"server_url": "http://127.0.0.1:18080", "grpc_port": "19090", "device_id": id,
				"enrollment_revision": id, "enrollment_state": "active",
			}
			if scenario.agent {
				config["installer_key_id"], config["installer_key"] = key, secret
				config["enrollment_token"] = enrollment.DeviceToken
			}
			scratch := os.Getenv("DEVICEOPS_P202C_ANDROID_SCRATCH")
			operation := func(callCtx context.Context, action string, data any) error {
				payload, err := json.Marshal(data)
				if err != nil {
					return err
				}
				cmd := exec.CommandContext(callCtx, "python3", "-B", filepath.Join("..", "..", "scripts", "p202c-android", "apkctl.py"), scratch, action)
				cmd.Stdin = bytes.NewReader(payload)
				output, err := cmd.CombinedOutput()
				if err != nil {
					return fmt.Errorf("AVD %s: %w: %s", action, err, output)
				}
				return nil
			}
			start := func(variant string) {
				check(operation(ctx, "start", map[string]any{"mode": variant, "preferences": config}))
			}
			stop := func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				if err := operation(stopCtx, "stop", struct{}{}); err != nil {
					t.Error(err)
				}
			}
			wait := func(ready func() bool) {
				t.Helper()
				deadline := time.Now().Add(24 * time.Second)
				for time.Now().Before(deadline) {
					if ready() {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
				t.Fatalf("wire observation missing: heartbeats=%d status=%d streams=%d receipts=%d", heartbeats.Load(), statusAccepts.Load(), streams.Load(), receipts.Load())
			}
			start(variant)
			defer stop()
			wait(func() bool {
				if scenario.gateway && !scenario.agent {
					return streams.Load() >= 1 && unaryDenied.Load() >= 1
				}
				if !scenario.admitted {
					return streams.Load() >= 1
				}
				return streams.Load() >= 1 && heartbeats.Load() >= 1
			})
			if !scenario.admitted {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(time.Second):
				}
				row, err := st.GetCommand(commandID)
				check(err)
				if receiptAttempts.Load() != 0 || receipts.Load() != 0 || row.Status == "failed" || row.Status == "completed" {
					t.Fatalf("mismatched strict stream delivered/settled command: %v %d", row.Status, receipts.Load())
				}
				t.Logf("STRICT_MISMATCH_PASS heartbeat=%d status=%d streams=%d denied=%d receipts=0",
					heartbeats.Load(), statusAccepts.Load(), streams.Load(), unaryDenied.Load())
				return
			}
			wait(func() bool { return receipts.Load() == 1 })
			row, err := st.GetCommand(commandID)
			check(err)
			if row.Status != "failed" || row.ExecutedAt == nil {
				t.Fatalf("expected harmless missing-key terminal receipt, got %v", row.Status)
			}
			stop()
			start(variant)
			wait(func() bool { return heartbeats.Load() >= 2 && streams.Load() >= 2 })
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(600 * time.Millisecond):
			}
			again, err := st.GetCommand(commandID)
			check(err)
			if receipts.Load() != 1 || again.ExecutedAt == nil || !again.ExecutedAt.Equal(*row.ExecutedAt) {
				t.Fatal("terminal command redispatched")
			}
			actual, err := st.GetDevice(id)
			check(err)
			if actual.CapabilitiesReceivedAt == nil {
				t.Fatal("missing APK heartbeat manifest")
			}
			freshAt := *actual.CapabilitiesReceivedAt
			evaluator := capability.MustNewEvaluator(capability.DefaultMaxAge)
			fact := capability.Facts{Platform: "android", SupportedFeatures: actual.Capabilities.SupportedFeatures,
				CapabilitiesReceivedAt: &freshAt}
			fresh := evaluator.Evaluate(capability.ActionReleaseDownload, fact, freshAt)
			stale := evaluator.Evaluate(capability.ActionReleaseDownload, fact, freshAt.Add(capability.DefaultMaxAge+time.Second))
			remote := evaluator.Evaluate(capability.ActionRemoteDesktopVNC, fact, freshAt)
			if fresh.State != capability.StateSupported || stale.State != capability.StateStale || stale.Eligible ||
				remote.State != capability.StateUnsupported || remote.Eligible {
				t.Fatalf("manifest decisions: %+v %+v %+v", fresh, stale, remote)
			}
			srvForRead := &Server{store: st}
			gate := srvForRead.remoteEntryReason(labrecovery.Job{Target: id})
			if gate != "PROFILE_NOT_ADMITTED" {
				t.Fatalf("Android ordinary remote = %s", gate)
			}
			if scenario.gateway {
				srvForRead.labEnrollment = &labEnrollmentGuard{}
				if srvForRead.remoteEntryReason(labrecovery.Job{Target: id}) != "STRICT_RELAY_DISABLED" {
					t.Fatal("strict relay unexpectedly admitted")
				}
			}
			t.Logf("APK_CAPABILITY_PASS platform=%s mode=%s fresh=%s expired=%s ttl=%s remote=%s remote_gate=%s",
				actual.Platform, variant, fresh.State, stale.State, capability.DefaultMaxAge, remote.State, gate)
			probe, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			check(err)
			defer probe.Close()
			request := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", id, "x-device-token", enrollment.DeviceToken))
			for _, method := range []string{"PollOperations", "ClaimOperation", "ReportOperation"} {
				err = probe.Invoke(request, "/terminal_agent.tasks.v1.TaskOrchestrationService/"+method, &emptypb.Empty{}, &emptypb.Empty{})
				if status.Code(err) != codes.Unimplemented {
					t.Fatalf("protected route exposed on ordinary listener: %s %v", method, err)
				}
			}
			t.Logf("FULL_AGENT_PASS heartbeat=%d status=%d streams=%d terminal_receipts=1 terminal_redispatches=0 protected_rpc_denials=3", heartbeats.Load(), statusAccepts.Load(), streams.Load())
		})
	}
}
