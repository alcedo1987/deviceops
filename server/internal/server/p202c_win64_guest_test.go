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

func TestP202CWin64GuestStreams(t *testing.T) {
	if os.Getenv("DEVICEOPS_P202C_WIN64_SHARE") == "" {
		t.Skip("requires the isolated Windows Guest package pair")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, err := labrecovery.Open(ctx, os.Getenv("DEVICEOPS_P202C_WIN64_STREAM_PG_ROOT"))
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
			ctx, cancel := context.WithTimeout(context.Background(), 32*time.Second)
			defer cancel()
			now := time.Now().Truncate(time.Second)
			id := "p202c-win64-stream-" + scenario.label
			key := id + "-key"
			const secret = "p202c-synthetic-installer"
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			check(st.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{ID: key, SecretPlaintext: secret, ExpiresAt: now.Add(time.Hour)}))
			enrollment, err := st.EnrollDevice(ctx, store.EnrollmentRequest{DeviceID: id, InstallerKeyID: key, HardwareFingerprintHash: "fixture", Nonce: "fixture", Timestamp: now, InstallerKeyProof: store.InstallerKeyProof(secret, id, "fixture", now), ShortCode: "P202C-NATIVE", Platform: "win"})
			check(err)
			if enrollment.DeviceToken == "" {
				t.Fatal("no isolated enrollment")
			}
			commandID := fmt.Sprintf("8706d28f-4075-46ec-a957-%012d", n+1)
			check(st.CreateCommand(device.Command{ID: commandID, CommandID: commandID, DeviceID: id, CommandType: "update_config", Status: device.CommandStatusPending, PayloadJSON: `{}`, TimeoutSeconds: 10, IssuedAt: now.UnixMilli()}))
			ln, err := net.Listen("tcp4", "127.0.0.1:19090")
			check(err)
			var heartbeats, statusAccepts, streams, receipts, receiptAttempts atomic.Int32
			options := []grpc.ServerOption{grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
				if info.FullMethod == v1.DeviceService_ReportCommandResult_FullMethodName {
					receiptAttempts.Add(1)
				}
				result, e := next(ctx, req)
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
			config := map[string]any{
				"server_host": "127.0.0.1", "server_port": 19090, "device_id": id, "token": enrollment.DeviceToken,
				"heartbeat_interval": 1, "status_interval": 1,
			}
			if scenario.agent {
				config["lab_strict_command_stream"] = 1
			}
			share := os.Getenv("DEVICEOPS_P202C_WIN64_SHARE")
			operation := func(callCtx context.Context, action string, data any) error {
				payload, err := json.Marshal(data)
				if err != nil {
					return err
				}
				cmd := exec.CommandContext(callCtx, "python3", "-B", filepath.Join("..", "..", "scripts", "p202c-win64", "winctl.py"), share, action)
				cmd.Stdin = bytes.NewReader(payload)
				output, err := cmd.CombinedOutput()
				if err != nil {
					return fmt.Errorf("Guest %s: %w: %s", action, err, output)
				}
				return nil
			}
			manifest, err := os.ReadFile(filepath.Join(share, "out", variant, "result.json"))
			check(err)
			var result struct {
				AgentSHA256 string `json:"agentSHA256"`
			}
			check(json.Unmarshal(bytes.TrimPrefix(manifest, []byte{0xef, 0xbb, 0xbf}), &result))
			start := func(suffix string) {
				check(operation(ctx, "start", map[string]any{"mode": variant, "name": "matrix-" + scenario.label + suffix, "exeSHA": result.AgentSHA256, "config": config}))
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
				deadline := time.Now().Add(12 * time.Second)
				for time.Now().Before(deadline) {
					if ready() {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
				t.Fatalf("wire observation missing: heartbeats=%d status=%d streams=%d receipts=%d", heartbeats.Load(), statusAccepts.Load(), streams.Load(), receipts.Load())
			}
			start("-first")
			defer stop()
			wait(func() bool {
				return streams.Load() >= 1 && (!scenario.gateway || (heartbeats.Load() >= 1 && statusAccepts.Load() >= 1))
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
				t.Logf("STRICT_MISMATCH_PASS heartbeat=%d status=%d streams=%d receipts=0", heartbeats.Load(), statusAccepts.Load(), streams.Load())
				return
			}
			wait(func() bool { return receipts.Load() == 1 })
			row, err := st.GetCommand(commandID)
			check(err)
			if row.Status != "failed" || row.ExecutedAt == nil {
				t.Fatalf("expected harmless missing-key terminal receipt, got %v", row.Status)
			}
			stop()
			start("-reconnect")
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
