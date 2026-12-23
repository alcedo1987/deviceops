package server

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

func TestMockStoreHeartbeatDeliveryRace(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	st := store.NewMockStore()
	const id = "DEV-001"
	if err := st.UpdateDeviceStatus(id, device.StatusOffline); err != nil {
		t.Fatal(err)
	}
	srv := NewDeviceGRPCServer(st, NewConnectionManager())
	ctx := context.Background()
	start := make(chan struct{})
	var workers sync.WaitGroup
	const copies, iterations = 4, 128
	run := func(step func() error) {
		workers.Go(func() {
			<-start
			for range iterations {
				if err := step(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for range copies {
		run(func() error {
			_, err := srv.Heartbeat(ctx, &v1.HeartbeatRequest{DeviceId: id, Capability: &v1.DeviceCapability{
				FirmwareVersion: "heartbeat", SupportedFeatures: []string{"heartbeat"},
			}})
			return err
		})
		run(func() error {
			return st.UpdateDeviceCapabilities(id, device.DeviceCapability{
				FirmwareVersion: "direct", SupportedFeatures: []string{"direct"},
			})
		})
		run(func() error {
			allowed, _, reason, err := recheckCommandDelivery(st, id, device.CommandTypeUpdateConfig, "{}")
			if err != nil || !allowed {
				return fmt.Errorf("delivery recheck: allowed=%v reason=%s error=%v", allowed, reason, err)
			}
			snapshot, err := st.GetDevice(id)
			if err != nil {
				return err
			}
			features := snapshot.Capabilities.SupportedFeatures
			if snapshot.CapabilitiesReceivedAt != nil &&
				(len(features) != 1 || features[0] != snapshot.Capabilities.FirmwareVersion) {
				return fmt.Errorf("inconsistent capability snapshot: %+v", snapshot.Capabilities)
			}
			return nil
		})
	}
	close(start)
	workers.Wait()
	final, err := st.GetDevice(id)
	if err != nil || final.Status != device.StatusOnline || final.CapabilitiesReceivedAt == nil {
		t.Fatalf("final heartbeat or capability absent: device=%+v error=%v", final, err)
	}
	t.Logf("workers=%d iterations=%d heartbeats=%d direct_capability_writes=%d rechecks=%d", 3*copies, iterations, copies*iterations, copies*iterations, copies*iterations)
}

// Exercise the Heartbeat and CommandStream handlers from the native P2-02
// regression through the same ordinary and explicitly enabled strict paths.
func TestMockStoreHeartbeatCommandStreams(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	for _, tt := range []struct {
		name   string
		strict bool
	}{
		{"ordinary-default-off", false},
		{"strict-explicit-on", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			st := store.NewMockStore()
			token := strictEnrollmentFixture(t, st)["strict-a"]
			cmd := newStrictCommand(t, st, "strict-a")
			var opts []grpc.ServerOption
			if tt.strict {
				opts, _ = LabEnrollmentOptions(st)
				ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", cmd.DeviceID, "x-device-token", token))
			}
			server := grpc.NewServer(opts...)
			RegisterServices(server, st, NewConnectionManager())
			lis := bufconn.Listen(64 * 1024)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = server.Serve(lis)
			}()
			defer func() { server.Stop(); <-done }()
			conn, err := grpc.NewClient("passthrough:///mockstore-race",
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
					return lis.DialContext(ctx)
				}))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			devices := v1.NewDeviceServiceClient(conn)
			commands := v1.NewCommandServiceClient(conn)
			const writers, iterations = 4, 64
			start := make(chan struct{})
			var heartbeats sync.WaitGroup
			for range writers {
				heartbeats.Go(func() {
					<-start
					for range iterations {
						reply, err := devices.Heartbeat(ctx, &v1.HeartbeatRequest{
							DeviceId: cmd.DeviceID,
							Capability: &v1.DeviceCapability{
								FirmwareVersion: "synthetic-fixture", SupportedFeatures: []string{"inventory_basic"},
							},
						})
						if err != nil || reply.GetServerTime() <= 0 {
							t.Errorf("heartbeat: reply=%v error=%v", reply, err)
							return
						}
					}
				})
			}
			close(start)
			defer heartbeats.Wait()
			stream, err := commands.CommandStream(ctx, &v1.CommandStreamRequest{DeviceId: cmd.DeviceID})
			if err != nil {
				t.Fatal(err)
			}
			got, err := stream.Recv()
			if err != nil || got.GetCommandId() != cmd.CommandID || got.GetCommandType() != cmd.CommandType {
				t.Fatalf("command delivery: command=%v error=%v", got, err)
			}
			headers, err := stream.Header()
			if err != nil || (len(headers.Get("x-deviceops-stream-auth")) > 0) != tt.strict {
				t.Fatalf("strict stream acknowledgment: strict=%v error=%v", tt.strict, err)
			}
			heartbeats.Wait()
			snapshot, err := st.GetDevice(cmd.DeviceID)
			if err != nil || snapshot.Status != device.StatusOnline || snapshot.CapabilitiesReceivedAt == nil ||
				snapshot.Capabilities.FirmwareVersion != "synthetic-fixture" {
				t.Fatalf("stream heartbeat state missing: error=%v", err)
			}
			t.Logf("heartbeats=%d delivered_commands=1 strict=%v", writers*iterations, tt.strict)
		})
	}
}
