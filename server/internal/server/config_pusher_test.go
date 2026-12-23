package server

import (
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc/metadata"
)

func TestP2PConfigPusherPushesChangedConfig(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	mock := store.NewMockStore()
	if err := mock.SetP2PConfig(context.Background(), store.P2PConfig{
		SeedingTTLSeconds:      7200,
		MaxShareRatio:          1.5,
		CellularSeedingEnabled: true,
		MaxUploadKbps:          128,
	}); err != nil {
		t.Fatalf("SetP2PConfig() error = %v", err)
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("DEV-001", stream)
	if err := mock.UpdateDeviceCapabilities("DEV-001", device.DeviceCapability{
		SupportedFeatures: []string{p2pConfigCapability},
	}); err != nil {
		t.Fatalf("UpdateDeviceCapabilities() error = %v", err)
	}

	pusher := NewP2PConfigPusher(mock, cm, time.Hour)
	pusher.pushIfChanged(context.Background())

	if len(stream.commands) != 1 {
		t.Fatalf("captured commands = %d, want 1", len(stream.commands))
	}
	cmd := stream.commands[0]
	if cmd.CommandType != "update_config" || cmd.DeviceId != "DEV-001" {
		t.Fatalf("command = %+v", cmd)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(cmd.PayloadJson), &payload); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	if payload["kind"] != "p2p_seeding" ||
		payload["seeding_ttl_seconds"].(float64) != 7200 ||
		payload["max_share_ratio"].(float64) != 1.5 ||
		payload["cellular_seeding_enabled"].(bool) != true ||
		payload["max_upload_kbps"].(float64) != 128 ||
		payload["p2p_enabled"].(bool) != true ||
		payload["seeding_enabled"].(bool) != true ||
		payload["max_upload_peers"].(float64) != 4 ||
		payload["lan_upload_enabled"].(bool) != true ||
		payload["wan_upload_enabled"].(bool) != false ||
		payload["cellular_download_enabled"].(bool) != true ||
		payload["min_file_size_mb_for_p2p"].(float64) != 10 {
		t.Fatalf("payload = %+v", payload)
	}

	pusher.pushIfChanged(context.Background())
	if len(stream.commands) != 1 {
		t.Fatalf("unchanged config pushed again, commands = %d", len(stream.commands))
	}
}

func TestP2PConfigPusherResolvesPerDeviceAndPushesOnlyChangedEffectiveConfig(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	ctx := context.Background()
	mock := store.NewMockStore()
	if err := mock.SetP2PConfig(ctx, store.P2PConfig{
		SeedingTTLSeconds:      7200,
		MaxShareRatio:          1.0,
		CellularSeedingEnabled: false,
		MaxUploadKbps:          64,
	}); err != nil {
		t.Fatalf("SetP2PConfig() error = %v", err)
	}
	if err := mock.UpsertLabelKey(ctx, store.LabelKey{Key: "site", Kind: store.LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey() error = %v", err)
	}
	if err := mock.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "A"}); err != nil {
		t.Fatalf("UpsertDeviceLabel(DEV-001) error = %v", err)
	}
	if err := mock.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: "DEV-002", Key: "site", Value: "B"}); err != nil {
		t.Fatalf("UpsertDeviceLabel(DEV-002) error = %v", err)
	}
	sitePolicy, err := mock.CreateP2PPolicy(ctx, store.P2PPolicy{
		Name:     "site-a",
		Priority: 10,
		Network:  "any",
		Enabled:  true,
		Config: store.NullableP2PConfig{
			SeedingTTLSeconds: intPtr(3600),
		},
		Selectors: []store.P2PPolicySelector{{Key: "site", Value: "A"}},
	})
	if err != nil {
		t.Fatalf("CreateP2PPolicy() error = %v", err)
	}

	cm := NewConnectionManager()
	streamA := &captureCommandStream{ctx: ctx}
	streamB := &captureCommandStream{ctx: ctx}
	cm.Register("DEV-001", streamA)
	cm.Register("DEV-002", streamB)
	for _, deviceID := range []string{"DEV-001", "DEV-002"} {
		if err := mock.UpdateDeviceCapabilities(deviceID, device.DeviceCapability{
			SupportedFeatures: []string{p2pConfigCapability},
		}); err != nil {
			t.Fatalf("UpdateDeviceCapabilities(%s) error = %v", deviceID, err)
		}
	}

	pusher := NewP2PConfigPusher(mock, cm, time.Hour)
	pusher.pushIfChanged(ctx)
	if len(streamA.commands) != 1 || len(streamB.commands) != 1 {
		t.Fatalf("first push commands A=%d B=%d, want 1/1", len(streamA.commands), len(streamB.commands))
	}
	if got := payloadTTL(t, streamA.commands[0]); got != 3600 {
		t.Fatalf("DEV-001 ttl = %d, want 3600", got)
	}
	if got := payloadTTL(t, streamB.commands[0]); got != 7200 {
		t.Fatalf("DEV-002 ttl = %d, want 7200", got)
	}

	sitePolicy.Config.SeedingTTLSeconds = intPtr(1800)
	if _, err := mock.UpdateP2PPolicy(ctx, sitePolicy); err != nil {
		t.Fatalf("UpdateP2PPolicy() error = %v", err)
	}
	pusher.pushIfChanged(ctx)
	if len(streamA.commands) != 2 {
		t.Fatalf("changed DEV-001 commands = %d, want 2", len(streamA.commands))
	}
	if len(streamB.commands) != 1 {
		t.Fatalf("unchanged DEV-002 commands = %d, want 1", len(streamB.commands))
	}
	if got := payloadTTL(t, streamA.commands[1]); got != 1800 {
		t.Fatalf("DEV-001 updated ttl = %d, want 1800", got)
	}
}

func TestP2PConfigPusherSkipsWindowsWithoutCapability(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	ctx := context.Background()
	mock := store.NewMockStore()
	deviceStore := &p2pDeviceStore{
		MockStore: mock,
		devices: map[string]*device.Device{
			"DEV-001": {ID: "DEV-001", Type: "Windows 10"},
		},
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: ctx}
	cm.Register("DEV-001", stream)

	pusher := NewP2PConfigPusher(deviceStore, cm, time.Hour)
	pusher.pushIfChanged(ctx)

	if len(stream.commands) != 0 {
		t.Fatalf("Windows without %q received %d commands, want 0", p2pConfigCapability, len(stream.commands))
	}
}

func TestP2PConfigPusherAllowsWindowsWithExplicitCapability(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	mock := store.NewMockStore()
	deviceStore := &p2pDeviceStore{
		MockStore: mock,
		devices: map[string]*device.Device{
			"DEV-001": {
				ID:       "DEV-001",
				Type:     "win",
				Platform: "windows",
				Capabilities: device.DeviceCapability{
					SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureP2PConfig)},
				},
				CapabilitiesReceivedAt: &now,
			},
		},
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: ctx}
	cm.Register("DEV-001", stream)

	pusher := NewP2PConfigPusher(deviceStore, cm, time.Hour)
	pusher.pushIfChanged(ctx)

	if len(stream.commands) != 1 {
		t.Fatalf("Windows with %q received %d commands, want 1", p2pConfigCapability, len(stream.commands))
	}
}

func TestSupportsP2PConfigPushKeepsNonWindowsLegacyBehavior(t *testing.T) {
	for _, platform := range []string{"android", "linux", ""} {
		t.Run(platform, func(t *testing.T) {
			if !supportsP2PConfigPush(&device.Device{Type: platform}) {
				t.Fatalf("platform %q should keep legacy P2P config push behavior", platform)
			}
		})
	}
}

func TestSupportsP2PConfigPushUsesCanonicalPlatformBeforeLegacyType(t *testing.T) {
	dev := &device.Device{Platform: "windows", Type: "desktop"}
	if supportsP2PConfigPush(dev) {
		t.Fatal("canonical Windows platform without explicit p2p_config must remain blocked")
	}
}

func payloadTTL(t *testing.T, cmd *v1.Command) int {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(cmd.PayloadJson), &payload); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	return int(payload["seeding_ttl_seconds"].(float64))
}

func intPtr(v int) *int { return &v }

type captureCommandStream struct {
	ctx      context.Context
	commands []*v1.Command
}

type p2pDeviceStore struct {
	*store.MockStore
	devices map[string]*device.Device
}

func (s *p2pDeviceStore) GetDevice(id string) (*device.Device, error) {
	if dev, ok := s.devices[id]; ok {
		return dev, nil
	}
	dev, err := s.MockStore.GetDevice(id)
	if err != nil {
		return nil, err
	}
	copy := *dev
	if copy.Platform == "" {
		copy.Platform = "android"
	}
	return &copy, nil
}

func (s *captureCommandStream) Send(cmd *v1.Command) error {
	s.commands = append(s.commands, cmd)
	return nil
}

func (s *captureCommandStream) SetHeader(metadata.MD) error  { return nil }
func (s *captureCommandStream) SendHeader(metadata.MD) error { return nil }
func (s *captureCommandStream) SetTrailer(metadata.MD)       {}
func (s *captureCommandStream) Context() context.Context     { return s.ctx }
func (s *captureCommandStream) SendMsg(any) error            { return nil }
func (s *captureCommandStream) RecvMsg(any) error            { return io.EOF }
