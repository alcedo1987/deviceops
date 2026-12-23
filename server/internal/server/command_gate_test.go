package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type commandGateStore struct {
	*store.MockStore
	dev            device.Device
	getDeviceErr   error
	getDeviceCalls int
}

type stalePendingReleaseStore struct {
	*releasePushStore
	stale device.Command
}

func (s *stalePendingReleaseStore) GetPendingCommands(deviceID string) ([]device.Command, error) {
	if s.stale.DeviceID == deviceID {
		return []device.Command{s.stale}, nil
	}
	return nil, nil
}

type durableCarrierReadErrorStore struct {
	*releasePushStore
	err error
}

func (s *durableCarrierReadErrorStore) GetCommand(string) (*device.Command, error) {
	return nil, s.err
}

func (s *commandGateStore) GetDevice(id string) (*device.Device, error) {
	s.getDeviceCalls++
	if s.getDeviceErr != nil {
		return nil, s.getDeviceErr
	}
	if id == s.dev.ID {
		copy := s.dev
		return &copy, nil
	}
	return s.MockStore.GetDevice(id)
}

func TestRecheckFaultKeepsCommandRetryableAcrossDeliveryPaths(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := &commandGateStore{
		MockStore:    store.NewMockStore(),
		dev:          freshManifestDevice("gate-fault", string(capability.FeatureCommandReboot)),
		getDeviceErr: errors.New("temporary device read failure"),
	}
	pending := device.Command{
		ID: "fault-pending", CommandID: "fault-pending-uuid", DeviceID: "gate-fault",
		CommandType: device.CommandTypeReboot, Status: device.CommandStatusPending,
	}
	if err := st.CreateCommand(pending); err != nil {
		t.Fatal(err)
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("gate-fault", stream)

	direct := NewDeviceGRPCServer(st, cm)
	resp, err := direct.PushCommand(context.Background(), &v1.Command{
		DeviceId: "gate-fault", CommandId: pending.CommandID, CommandType: pending.CommandType,
	})
	if err != nil || resp.Accepted || resp.Message != "CAPABILITY_RECHECK_FAILED" {
		t.Fatalf("direct recheck fault response=%+v err=%v", resp, err)
	}
	commandServer := NewCommandGRPCServer(st, cm)
	if !commandServer.pushCommand("gate-fault", pending, stream) {
		t.Fatal("recheck fault must preserve stream for a later retry")
	}
	commander := NewGRPCCommander(st, cm)
	if commander.SendCommand("gate-fault", pending) {
		t.Fatal("commander must not send when capability facts cannot be read")
	}
	pollReq := httptest.NewRequest(http.MethodGet, "/api/v1/devices/gate-fault/poll", nil)
	pollRR := httptest.NewRecorder()
	SetupRouter(NewServer(st, nil, "")).ServeHTTP(pollRR, pollReq)
	if pollRR.Code != http.StatusOK {
		t.Fatalf("poll fault status=%d body=%s", pollRR.Code, pollRR.Body.String())
	}
	var pollOut PollResponse
	if err := json.NewDecoder(pollRR.Body).Decode(&pollOut); err != nil || len(pollOut.Commands) != 0 {
		t.Fatalf("poll fault response=%+v err=%v", pollOut, err)
	}
	got, err := st.GetCommand(pending.ID)
	if err != nil || got.Status != device.CommandStatusPending || got.ResultMessage != "" {
		t.Fatalf("fault terminalized command: got=%+v err=%v", got, err)
	}
	if len(stream.commands) != 0 {
		t.Fatalf("faulting recheck sent %d commands", len(stream.commands))
	}
}

func TestInvalidPolicyConfigKeepsPendingCommandRetryable(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, "invalid-mode")
	st := &commandGateStore{
		MockStore: store.NewMockStore(),
		dev:       freshManifestDevice("gate-config-fault", string(capability.FeatureCommandReboot)),
	}
	pending := device.Command{
		ID: "config-fault-pending", CommandID: "config-fault-pending-uuid", DeviceID: "gate-config-fault",
		CommandType: device.CommandTypeReboot, Status: device.CommandStatusPending,
	}
	if err := st.CreateCommand(pending); err != nil {
		t.Fatal(err)
	}
	stream := &captureCommandStream{ctx: context.Background()}
	if !NewCommandGRPCServer(st, NewConnectionManager()).pushCommand(pending.DeviceID, pending, stream) {
		t.Fatal("policy config fault must preserve stream for a later retry")
	}
	got, err := st.GetCommand(pending.ID)
	if err != nil || got.Status != device.CommandStatusPending || len(stream.commands) != 0 {
		t.Fatalf("config fault changed delivery state: got=%+v sent=%d err=%v", got, len(stream.commands), err)
	}
}

func TestConditionalRejectionPreservesTerminalStates(t *testing.T) {
	st := store.NewMockStore()
	cases := []struct {
		name       string
		status     string
		transition bool
	}{
		{name: "pending", status: device.CommandStatusPending, transition: true},
		{name: "sent", status: device.CommandStatusSent, transition: true},
		{name: "completed", status: device.CommandStatusCompleted, transition: false},
		{name: "failed", status: device.CommandStatusFailed, transition: false},
		{name: "timeout", status: device.CommandStatusTimeout, transition: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := device.Command{
				ID: "cas-" + tc.name, CommandID: "cas-uuid-" + tc.name,
				DeviceID: "gate-cas", CommandType: device.CommandTypeReboot, Status: tc.status,
			}
			if err := st.CreateCommand(cmd); err != nil {
				t.Fatal(err)
			}
			transitioned, err := st.RejectCommandIfDeliverable(cmd.ID, cmd.CommandID, capability.ReasonFeatureMissing)
			if err != nil || transitioned != tc.transition {
				t.Fatalf("transitioned=%v err=%v, want %v", transitioned, err, tc.transition)
			}
			got, err := st.GetCommand(cmd.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantStatus := tc.status
			if tc.transition {
				wantStatus = device.CommandStatusRejected
			}
			if got.Status != wantStatus {
				t.Fatalf("status=%s, want %s", got.Status, wantStatus)
			}
		})
	}
}

func TestPolicyDenyUsesCASForCommanderAndDirectPush(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := &commandGateStore{MockStore: store.NewMockStore(), dev: freshManifestDevice("gate-cas-delivery")}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("gate-cas-delivery", stream)

	pending := device.Command{
		ID: "commander-deny", CommandID: "commander-deny-uuid", DeviceID: "gate-cas-delivery",
		CommandType: device.CommandTypeReboot, Status: device.CommandStatusPending,
	}
	completed := device.Command{
		ID: "direct-terminal", CommandID: "direct-terminal-uuid", DeviceID: "gate-cas-delivery",
		CommandType: device.CommandTypeReboot, Status: device.CommandStatusCompleted,
	}
	if err := st.CreateCommand(pending); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCommand(completed); err != nil {
		t.Fatal(err)
	}
	if NewGRPCCommander(st, cm).SendCommand(pending.DeviceID, pending) {
		t.Fatal("denied commander command was sent")
	}
	resp, err := NewDeviceGRPCServer(st, cm).PushCommand(context.Background(), &v1.Command{
		DeviceId: completed.DeviceID, CommandId: completed.CommandID, CommandType: completed.CommandType,
	})
	if err != nil || resp.Accepted || resp.Message != capability.ReasonFeatureMissing {
		t.Fatalf("direct deny response=%+v err=%v", resp, err)
	}
	gotPending, _ := st.GetCommand(pending.ID)
	gotCompleted, _ := st.GetCommand(completed.ID)
	if gotPending.Status != device.CommandStatusRejected {
		t.Fatalf("pending status=%s, want rejected", gotPending.Status)
	}
	if gotCompleted.Status != device.CommandStatusCompleted {
		t.Fatalf("completed status overwritten to %s", gotCompleted.Status)
	}
	if len(stream.commands) != 0 {
		t.Fatalf("policy deny sent %d commands", len(stream.commands))
	}
}

func TestSpecializedDeliveryUsesLifecycleFacts(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := &commandGateStore{MockStore: store.NewMockStore(), dev: freshManifestDevice("gate-specialized", string(capability.FeatureReleaseDownload))}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("gate-specialized", stream)
	cmd := device.Command{
		ID: "specialized-id", CommandID: "specialized-uuid", DeviceID: "gate-specialized",
		CommandType: "download_ready", PayloadJSON: `{}`, Status: device.CommandStatusPending,
	}
	if !NewGRPCCommander(st, cm).SendCommand(cmd.DeviceID, cmd) {
		t.Fatal("specialized commander behavior changed by S2 gate")
	}
	resp, err := NewDeviceGRPCServer(st, cm).PushCommand(context.Background(), &v1.Command{
		DeviceId: cmd.DeviceID, CommandId: "specialized-direct", CommandType: cmd.CommandType, PayloadJson: `{}`,
	})
	if err != nil || !resp.Accepted {
		t.Fatalf("specialized direct push response=%+v err=%v", resp, err)
	}
	if st.getDeviceCalls != 2 {
		t.Fatalf("specialized path read device facts %d times, want 2", st.getDeviceCalls)
	}
	if len(stream.commands) != 2 {
		t.Fatalf("specialized commands sent=%d, want 2", len(stream.commands))
	}
}

func TestSpecializedDeliveryDenyRejectsBeforeSend(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := newReleasePushStore(1, []string{"gate-release-deny"})
	dev := freshManifestDevice("gate-release-deny")
	st.facts = map[string]*device.Device{"gate-release-deny": &dev}
	cmd := device.Command{
		ID: "release-deny-id", CommandID: "release-deny-uuid", DeviceID: "gate-release-deny",
		CommandType: "download_ready", PayloadJSON: `{"batch_id":"batch-1"}`, Status: device.CommandStatusPending,
	}
	if err := st.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	if err := st.MockStore.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register(cmd.DeviceID, stream)
	if NewGRPCCommander(st, cm).SendCommand(cmd.DeviceID, cmd) {
		t.Fatal("unsupported release command was sent")
	}
	got, err := st.MockStore.GetCommand(cmd.ID)
	if err != nil || got.Status != device.CommandStatusRejected || got.ResultMessage != capability.ReasonFeatureMissing {
		t.Fatalf("release command=%+v err=%v, want rejected/%s", got, err, capability.ReasonFeatureMissing)
	}
	if len(stream.commands) != 0 {
		t.Fatalf("unsupported release sent %d commands", len(stream.commands))
	}
}

func newDeniedReleaseCarrierFixture(t *testing.T) (*releasePushStore, device.Command, *ConnectionManager, *captureCommandStream) {
	t.Helper()
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := newReleasePushStore(1, []string{"dev-1"})
	denied := freshManifestDevice("dev-1")
	st.facts = map[string]*device.Device{"dev-1": &denied}
	cmd := device.Command{
		ID: "terminal-command", CommandID: "terminal-command-uuid", DeviceID: "dev-1",
		CommandType: "download_ready", PayloadJSON: `{"batch_id":"batch-1"}`, Status: device.CommandStatusPending,
	}
	if err := st.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	if err := st.MockStore.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("dev-1", stream)
	if got := NewGRPCCommander(st, cm).SendCommandResult("dev-1", cmd); got.Status != store.CommandDeliveryPolicyDenied {
		t.Fatalf("initial deny result=%+v", got)
	}
	allowed := freshManifestDevice("dev-1", string(capability.FeatureReleaseDownload))
	st.facts["dev-1"] = &allowed
	return st, cmd, cm, stream
}

func TestDeniedReleaseCarrierCannotResendAfterCapabilityRecovery(t *testing.T) {
	t.Run("commander", func(t *testing.T) {
		st, cmd, cm, stream := newDeniedReleaseCarrierFixture(t)
		got := NewGRPCCommander(st, cm).SendCommandResult(cmd.DeviceID, cmd)
		if got.Status != store.CommandDeliveryPolicyDenied || got.Reason != capability.ReasonFeatureMissing || len(stream.commands) != 0 {
			t.Fatalf("result=%+v sent=%d", got, len(stream.commands))
		}
	})

	t.Run("command_stream_stale_snapshot", func(t *testing.T) {
		st, cmd, cm, stream := newDeniedReleaseCarrierFixture(t)
		if !NewCommandGRPCServer(st, cm).pushCommand(cmd.DeviceID, cmd, stream) || len(stream.commands) != 0 {
			t.Fatalf("stale stream carrier sent=%d", len(stream.commands))
		}
	})

	t.Run("http_poll_stale_snapshot", func(t *testing.T) {
		base, cmd, _, stream := newDeniedReleaseCarrierFixture(t)
		st := &stalePendingReleaseStore{releasePushStore: base, stale: cmd}
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/dev-1/poll", nil)
		SetupRouter(NewServer(st, nil, "")).ServeHTTP(rr, req)
		var out PollResponse
		if err := json.NewDecoder(bytes.NewReader(rr.Body.Bytes())).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if rr.Code != http.StatusOK || len(out.Commands) != 0 || len(stream.commands) != 0 {
			t.Fatalf("poll=%d commands=%+v sent=%d", rr.Code, out.Commands, len(stream.commands))
		}
	})

	t.Run("direct_grpc_persisted_uuid", func(t *testing.T) {
		st, cmd, cm, stream := newDeniedReleaseCarrierFixture(t)
		resp, err := NewDeviceGRPCServer(st, cm).PushCommand(context.Background(), &v1.Command{
			DeviceId: cmd.DeviceID, CommandId: cmd.CommandID, CommandType: cmd.CommandType, PayloadJson: cmd.PayloadJSON,
		})
		if err != nil || resp.Accepted || resp.Message != capability.ReasonFeatureMissing || len(stream.commands) != 0 {
			t.Fatalf("response=%+v err=%v sent=%d", resp, err, len(stream.commands))
		}
	})
}

func TestDirectReleaseWithoutPersistedCommandHonorsDurableState(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	t.Run("pending_release_sends", func(t *testing.T) {
		st := newReleasePushStore(1, []string{"dev-1"})
		allowed := freshManifestDevice("dev-1", string(capability.FeatureReleaseDownload))
		st.facts = map[string]*device.Device{"dev-1": &allowed}
		cm := NewConnectionManager()
		stream := &captureCommandStream{ctx: context.Background()}
		cm.Register("dev-1", stream)
		resp, err := NewDeviceGRPCServer(st, cm).PushCommand(context.Background(), &v1.Command{
			DeviceId: "dev-1", CommandId: "direct-no-row", CommandType: "download_ready", PayloadJson: `{"batch_id":"batch-1"}`,
		})
		if err != nil || !resp.Accepted || len(stream.commands) != 1 {
			t.Fatalf("response=%+v err=%v sent=%d", resp, err, len(stream.commands))
		}
	})

	t.Run("terminal_release_does_not_resend", func(t *testing.T) {
		st := newReleasePushStore(1, []string{"dev-1"})
		denied := freshManifestDevice("dev-1")
		st.facts = map[string]*device.Device{"dev-1": &denied}
		cm := NewConnectionManager()
		stream := &captureCommandStream{ctx: context.Background()}
		cm.Register("dev-1", stream)
		req := &v1.Command{DeviceId: "dev-1", CommandId: "direct-no-row", CommandType: "download_ready", PayloadJson: `{"batch_id":"batch-1"}`}
		server := NewDeviceGRPCServer(st, cm)
		first, err := server.PushCommand(context.Background(), req)
		if err != nil || first.Accepted || first.Message != capability.ReasonFeatureMissing {
			t.Fatalf("initial deny=%+v err=%v", first, err)
		}
		allowed := freshManifestDevice("dev-1", string(capability.FeatureReleaseDownload))
		st.facts["dev-1"] = &allowed
		second, err := server.PushCommand(context.Background(), req)
		if err != nil || second.Accepted || second.Message != capability.ReasonFeatureMissing || len(stream.commands) != 0 {
			t.Fatalf("replay=%+v err=%v sent=%d", second, err, len(stream.commands))
		}
	})
}

func TestDurableCarrierReadErrorKeepsReleaseCommandRetryable(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	base := newReleasePushStore(1, []string{"dev-1"})
	allowed := freshManifestDevice("dev-1", string(capability.FeatureReleaseDownload))
	base.facts = map[string]*device.Device{"dev-1": &allowed}
	cmd := device.Command{
		ID: "pending-command", CommandID: "pending-command-uuid", DeviceID: "dev-1",
		CommandType: "download_ready", PayloadJSON: `{"batch_id":"batch-1"}`, Status: device.CommandStatusPending,
	}
	if err := base.MockStore.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	st := &durableCarrierReadErrorStore{releasePushStore: base, err: errors.New("temporary command read failure")}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("dev-1", stream)
	got := NewGRPCCommander(st, cm).SendCommandResult("dev-1", cmd)
	persisted, err := base.MockStore.GetCommand(cmd.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.CommandDeliveryInternalError || persisted.Status != device.CommandStatusPending || len(stream.commands) != 0 {
		t.Fatalf("result=%+v command=%s sent=%d", got, persisted.Status, len(stream.commands))
	}
}

func freshManifestDevice(id string, features ...string) device.Device {
	now := time.Now()
	all := append([]string{string(capability.FeatureManifestV1)}, features...)
	return device.Device{
		ID: id, Name: id, Status: device.StatusOnline, Platform: "android",
		Capabilities:           device.DeviceCapability{SupportedFeatures: all},
		CapabilitiesReceivedAt: &now,
	}
}

func TestRebootHTTPCannotFallBackToSyntheticCommandStore(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	st := &commandGateStore{MockStore: store.NewMockStore(), dev: freshManifestDevice("gate-http")}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(st, nil, ""))))
	defer ts.Close()

	status, out := postJSON(t, ts, "/api/v1/ops/devices/gate-http/reboot", map[string]any{"force": true})
	if status != http.StatusUnauthorized {
		t.Fatalf("reboot preflight = %d %+v", status, out)
	}
	commands, err := st.ListCommands(device.CommandFilters{DeviceID: "gate-http"})
	if err != nil || len(commands) != 0 {
		t.Fatalf("denied preflight created commands: count=%d err=%v", len(commands), err)
	}
}

func TestDirectPushAndPendingReplayRejectBeforeSend(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := &commandGateStore{MockStore: store.NewMockStore(), dev: freshManifestDevice("gate-stream")}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("gate-stream", stream)

	direct := NewDeviceGRPCServer(st, cm)
	resp, err := direct.PushCommand(context.Background(), &v1.Command{
		DeviceId: "gate-stream", CommandId: "direct-missing", CommandType: device.CommandTypeReboot,
	})
	if err != nil || resp.Accepted || resp.Message != capability.ReasonFeatureMissing || len(stream.commands) != 0 {
		t.Fatalf("direct push bypassed gate: resp=%+v err=%v sent=%d", resp, err, len(stream.commands))
	}

	pending := device.Command{
		ID: "pending-config", CommandID: "pending-config-uuid", DeviceID: "gate-stream",
		CommandType: device.CommandTypeUpdateConfig, Status: device.CommandStatusPending,
	}
	if err := st.CreateCommand(pending); err != nil {
		t.Fatal(err)
	}
	commandServer := NewCommandGRPCServer(st, cm)
	if !commandServer.pushCommand("gate-stream", pending, stream) {
		t.Fatal("capability rejection must skip command without closing stream")
	}
	if len(stream.commands) != 0 {
		t.Fatalf("rejected pending command was sent: %d", len(stream.commands))
	}
	got, err := st.GetCommand(pending.ID)
	if err != nil || got.Status != device.CommandStatusRejected || got.ResultMessage != capability.ReasonFeatureMissing {
		t.Fatalf("pending terminal reject = %+v err=%v", got, err)
	}
}

func TestHTTPPollRejectsPendingAndSpecializedRemainsForS3(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := &commandGateStore{MockStore: store.NewMockStore(), dev: freshManifestDevice("gate-poll", string(capability.FeatureReleaseDownload))}
	rejected := device.Command{
		ID: "poll-config", CommandID: "poll-config-uuid", DeviceID: "gate-poll",
		CommandType: device.CommandTypeUpdateConfig, Status: device.CommandStatusPending,
	}
	specialized := device.Command{
		ID: "poll-release", CommandID: "poll-release-uuid", DeviceID: "gate-poll",
		CommandType: "download_ready", PayloadJSON: `{}`, Status: device.CommandStatusPending,
	}
	if err := st.CreateCommand(rejected); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCommand(specialized); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/gate-poll/poll", nil)
	rr := httptest.NewRecorder()
	SetupRouter(NewServer(st, nil, "")).ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("poll status=%d body=%s", rr.Code, rr.Body.String())
	}
	var out PollResponse
	if err := json.NewDecoder(bytes.NewReader(rr.Body.Bytes())).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Commands) != 1 || out.Commands[0].CommandID != specialized.CommandID {
		t.Fatalf("poll commands=%+v, want only S3-specialized command", out.Commands)
	}
	got, err := st.GetCommand(rejected.ID)
	if err != nil || got.Status != device.CommandStatusRejected || got.ResultMessage != capability.ReasonFeatureMissing {
		t.Fatalf("poll terminal reject = %+v err=%v", got, err)
	}
}
