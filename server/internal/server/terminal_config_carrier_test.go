package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestTerminalConfigBackendContextError(t *testing.T) {
	active := t.Context()
	canceled, cancel := context.WithCancel(active)
	cancel()
	expired, stop := context.WithDeadline(active, time.Time{})
	defer stop()
	queryCanceled := fmt.Errorf("query: %w", &pq.Error{Code: "57014"})
	for _, tt := range []struct {
		name string
		ctx  context.Context
		err  error
		code codes.Code
	}{
		{"query interrupted by cancellation", canceled, queryCanceled, codes.Canceled},
		{"query interrupted by deadline", expired, queryCanceled, codes.DeadlineExceeded},
		{"server canceled query while context active", active, queryCanceled, codes.Unavailable},
		{"wrapped context error", active, fmt.Errorf("query: %w", context.DeadlineExceeded), codes.DeadlineExceeded},
		{"already mapped cancellation", active, status.Error(codes.Canceled, "canceled"), codes.Canceled},
		{"authority conflict", active, store.ErrTerminalConfigConflict, codes.FailedPrecondition},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := terminalConfigBackendError(tt.ctx, tt.err); status.Code(err) != tt.code {
				t.Fatalf("mapped error = %v, want %s", err, tt.code)
			}
		})
	}
}

type configCarrierEnrollmentFixture struct {
	carrierEnrollmentTestStore
	platform string
	features []string
}

func (s *configCarrierEnrollmentFixture) GetDevice(_ string) (*device.Device, error) {
	now := time.Now()
	dev := &device.Device{ID: c4CarrierTestDevice, Platform: s.platform, CapabilitiesReceivedAt: &now}
	dev.Capabilities.SupportedFeatures = s.features
	return dev, nil
}

type configCarrierBackendFixture struct {
	mu         sync.Mutex
	command    *v1.Command
	generation string
	action     capability.Action
	digest     [32]byte
	finished   chan TerminalConfigDeliveryState
}

func (q *configCarrierBackendFixture) ReserveTerminalConfigCommand(_ context.Context, deviceID, generation string) (*v1.Command, capability.Action, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.generation != "" || q.command.GetDeviceId() != deviceID {
		return nil, "", nil
	}
	q.generation = generation
	return q.command, q.action, nil
}

func (q *configCarrierBackendFixture) FinishTerminalConfigDelivery(ctx context.Context, _, _, _ string, state TerminalConfigDeliveryState) error {
	select {
	case q.finished <- state:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *configCarrierBackendFixture) RecordTerminalConfigReceipt(ctx context.Context, id, generation string, result *v1.CommandResult, digest [32]byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	change, receipt := q.command.GetTerminalConfig(), result.GetTerminalConfig()
	if id != q.command.GetDeviceId() || generation != q.generation || result.GetCommandId() != q.command.GetCommandId() ||
		receipt.GetTaskId() != change.GetTaskId() || receipt.GetAttemptId() != change.GetAttemptId() ||
		receipt.GetSeq() != 1 || receipt.GetPhase() != v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED || receipt.GetObservation().GetParameters() == nil ||
		(q.digest != [32]byte{} && q.digest != digest) {
		return status.Error(codes.FailedPrecondition, "fixture receipt does not match the reserved command")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	q.digest = digest
	return nil
}

func configCarrierInspectCommand() *v1.Command {
	return &v1.Command{DeviceId: c4CarrierTestDevice, CommandId: uuid.NewString(), CommandType: TerminalConfigCommandType,
		TerminalConfig: &v1.TerminalConfigCommand{
			Version: TerminalConfigVersion, TaskId: uuid.NewString(), AttemptId: uuid.NewString(),
			DeadlineUnixMs: time.Now().Add(time.Minute).UnixMilli(),
			Operation: &v1.TerminalConfigCommand_Inspect{Inspect: &v1.ConfigInspect{Target: &v1.ConfigInspect_Parameters{
				Parameters: &v1.ParameterKeys{Keys: []string{"agent_log_level"}},
			}}},
		},
	}
}

func configCarrierTestMetadata(ctx context.Context, id, token, generation string) context.Context {
	md := metadata.Pairs(deviceIDMetadataKey, id, deviceTokenMetadataKey, token)
	if generation != "" {
		md.Set(TerminalConfigGenerationHeader, generation)
	}
	return metadata.NewOutgoingContext(ctx, md)
}

func TestTerminalConfigCarrierMTLSEnrollmentLeaseAndReplay(t *testing.T) {
	st := &configCarrierEnrollmentFixture{carrierEnrollmentTestStore: carrierEnrollmentTestStore{Store: store.NewMockStore()},
		platform: "linux", features: []string{"capability_manifest_v1", "config_runtime_v1", "config_business_file_v1"}}
	st.active.Store(true)
	command := configCarrierInspectCommand()
	queue := &configCarrierBackendFixture{command: command, action: capability.ActionConfigRuntime, finished: make(chan TerminalConfigDeliveryState, 1)}
	c2, err := NewTerminalConfigCarrier(TerminalConfigCarrierConfig{Enrollment: st, Backend: queue, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	carrier := NewDeviceCarrier(nil, c2)
	f := startDeviceCarrierFixture(t, carrier)
	client := v1.NewTerminalConfigServiceClient(f.connect(t))
	t.Cleanup(carrier.Stop)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	auth := configCarrierTestMetadata(ctx, c4CarrierTestDevice, c4CarrierTestToken, "")
	wrongToken := configCarrierTestMetadata(ctx, c4CarrierTestDevice, "wrong-synthetic", "")
	wrongID := configCarrierTestMetadata(ctx, "wrong-device", c4CarrierTestToken, "")
	duplicateTokens := metadata.AppendToOutgoingContext(auth, deviceTokenMetadataKey, c4CarrierTestToken)
	otherTLS := f.client.Clone()
	otherTLS.Certificates = []tls.Certificate{f.issue(t, "wrong-device")}
	other := f
	other.client = otherTLS
	wrongPeer := v1.NewTerminalConfigServiceClient(other.connect(t))
	absent := f
	absent.client = f.client.Clone()
	absent.client.Certificates = nil
	noPeer := v1.NewTerminalConfigServiceClient(absent.connect(t))
	version := uint32(TerminalConfigVersion)
	c4Version := uint32(TerminalFilePullVersion)
	req := &v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice, TerminalConfigVersion: &version}
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		client v1.TerminalConfigServiceClient
		req    *v1.CommandStreamRequest
		code   codes.Code
	}{
		{"wrong-token", wrongToken, client, req, codes.Unauthenticated},
		{"wrong-id", wrongID, client, req, codes.Unauthenticated},
		{"duplicate-token", duplicateTokens, client, req, codes.Unauthenticated},
		{"wrong-uri", auth, wrongPeer, req, codes.PermissionDenied},
		{"no-client-certificate", auth, noPeer, req, codes.Unavailable},
		{"legacy-client", auth, client, &v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice}, codes.FailedPrecondition},
		{"mixed-carrier-version", auth, client, &v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice,
			TerminalConfigVersion: &version, TerminalFilePullVersion: &c4Version}, codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream, err := tc.client.ConfigCommandStream(tc.ctx, tc.req)
			if err == nil {
				_, err = stream.Recv()
			}
			if got := status.Code(err); got != tc.code {
				t.Fatalf("got %s, want %s (%v)", got, tc.code, err)
			}
		})
	}
	open := func() (grpc.ServerStreamingClient[v1.Command], string) {
		stream, err := client.ConfigCommandStream(auth, req)
		if err != nil {
			t.Fatal(err)
		}
		header, err := stream.Header()
		if err != nil {
			t.Fatal(err)
		}
		generation := header.Get(TerminalConfigGenerationHeader)
		if len(generation) != 1 || !validTerminalFileUUID(generation[0]) ||
			len(header.Get(TerminalConfigStreamHeader)) != 1 || header.Get(TerminalConfigStreamHeader)[0] != "v1" {
			t.Fatalf("unexpected configuration lease headers %v", header)
		}
		return stream, generation[0]
	}
	stream, generation := open()
	frame, err := stream.Recv()
	if err != nil || !proto.Equal(command, frame) {
		t.Fatalf("fixture command did not arrive, %v", err)
	}
	if state := carrierWait(t, queue.finished); state != TerminalConfigDeliverySent {
		t.Fatalf("dispatch state %q", state)
	}
	values := []*v1.ParameterPatch{{Key: "agent_log_level", DefinitionRevision: 1, Value: &v1.ParameterPatch_Text{Text: "info"}}}
	digest, err := terminalConfigProjectionSHA256(values)
	if err != nil {
		t.Fatal(err)
	}
	receipt := &v1.CommandResult{DeviceId: c4CarrierTestDevice, CommandId: command.GetCommandId(), ExecutedAt: time.Now().UnixMilli(),
		TerminalConfig: &v1.TerminalConfigReceipt{Version: 1, Seq: 1, TaskId: command.GetTerminalConfig().GetTaskId(),
			AttemptId: command.GetTerminalConfig().GetAttemptId(), Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED,
			Observation: &v1.TerminalConfigObservation{Target: &v1.TerminalConfigObservation_Parameters{
				Parameters: &v1.ParameterProjection{Values: values, ProjectionSha256: digest},
			}}},
	}
	matching := configCarrierTestMetadata(ctx, c4CarrierTestDevice, c4CarrierTestToken, generation)
	for range 2 {
		got, err := client.ReportConfigResult(matching, receipt)
		if err != nil || !got.GetAccepted() {
			t.Fatalf("matching receipt or identical replay rejected: %v", err)
		}
	}
	reissued := f
	reissued.client = f.client.Clone()
	reissued.client.Certificates = []tls.Certificate{f.issue(t, c4CarrierTestDevice)}
	if _, err := v1.NewTerminalConfigServiceClient(reissued.connect(t)).ReportConfigResult(matching, receipt); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("different certificate with the same URI used the active lease: %v", err)
	}
	modified := proto.CloneOf(receipt)
	modified.ExecutedAt++
	if _, err := client.ReportConfigResult(matching, modified); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("conflicting sequence accepted: %v", err)
	}
	modified.TerminalConfig.AttemptId = uuid.NewString()
	if _, err := client.ReportConfigResult(matching, modified); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("different attempt accepted: %v", err)
	}
	replacement, fresh := open()
	if fresh == generation {
		t.Fatal("reconnected stream reused generation")
	}
	if _, err := stream.Recv(); err == nil {
		t.Fatal("original stream did not close")
	}
	if _, err := client.ReportConfigResult(matching, receipt); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("old generation accepted: %v", err)
	}
	st.active.Store(false)
	if _, err := replacement.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("active stream did not observe enrollment revocation: %v", err)
	}
}

func TestTerminalConfigWireAndContentBounds(t *testing.T) {
	command := configCarrierInspectCommand()
	binding := &v1.ConfigBinding{ProfileId: uuid.NewString(), ProfileRevision: 1, Platform: "linux",
		Root: "/opt/vendor", RelativePath: "application.conf", Action: v1.ConfigApplyAction_CONFIG_APPLY_ACTION_REBOOT_REQUIRED}
	file := &v1.FileApply{Binding: binding, Content: bytes.Repeat([]byte{'x'}, TerminalConfigMaxContent),
		ExpectedCurrentSha256: make([]byte, sha256.Size)}
	command.TerminalConfig.Operation = &v1.TerminalConfigCommand_FileApply{FileApply: file}
	target := sha256.Sum256(file.Content)
	file.TargetSha256 = target[:]
	check := func(code codes.Code) {
		t.Helper()
		if err := validateTerminalConfigCommand(command, c4CarrierTestDevice, capability.ActionConfigBusinessFile, time.Now()); status.Code(err) != code {
			t.Fatalf("file command verdict = %v, want %v", err, code)
		}
	}
	check(codes.OK)
	file.Content = append(file.Content, 'x')
	check(codes.ResourceExhausted)
	file.Content = file.Content[:TerminalConfigMaxContent]
	file.TargetSha256[0] ^= 1
	check(codes.InvalidArgument)
	file.TargetSha256[0] ^= 1
	binding.RelativePath = "../application.conf"
	check(codes.InvalidArgument)
	binding.RelativePath = "application.conf"
	binding.Action = v1.ConfigApplyAction_CONFIG_APPLY_ACTION_SERVICE_RESTART
	binding.ServiceId = "device-agent.service"
	check(codes.InvalidArgument)

	receipt := &v1.CommandResult{DeviceId: c4CarrierTestDevice, CommandId: command.GetCommandId(), TerminalConfig: &v1.TerminalConfigReceipt{
		Version: 1, Seq: 1, TaskId: command.TerminalConfig.TaskId, AttemptId: command.TerminalConfig.AttemptId,
		Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED,
		Observation: &v1.TerminalConfigObservation{Target: &v1.TerminalConfigObservation_File{File: &v1.ConfigFileObservation{
			Exists: true, SizeBytes: 12, State: v1.ConfigFileState_CONFIG_FILE_STATE_AVAILABLE, Sha256: make([]byte, sha256.Size),
		}}},
	}}
	if err := validateTerminalConfigResult(receipt); err != nil {
		t.Fatal(err)
	}
	encoded, err := proto.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var decoded v1.CommandResult
	if err := (terminalConfigProtoCodec{}).Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	encoded = protowire.AppendString(protowire.AppendTag(encoded, 2, protowire.BytesType), c4CarrierTestDevice)
	if err := (terminalConfigProtoCodec{}).Unmarshal(encoded, &decoded); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("duplicate target accepted: %v", err)
	}
	fileObservation := receipt.TerminalConfig.Observation.GetFile()
	fileObservation.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 11, protowire.BytesType), "synthetic-extra"))
	if err := validateTerminalConfigResult(receipt); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unregistered file observation field accepted: %v", err)
	}
	receipt.TerminalConfig.Observation = nil
	receipt.TerminalConfig.Phase = v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED
	receipt.TerminalConfig.TargetSha256 = bytes.Repeat([]byte{0x1a}, sha256.Size)
	receipt.TerminalConfig.ObservedSha256 = bytes.Repeat([]byte{0x2b}, sha256.Size)
	if err := validateTerminalConfigResult(receipt); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("applied receipt accepted with different readback: %v", err)
	}
	receipt.TerminalConfig.ObservedSha256 = bytes.Clone(receipt.TerminalConfig.TargetSha256)
	if err := validateTerminalConfigResult(receipt); err != nil {
		t.Fatalf("applied receipt rejected with matching readback: %v", err)
	}
}
