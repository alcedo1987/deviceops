package server

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestTerminalConfigReadOnlyInspectLiveLeaseAndAuthority(t *testing.T) {
	backend := &configCarrierEnrollmentFixture{carrierEnrollmentTestStore: carrierEnrollmentTestStore{Store: store.NewMockStore()},
		platform: "linux", features: []string{"capability_manifest_v1", "config_runtime_v1"}}
	backend.active.Store(true)
	carrier, err := NewTerminalConfigCarrier(TerminalConfigCarrierConfig{Enrollment: backend, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	router := NewDeviceCarrier(nil, carrier)
	fixture := startDeviceCarrierFixture(t, router)
	client := v1.NewTerminalConfigServiceClient(fixture.connect(t))
	t.Cleanup(router.Stop)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	auth := configCarrierTestMetadata(ctx, c4CarrierTestDevice, c4CarrierTestToken, "")
	stream, err := client.ConfigCommandStream(auth, &v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice,
		TerminalConfigVersion: proto.Uint32(TerminalConfigVersion)})
	if err != nil {
		t.Fatal(err)
	}
	header, err := stream.Header()
	if err != nil {
		t.Fatal(err)
	}
	generation := header.Get(TerminalConfigGenerationHeader)[0]
	params := &v1.ConfigInspect{Target: &v1.ConfigInspect_Parameters{
		Parameters: &v1.ParameterKeys{Keys: []string{"agent_log_level"}}}}
	const action = capability.ActionConfigRuntime
	if err := carrier.Preflight(ctx, c4CarrierTestDevice, action); err != nil {
		t.Fatal(err)
	}
	denied := errors.New("marks revoked synthetic browser authority")
	if got, err := carrier.Inspect(ctx, c4CarrierTestDevice, action, params, func(context.Context) error { return denied }); !errors.Is(err, denied) || got != nil {
		t.Fatalf("inspect bypassed fresh authority: %v", err)
	}
	checked := &atomic.Int32{}
	result := make(chan terminalConfigReadResult, 1)
	go func() {
		receipt, err := carrier.Inspect(ctx, c4CarrierTestDevice, action, params, func(context.Context) error {
			checked.Add(1)
			return nil
		})
		result <- terminalConfigReadResult{receipt: receipt, err: err}
	}()
	command, err := stream.Recv()
	if err != nil || !proto.Equal(command.GetTerminalConfig().GetInspect(), params) || checked.Load() != 1 {
		t.Fatalf("authorized read command did not arrive: %v", err)
	}
	change := command.GetTerminalConfig()
	if command.GetIssuedAt() <= 0 || command.GetIssuedAt() >= change.GetDeadlineUnixMs() ||
		!validTerminalFileUUID(command.GetCommandId()) || !validTerminalFileUUID(change.GetTaskId()) || !validTerminalFileUUID(change.GetAttemptId()) {
		t.Fatal("inspect omitted a bounded, independently identified challenge")
	}
	values := []*v1.ParameterPatch{{Key: "agent_log_level", DefinitionRevision: 1, Value: &v1.ParameterPatch_Text{Text: "warn"}}}
	digest, err := terminalConfigProjectionSHA256(values)
	if err != nil {
		t.Fatal(err)
	}
	receipt := &v1.TerminalConfigReceipt{
		Version: TerminalConfigVersion, Seq: 1, TaskId: change.GetTaskId(), AttemptId: change.GetAttemptId(),
		Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED,
		Observation: &v1.TerminalConfigObservation{Target: &v1.TerminalConfigObservation_Parameters{
			Parameters: &v1.ParameterProjection{Values: values, ProjectionSha256: digest},
		}},
	}
	report := &v1.CommandResult{DeviceId: c4CarrierTestDevice, CommandId: command.GetCommandId(), TerminalConfig: receipt}
	stale := configCarrierTestMetadata(ctx, c4CarrierTestDevice, c4CarrierTestToken, uuid.NewString())
	if _, err := client.ReportConfigResult(stale, report); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("stale observation lease accepted: %v", err)
	}
	current := configCarrierTestMetadata(ctx, c4CarrierTestDevice, c4CarrierTestToken, generation)
	wrong := proto.CloneOf(report)
	wrong.GetTerminalConfig().AttemptId = uuid.NewString()
	if _, err := client.ReportConfigResult(current, wrong); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("mismatched observation attempt accepted: %v", err)
	}
	if response, err := client.ReportConfigResult(current, report); err != nil || !response.GetAccepted() {
		t.Fatalf("bound observation rejected: %v", err)
	}
	got := carrierWait(t, result)
	if got.err != nil || !proto.Equal(got.receipt, receipt) {
		t.Fatalf("wrong bounded inspection result: %v", got.err)
	}
	carrier.mu.Lock()
	pending := len(carrier.reads)
	carrier.mu.Unlock()
	if pending != 0 {
		t.Fatal("completed ephemeral read still visible in carrier queue")
	}
}

func TestTerminalConfigDurableCommandMaterialization(t *testing.T) {
	backend := &pgTerminalConfigBackend{}
	logLevel := "warn"
	patch := store.TerminalConfigParameter{Key: "agent_log_level", DefinitionRevision: 1, Text: &logLevel}
	targetSHA, err := terminalConfigProjectionSHA256([]*v1.ParameterPatch{patch.Wire()})
	if err != nil {
		t.Fatal(err)
	}
	row := store.TerminalConfigDispatch{
		Task: store.TerminalConfigTask{Kind: store.TerminalConfigRuntimeKind},
		Target: store.TerminalConfigTarget{BaselineSHA256: bytes.Repeat([]byte{1}, 32), TargetSHA256: targetSHA,
			Spec: store.TerminalConfigPreviewTarget{Parameters: []store.TerminalConfigParameter{patch}}},
		Attempt: store.TerminalConfigAttempt{ID: uuid.NewString(), TaskID: uuid.NewString(), DeviceID: c4CarrierTestDevice,
			CommandID: uuid.NewString(), Op: "apply", DeadlineAt: time.Now().Add(time.Minute)},
	}
	command, action, err := backend.command(t.Context(), row)
	apply := command.GetTerminalConfig().GetRuntimeApply()
	if err != nil || action != capability.ActionConfigRuntime || !bytes.Equal(apply.GetTargetProjectionSha256(), targetSHA) ||
		command.GetTerminalConfig().GetAttemptId() != row.Attempt.ID || command.GetPayloadJson() != "" {
		t.Fatalf("invalid durable runtime frame: %v", err)
	}
	row.Task.Kind = store.TerminalConfigBusinessKind
	row.Task.Spec.Binding = &store.TerminalConfigBinding{ProfileID: uuid.NewString(), ProfileRevision: 1,
		Platform: "linux", Root: "/opt/vendor", RelativePath: "app.conf", Action: "reboot_required"}
	row.Attempt.Op, row.Attempt.OriginalCommandID = "rollback", uuid.NewString()
	row.Target.BackupSHA256 = bytes.Repeat([]byte{2}, 32)
	command, action, err = backend.command(t.Context(), row)
	rollback := command.GetTerminalConfig().GetFileRollback()
	if err != nil || action != capability.ActionConfigBusinessFile || !bytes.Equal(rollback.GetTargetSha256(), row.Target.BackupSHA256) ||
		!bytes.Equal(rollback.GetExpectedCurrentSha256(), row.Target.TargetSHA256) || rollback.GetOriginalCommandId() != row.Attempt.OriginalCommandID {
		t.Fatalf("invalid durable rollback frame: %v", err)
	}
}
