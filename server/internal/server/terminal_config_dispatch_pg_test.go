//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestTerminalConfigManagedCarrierPG(t *testing.T) {
	pg := newW1cFixture(t)
	st := pg.st
	devID := w1cFixtureDevice
	w1aPGExec(t, pg.db, `UPDATE fleet.devices SET agent_version='1.25.0' WHERE id=$1`, devID)
	if err := st.UpdateDeviceCapabilities(devID, device.DeviceCapability{ProtoVersion: 1,
		SupportedFeatures: []string{"capability_manifest_v1", "config_runtime_v1", "terminal_file_pull"}}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("synthetic-browser-ownership"))
	user, err := st.GetUserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateHumanLoginToken(t.Context(), store.AuthToken{UserID: c5PGAdmin, TokenHash: hex.EncodeToString(sum[:]),
		ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, user.PasswordHash); err != nil {
		t.Fatal(err)
	}
	actor := store.TerminalConfigActor{UserID: c5PGAdmin, SessionDigest: sum[:]}

	before, after := "info", "warn"
	old := store.TerminalConfigParameter{Key: "agent_log_level", DefinitionRevision: 1, Text: &before}
	next := store.TerminalConfigParameter{Key: "agent_log_level", DefinitionRevision: 1, Text: &after}
	oldDigest, err := terminalConfigProjectionSHA256([]*v1.ParameterPatch{old.Wire()})
	if err != nil {
		t.Fatal(err)
	}
	newDigest, err := terminalConfigProjectionSHA256([]*v1.ParameterPatch{next.Wire()})
	if err != nil {
		t.Fatal(err)
	}
	spec := store.TerminalConfigPreviewSpec{Kind: store.TerminalConfigRuntimeKind,
		Targets: []store.TerminalConfigPreviewTarget{{DeviceID: devID, Platform: "linux", State: "QUEUED",
			BaselineSHA256: oldDigest, TargetSHA256: newDigest,
			BaselineParameters: []store.TerminalConfigParameter{old}, Parameters: []store.TerminalConfigParameter{next}}}}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	preview, err := st.CreateTerminalConfigPreview(ctx, actor, spec)
	if err != nil {
		t.Fatal(err)
	}
	task, err := st.ConfirmTerminalConfigPreview(ctx, actor, store.TerminalConfigConfirmInput{PreviewID: preview.ID,
		PreviewSHA256: preview.RequestSHA256, IdempotencyKey: uuid.NewString(), Reason: "offline C-2 durable delivery fixture"})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(st, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	c2, err := srv.NewManagedTerminalConfigCarrier(true)
	if err != nil {
		t.Fatal(err)
	}
	srv.BindTerminalConfigManagement(c2, true)
	files, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(files, 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fileStorage, err := NewTerminalFilePullStorage(files, legacy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fileStorage.Close() })
	c4, err := srv.EnableTerminalFilePull(fileStorage)
	if err != nil {
		t.Fatal(err)
	}
	router := NewDeviceCarrier(c4, c2)
	f := startDeviceCarrierFixture(t, router)
	t.Cleanup(router.Stop)
	f.client.Certificates = []tls.Certificate{f.issue(t, devID)}
	connection := f.connect(t)
	configClient := v1.NewTerminalConfigServiceClient(connection)
	fileClient := v1.NewDeviceServiceClient(connection)
	auth := configCarrierTestMetadata(ctx, devID, w1cFixtureToken, "")
	stream, err := configClient.ConfigCommandStream(auth, &v1.CommandStreamRequest{DeviceId: devID,
		TerminalConfigVersion: proto.Uint32(TerminalConfigVersion)})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := stream.Header()
	if err != nil {
		t.Fatal(err)
	}
	gens := metadata.Get(TerminalConfigGenerationHeader)
	if len(gens) != 1 || !validTerminalFileUUID(gens[0]) {
		t.Fatalf("unexpected config generation %v", gens)
	}
	cmd, err := stream.Recv()
	change := cmd.GetTerminalConfig()
	if err != nil || cmd.GetCommandType() != TerminalConfigCommandType || change.GetTaskId() != task.ID ||
		!bytes.Equal(change.GetRuntimeApply().GetTargetProjectionSha256(), newDigest) {
		t.Fatalf("durable typed dispatch missing: %v", err)
	}

	ordinary := NewDeviceGRPCServer(st, srv.connMgr)
	if _, err := ordinary.ReportCommandResult(ctx, &v1.CommandResult{CommandId: cmd.GetCommandId()}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("stripped durable command accepted by ordinary result ingress: %v", err)
	}
	receiptAuth := configCarrierTestMetadata(ctx, devID, w1cFixtureToken, gens[0])
	report := &v1.CommandResult{DeviceId: devID, CommandId: cmd.GetCommandId(), ExecutedAt: time.Now().UnixMilli(),
		TerminalConfig: &v1.TerminalConfigReceipt{Version: 1, Seq: 1, TaskId: task.ID, AttemptId: change.GetAttemptId(),
			Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_UNKNOWN, ErrorCode: v1.TerminalConfigError_TERMINAL_CONFIG_ERROR_UNVERIFIABLE}}
	if response, err := configClient.ReportConfigResult(receiptAuth, report); err != nil || !response.GetAccepted() {
		t.Fatalf("durable receipt rejected: %v", err)
	}
	w1aPGAssert(t, pg.db, "unknown device result persisted", `SELECT EXISTS(SELECT FROM ops.terminal_config_receipts
		WHERE attempt_id=$1 AND seq=1 AND phase='UNKNOWN')`, change.GetAttemptId())
	current, err := configClient.ConfigCommandStream(auth, &v1.CommandStreamRequest{DeviceId: devID,
		TerminalConfigVersion: proto.Uint32(TerminalConfigVersion)})
	if err != nil {
		t.Fatal(err)
	}
	currentMetadata, err := current.Header()
	if err != nil {
		t.Fatal(err)
	}
	currentGeneration := currentMetadata.Get(TerminalConfigGenerationHeader)
	if len(currentGeneration) != 1 || currentGeneration[0] == gens[0] {
		t.Fatal("reconnected device failed to rotate the generation")
	}
	reconcile, err := current.Recv()
	review := reconcile.GetTerminalConfig()
	if err != nil || review.GetReconcile().GetOriginalCommandId() != cmd.GetCommandId() ||
		review.GetReconcile().GetOriginalAttemptId() != change.GetAttemptId() || reconcile.GetCommandId() == cmd.GetCommandId() {
		t.Fatalf("unknown task did not trigger a separately identified original reconciliation: %v", err)
	}
	report = &v1.CommandResult{DeviceId: devID, CommandId: reconcile.GetCommandId(), ExecutedAt: time.Now().UnixMilli(),
		TerminalConfig: &v1.TerminalConfigReceipt{Version: 1, Seq: 1, TaskId: task.ID, AttemptId: review.GetAttemptId(),
			Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED, TargetSha256: newDigest, ObservedSha256: newDigest}}
	newLease := configCarrierTestMetadata(ctx, devID, w1cFixtureToken, currentGeneration[0])
	if response, err := configClient.ReportConfigResult(newLease, report); err != nil || !response.GetAccepted() {
		t.Fatalf("reconcile readback rejected: %v", err)
	}
	w1aPGAssert(t, pg.db, "durable state and receipt agree", `SELECT
		(SELECT count(*)=1 FROM ops.terminal_config_receipts WHERE attempt_id=$1 AND phase='APPLIED')
		AND EXISTS(SELECT FROM ops.terminal_config_targets WHERE task_id=$2 AND device_id=$3 AND state='APPLIED')
		AND (SELECT count(*)=1 FROM ops.terminal_config_attempts WHERE task_id=$2 AND device_id=$3)`,
		change.GetAttemptId(), task.ID, devID)

	for _, edge := range []struct {
		name   string
		size   int
		report func(context.Context, *v1.CommandResult, ...grpc.CallOption) (*v1.CommandResultResponse, error)
	}{
		{"C4", TerminalFileMaxFrame, fileClient.ReportCommandResult},
		{"C2", TerminalConfigMaxFrame, configClient.ReportConfigResult},
	} {
		t.Run(edge.name, func(t *testing.T) {
			for extra := 0; extra <= 1; extra++ {
				frame := &v1.CommandResult{DeviceId: devID}
				frame.Message = deviceCarrierPadding(edge.size + extra - proto.Size(frame))
				if proto.Size(frame) != edge.size+extra {
					t.Fatalf("incorrect fixture size: %d", proto.Size(frame))
				}
				_, err := edge.report(auth, frame)
				want := codes.InvalidArgument // The limit-size message reaches the typed envelope validator.
				if extra == 1 {
					want = codes.ResourceExhausted
				}
				if status.Code(err) != want {
					t.Fatalf("frame length %d returned %v, want %v", proto.Size(frame), err, want)
				}
			}
		})
	}
}
