package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestTerminalConfigProtoPreservesLegacyP2PAndC4(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(v1.File_terminal_agent_v1_device_proto)
	removed := map[string][]int32{"Command": {12, 8}, "CommandStreamRequest": {4, 3}, "CommandResult": {10, 7}}
	for _, message := range file.MessageType {
		for _, number := range removed[message.GetName()] {
			field := message.Field[len(message.Field)-1]
			if field.GetNumber() != number {
				t.Fatalf("%s last field is %d, expected %d", message.GetName(), field.GetNumber(), number)
			}
			message.Field = message.Field[:len(message.Field)-1]
			if field.OneofIndex != nil {
				if int(field.GetOneofIndex()) != len(message.OneofDecl)-1 {
					t.Fatal("unexpected proto3 optional presence")
				}
				message.OneofDecl = message.OneofDecl[:len(message.OneofDecl)-1]
			}
		}
	}
	before, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  protoreflect.Name
		field protowire.Number
		kind  protowire.Type
		value proto.Message
	}{
		{"Command", 8, protowire.BytesType, configCarrierInspectCommand()},
		{"CommandStreamRequest", 3, protowire.VarintType, &v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice, TerminalConfigVersion: proto.Uint32(1)}},
		{"CommandResult", 7, protowire.BytesType, &v1.CommandResult{DeviceId: c4CarrierTestDevice, TerminalConfig: &v1.TerminalConfigReceipt{Version: 1}}},
	} {
		t.Run(string(tc.name), func(t *testing.T) {
			wire, err := proto.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			legacy := dynamicpb.NewMessage(before.Messages().ByName(tc.name))
			if err := proto.Unmarshal(wire, legacy); err != nil {
				t.Fatal(err)
			}
			got := legacy.Get(legacy.Descriptor().Fields().ByName("device_id")).String()
			if got != c4CarrierTestDevice {
				t.Fatalf("legacy device ID = %q", got)
			}
			unknown := legacy.GetUnknown()
			if field, kind, n := protowire.ConsumeField(unknown); field != tc.field || kind != tc.kind || n != len(unknown) {
				t.Fatalf("unknown field = %d/%d length=%d", field, kind, n)
			}
		})
	}
	for _, original := range []proto.Message{
		&v1.Command{DeviceId: c4CarrierTestDevice, CommandType: "update_config",
			PayloadJson: `{"kind":"p2p_seeding","max_concurrent_uploads":2}`},
		&v1.CommandStreamRequest{DeviceId: c4CarrierTestDevice, TerminalFilePullVersion: proto.Uint32(1)},
		&v1.Command{DeviceId: c4CarrierTestDevice, CommandType: "terminal_file_list",
			TerminalFile: &v1.TerminalFileCommand{Version: 1, Action: &v1.TerminalFileCommand_List{List: &v1.TerminalFileListCommand{
				ListingId: "c4-preserved",
			}}}},
		&v1.CommandResult{DeviceId: c4CarrierTestDevice, TerminalFile: &v1.TerminalFileReceipt{Version: 1, Seq: 1}},
	} {
		wire, err := proto.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		descriptor := original.ProtoReflect().Descriptor()
		legacy := dynamicpb.NewMessage(before.Messages().ByName(descriptor.Name()))
		if err := proto.Unmarshal(wire, legacy); err != nil || len(legacy.GetUnknown()) != 0 {
			t.Fatalf("pre-C-2 %s could not parse legacy payload: %v", descriptor.Name(), err)
		}
		legacyWire, err := proto.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		current := original.ProtoReflect().New().Interface()
		if err := proto.Unmarshal(legacyWire, current); err != nil || !proto.Equal(original, current) {
			t.Fatalf("legacy %s changed payload during round trip: %v", descriptor.Name(), err)
		}
	}
}

func TestTerminalConfigRejectedByOrdinaryCommandPaths(t *testing.T) {
	st := store.NewMockStore()
	connections := NewConnectionManager()
	ordinary := NewDeviceGRPCServer(st, connections)
	command := configCarrierInspectCommand()
	for _, push := range []*v1.Command{
		command,
		{DeviceId: command.GetDeviceId(), CommandId: command.GetCommandId(), CommandType: " TERMINAL_CONFIG_V1 "},
		{DeviceId: command.GetDeviceId(), CommandId: command.GetCommandId(), CommandType: "update_config", TerminalConfig: command.GetTerminalConfig()},
	} {
		if _, err := ordinary.PushCommand(t.Context(), push); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("ordinary push accepted a dedicated command: %v", err)
		}
		if connections.Send(command.GetDeviceId(), push) {
			t.Fatal("ordinary dispatcher accepted configuration envelope")
		}
	}
	if err := st.CreateCommand(device.Command{CommandID: command.GetCommandId(), DeviceID: command.GetDeviceId(),
		CommandType: TerminalConfigCommandType, Status: device.CommandStatusPending}); err != nil {
		t.Fatal(err)
	}
	for _, result := range []*v1.CommandResult{
		{CommandId: command.GetCommandId(), DeviceId: command.GetDeviceId(), Status: "success"},
		{CommandId: "unregistered", DeviceId: command.GetDeviceId(), TerminalConfig: &v1.TerminalConfigReceipt{Version: 1}},
	} {
		if _, err := ordinary.ReportCommandResult(t.Context(), result); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("ordinary report accepted a dedicated receipt: %v", err)
		}
	}
	version := uint32(1)
	if err := NewCommandGRPCServer(st, connections).CommandStream(&v1.CommandStreamRequest{
		DeviceId: command.GetDeviceId(), TerminalConfigVersion: &version}, nil); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ordinary stream accepted a dedicated version: %v", err)
	}
	srv := NewServer(st, connections, "")
	for _, result := range []string{
		`{"command_id":"` + command.GetCommandId() + `","status":"success"}`,
		`{"command_id":"unregistered","terminal_config":{"version":1}}`,
		`{"command_id":"unregistered","terminalConfig":{"version":1}}`,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+command.GetDeviceId()+"/report", strings.NewReader(result))
		srv.handleReportStatus(w, req)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), terminalConfigCarrierRequired) {
			t.Fatalf("ordinary HTTP report = %d, want dedicated carrier rejection", w.Code)
		}
	}
	stored, err := st.GetCommandByUUID(command.GetCommandId())
	if err != nil || stored.Status != device.CommandStatusPending {
		t.Fatalf("rejected receipt changed ordinary command state: %v %v", stored, err)
	}
	if result, err := ordinary.ReportCommandResult(t.Context(), &v1.CommandResult{CommandId: "legacy", Status: "success"}); err != nil || !result.GetAccepted() {
		t.Fatalf("ordinary legacy receipt failed: %v", err)
	}
}
