package server

import (
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestTerminalFileProtoLegacyCompatibility(t *testing.T) {
	file := protodesc.ToFileDescriptorProto(v1.File_terminal_agent_v1_device_proto)
	oldFile := &descriptorpb.FileDescriptorProto{
		Name: file.Name, Package: file.Package, Syntax: file.Syntax,
	}
	for _, shape := range []struct {
		name string
		last int32
	}{
		{"CommandStreamRequest", 1}, {"Command", 6}, {"CommandResult", 5},
	} {
		for _, current := range file.MessageType {
			if current.GetName() != shape.name {
				continue
			}
			old := &descriptorpb.DescriptorProto{Name: current.Name}
			for _, field := range current.Field {
				if field.GetNumber() <= shape.last {
					old.Field = append(old.Field, field)
				}
			}
			if got := len(old.Field); got != int(shape.last) {
				t.Fatalf("%s: pre-W1c fields = %d", shape.name, got)
			}
			oldFile.MessageType = append(oldFile.MessageType, old)
			break
		}
	}
	descriptor, err := protodesc.NewFile(oldFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  protoreflect.Name
		field protowire.Number
		wire  protowire.Type
		msg   proto.Message
	}{
		{"CommandStreamRequest", 2, protowire.VarintType, &v1.CommandStreamRequest{DeviceId: "fixture", TerminalFilePullVersion: proto.Uint32(1)}},
		{"Command", 7, protowire.BytesType, &v1.Command{DeviceId: "fixture", CommandId: "fixture-command",
			CommandType: "terminal_file_list", IssuedAt: 5, TimeoutSeconds: 20, TerminalFile: &v1.TerminalFileCommand{
				Version: 1, Action: &v1.TerminalFileCommand_List{List: &v1.TerminalFileListCommand{ListingId: "fixture-list"}},
			}}},
		{"CommandResult", 6, protowire.BytesType, &v1.CommandResult{DeviceId: "fixture", CommandId: "fixture-command", Status: "success",
			ExecutedAt: 8, TerminalFile: &v1.TerminalFileReceipt{Version: 1, Seq: 1,
				Result: &v1.TerminalFileReceipt_Listing{Listing: &v1.TerminalFileListingReceipt{ListingId: "fixture-list"}}}}},
	} {
		t.Run(string(tc.name), func(t *testing.T) {
			encoded, err := proto.Marshal(tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			old := dynamicpb.NewMessage(descriptor.Messages().ByName(tc.name))
			if err := proto.Unmarshal(encoded, old); err != nil {
				t.Fatal(err)
			}
			if got := old.Get(old.Descriptor().Fields().ByName("device_id")).String(); got != "fixture" {
				t.Fatalf("legacy device identifier = %q", got)
			}
			number, wire, n := protowire.ConsumeField(old.GetUnknown())
			if number != tc.field || wire != tc.wire || n != len(old.GetUnknown()) {
				t.Fatalf("legacy unknown field = %d/%d (%d bytes)", number, wire, n)
			}
			old.SetUnknown(nil)
			legacyBytes, err := proto.Marshal(old)
			if err != nil {
				t.Fatal(err)
			}
			modern := tc.msg.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(legacyBytes, modern); err != nil {
				t.Fatal(err)
			}
			if r := modern.ProtoReflect(); r.Has(r.Descriptor().Fields().ByNumber(protoreflect.FieldNumber(tc.field))) {
				t.Fatal("legacy bytes unexpectedly advertised the terminal file protocol")
			}
		})
	}
}
