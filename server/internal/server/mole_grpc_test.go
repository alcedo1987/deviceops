package server

import (
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"google.golang.org/protobuf/proto"
)

func moleProtoFixture(id string) *v1.MoleTelemetryReport {
	return &v1.MoleTelemetryReport{
		DeviceId: id, SchemaVersion: 1,
		Resources: &v1.MoleResources{SampledUnixMs: time.Now().UnixMilli(),
			Availability: v1.MoleAvailability_MOLE_AVAILABILITY_AVAILABLE,
			CpuBp:        proto.Uint32(0), MemoryBp: proto.Uint32(0), DiskBp: proto.Uint32(0)},
	}
}

func TestMoleProtoClosedWireBeforeNarrowing(t *testing.T) {
	cases := []struct {
		name string
		edit func(*v1.MoleTelemetryReport)
	}{
		{"zero required enum", func(r *v1.MoleTelemetryReport) { r.Resources.Availability = 0 }},
		{"overflow enum", func(r *v1.MoleTelemetryReport) { r.Resources.Availability = 257 }},
		{"overflow sample", func(r *v1.MoleTelemetryReport) { r.Resources.CpuBp = proto.Uint32(65536) }},
		{"extra outer field", func(r *v1.MoleTelemetryReport) { r.ProtoReflect().SetUnknown([]byte{0x38, 0x01}) }},
		{"extra inner field", func(r *v1.MoleTelemetryReport) { r.Resources.ProtoReflect().SetUnknown([]byte{0x38, 0x01}) }},
		{"extra repeated field", func(r *v1.MoleTelemetryReport) {
			check := &v1.MolePeripheralCheck{}
			check.ProtoReflect().SetUnknown([]byte{0x30, 0x01})
			r.PowerPeripherals = &v1.MolePowerPeripherals{PeripheralChecks: []*v1.MolePeripheralCheck{check}}
		}},
		{"explicit zero optional enum", func(r *v1.MoleTelemetryReport) {
			r.Desktop = &v1.MoleDesktop{Availability: v1.MoleAvailability_MOLE_AVAILABILITY_AVAILABLE,
				LockState: v1.MoleLockState_MOLE_LOCK_STATE_UNSPECIFIED.Enum()}
		}},
		{"empty", func(r *v1.MoleTelemetryReport) { r.Resources = nil }},
		{"schema", func(r *v1.MoleTelemetryReport) { r.SchemaVersion = 2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := moleProtoFixture("fixture-mole")
			tc.edit(r)
			if _, ok := decodeMoleProto(r); ok {
				t.Fatal("invalid Mole message accepted")
			}
		})
	}
	r := moleProtoFixture("fixture-mole")
	r.Resources.DiskBp = nil
	out, ok := decodeMoleProto(r)
	if !ok || out.Resources.CPUBP == nil || *out.Resources.CPUBP != 0 || out.Resources.DiskBP != nil {
		t.Fatal("optional zero or missing field collapsed")
	}
}
