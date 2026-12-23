package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const moleMessageLimit = 4096

type moleTrustedListenerKey struct{}

type moleIngress struct {
	policy store.MolePolicy
	mu     sync.Mutex
	window time.Time
	count  int
	active map[string]struct{}
}

func newMoleIngress(policy store.MolePolicy) *moleIngress {
	return &moleIngress{policy: policy, active: make(map[string]struct{})}
}

func (m *moleIngress) acquire(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if now.Sub(m.window) >= time.Second {
		m.window, m.count = now, 0
	}
	if _, active := m.active[id]; active || len(m.active) >= 128 || m.count >= 128 {
		return false
	}
	m.count++
	m.active[id] = struct{}{}
	return true
}

func (m *moleIngress) release(id string) {
	m.mu.Lock()
	delete(m.active, id)
	m.mu.Unlock()
}

// ReportMoleTelemetry never uses the legacy setup compatibility result. Only
// the trusted listener can stamp the request, and the store rechecks enrollment.
func (s *DeviceGRPCServer) ReportMoleTelemetry(ctx context.Context, req *v1.MoleTelemetryReport) (*v1.MoleTelemetryReceipt, error) {
	if s.mole == nil {
		return nil, status.Error(codes.Unimplemented, "Mole telemetry disabled")
	}
	if !setupGenuineTLS(ctx, ctx.Value(moleTrustedListenerKey{}) == true) {
		return nil, status.Error(codes.Unauthenticated, "Mole requires authenticated TLS")
	}
	id := req.GetDeviceId()
	token := setupGRPCMetadata(ctx, id)
	if !validManagementDeviceID(id) || len(id) > 100 || !jarvisAgentLowerHex(token, sha256.Size) {
		return nil, status.Error(codes.Unauthenticated, "Mole requires active enrollment")
	}
	if proto.Size(req) > moleMessageLimit {
		return nil, status.Error(codes.ResourceExhausted, "Mole report too large")
	}
	if !s.mole.acquire(id) {
		return nil, status.Error(codes.ResourceExhausted, "Mole ingress busy")
	}
	defer s.mole.release(id)
	input, ok := decodeMoleProto(req)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid Mole report")
	}
	pg, ok := s.store.(*store.PGStore)
	if !ok {
		return nil, status.Error(codes.Unavailable, "Mole storage unavailable")
	}
	out, err := pg.IngestMoleTelemetry(ctx, id, sha256.Sum256([]byte(token)), input, s.mole.policy)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrMoleUnauthenticated):
			return nil, status.Error(codes.Unauthenticated, "Mole requires active enrollment")
		case errors.Is(err, store.ErrMoleInvalid):
			return nil, status.Error(codes.InvalidArgument, "invalid Mole report")
		case errors.Is(err, store.ErrMoleConflict), errors.Is(err, store.ErrMoleForbidden):
			return nil, status.Error(codes.FailedPrecondition, "Mole report conflicts with current state")
		case errors.Is(err, store.ErrMoleRateLimited):
			return nil, status.Error(codes.ResourceExhausted, "Mole reporting interval")
		default:
			return nil, status.Error(codes.Unavailable, "Mole storage unavailable")
		}
	}
	result := v1.MoleIngestResult_MOLE_INGEST_RESULT_APPLIED
	if out.Duplicate {
		result = v1.MoleIngestResult_MOLE_INGEST_RESULT_DUPLICATE
	}
	profile := &v1.MoleProcessProfileLease{
		Revision: out.ProcessProfile.Revision,
		Mode:     v1.MoleProcessProfileMode_MOLE_PROCESS_PROFILE_MODE_OFF,
	}
	switch out.ProcessProfile.Mode {
	case "counts_only":
		profile.Mode = v1.MoleProcessProfileMode_MOLE_PROCESS_PROFILE_MODE_COUNTS_ONLY
	case "aliases":
		profile.Mode = v1.MoleProcessProfileMode_MOLE_PROCESS_PROFILE_MODE_ALIASES
		for _, id := range out.ProcessProfile.AliasIDs {
			profile.AppAliasIds = append(profile.AppAliasIds, uint32(id))
		}
	}
	if profile.Mode != v1.MoleProcessProfileMode_MOLE_PROCESS_PROFILE_MODE_OFF {
		profile.ValidForSeconds = store.MoleLeaseSeconds
	}
	return &v1.MoleTelemetryReceipt{Result: result, SchemaVersion: 1, ProcessProfile: profile}, nil
}

// Reject unknown fields recursively and reject reserved/unknown enum numbers
// before narrowing them to the store's closed, numeric DTOs.
func validMoleProtoMessage(m protoreflect.Message) bool {
	if !m.IsValid() || len(m.GetUnknown()) != 0 {
		return false
	}
	ok := true
	m.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case field.IsList():
			list := value.List()
			for i := 0; i < list.Len(); i++ {
				if !validMoleProtoMessage(list.Get(i).Message()) {
					ok = false
					break
				}
			}
		case field.Kind() == protoreflect.MessageKind:
			ok = validMoleProtoMessage(value.Message())
		case field.Kind() == protoreflect.EnumKind:
			n := value.Enum()
			ok = n != 0 && field.Enum().Values().ByNumber(n) != nil
		}
		return ok
	})
	return ok
}

func moleEnumByte[E ~int32](value *E) *uint8 {
	if value == nil {
		return nil
	}
	n := uint8(*value)
	return &n
}

func moleUint16(value *uint32, max uint32) (*uint16, bool) {
	if value == nil {
		return nil, true
	}
	if *value > max {
		return nil, false
	}
	n := uint16(*value)
	return &n, true
}

func decodeMoleProto(req *v1.MoleTelemetryReport) (store.MoleTelemetryInput, bool) {
	in := store.MoleTelemetryInput{SchemaVersion: req.GetSchemaVersion()}
	if req == nil || in.SchemaVersion != 1 || !validMoleProtoMessage(req.ProtoReflect()) ||
		req.Resources == nil && req.PowerPeripherals == nil && req.Desktop == nil && req.Processes == nil {
		return in, false
	}
	if r := req.Resources; r != nil {
		cpu, okCPU := moleUint16(r.CpuBp, 10000)
		memory, okMemory := moleUint16(r.MemoryBp, 10000)
		disk, okDisk := moleUint16(r.DiskBp, 10000)
		if !okCPU || !okMemory || !okDisk || r.Availability == 0 {
			return in, false
		}
		in.Resources = &store.MoleResources{SampledAt: time.UnixMilli(r.SampledUnixMs).UTC(),
			Availability: uint8(r.Availability), CPUBP: cpu, MemoryBP: memory, DiskBP: disk}
	}
	if p := req.PowerPeripherals; p != nil {
		if len(p.PeripheralChecks) > 3 || p.PowerAvailability == 0 || p.PeripheralAvailability == 0 {
			return in, false
		}
		group := &store.MolePowerPeripherals{SampledAt: time.UnixMilli(p.SampledUnixMs).UTC(),
			PowerAvailability: uint8(p.PowerAvailability), PeripheralAvailability: uint8(p.PeripheralAvailability),
			PowerSource: moleEnumByte(p.PowerSource), BatteryBucket: moleEnumByte(p.BatteryBucket),
			BatteryHealth: moleEnumByte(p.BatteryHealth)}
		for _, c := range p.PeripheralChecks {
			n, ok := moleUint16(c.Count, 20)
			if !ok || c.ClassCode == 0 || c.Result == 0 {
				return in, false
			}
			group.PeripheralChecks = append(group.PeripheralChecks, store.MolePeripheralCheck{
				ClassCode: uint8(c.ClassCode), Count: n, Result: uint8(c.Result)})
		}
		in.PowerPeripherals = group
	}
	if d := req.Desktop; d != nil {
		if d.Availability == 0 {
			return in, false
		}
		in.Desktop = &store.MoleDesktop{SampledAt: time.UnixMilli(d.SampledUnixMs).UTC(),
			Availability: uint8(d.Availability), LockState: moleEnumByte(d.LockState), AssistState: moleEnumByte(d.AssistState)}
	}
	if p := req.Processes; p != nil {
		count, ok := moleUint16(p.ManagedCount, 20)
		if !ok || len(p.Rows) > 20 || p.Availability == 0 || p.ProfileRevision == 0 || p.ProfileRevision > 2147483647 {
			return in, false
		}
		group := &store.MoleProcesses{SampledAt: time.UnixMilli(p.SampledUnixMs).UTC(),
			Availability: uint8(p.Availability), ProfileRevision: p.ProfileRevision, ManagedCount: count}
		for _, r := range p.Rows {
			if r.AppAliasId == 0 || r.AppAliasId > 32767 || r.State == 0 {
				return in, false
			}
			group.Rows = append(group.Rows, store.MoleProcessRow{AppAliasID: uint16(r.AppAliasId),
				State: uint8(r.State), CPU: moleEnumByte(r.Cpu), RSS: moleEnumByte(r.Rss)})
		}
		in.Processes = group
	}
	return in, true
}
