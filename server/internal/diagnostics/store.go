package diagnostics

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func Migrate(ctx context.Context, db *sql.DB) error {
	return diagmodel.Migrate(ctx, db)
}

type sampleStamp = diagmodel.SampleStamp
type streamView = diagmodel.StreamView

type View struct {
	NetworkCurrent    bool       `json:"networkCurrent"`
	PeripheralCurrent bool       `json:"peripheralCurrent"`
	Boot              string     `json:"boot"`
	Session           string     `json:"session"`
	Seq               uint64     `json:"seq"`
	Current           bool       `json:"current"`
	NeedsSnapshot     bool       `json:"needsSnapshot"`
	Sampled           *int64     `json:"sampledUnixMs,omitempty"`
	Received          int64      `json:"receivedUnixMs"`
	Report            streamView `json:"report"`
}

func project(v *streamView, m *d.DiagnosticReport) error {
	encode := func(p interface{ ProtoReflect() protoreflect.Message }) (json.RawMessage, error) {
		return protojson.Marshal(p)
	}
	var e error
	switch x := m.Report.(type) {
	case *d.DiagnosticReport_Capability:
		v.Capability, e = encode(x.Capability)
	case *d.DiagnosticReport_PeripheralSnapshot:
		// ProtoJSON omits empty repeated fields; explicit observed wrapper means a known empty list.
		v.Snapshot, e = encode(x.PeripheralSnapshot)
		if e != nil {
			return e
		}
		v.Peripherals = make(map[string]json.RawMessage)
		if o := x.PeripheralSnapshot.Observed; o != nil {
			var public map[string]any
			if e = json.Unmarshal(v.Snapshot, &public); e != nil {
				return e
			}
			if len(o.Items) == 0 {
				public["observed"] = map[string]any{"items": []any{}}
			}
			v.Snapshot, e = json.Marshal(public)
			if e != nil {
				return e
			}
			for _, item := range o.Items {
				b, e := encode(item)
				if e != nil {
					return e
				}
				v.Peripherals[item.InstanceKey] = b
			}
		}
	case *d.DiagnosticReport_PeripheralDelta:
		b, e := encode(x.PeripheralDelta.Item)
		if e != nil {
			return e
		}
		if v.Peripherals == nil {
			v.Peripherals = make(map[string]json.RawMessage)
		}
		if len(v.Peripherals) >= 128 && v.Peripherals[x.PeripheralDelta.Item.InstanceKey] == nil {
			return errContract
		}
		v.Peripherals[x.PeripheralDelta.Item.InstanceKey] = b
	case *d.DiagnosticReport_Network:
		v.Network, e = encode(x.Network)
	}
	return e
}

func record(ctx context.Context, db *sql.DB, p Grant, m *d.DiagnosticReport, raw []byte, now int64, enrollmentBinding string) (*d.DiagnosticAck, error) {
	ack := &d.DiagnosticAck{OperationId: m.OperationId, Seq: m.Seq}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	commit := func(code d.AckCode, at *int64) (*d.DiagnosticAck, error) {
		ack.Code = code
		ack.FirstReceivedUnixMs = at
		if e := tx.Commit(); e != nil {
			return nil, e
		}
		return ack, nil
	}
	k := []any{p.Tenant, p.Device, m.Provider}
	_, e = tx.ExecContext(ctx, "INSERT INTO diag_stream_v1(tenant,device,provider) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", k...)
	if e != nil {
		return nil, e
	}
	var boot, session string
	var seq, mono uint64
	var gap bool
	var previous []byte
	e = tx.QueryRowContext(ctx, "SELECT boot,session_id,seq,mono,resnapshot,view FROM diag_stream_v1 WHERE tenant=$1 AND device=$2 AND provider=$3 FOR UPDATE", k...).Scan(&boot, &session, &seq, &mono, &gap, &previous)
	if e != nil {
		return nil, e
	}
	key := append(append([]any{}, k...), m.BootId, m.AgentSession, m.Seq)
	dg := sha256.Sum256(raw)
	digest := hex.EncodeToString(dg[:])
	var firstOp, firstDigest string
	var at int64
	e = tx.QueryRowContext(ctx, "SELECT operation,digest,received FROM diag_ledger_v1 WHERE tenant=$1 AND device=$2 AND provider=$3 AND boot=$4 AND session_id=$5 AND seq=$6", key...).Scan(&firstOp, &firstDigest, &at)
	if e == nil {
		if firstOp == m.OperationId && firstDigest == digest {
			return commit(d.AckCode_ACK_CODE_DUPLICATE, &at)
		}
		_, e = tx.ExecContext(ctx, "INSERT INTO diag_conflict_v1 VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING", append(key, digest, now)...)
		if e != nil {
			return nil, e
		}
		return commit(d.AckCode_ACK_CODE_CONFLICT, nil)
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	initial := m.GetCapability() != nil || m.GetPeripheralSnapshot() != nil || m.GetNetwork() != nil
	snapshot := m.GetPeripheralSnapshot() != nil
	newGen := boot != m.BootId || session != m.AgentSession
	if newGen {
		var retired bool
		e = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM diag_retired_v1 WHERE tenant=$1 AND device=$2 AND provider=$3 AND boot=$4 AND session_id=$5)", key[:5]...).Scan(&retired)
		if e != nil {
			return nil, e
		}
		if retired || m.Seq != 1 || !initial {
			return commit(d.AckCode_ACK_CODE_OLD_GENERATION, nil)
		}
		if boot != "" {
			_, e = tx.ExecContext(ctx, "INSERT INTO diag_retired_v1 VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING", append(append([]any{}, k...), boot, session)...)
			if e != nil {
				return nil, e
			}
		}
		previous = []byte("{}")
	} else {
		if m.Seq <= seq || m.GetSampleMonoMs() < mono {
			return commit(d.AckCode_ACK_CODE_OLD_GENERATION, nil)
		}
		if (gap || m.Seq != seq+1) && !(snapshot && m.GetPeripheralSnapshot().GetObserved() != nil) {
			_, e = tx.ExecContext(ctx, "UPDATE diag_stream_v1 SET resnapshot=true WHERE tenant=$1 AND device=$2 AND provider=$3", k...)
			if e != nil {
				return nil, e
			}
			return commit(d.AckCode_ACK_CODE_RESNAPSHOT, nil)
		}
	}
	var v streamView
	if e = json.Unmarshal(previous, &v); e != nil {
		return nil, e
	}
	if m.GetPeripheralDelta() != nil && v.PeripheralTime == nil {
		_, e = tx.ExecContext(ctx, "UPDATE diag_stream_v1 SET resnapshot=true WHERE tenant=$1 AND device=$2 AND provider=$3", k...)
		if e != nil {
			return nil, e
		}
		return commit(d.AckCode_ACK_CODE_RESNAPSHOT, nil)
	}
	if e = project(&v, m); e != nil {
		if errors.Is(e, errContract) {
			ack.Code = d.AckCode_ACK_CODE_REJECTED
			return ack, nil
		}
		return nil, e
	}
	stamp := &sampleStamp{m.SampleUnixMs, now}
	if v.Planning == nil {
		v.Planning = &diagmodel.Origins{Peripherals: map[string]diagmodel.Origin{}}
	}
	origin := diagmodel.Origin{Seq: m.Seq, Digest: digest, Profile: m.ProfileId, Revision: m.ProfileRevision, Stamp: *stamp, Binding: enrollmentBinding}
	switch x := m.Report.(type) {
	case *d.DiagnosticReport_Capability:
		v.Planning.Capability = origin
	case *d.DiagnosticReport_Network:
		v.Planning.Network = origin
	case *d.DiagnosticReport_PeripheralSnapshot:
		v.Planning.Snapshot = origin
		v.Planning.Peripherals = make(map[string]diagmodel.Origin)
		for _, item := range x.PeripheralSnapshot.GetObserved().GetItems() {
			v.Planning.Peripherals[item.InstanceKey] = origin
		}
	case *d.DiagnosticReport_PeripheralDelta:
		if v.Planning.Peripherals == nil {
			v.Planning.Peripherals = make(map[string]diagmodel.Origin)
		}
		v.Planning.Peripherals[x.PeripheralDelta.GetItem().GetInstanceKey()] = origin
	}
	if m.GetNetwork() != nil {
		v.NetworkTime = stamp
	}
	if m.GetPeripheralSnapshot() != nil || m.GetPeripheralDelta() != nil {
		v.PeripheralTime = stamp
	}
	b, e := json.Marshal(v)
	if e != nil {
		return nil, e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO diag_ledger_v1 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", append(key, m.OperationId, digest, now)...)
	if e != nil {
		return nil, e
	}
	_, e = tx.ExecContext(ctx, "UPDATE diag_stream_v1 SET boot=$4,session_id=$5,seq=$6,mono=$7,resnapshot=false,view=$8,sampled=$9,received=$10 WHERE tenant=$1 AND device=$2 AND provider=$3",
		append(key, m.GetSampleMonoMs(), string(b), m.SampleUnixMs, now)...)
	if e != nil {
		return nil, e
	}
	return commit(d.AckCode_ACK_CODE_COMMITTED, &now)
}

func read(ctx context.Context, db *sql.DB, tenant, device, provider string, now int64) (View, error) {
	var v View
	var b []byte
	e := db.QueryRowContext(ctx, "SELECT boot,session_id,seq,resnapshot,view,sampled,received FROM diag_stream_v1 WHERE tenant=$1 AND device=$2 AND provider=$3 AND seq>0", tenant, device, provider).Scan(&v.Boot, &v.Session, &v.Seq, &v.NeedsSnapshot, &b, &v.Sampled, &v.Received)
	if e != nil {
		return v, e
	}
	if e = json.Unmarshal(b, &v.Report); e != nil {
		return v, fmt.Errorf("decode view: %w", e)
	}
	if v.Sampled != nil {
		v.Current = !v.NeedsSnapshot && *v.Sampled > 0 && *v.Sampled <= now && *v.Sampled > now-TTLMillis && v.Received <= now && v.Received > now-TTLMillis
	}
	v.NetworkCurrent = !v.NeedsSnapshot && v.Report.NetworkTime.Fresh(now)
	v.PeripheralCurrent = !v.NeedsSnapshot && v.Report.PeripheralTime.Fresh(now)
	v.Report.Planning = nil
	return v, nil
}
