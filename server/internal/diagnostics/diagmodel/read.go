package diagmodel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

type PlanningSnapshot struct {
	Boot, Session string
	Sequence      uint64
	Plan          Plan
}

func (s PlanningSnapshot) Version() string {
	raw, _ := json.Marshal([]any{SummarySchema, s.Boot, s.Session, s.Sequence, s.Plan.Summary.Action, s.Plan.Summary.Reason})
	return Digest(raw)
}

func PlanningCurrent(ctx context.Context, tx *sql.Tx, device, boot, session string, sequence uint64) (bool, error) {
	var matches bool
	err := tx.QueryRowContext(ctx, `SELECT boot=$4 AND session_id=$5 AND seq=$6 AND NOT resnapshot
		FROM diag_stream_v1 WHERE tenant=$1 AND device=$2 AND provider=$3 FOR SHARE`,
		FixtureTenant, device, FixtureProvider, boot, session, sequence).Scan(&matches)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || !matches {
		return false, err
	}
	// Use a new statement after the row lock to observe a conflict committed
	// by a concurrent report writer before this transaction acquired the lock.
	err = tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM diag_conflict_v1
		WHERE tenant=$1 AND device=$2 AND provider=$3 AND boot=$4 AND session_id=$5)`,
		FixtureTenant, device, FixtureProvider, boot, session).Scan(&matches)
	return matches, err
}

func ReadPlanning(ctx context.Context, tx *sql.Tx, device, binding string, stopped bool) (PlanningSnapshot, error) {
	var snap PlanningSnapshot
	var raw []byte
	var in PlanningInput
	in.Stopped = stopped
	err := tx.QueryRowContext(ctx, `SELECT boot,session_id,seq,resnapshot,view FROM diag_stream_v1
		WHERE tenant=$1 AND device=$2 AND provider=$3 FOR SHARE`, FixtureTenant, device, FixtureProvider).
		Scan(&snap.Boot, &snap.Session, &snap.Sequence, &in.Gap, &raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return snap, err
	}
	if len(raw) != 0 {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM diag_conflict_v1
			WHERE tenant=$1 AND device=$2 AND provider=$3 AND boot=$4 AND session_id=$5)`,
			FixtureTenant, device, FixtureProvider, snap.Boot, snap.Session).Scan(&in.Conflict)
		if err != nil {
			return snap, err
		}
		var v StreamView
		if err = json.Unmarshal(raw, &v); err != nil {
			return snap, err
		}
		if v.Planning != nil {
			origins := v.Planning
			in.NetworkOrigin, in.SnapshotOrigin = origins.Network, origins.Snapshot
			if len(v.Capability) != 0 {
				capability := new(d.CapabilityManifest)
				if err = protojson.Unmarshal(v.Capability, capability); err != nil {
					return snap, err
				}
				if len(capability.Providers) == 1 && capability.Providers[0].GetAccess() == d.Outcome_OUTCOME_OK &&
					origins.Capability.Profile == FixtureProfile && origins.Capability.Binding == binding {
					in.Platform, in.Arch = capability.Platform, capability.Architecture
					in.CapabilityOrigin = origins.Capability
				}
			}
			if len(v.Network) != 0 && origins.Network.Binding == binding {
				in.Network = new(d.NetworkObservation)
				if err = protojson.Unmarshal(v.Network, in.Network); err != nil {
					return snap, err
				}
			}
			if len(v.Snapshot) != 0 && origins.Snapshot.Binding == binding {
				in.PeripheralSnapshot = new(d.PeripheralSnapshot)
				if err = protojson.Unmarshal(v.Snapshot, in.PeripheralSnapshot); err != nil {
					return snap, err
				}
			}
			keys := make([]string, 0, len(v.Peripherals))
			for key := range v.Peripherals {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				if origins.Peripherals[key].Binding != binding {
					continue
				}
				item := new(d.PeripheralItem)
				if err = protojson.Unmarshal(v.Peripherals[key], item); err != nil {
					return snap, err
				}
				in.Peripherals = append(in.Peripherals, PeripheralFact{Item: item, Origin: origins.Peripherals[key]})
			}
		}
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return snap, err
	}
	snap.Plan = BuildPlan(in, now)
	_, err = EncodeSummary(snap.Plan.Summary)
	if errors.Is(err, ErrPlanBudget) {
		snap.Plan.Summary.Action = Inspect
		snap.Plan.Summary.Reason = "budget_exhausted"
		snap.Plan.Summary.Truncated += len(snap.Plan.Summary.Evidence)
		snap.Plan.Summary.Evidence = []Evidence{}
		snap.Plan.Origins = nil
	} else if err != nil {
		return snap, err
	}
	return snap, nil
}
