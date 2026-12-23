package diagnostics

import (
	"context"
	"database/sql"
	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"google.golang.org/protobuf/proto"
	"time"
)

// RecordPlanningFixture is only exposed by the private, opt-in lab command.
// The fixture profile reserves its witness value for an independent synthetic
// supervisor observation. The normal diagnostic mTLS intake does not grant it.
func RecordPlanningFixture(ctx context.Context, db *sql.DB, target string, raw []byte) (*d.DiagnosticAck, error) {
	if !opaque.MatchString(target) || len(raw) == 0 || len(raw) > MaxFrame {
		return nil, errContract
	}
	report := new(d.DiagnosticReport)
	if err := (proto.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, report); err != nil ||
		report.Provider != diagmodel.FixtureProvider || report.ProfileId != diagmodel.FixtureProfile ||
		validate(report, Profile{Revision: 1, Targets: map[string]bool{diagmodel.FixtureTarget: true}, Classes: map[string]bool{"software-pnp": true},
			Active: true, Readiness: true, Occupancy: true, Synthetic: true}) != nil {
		return nil, errContract
	}
	var binding string
	if err := db.QueryRowContext(ctx, `SELECT encode(sha256(convert_to(device_token,'UTF8')),'hex')
        FROM fleet.device_enrollments WHERE device_id=$1 AND status='active' AND platform='mac'
        AND nullif(device_token,'') IS NOT NULL`, target).Scan(&binding); err != nil {
		return nil, err
	}
	return record(ctx, db, Grant{Tenant: diagmodel.FixtureTenant, Device: target}, report, raw, time.Now().UnixMilli(), binding)
}
