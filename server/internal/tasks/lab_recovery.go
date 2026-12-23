package tasks

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"

	"google.golang.org/grpc/metadata"
)

const (
	RecoveryProfile       = labrecovery.TaskProfile
	RecoveryTenant        = "lab-recovery"
	RecoveryDevice        = "s4-lab-recovery-mac"
	RecoveryWindowsDevice = "s4-lab-recovery-win"
	RecoveryAndroidDevice = "s4-lab-recovery-and"
	RecoveryResource      = "local-demo"
)

var recoveryAction = sha256.Sum256([]byte("deviceops:lab-demo-recovery:v1"))
var recoveryEnrollment = regexp.MustCompile(`^(mac|win|and)-[a-f0-9]{64}$`)

func RecoveryActionDigest() []byte { return append([]byte(nil), recoveryAction[:]...) }

// RecoveryDeviceForEnrollment returns the platform-specific frozen target.
func RecoveryDeviceForEnrollment(enrollment string) (string, error) {
	if !recoveryEnrollment.MatchString(enrollment) {
		return "", ErrInvalid
	}
	if strings.HasPrefix(enrollment, "win-") {
		return RecoveryWindowsDevice, nil
	}
	if strings.HasPrefix(enrollment, "and-") {
		return RecoveryAndroidDevice, nil
	}
	return RecoveryDevice, nil
}

// NewLabRecoveryStore binds the synthetic recovery ledger to one enrollment.
// Migrate verifies this binding before an existing ledger can be used.
func NewLabRecoveryStore(db *sql.DB, enrollment string) (*Store, error) {
	device, err := RecoveryDeviceForEnrollment(enrollment)
	if err != nil {
		return nil, err
	}
	s, err := NewStore(db, Limits{Global: 1, Tenant: 1, OfflineMS: 60000})
	if err != nil {
		return nil, err
	}
	s.profile, s.action, s.enrollment = RecoveryProfile, recoveryAction, enrollment
	s.recoveryDevice = device
	return s, nil
}

// NewBoundLabRecoveryStore is the runtime protected service. Bootstrap and
// synthetic legacy replay may construct the older store for comparison.
func NewBoundLabRecoveryStore(db *sql.DB, enrollment string) (*Store, error) {
	s, err := NewLabRecoveryStore(db, enrollment)
	if err != nil {
		return nil, err
	}
	s.recoveryBound = true
	return s, nil
}

func (s *Store) checkRecoveryEnrollment(ctx context.Context, q queryer, tenant, device string, lock bool) error {
	if s.enrollment == "" {
		return nil
	}
	md, _ := metadata.FromIncomingContext(ctx)
	ids, tokens := md.Get("x-device-id"), md.Get("x-device-token")
	if tenant != RecoveryTenant || device != s.recoveryDevice || len(ids) != 1 || ids[0] != s.enrollment ||
		len(tokens) != 1 || tokens[0] == "" {
		return ErrScope
	}
	query := `SELECT e.device_token FROM fleet.device_enrollments e
		WHERE e.device_id=$1 AND e.platform=$2 AND e.status='active' AND e.device_token IS NOT NULL
		AND EXISTS (SELECT 1 FROM fleet.devices d WHERE d.id=e.device_id AND d.status='online'
			AND d.last_heartbeat>clock_timestamp()-interval '45 seconds')`
	if lock {
		// Revocation updates this same row. The Claim cannot commit after a
		// committed revoke, including the duplicate-Claim path.
		query += " FOR SHARE OF e"
	}
	var token string
	err := q.QueryRowContext(ctx, query, s.enrollment, strings.SplitN(s.enrollment, "-", 2)[0]).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrScope
	}
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(tokens[0])) != 1 {
		return ErrScope
	}
	return nil
}

func (s *Store) writeWithRecoveryAuthority(ctx context.Context, write bool, run func(*sql.Tx, int64) error) error {
	if s.enrollment == "" {
		if write {
			return s.controlWrite(ctx, run)
		}
		return s.write(ctx, run)
	}
	var writeErr error
	if err := store.WithPGScopeAuthority(ctx, s.db, write, func() { writeErr = s.write(ctx, run) }); err != nil {
		return err
	}
	return writeErr
}

// An adverse receipt stops recovery permanently in this lab ledger, even if
// a later original frame can independently reconcile the operation.
func (s *Store) latchRecoveryStop(ctx context.Context, tx *sql.Tx) error {
	if s.enrollment == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO lab_recovery.stops (target) VALUES ($1) ON CONFLICT DO NOTHING", s.enrollment)
	return err
}

// Both polls and first Claims require a current recovery approval. A poll
// already in flight can still deliver a stale offer, but cannot grant a Claim.
func recoveryOfferEligible(targetParam string) string {
	return `EXISTS (
	SELECT 1 FROM lab_recovery.jobs j
	WHERE j.task_id=p.id AND j.id=p.request AND j.target=` + targetParam + ` AND j.state='DISPATCHED'
	AND NOT EXISTS (SELECT 1 FROM lab_recovery.jobs prior WHERE prior.target=j.target AND prior.state='HOLD')
	AND NOT EXISTS (SELECT 1 FROM s4_op prior WHERE prior.tenant=p.tenant AND (prior.state IN (5,8) OR prior.quarantined))
	AND ` + labrecovery.CurrentApprovalPredicate + ` AND ` + labrecovery.CurrentPlanPredicate + `)`
}

func (s *Store) checkRecoveryClaimApproval(ctx context.Context, tx *sql.Tx, parent, tenant string) (*time.Time, error) {
	if s.enrollment == "" {
		return nil, nil
	}
	var eligible bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM s4_parent p WHERE p.tenant=$1 AND p.id=$2 AND `+recoveryOfferEligible("$3")+`)`,
		tenant, parent, s.enrollment).Scan(&eligible)
	if err != nil {
		return nil, err
	}
	if !eligible {
		return nil, ErrScope
	}
	var job string
	if err := tx.QueryRowContext(ctx, `SELECT request FROM s4_parent WHERE id=$1 AND tenant=$2`, parent, tenant).Scan(&job); err != nil {
		return nil, err
	}
	until, err := labrecovery.PlanDeadline(ctx, tx, job)
	if errors.Is(err, labrecovery.ErrPlanStale) {
		return nil, ErrScope
	}
	return until, err
}
