package labrecovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"time"

	"github.com/lib/pq"

	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"strings"
)

var (
	ErrNotFound          = contract.ErrNotFound
	ErrDenied            = contract.ErrDenied
	ErrDigest            = contract.ErrDigest
	ErrEvidence          = contract.ErrEvidence
	ErrExpiredOrBusy     = contract.ErrExpiredOrBusy
	ErrTargetUnavailable = contract.ErrTargetUnavailable
	ErrUnavailable       = contract.ErrUnavailable
	ErrConflict          = contract.ErrConflict
)

type Job = contract.Job

type LabelGrant = contract.LabelGrant

type Scope = contract.Scope

type Approval = contract.Approval

type Jobs struct{ db *sql.DB }

const TaskProfile = "lab-demo-recovery"
const TargetGeneration = contract.TargetGeneration

func NewJobs(db *sql.DB) *Jobs { return &Jobs{db: db} }

// Migrate is called by the isolated controller before it starts dispatching.
func (s *Jobs) Migrate(ctx context.Context) error {
	if err := diagmodel.Migrate(ctx, s.db); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS lab_recovery;
		CREATE TABLE IF NOT EXISTS lab_recovery.jobs(
			id text PRIMARY KEY, state text NOT NULL, target text NOT NULL, recommendation text NOT NULL,
			proposal_sha text NOT NULL, task_id text NOT NULL DEFAULT '', expires timestamptz NOT NULL,
			approved_at timestamptz, receipt_sha text NOT NULL DEFAULT '', health_sha text, health_at timestamptz);
		ALTER TABLE lab_recovery.jobs ADD COLUMN IF NOT EXISTS proposal_raw bytea,
			ADD COLUMN IF NOT EXISTS proposal_expires timestamptz,
			ADD COLUMN IF NOT EXISTS approved_by text NOT NULL DEFAULT '',
			ADD COLUMN IF NOT EXISTS approver_id text NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS approver_credential text NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS enrollment_binding text NOT NULL DEFAULT '',
            ADD COLUMN IF NOT EXISTS plan_attempt text NOT NULL DEFAULT '';
		CREATE TABLE IF NOT EXISTS lab_recovery.stops (
			target text PRIMARY KEY, stopped_at timestamptz NOT NULL DEFAULT clock_timestamp()
		);
		CREATE UNIQUE INDEX IF NOT EXISTS recovery_single_active ON lab_recovery.jobs(target)
			WHERE state IN ('APPROVED','DISPATCHED','HOLD');`+planningSchema)
	return err
}

const selection = `SELECT j.id,
	CASE WHEN j.state='PROPOSED' AND (j.expires<=clock_timestamp()
       OR (j.recommendation='restart_demo_after_approval' AND NOT ` + CurrentPlanPredicate + `)) THEN 'EXPIRED'
		WHEN j.state IN ('APPROVED','DISPATCHED') AND j.expires<=clock_timestamp() THEN 'HOLD' ELSE j.state END,
	j.target,j.recommendation,j.proposal_sha,j.proposal_raw,j.task_id,j.expires,coalesce(j.proposal_expires,j.expires),
	j.approved_at,j.approved_by,j.approver_id,coalesce(nullif(j.receipt_sha,''),encode(r.digest,'hex'),''),coalesce(j.health_sha,''),j.health_at,
	coalesce(j.proposal_expires,j.expires)-interval '5 minutes',
	to_timestamp(nullif(o.claimed_at,0)::double precision/1000),
	to_timestamp(r.first_at::double precision/1000),
	CASE WHEN o.quarantined OR o.state=8 THEN 'unknown' WHEN o.state=5 THEN 'failed'
		WHEN r.effect=3 THEN 'verified_success' WHEN r.effect=5 THEN 'stopped' ELSE '' END,
	stop.stopped_at
	FROM lab_recovery.jobs j
	LEFT JOIN public.s4_op o ON o.tenant='lab-recovery' AND o.parent=j.task_id
	LEFT JOIN public.s4_report r ON r.id=o.id AND r.seq=1
	LEFT JOIN lab_recovery.stops stop ON stop.target=j.target`

// Browser requests use trusted device-node selectors. The independent
// lab service credential retains its own explicit target or label scope.
const scopePredicate = `($1 OR EXISTS (
	SELECT 1 FROM fleet.device_labels l
	JOIN jsonb_to_recordset($2::jsonb) AS grant_label(key text,value text)
	  ON l.key=grant_label.key AND (grant_label.value='' OR l.value=grant_label.value)
	WHERE l.device_id=j.target) OR EXISTS (
	SELECT 1 FROM jsonb_to_recordset($5::jsonb) AS n(project_id text,path_keys text[],path_values text[],descendants boolean)
	WHERE reporting.device_node_contains(n.project_id,n.path_keys,n.path_values,n.descendants,j.target)))`

func scanJob(row interface{ Scan(...any) error }) (Job, error) {
	var j Job
	var raw []byte
	err := row.Scan(&j.ID, &j.State, &j.Target, &j.Recommendation, &j.ProposalSHA256, &raw, &j.Task,
		&j.Expires, &j.ProposalExpires, &j.ApprovedAt, &j.ApprovedBy, &j.ApproverID, &j.ReceiptSHA256, &j.HealthSHA256, &j.HealthAt,
		&j.ProposedAt, &j.ClaimedAt, &j.EffectAt, &j.Effect, &j.StoppedAt)
	if err != nil {
		return j, dbError(err)
	}
	if len(raw) > 0 {
		j.Proposal, _ = ReadProposal(raw, j.ID, j.Recommendation, j.ProposalSHA256)
		if j.Proposal != nil {
			j.OriginalProposal = raw
		}
	}
	return j, nil
}

func dbError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pq.Error
	if errors.As(err, &pg) && (pg.Code == "42P01" || pg.Code == "42703" || pg.Code == "3F000") {
		return ErrUnavailable
	}
	return err
}

func scopeArgs(scope Scope) (bool, string, string) {
	grants, nodes := "[]", "[]"
	if len(scope.Grants) != 0 {
		raw, _ := json.Marshal(scope.Grants)
		grants = string(raw)
	}
	if len(scope.DeviceNodes) != 0 {
		nodes = string(scope.DeviceNodes)
	}
	return scope.Unrestricted, grants, nodes
}

func (s *Jobs) List(ctx context.Context, scope Scope, state string) ([]Job, error) {
	all, grants, nodes := scopeArgs(scope)
	rows, err := s.db.QueryContext(ctx, `SELECT * FROM (`+selection+` WHERE `+scopePredicate+` AND ($4='' OR j.target=$4))
		AS scoped(id,state,target,recommendation,proposal_sha,proposal_raw,task_id,expires,proposal_expires,
		approved_at,approved_by,approver_id,receipt_sha,health_sha,health_at,proposed_at,claimed_at,effect_at,effect,stopped_at)
		WHERE ($3='' OR state=$3) ORDER BY proposal_expires DESC,id DESC LIMIT 100`, all, grants, state, scope.Target, nodes)
	if err != nil {
		return nil, dbError(err)
	}
	defer rows.Close()
	jobs := make([]Job, 0)
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

func (s *Jobs) Get(ctx context.Context, scope Scope, id string) (Job, error) {
	all, grants, nodes := scopeArgs(scope)
	return scanJob(s.db.QueryRowContext(ctx, selection+` WHERE `+scopePredicate+` AND j.id=$3 AND ($4='' OR j.target=$4)`, all, grants, id, scope.Target, nodes))
}

func (s *Jobs) Propose(ctx context.Context, id, target, action, digest string, raw []byte) (Job, error) {
	if strings.HasPrefix(id, planPrefix) {
		return Job{}, ErrEvidence
	}
	if len(raw) > 0 {
		if _, err := ReadProposal(raw, id, action, digest); err != nil {
			return Job{}, ErrEvidence
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO lab_recovery.jobs
		(id,state,target,recommendation,proposal_sha,proposal_raw,expires,proposal_expires)
		SELECT $1,'PROPOSED',$2,$3,$4,$5,deadline,deadline FROM (SELECT clock_timestamp()+interval '5 minutes' AS deadline) d
		ON CONFLICT(id) DO NOTHING`, id, target, action, digest, raw)
	if err != nil {
		return Job{}, err
	}
	j, err := s.Get(ctx, Scope{Unrestricted: true}, id)
	if err != nil {
		return Job{}, err
	}
	if j.Target != target || j.Recommendation != action || j.ProposalSHA256 != digest || (len(raw) > 0 && j.Proposal == nil) {
		return Job{}, ErrConflict
	}
	return j, nil
}

func (s *Jobs) Approve(ctx context.Context, a Approval) (Job, error) {
	if a.ActorID == "" || a.CredentialDigest == "" {
		return Job{}, ErrDenied
	}
	all, grants, nodes := scopeArgs(a.Scope)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Job{}, err
	}
	defer tx.Rollback()
	j, err := scanJob(tx.QueryRowContext(ctx, selection+` WHERE `+scopePredicate+` AND j.id=$3 AND ($4='' OR j.target=$4) FOR UPDATE OF j`, all, grants, a.EventID, a.Scope.Target, nodes))
	if err != nil {
		return Job{}, err
	}
	if (a.Target != "" && a.Target != j.Target) || j.Recommendation != Restart || !validTarget.MatchString(j.Target) {
		return Job{}, ErrDenied
	}
	if j.State != "PROPOSED" || j.StoppedAt != nil {
		return Job{}, ErrExpiredOrBusy
	}
	if j.ProposalSHA256 != a.Digest {
		return Job{}, ErrDigest
	}
	if a.RequireOriginal && j.Proposal == nil {
		return Job{}, ErrEvidence
	}
	planUntil, err := PlanDeadline(ctx, tx, j.ID)
	if errors.Is(err, ErrPlanStale) {
		return Job{}, ErrExpiredOrBusy
	}
	if err != nil {
		return Job{}, err
	}
	var bound bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM public.s4_profile
		WHERE singleton AND profile=$2 AND enrollment=$1)`, j.Target, TaskProfile).Scan(&bound); err != nil {
		return Job{}, dbError(err)
	}
	if !bound {
		return Job{}, ErrTargetUnavailable
	}

	var enrollmentBinding string
	err = tx.QueryRowContext(ctx, `SELECT encode(sha256(convert_to(e.device_token, 'UTF8')), 'hex') FROM fleet.devices d JOIN fleet.device_enrollments e ON d.id=e.device_id
		WHERE d.id=$1 AND d.status='online' AND d.last_heartbeat>clock_timestamp()-interval '45 seconds'
		AND e.status='active' AND nullif(e.device_token,'') IS NOT NULL AND e.platform=split_part($1,'-',1)
		FOR SHARE OF e,d`, j.Target).Scan(&enrollmentBinding)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrTargetUnavailable
	}
	if err != nil {
		return Job{}, err
	}
	err = tx.QueryRowContext(ctx, `UPDATE lab_recovery.jobs
		SET state='APPROVED',approved_at=stamp.at,approved_by=$2,approver_id=$3,
            approver_credential=$4,enrollment_binding=$5,
		    proposal_expires=coalesce(proposal_expires,expires),
		    expires=least(stamp.at+interval '60 seconds',$6::timestamptz)
		FROM (SELECT date_trunc('milliseconds',clock_timestamp()) AS at) stamp
		WHERE id=$1 AND expires>clock_timestamp() AND ($6::timestamptz IS NULL OR $6::timestamptz>clock_timestamp())
		RETURNING approved_at,expires,proposal_expires`, a.EventID, a.ActorName, a.ActorID, a.CredentialDigest, enrollmentBinding, planUntil).Scan(&j.ApprovedAt, &j.Expires, &j.ProposalExpires)
	var pg *pq.Error
	if errors.Is(err, sql.ErrNoRows) || (errors.As(err, &pg) && pg.Code == "23505") {
		return Job{}, ErrExpiredOrBusy
	}
	if err != nil {
		return Job{}, err
	}
	if err = tx.Commit(); err != nil {
		return Job{}, err
	}
	j.State = "APPROVED"
	j.ApprovedBy = a.ActorName
	j.ApproverID = a.ActorID
	return j, nil
}

// Stop records a persistent, idempotent stop for the controller's bound target.
func (s *Jobs) Stop(ctx context.Context, target string) (time.Time, error) {
	var at time.Time
	err := s.db.QueryRowContext(ctx, `INSERT INTO lab_recovery.stops AS old (target)
		SELECT enrollment FROM public.s4_profile WHERE singleton AND profile=$2 AND enrollment=$1
		ON CONFLICT (target) DO UPDATE SET stopped_at=old.stopped_at
		RETURNING stopped_at`, target, TaskProfile).Scan(&at)
	return at, dbError(err)
}

func (s *Jobs) HoldExpired(ctx context.Context, target string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE lab_recovery.jobs SET state='HOLD'
		WHERE target=$1 AND state IN ('APPROVED','DISPATCHED') AND expires<=clock_timestamp()`, target)
	return err
}

func (s *Jobs) NextApproved(ctx context.Context, target string) (Job, error) {
	return scanJob(s.db.QueryRowContext(ctx, selection+` WHERE j.target=$1 AND j.state='APPROVED' ORDER BY j.approved_at LIMIT 1`, target))
}

// HoldUnclaimable stops new offers after a dispatched approval loses its
// authority. A claimed operation keeps the original reconciliation path.
func (s *Jobs) HoldUnclaimable(ctx context.Context, target, tenant string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE lab_recovery.jobs j SET state='HOLD'
		WHERE j.target=$1 AND j.state='DISPATCHED'
		AND NOT EXISTS (SELECT 1 FROM public.s4_op o WHERE o.parent=j.task_id AND o.tenant=$2 AND o.claim<>'')
		AND NOT (`+CurrentApprovalPredicate+` AND `+CurrentPlanPredicate+`)`, target, tenant)
	return err
}

// CurrentApprovalPredicate applies to a recovery job aliased j. Token use,
// current target scope and the enrollment binding are checked at dispatch and
// again in the same transaction as the first Claim.
const CurrentApprovalPredicate = `EXISTS (
		SELECT 1 FROM fleet.device_enrollments e
		JOIN fleet.devices d ON d.id=e.device_id
		JOIN iam.users u ON u.id=j.approver_id
		JOIN iam.auth_tokens tok ON tok.user_id=u.id AND tok.token_hash=j.approver_credential
		WHERE e.device_id=j.target AND j.expires>clock_timestamp()
		AND e.status='active' AND d.status='online' AND d.last_heartbeat>clock_timestamp()-interval '45 seconds'
		AND encode(sha256(convert_to(e.device_token, 'UTF8')), 'hex')=j.enrollment_binding
		AND NOT EXISTS (SELECT 1 FROM lab_recovery.stops s WHERE s.target=j.target)
		AND tok.credential_version=1 AND tok.expires_at>clock_timestamp()
		AND u.principal_kind='human' AND u.role IN ('operator','admin')
		AND (u.scope_mode='global' OR EXISTS(
			SELECT 1 FROM iam.user_label_grants g JOIN fleet.device_labels l
			ON l.key=g.key AND (g.value='' OR g.value=l.value)
			WHERE g.user_id=u.id AND l.device_id=j.target)))`

func (s *Jobs) DispatchEligible(ctx context.Context, id, target string) (bool, error) {
	var eligible bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM lab_recovery.jobs j
		WHERE j.id=$1 AND j.target=$2 AND j.state='APPROVED' AND `+CurrentApprovalPredicate+` AND `+CurrentPlanPredicate+`)`, id, target).Scan(&eligible)
	return eligible, err
}
