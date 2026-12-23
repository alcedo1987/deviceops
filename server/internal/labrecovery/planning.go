package labrecovery

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
)

const PlanningProposalSchema = "deviceops.lab.diagnostic-proposal.v1"
const planPrefix = "p101-"

var (
	ErrPlanDenied = errors.New("diagnostic planning authority denied")
	ErrPlanStale  = errors.New("diagnostic planning evidence changed")
	ErrPlanBudget = errors.New("diagnostic planning budget exhausted")
)

const planningSchema = `
	CREATE TABLE IF NOT EXISTS lab_recovery.plan_attempts (
		id text PRIMARY KEY, incident text NOT NULL, target text NOT NULL, authority text NOT NULL,
		enrollment_binding text NOT NULL, authority_stamp text NOT NULL, version text NOT NULL, boot text NOT NULL, session_id text NOT NULL, seq bigint NOT NULL,
		valid_until timestamptz, summary bytea, origins jsonb NOT NULL, summary_sha text NOT NULL,
		created_at timestamptz NOT NULL DEFAULT clock_timestamp(), finished boolean NOT NULL DEFAULT false,
		UNIQUE(target,incident,version));
    ALTER TABLE lab_recovery.plan_attempts ADD COLUMN IF NOT EXISTS enrollment_binding text NOT NULL DEFAULT '',
        ADD COLUMN IF NOT EXISTS authority_stamp text NOT NULL DEFAULT '';
    CREATE OR REPLACE FUNCTION lab_recovery.planning_authority_stamp(target text, credential text) RETURNS text
    LANGUAGE sql VOLATILE AS $$
        SELECT encode(sha256(convert_to(jsonb_agg(
            jsonb_build_array(u.id, u.xmin::text, t.xmin::text, g.key, g.value, g.xmin::text, l.value, l.xmin::text)
            ORDER BY u.id, g.key, g.value)::text,'UTF8')),'hex')
        FROM iam.users u JOIN iam.auth_tokens t ON t.user_id=u.id
        JOIN iam.user_label_grants g ON g.user_id=u.id
        JOIN fleet.device_labels l ON l.device_id=target AND l.key=g.key AND (g.value='' OR l.value=g.value)
        WHERE u.principal_kind='service' AND u.role='viewer' AND u.scope_mode='restricted' AND u.service_target=target
            AND t.token_hash=credential AND t.credential_version=1 AND t.expires_at>clock_timestamp() AND t.share_scope IS NULL
    $$;`

// CurrentPlanPredicate is checked on dispatch and poll. Approval and first
// Claim additionally acquire a share lock on the diagnostic stream.
const CurrentPlanPredicate = `(j.plan_attempt='' OR EXISTS (
	SELECT 1 FROM lab_recovery.plan_attempts pa JOIN diag_stream_v1 s
		ON s.tenant='lab-recovery' AND s.device=pa.target AND s.provider='p1-fixture'
		WHERE pa.id=j.plan_attempt AND pa.finished AND pa.target=j.target AND pa.valid_until>clock_timestamp()
		AND EXISTS (SELECT 1 FROM fleet.device_enrollments e JOIN public.s4_profile profile
            ON profile.singleton AND profile.enrollment=e.device_id AND profile.profile='` + TaskProfile + `'
            WHERE e.device_id=pa.target AND e.status='active' AND e.platform='mac'
            AND encode(sha256(convert_to(e.device_token,'UTF8')),'hex')=pa.enrollment_binding)
        AND s.boot=pa.boot AND s.session_id=pa.session_id AND s.seq=pa.seq AND NOT s.resnapshot
        AND pa.authority_stamp=lab_recovery.planning_authority_stamp(pa.target,pa.authority)
		AND NOT EXISTS (SELECT 1 FROM diag_conflict_v1 c WHERE c.tenant=s.tenant AND c.device=s.device
			AND c.provider=s.provider AND c.boot=s.boot AND c.session_id=s.session_id)))`

type PlanTicket struct {
	ID      string          `json:"id,omitempty"`
	Version string          `json:"version,omitempty"`
	Summary json.RawMessage `json:"summary"`
}

// A short-lived witness binds the plan to the exact committed authority
// rows. Re-granting the same label creates a different witness and requires a
// fresh plan. This witness stays in the private PG generation, alongside the
// diagnostic stream; it is not an external authority for restoring a backup.
type planSubject struct {
	enrollment, scope string
}

func planAuthority(ctx context.Context, tx *sql.Tx, target, credential string) (planSubject, error) {
	var subject planSubject
	err := tx.QueryRowContext(ctx, `SELECT encode(sha256(convert_to(e.device_token,'UTF8')),'hex'),
        coalesce(lab_recovery.planning_authority_stamp(e.device_id,$2),'')
        FROM fleet.device_enrollments e
        JOIN public.s4_profile profile ON profile.singleton AND profile.profile=$3 AND profile.enrollment=e.device_id
        WHERE e.device_id=$1 AND e.platform='mac' AND e.status='active' AND nullif(e.device_token,'') IS NOT NULL
        FOR SHARE OF e`, target, credential, TaskProfile).Scan(&subject.enrollment, &subject.scope)
	if errors.Is(err, sql.ErrNoRows) {
		return planSubject{}, nil
	}
	return subject, err
}

func planStopped(ctx context.Context, tx *sql.Tx, target string) (bool, error) {
	var stopped bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM lab_recovery.stops WHERE target=$1
		UNION ALL SELECT 1 FROM lab_recovery.jobs WHERE target=$1 AND state='HOLD'
		UNION ALL SELECT 1 FROM s4_op WHERE tenant='lab-recovery' AND (state IN (5,8) OR quarantined))`, target).Scan(&stopped)
	return stopped, err
}

func (s *Jobs) PreparePlan(ctx context.Context, incident, target, authority string) (PlanTicket, error) {
	var ticket PlanTicket
	if !ValidEvent(incident) || !validTarget.MatchString(target) || !ValidDigest(authority) {
		return ticket, ErrPlanDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ticket, err
	}
	defer tx.Rollback()
	// This lock serializes attempt accounting, even across independent TS processes.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(572152365)"); err != nil {
		return ticket, err
	}
	subject, err := planAuthority(ctx, tx, target, authority)
	if err != nil {
		return ticket, err
	}
	if subject.scope == "" {
		return ticket, ErrPlanDenied
	}
	stopped, err := planStopped(ctx, tx, target)
	if err != nil {
		return ticket, err
	}
	snap, err := diagmodel.ReadPlanning(ctx, tx, target, subject.enrollment, stopped)
	if err != nil {
		return ticket, err
	}
	ticket.Summary, err = diagmodel.EncodeSummary(snap.Plan.Summary)
	if err != nil {
		return ticket, err
	}
	if stopped || snap.Plan.Summary.Reason == "budget_exhausted" {
		return ticket, nil
	}
	version := snap.Version()
	// An earlier ticket is never re-issued, even if its caller died before using it.
	var count int
	var busy bool
	err = tx.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM lab_recovery.plan_attempts WHERE target=$1 AND incident=$2),
		EXISTS(SELECT 1 FROM lab_recovery.plan_attempts WHERE target=$1 AND NOT finished AND created_at+interval '15 seconds'>clock_timestamp())`,
		target, incident).Scan(&count, &busy)
	if err != nil {
		return ticket, err
	}
	if count >= 3 || busy {
		return PlanTicket{}, ErrPlanBudget
	}
	id := planPrefix + diagmodel.Digest([]byte(target + "\x00" + incident + "\x00" + version))[:59]
	origins, err := json.Marshal(snap.Plan.Origins)
	if err != nil {
		return PlanTicket{}, err
	}
	var expires *time.Time
	if !snap.Plan.ValidUntil.IsZero() {
		expires = &snap.Plan.ValidUntil
	}
	var stored string
	err = tx.QueryRowContext(ctx, `INSERT INTO lab_recovery.plan_attempts(id,incident,target,authority,version,boot,session_id,seq,valid_until,summary,origins,summary_sha,enrollment_binding,authority_stamp)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING RETURNING id`,
		id, incident, target, authority, version, snap.Boot, snap.Session, snap.Sequence, expires, []byte(ticket.Summary), string(origins), diagmodel.Digest(ticket.Summary), subject.enrollment, subject.scope).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return PlanTicket{}, ErrPlanBudget
	}
	if err != nil {
		return PlanTicket{}, err
	}
	ticket.ID, ticket.Version = stored, version
	return ticket, tx.Commit()
}

func (s *Jobs) PublishPlan(ctx context.Context, id, version, target, authority string, decisionRaw []byte) (Job, error) {
	if !ValidEvent(id) || !ValidDigest(version) || !ValidDigest(authority) {
		return Job{}, ErrPlanDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Job{}, err
	}
	defer tx.Rollback()
	subject, err := planAuthority(ctx, tx, target, authority)
	if err != nil {
		return Job{}, err
	}
	if subject.scope == "" {
		return Job{}, ErrPlanDenied
	}
	var stored []byte
	var incident string
	err = tx.QueryRowContext(ctx, `SELECT summary,incident FROM lab_recovery.plan_attempts
		WHERE id=$1 AND version=$2 AND target=$3 AND authority=$4 AND NOT finished
		AND enrollment_binding=$5 AND authority_stamp=$6 AND summary IS NOT NULL AND created_at+interval '15 seconds'>clock_timestamp() FOR UPDATE`, id, version, target, authority, subject.enrollment, subject.scope).Scan(&stored, &incident)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrPlanStale
	}
	if err != nil {
		return Job{}, err
	}
	stopped, err := planStopped(ctx, tx, target)
	if err != nil {
		return Job{}, err
	}
	snap, err := diagmodel.ReadPlanning(ctx, tx, target, subject.enrollment, stopped)
	if err != nil {
		return Job{}, err
	}
	if stopped || snap.Version() != version {
		return Job{}, ErrPlanStale
	}
	var claimed bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS (
        SELECT 1 FROM lab_recovery.plan_attempts a JOIN lab_recovery.jobs j ON j.plan_attempt=a.id
        JOIN s4_op o ON o.tenant='lab-recovery' AND o.parent=j.task_id
        WHERE a.target=$1 AND a.incident=$2 AND o.claim<>'')`, target, incident).Scan(&claimed); err != nil {
		return Job{}, err
	}
	if claimed {
		return Job{}, ErrPlanStale
	}
	var summary diagmodel.Summary
	if err = json.Unmarshal(stored, &summary); err != nil {
		return Job{}, err
	}
	decision, err := diagmodel.ValidateDecision(decisionRaw, summary)
	if err != nil {
		return Job{}, ErrEvidence
	}
	raw, err := planningProposal(id, version, decision)
	if err != nil {
		return Job{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO lab_recovery.jobs
		(id,state,target,recommendation,proposal_sha,proposal_raw,expires,proposal_expires,plan_attempt)
		SELECT $1,'PROPOSED',$2,$3,$4,$5,deadline,deadline,$1
		FROM (SELECT clock_timestamp()+interval '5 minutes' AS deadline) t`, id, target, decision.Action, diagmodel.Digest(raw), raw); err != nil {
		return Job{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE lab_recovery.plan_attempts SET finished=true WHERE id=$1`, id); err != nil {
		return Job{}, err
	}
	// Old proposals remain available as originals. A claimed operation keeps
	// its state and receipt. An approved unclaimed version is gated separately.
	if _, err = tx.ExecContext(ctx, `UPDATE lab_recovery.jobs j SET expires=clock_timestamp()
		FROM lab_recovery.plan_attempts a WHERE j.plan_attempt=a.id AND j.id<>$1
		AND a.incident=$2 AND j.target=$3 AND j.state='PROPOSED' AND j.expires>clock_timestamp()`, id, incident, target); err != nil {
		return Job{}, err
	}
	if err = tx.Commit(); err != nil {
		return Job{}, err
	}
	return s.Get(ctx, Scope{Target: target, Unrestricted: true}, id)
}

type versionedProposal struct {
	Schema   string   `json:"schema"`
	EventID  string   `json:"eventId"`
	Status   string   `json:"status"`
	Version  string   `json:"evidenceVersion"`
	Proposal Proposal `json:"proposal"`
}

func planningProposal(id, version string, d diagmodel.Decision) ([]byte, error) {
	refs := d.Refs
	if refs == nil {
		refs = []string{}
	}
	return json.Marshal(versionedProposal{PlanningProposalSchema, id, "PASS", version, Proposal{
		Diagnosis: d.Reason, Rationale: "依据当前受限诊断证据，按规则选择下一步。", EvidenceRefs: refs, RecommendedAction: d.Action,
		State: "PROPOSAL_ONLY", RequiresHumanApproval: true}})
}

func readPlanningProposal(raw []byte, id, action string) (*Proposal, error) {
	var envelope versionedProposal
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, ErrEvidence
	}
	p := envelope.Proposal
	if envelope.Schema != PlanningProposalSchema || envelope.EventID != id || !ValidDigest(envelope.Version) ||
		p.RecommendedAction != action || (action != diagmodel.Inspect && action != Restart) ||
		len(p.EvidenceRefs) > diagmodel.MaxPlanEvidence || (action == Restart && (p.Diagnosis != "demo_stopped" || len(p.EvidenceRefs) < 2)) {
		return nil, ErrEvidence
	}
	// Go generates every field including human-visible prose.
	canonical, err := planningProposal(id, envelope.Version, diagmodel.Decision{Action: action, Reason: p.Diagnosis, Refs: p.EvidenceRefs})
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrEvidence
	}
	return &p, nil
}

// PlanDeadline uses a diagnostic stream row share lock until the caller's
// transaction commits. An unbound legacy A01 job has no extra restriction.
func PlanDeadline(ctx context.Context, tx *sql.Tx, job string) (*time.Time, error) {
	var attempt string
	err := tx.QueryRowContext(ctx, "SELECT plan_attempt FROM lab_recovery.jobs WHERE id=$1", job).Scan(&attempt)
	if err != nil || attempt == "" {
		return nil, err
	}
	var target, boot, session, authority string
	var subject planSubject
	var seq uint64
	var until *time.Time
	err = tx.QueryRowContext(ctx, `SELECT target,boot,session_id,seq,valid_until,authority,enrollment_binding,authority_stamp FROM lab_recovery.plan_attempts
		WHERE id=$1 AND finished AND valid_until>clock_timestamp()`, attempt).Scan(&target, &boot, &session, &seq, &until, &authority, &subject.enrollment, &subject.scope)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPlanStale
	}
	if err != nil {
		return nil, err
	}
	ok, err := diagmodel.PlanningCurrent(ctx, tx, target, boot, session, seq)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrPlanStale
	}
	currentSubject, err := planAuthority(ctx, tx, target, authority)
	if err != nil {
		return nil, err
	}
	if currentSubject.scope == "" || currentSubject != subject {
		return nil, ErrPlanStale
	}
	var stillCurrent bool
	err = tx.QueryRowContext(ctx, `SELECT $1::timestamptz>clock_timestamp()`, until).Scan(&stillCurrent)
	if err != nil {
		return nil, err
	}
	if !stillCurrent {
		return nil, ErrPlanStale
	}
	return until, nil
}

func (s *Jobs) PrunePlans(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE lab_recovery.plan_attempts SET summary=NULL
		WHERE summary IS NOT NULL AND created_at<=clock_timestamp()-interval '24 hours';
		DELETE FROM lab_recovery.plan_attempts WHERE created_at<=clock_timestamp()-interval '30 days';`)
	return err
}
