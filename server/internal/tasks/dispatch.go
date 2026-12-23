package tasks

import (
	"bytes"

	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"

	t "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"google.golang.org/protobuf/proto"
)

const leaseMS int64 = 3000

type Lease struct {
	Operation, Tenant, Worker string
	Fence                     uint64
	Until                     int64
}

const candidateBase = `SELECT o.id,o.tenant,o.fence FROM s4_op o
 JOIN s4_parent p ON p.tenant=o.tenant AND p.id=o.parent
 JOIN s4_device d ON d.tenant=o.tenant AND d.device=o.device
 JOIN s4_outbox q ON q.id=o.id
 WHERE o.state=2 AND NOT o.held AND o.tenant=$1 AND o.site=$2
   AND p.cancel_ver IS NULL AND p.deadline>$3 AND o.enqueued_at+$4>$3
   AND d.generation=o.generation AND d.capable
   AND (SELECT count(*) FROM s4_op h WHERE h.held AND h.tenant=o.tenant)<$5
   AND (SELECT count(*) FROM s4_op h WHERE h.held AND h.tenant=o.tenant AND h.parent=o.parent)<p.max_active
   AND (SELECT count(*) FROM s4_op h WHERE h.held AND h.tenant=o.tenant AND h.site=o.site)<p.max_site
   AND (SELECT count(*) FROM s4_op h WHERE h.held AND h.tenant=o.tenant AND h.partition_id=o.partition_id)<p.max_partition
   AND NOT EXISTS(SELECT 1 FROM s4_op h WHERE h.tenant=o.tenant AND h.device=o.device AND h.resource=o.resource AND h.held)
   AND NOT EXISTS(SELECT 1 FROM s4_op h WHERE h.tenant=o.tenant AND h.device=o.device AND h.resource=o.resource AND h.quarantined)
`

const candidate = candidateBase + ` ORDER BY o.parent,o.ordinal LIMIT 1`

// ReserveNext chooses the least served eligible tenant, then the least served
// eligible site. The decision and reservation use the same transaction.
func (s *Store) ReserveNext(ctx context.Context, worker string) (Lease, error) {
	if s.persistence != nil {
		return Lease{}, ErrScope
	}
	var l Lease
	if !token.MatchString(worker) {
		return l, ErrInvalid
	}
	e := s.write(ctx, func(tx *sql.Tx, now int64) error {
		var holds int
		if e := tx.QueryRowContext(ctx, "SELECT count(*) FROM s4_op WHERE held").Scan(&holds); e != nil {
			return e
		}
		if holds >= s.limits.Global {
			return ErrBudget
		}
		rs, e := tx.QueryContext(ctx, `SELECT tenant,site FROM s4_lane
    ORDER BY sum(served) OVER(PARTITION BY tenant),tenant,served,site`)
		if e != nil {
			return e
		}
		defer rs.Close()
		type lane struct{ tenant, site string }
		lanes := []lane{}
		for rs.Next() {
			var q lane
			if e = rs.Scan(&q.tenant, &q.site); e != nil {
				return e
			}
			lanes = append(lanes, q)
		}
		if e = rs.Err(); e != nil {
			return e
		}
		for _, q := range lanes {
			e = tx.QueryRowContext(ctx, candidate, q.tenant, q.site, now, s.limits.OfflineMS, s.limits.Tenant).Scan(&l.Operation, &l.Tenant, &l.Fence)
			if errors.Is(e, sql.ErrNoRows) {
				continue
			}
			if e != nil {
				return e
			}
			l.Fence++
			l.Worker = worker
			l.Until = now + leaseMS
			if _, e = tx.ExecContext(ctx, `UPDATE s4_op SET held=true,worker=$2,fence=$3,lease_until=$4,
       first_reserved_at=CASE WHEN first_reserved_at=0 THEN $5 ELSE first_reserved_at END WHERE id=$1`,
				l.Operation, worker, l.Fence, l.Until, now); e != nil {
				return e
			}
			_, e = tx.ExecContext(ctx, "UPDATE s4_lane SET served=served+1 WHERE tenant=$1 AND site=$2", q.tenant, q.site)
			return e
		}
		return ErrIdle
	})
	return l, e
}

func (s *Store) Takeover(ctx context.Context, tenant, operation, worker string) (Lease, error) {
	if s.persistence != nil {
		return Lease{}, ErrScope
	}
	l := Lease{Operation: operation, Tenant: tenant, Worker: worker}
	if !token.MatchString(worker) {
		return l, ErrInvalid
	}
	e := s.write(ctx, func(tx *sql.Tx, now int64) error {
		var held bool
		var until int64
		e := tx.QueryRowContext(ctx, "SELECT held,fence,lease_until FROM s4_op WHERE tenant=$1 AND id=$2", tenant, operation).Scan(&held, &l.Fence, &until)
		if errors.Is(e, sql.ErrNoRows) {
			return ErrScope
		}
		if e != nil {
			return e
		}
		if !held || now < until {
			return ErrStale
		}
		l.Fence++
		l.Until = now + leaseMS
		_, e = tx.ExecContext(ctx, "UPDATE s4_op SET worker=$2,fence=$3,lease_until=$4,permit_until=0 WHERE id=$1", operation, worker, l.Fence, l.Until)
		return e
	})
	return l, e
}

type opRow struct {
	tenant, parent, child, id, device, resource, site, partition, worker, claim, claimKey string
	generation, fence, claimFence, lastSeq                                                uint64
	action, attempt                                                                       uint32
	maxAttempts, state                                                                    int
	leaseUntil, permitUntil, nextOffer, claimedAt, deadline, enqueued                     int64
	held, quarantined                                                                     bool
	cancel                                                                                sql.NullInt64
}

func readOp(ctx context.Context, q queryer, tenant, id string) (opRow, error) {
	var o opRow
	e := q.QueryRowContext(ctx, `SELECT o.tenant,o.parent,o.child,o.id,o.device,o.resource,o.site,o.partition_id,o.worker,o.claim,o.claim_key,
   o.generation,o.fence,o.claim_fence,o.last_seq,o.action,o.attempt,p.max_attempts,o.state,
   o.lease_until,o.permit_until,o.next_offer,o.claimed_at,p.deadline,o.enqueued_at,o.held,o.quarantined,p.cancel_ver
   FROM s4_op o JOIN s4_parent p ON p.tenant=o.tenant AND p.id=o.parent WHERE o.tenant=$1 AND o.id=$2`, tenant, id).
		Scan(&o.tenant, &o.parent, &o.child, &o.id, &o.device, &o.resource, &o.site, &o.partition, &o.worker, &o.claim, &o.claimKey,
			&o.generation, &o.fence, &o.claimFence, &o.lastSeq, &o.action, &o.attempt, &o.maxAttempts, &o.state,
			&o.leaseUntil, &o.permitUntil, &o.nextOffer, &o.claimedAt, &o.deadline, &o.enqueued, &o.held, &o.quarantined, &o.cancel)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrScope
	}
	return o, e
}
func (s *Store) offer(o opRow) *t.OperationOffer {
	return &t.OperationOffer{SchemaMajor: 1, Task: &t.TaskRef{ParentId: o.parent, PlanVersion: 1}, ChildId: o.child, OperationId: o.id,
		Target:        &t.FrozenTarget{DeviceId: o.device, ResourceId: o.resource, Generation: o.generation, SiteId: o.site, PartitionId: o.partition, ActionOrdinal: o.action},
		ActionProfile: s.profile, ActionRevision: 1, ActionSha256: append([]byte(nil), s.action[:]...), DispatchFence: o.fence, Attempt: o.attempt, PermitDeadlineUnixMs: o.permitUntil}
}
func eligible(ctx context.Context, tx *sql.Tx, o opRow) (bool, error) {
	var ok bool
	e := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM s4_device WHERE tenant=$1 AND device=$2 AND generation=$3 AND capable) AND NOT EXISTS(SELECT 1 FROM s4_op WHERE tenant=$1 AND device=$2 AND resource=$4 AND quarantined)`, o.tenant, o.device, o.generation, o.resource).Scan(&ok)
	return ok, e
}
func (s *Store) Publish(ctx context.Context, l Lease) (*t.OperationOffer, error) {
	if s.persistence != nil {
		return nil, ErrScope
	}
	var offer *t.OperationOffer
	e := s.write(ctx, func(tx *sql.Tx, now int64) error {
		o, err := readOp(ctx, tx, l.Tenant, l.Operation)
		if err != nil {
			return err
		}
		offer, err = s.publishTx(ctx, tx, now, l, o)
		return err
	})
	return offer, e
}
func (s *Store) publishTx(ctx context.Context, tx *sql.Tx, now int64, l Lease, o opRow) (*t.OperationOffer, error) {
	if o.cancel.Valid || now >= o.deadline || now >= o.enqueued+s.limits.OfflineMS {
		return nil, ErrClosed
	}
	if !o.held || l.Fence != o.fence || l.Worker != o.worker || now >= o.leaseUntil {
		return nil, ErrStale
	}
	if o.state != waiting || o.claim != "" || o.quarantined {
		return nil, ErrClosed
	}
	ok, err := eligible(ctx, tx, o)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrScope
	}
	if int(o.attempt) >= o.maxAttempts || now < o.nextOffer {
		return nil, ErrBackoff
	}
	o.attempt++
	o.permitUntil = min(o.leaseUntil, o.deadline, o.enqueued+s.limits.OfflineMS)
	delay := int64(250)
	if o.attempt > 1 {
		delay = 750
	}
	if _, err = tx.ExecContext(ctx, `UPDATE s4_op SET attempt=$2,permit_until=$3,next_offer=$4 WHERE id=$1`, o.id, o.attempt, o.permitUntil, now+delay); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE s4_outbox SET published=$2 WHERE id=$1`, o.id, o.attempt); err != nil {
		return nil, err
	}
	return s.offer(o), nil
}
func (s *Store) Poll(ctx context.Context, tenant, device string, limit uint32) ([]*t.OperationOffer, error) {
	if !labDevice.MatchString(device) || limit == 0 || limit > 64 {
		return nil, ErrInvalid
	}
	if err := s.checkRecoveryEnrollment(ctx, s.db, tenant, device, false); err != nil {
		return nil, err
	}
	query := `SELECT o.id,o.parent,o.child,o.resource,o.generation,o.site,o.partition_id,o.action,o.fence,o.attempt,o.permit_until
   FROM s4_op o JOIN s4_parent p ON p.tenant=o.tenant AND p.id=o.parent
   JOIN s4_outbox q ON q.id=o.id JOIN s4_device d ON d.tenant=o.tenant AND d.device=o.device
   WHERE o.tenant=$1 AND o.device=$2 AND d.capable AND d.generation=o.generation AND o.state=2 AND o.held AND o.claim=''
   AND q.published=o.attempt AND o.attempt>0 AND p.cancel_ver IS NULL
   AND o.permit_until>extract(epoch from clock_timestamp())*1000`
	args := []any{tenant, device, limit}
	if s.persistence != nil {
		query += ` AND NOT EXISTS(SELECT FROM p104_stop WHERE tenant=$1)`
	}
	if s.enrollment != "" {
		query += " AND " + recoveryOfferEligible("$4")
		args = append(args, s.enrollment)
	}
	if s.recoveryBound {
		query += " AND recovery_boundary.allowed(true)"
	}
	rows, e := s.db.QueryContext(ctx, query+" ORDER BY o.parent,o.ordinal LIMIT $3", args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := []*t.OperationOffer{}
	for rows.Next() {
		o := opRow{tenant: tenant, device: device}
		if e = rows.Scan(&o.id, &o.parent, &o.child, &o.resource, &o.generation, &o.site, &o.partition, &o.action, &o.fence, &o.attempt, &o.permitUntil); e != nil {
			return nil, e
		}
		result = append(result, s.offer(o))
	}
	return result, rows.Err()
}
func (s *Store) Claim(ctx context.Context, tenant, device string, r *t.ClaimRequest) (*t.ClaimReply, error) {
	a := new(t.ClaimReply)
	err := s.writeWithRecoveryAuthority(ctx, false, func(tx *sql.Tx, now int64) error {
		return s.claimTx(ctx, tx, now, tenant, device, r, a)
	})
	if errors.Is(err, ErrInvalid) {
		return nil, err
	}
	return a, err
}

func (s *Store) claimTx(ctx context.Context, tx *sql.Tx, now int64, tenant, device string, r *t.ClaimRequest, a *t.ClaimReply) error {
	if r == nil || !token.MatchString(r.OperationId) || !token.MatchString(r.AttemptKey) || !validGeneration(r.Generation) ||
		!validGeneration(r.DispatchFence) || !bytes.Equal(r.ActionSha256, s.action[:]) {
		return ErrInvalid
	}
	*a = t.ClaimReply{OperationId: r.OperationId, Code: t.AckCode_ACK_CODE_REJECTED}
	if err := s.checkRecoveryEnrollment(ctx, tx, tenant, device, true); err != nil {
		return err
	}
	o, e := readOp(ctx, tx, tenant, r.OperationId)
	if e != nil {
		return e
	}
	if o.device != device || o.generation != r.Generation {
		return ErrScope
	}
	if o.claim != "" {
		if o.claimKey == r.AttemptKey && o.claimFence == r.DispatchFence {
			a.Code = t.AckCode_ACK_CODE_DUPLICATE
			a.ClaimId = o.claim
			a.IssuedUnixMs = o.claimedAt
		}
		return nil
	}
	if err := s.persistentStopped(ctx, tx, tenant); err != nil {
		return err
	}
	planUntil, err := s.checkRecoveryClaimApproval(ctx, tx, o.parent, tenant)
	if err != nil {
		return err
	}
	if o.cancel.Valid {
		a.Code = t.AckCode_ACK_CODE_CANCELLED
		return nil
	}
	if o.fence != r.DispatchFence || !o.held || o.permitUntil == 0 {
		a.Code = t.AckCode_ACK_CODE_STALE
		return nil
	}
	if now >= o.permitUntil || now >= o.deadline {
		a.Code = t.AckCode_ACK_CODE_EXPIRED
		return nil
	}
	if o.state != waiting {
		return nil
	}
	ok, e := eligible(ctx, tx, o)
	if e != nil {
		return e
	}
	if !ok {
		return ErrScope
	}
	a.Code = t.AckCode_ACK_CODE_COMMITTED
	a.ClaimId = identity("slice4/claim/v1", tenant, o.id, r.AttemptKey)
	a.IssuedUnixMs = now
	written, e := tx.ExecContext(ctx, `UPDATE s4_op SET claim=$2,claim_key=$3,claim_fence=$4,claimed_at=$5,state=3
            WHERE id=$1 AND ($6::timestamptz IS NULL OR $6::timestamptz>clock_timestamp())`, o.id, a.ClaimId, r.AttemptKey, o.fence, now, planUntil)
	if e != nil {
		return e
	}
	if n, e := written.RowsAffected(); e != nil {
		return e
	} else if n != 1 {
		*a = t.ClaimReply{OperationId: r.OperationId, Code: t.AckCode_ACK_CODE_EXPIRED}
		return nil
	}
	if _, e = tx.ExecContext(ctx, "DELETE FROM s4_outbox WHERE id=$1", o.id); e != nil {
		return e
	}
	return bump(ctx, tx, o)
}

// claimStopRequested exposes only a stop bit to the holder of the original Claim.
func (s *Store) claimStopRequested(ctx context.Context, tenant, device, id, claim string) (bool, error) {
	query := `SELECT p.cancel_ver IS NOT NULL`
	args := []any{tenant, device, id, claim}
	if s.persistence != nil {
		query += ` OR EXISTS(SELECT FROM p104_stop WHERE tenant=$1)`
	}
	if s.enrollment != "" {
		query += ` OR EXISTS (SELECT 1 FROM lab_recovery.stops WHERE target=$5)
			OR EXISTS (SELECT 1 FROM lab_recovery.jobs j WHERE j.id=p.request AND j.target=$5
				AND j.plan_attempt<>'' AND NOT ` + labrecovery.CurrentPlanPredicate + `)`
		args = append(args, s.enrollment)
	}
	if s.recoveryBound {
		query += ` OR NOT recovery_boundary.allowed(true)
			OR o.fence<>o.claim_fence OR o.state<>3 OR o.quarantined
			OR NOT EXISTS (SELECT FROM public.s4_device d
				WHERE d.tenant=o.tenant AND d.device=o.device AND d.capable AND d.generation=o.generation)`
	}
	var stop bool
	e := s.db.QueryRowContext(ctx, query+` FROM s4_op o JOIN s4_parent p ON p.tenant=o.tenant AND p.id=o.parent
        WHERE o.tenant=$1 AND o.device=$2 AND o.id=$3 AND o.claim=$4`, args...).Scan(&stop)
	return stop, e
}

func bump(ctx context.Context, tx *sql.Tx, o opRow) error {
	_, e := tx.ExecContext(ctx, "UPDATE s4_parent SET ver=ver+1 WHERE tenant=$1 AND id=$2", o.tenant, o.parent)
	return e
}
func terminal(state int) bool {
	return state == succeeded || state == failed || state == cancelled || state == excluded
}
func reportState(effect t.Effect) (int, bool) {
	switch effect {
	case t.Effect_EFFECT_NOT_STARTED, t.Effect_EFFECT_IN_PROGRESS:
		return active, true
	case t.Effect_EFFECT_VERIFIED_SUCCESS:
		return succeeded, true
	case t.Effect_EFFECT_VERIFIED_FAILURE:
		return failed, true
	case t.Effect_EFFECT_VERIFIED_STOPPED:
		return cancelled, true
	case t.Effect_EFFECT_UNKNOWN:
		return unknown, true
	default:
		return 0, false
	}
}

// Report preserves the bytes that arrived on the wire. It never hashes a
// re-encoded message. The same sequence with different bytes is quarantined.
func (s *Store) Report(ctx context.Context, tenant, device string, raw []byte) (*t.ReportAck, error) {
	a := new(t.ReportAck)
	err := s.writeWithRecoveryAuthority(ctx, true, func(tx *sql.Tx, now int64) error {
		return s.reportTx(ctx, tx, now, tenant, device, raw, a)
	})
	if errors.Is(err, ErrInvalid) {
		return nil, err
	}
	return a, err
}

func (s *Store) reportTx(ctx context.Context, tx *sql.Tx, now int64, tenant, device string, raw []byte, a *t.ReportAck) error {
	if len(raw) == 0 || len(raw) > 32768 {
		return ErrInvalid
	}
	r := &t.OperationReport{}
	if e := (proto.UnmarshalOptions{RecursionLimit: 32}).Unmarshal(raw, r); e != nil {
		return ErrInvalid
	}
	state, ok := reportState(r.Effect)
	if !ok || r.SchemaMajor != 1 || !token.MatchString(r.OperationId) || !token.MatchString(r.ClaimId) || !validGeneration(r.Generation) ||
		!validGeneration(r.EventSeq) || (terminal(state) || len(r.EvidenceSha256) != 0) && len(r.EvidenceSha256) != 32 {
		return ErrInvalid
	}
	sum := sha256.Sum256(raw)
	*a = t.ReportAck{OperationId: r.OperationId, EventSeq: r.EventSeq, Code: t.AckCode_ACK_CODE_REJECTED}
	if err := s.checkRecoveryEnrollment(ctx, tx, tenant, device, true); err != nil {
		return err
	}
	o, e := readOp(ctx, tx, tenant, r.OperationId)
	if e != nil {
		return e
	}
	if o.device != device || o.generation != r.Generation || o.claim == "" || o.claim != r.ClaimId {
		return ErrScope
	}
	var prior []byte
	var at int64
	e = tx.QueryRowContext(ctx, "SELECT digest,first_at FROM s4_report WHERE id=$1 AND seq=$2", o.id, r.EventSeq).Scan(&prior, &at)
	if e == nil {
		if bytes.Equal(prior, sum[:]) {
			a.Code = t.AckCode_ACK_CODE_DUPLICATE
			a.FirstReceivedUnixMs = &at
			return nil
		}
		a.Code = t.AckCode_ACK_CODE_CONFLICT
		if _, e = tx.ExecContext(ctx, "INSERT INTO s4_conflict(id,seq,digest,wire) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", o.id, r.EventSeq, sum[:], raw); e != nil {
			return e
		}
		if o.quarantined {
			return nil
		}
		if _, e = tx.ExecContext(ctx, "UPDATE s4_op SET quarantined=true,state=8 WHERE id=$1", o.id); e != nil {
			return e
		}
		if e = s.latchRecoveryStop(ctx, tx); e != nil {
			return e
		}
		return bump(ctx, tx, o)
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if o.quarantined {
		return nil
	}
	if terminal(o.state) || r.EventSeq <= o.lastSeq {
		a.Code = t.AckCode_ACK_CODE_STALE
		return nil
	}
	if r.EventSeq != o.lastSeq+1 || (o.state == unknown && state == active) {
		return nil
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO s4_report(id,seq,digest,effect,first_at,wire) VALUES($1,$2,$3,$4,$5,$6)", o.id, r.EventSeq, sum[:], r.Effect, now, raw); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE s4_op SET state=$2,last_seq=$3,held=$4 WHERE id=$1", o.id, state, r.EventSeq, !terminal(state)); e != nil {
		return e
	}
	if state == failed || state == unknown {
		if e = s.latchRecoveryStop(ctx, tx); e != nil {
			return e
		}
	}
	if e = bump(ctx, tx, o); e != nil {
		return e
	}
	a.Code = t.AckCode_ACK_CODE_COMMITTED
	a.FirstReceivedUnixMs = &now
	return nil
}

// Sweep expires unclaimed operations whose execution rights cannot be
// granted anymore. Already claimed operations remain available for reconciliation.
func (s *Store) Sweep(ctx context.Context, tenant, id string) error {
	return s.write(ctx, func(tx *sql.Tx, now int64) error {
		v, e := view(ctx, tx, tenant, id)
		if e != nil {
			return e
		}
		if v.CancelVersion != nil {
			return nil
		}
		var deadline int64
		if e = tx.QueryRowContext(ctx, "SELECT deadline FROM s4_parent WHERE tenant=$1 AND id=$2", tenant, id).Scan(&deadline); e != nil {
			return e
		}
		if now >= deadline && v.Counts.Unexpanded > 0 {
			// Deadline closes an unexpanded tail through the same logical cancellation gate.
			if _, e = tx.ExecContext(ctx, "UPDATE s4_parent SET ver=ver+1,cancel_ver=ver+1,cancel_key='deadline' WHERE tenant=$1 AND id=$2", tenant, id); e != nil {
				return e
			}
		}
		r, e := tx.ExecContext(ctx, `UPDATE s4_op o SET state=CASE WHEN $3>=p.deadline THEN 6
    WHEN NOT EXISTS (SELECT 1 FROM s4_device d WHERE d.tenant=o.tenant AND d.device=o.device AND d.generation=o.generation AND d.capable) THEN 7 ELSE 5 END,
    held=false,permit_until=0 FROM s4_parent p WHERE p.tenant=o.tenant AND p.id=o.parent
    AND o.tenant=$1 AND o.parent=$2 AND o.state=2 AND o.claim='' AND
    ($3>=p.deadline OR $3>=o.enqueued_at+$4 OR (o.attempt>=p.max_attempts AND o.permit_until<=$3)
     OR NOT EXISTS (SELECT 1 FROM s4_device d WHERE d.tenant=o.tenant AND d.device=o.device AND d.generation=o.generation AND d.capable))`,
			tenant, id, now, s.limits.OfflineMS)
		if e != nil {
			return e
		}
		n, e := r.RowsAffected()
		if e != nil || n == 0 {
			return e
		}
		if _, e = tx.ExecContext(ctx, `DELETE FROM s4_outbox q USING s4_op o WHERE q.id=o.id AND o.tenant=$1 AND o.parent=$2 AND o.state<>2`, tenant, id); e != nil {
			return e
		}
		return bump(ctx, tx, opRow{tenant: tenant, parent: id})
	})
}
