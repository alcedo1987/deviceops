package tasks

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"

	t "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"github.com/lib/pq"
)

type WorkerLease struct {
	Tenant     string `json:"tenant"`
	Parent     string `json:"parent"`
	Operation  string `json:"operation"`
	Generation uint64 `json:"generation"`
	Epoch      string `json:"epoch"`
	Fence      uint64 `json:"fence"`
	EventSHA   string `json:"eventSha"`
}

type WorkerProgress struct {
	State   string `json:"state"`
	Attempt uint32 `json:"attempt"`
}

type WorkerCheckpoint struct {
	Revision uint64 `json:"revision"`
	Fence    uint64 `json:"fence"`
}

func (s *Store) PullPersistent(ctx context.Context, worker string, tenants []string, limit int) ([]WorkerLease, error) {
	if s.persistence == nil || !token.MatchString(worker) || len(tenants) == 0 || len(tenants) > 16 || limit < 1 || limit > 16 {
		return nil, ErrInvalid
	}
	out := make([]WorkerLease, 0, limit)
	err := s.write(ctx, func(tx *sql.Tx, now int64) error {
		selected := make([]string, 0, limit)
		for range limit {
			l, err := s.reservePersistent(ctx, tx, now, worker, tenants, selected)
			if errors.Is(err, ErrIdle) {
				break
			}
			if errors.Is(err, ErrBackpressure) && len(out) > 0 {
				break
			}
			if err != nil {
				return err
			}
			out = append(out, l)
			selected = append(selected, l.Operation)
		}
		return nil
	})
	return out, err
}

// Run against the ordered ready index. Keep the scope, quota and eligibility
// predicates tied to each candidate while computing held rows only once for
// this tenant. OFFSET 0 keeps PostgreSQL from joining and sorting the entire
// queue before applying the first-eligible limit.
const persistentCandidate = `WITH held AS MATERIALIZED (
	SELECT parent,site,partition_id FROM s4_op WHERE held AND tenant=$1
)
SELECT o.id FROM s4_op o WHERE o.tenant=$1 AND o.site=$2 AND o.state=2 AND NOT o.held
	AND o.enqueued_at+$4>$3
	AND (SELECT count(*) FROM held)<$5
	AND (SELECT 1 FROM s4_parent p WHERE p.tenant=$1 AND p.id=o.parent
		AND p.cancel_ver IS NULL AND p.deadline>$3
		AND (SELECT count(*) FROM held h WHERE h.parent=o.parent)<p.max_active
		AND (SELECT count(*) FROM held h WHERE h.site=$2)<p.max_site
		AND (SELECT count(*) FROM held h WHERE h.partition_id=o.partition_id)<p.max_partition
		OFFSET 0)=1
	AND (SELECT 1 FROM s4_device d WHERE d.tenant=$1 AND d.device=o.device AND d.capable AND d.generation=o.generation OFFSET 0)=1
	AND (SELECT 1 FROM s4_outbox q WHERE q.id=o.id OFFSET 0)=1
	AND (SELECT 1 FROM s4_op h WHERE h.tenant=$1 AND h.device=o.device AND h.resource=o.resource AND h.held OFFSET 0) IS NULL
	AND (SELECT 1 FROM s4_op h WHERE h.tenant=$1 AND h.device=o.device AND h.resource=o.resource AND h.quarantined LIMIT 1) IS NULL
	ORDER BY o.enqueued_at,o.parent,o.ordinal LIMIT 1`

// A unit of work costs one credit and a visit grants one credit. Ordering by
// last served turn implements equal-weight deficit round robin with a one-unit
// cap. Empty lanes accrue no credit. Both leased and new work use this turn.
func (s *Store) reservePersistent(ctx context.Context, tx *sql.Tx, now int64, worker string, tenants, selected []string) (WorkerLease, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant,site FROM s4_lane q WHERE tenant=ANY($1)
		AND NOT EXISTS (SELECT FROM p104_stop s WHERE s.tenant=q.tenant)
		ORDER BY max(served) OVER(PARTITION BY tenant),tenant,served,site`, pq.Array(tenants))
	if err != nil {
		return WorkerLease{}, err
	}
	type lane struct{ tenant, site string }
	var lanes []lane
	for rows.Next() {
		var q lane
		if err = rows.Scan(&q.tenant, &q.site); err != nil {
			rows.Close()
			return WorkerLease{}, err
		}
		lanes = append(lanes, q)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return WorkerLease{}, err
	}
	var holds int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM s4_op WHERE held`).Scan(&holds); err != nil {
		return WorkerLease{}, err
	}
	for _, q := range lanes {
		var id string
		err = tx.QueryRowContext(ctx, `SELECT o.id FROM s4_op o JOIN s4_parent p ON (p.tenant,p.id)=(o.tenant,o.parent)
			JOIN s4_device d ON (d.tenant,d.device)=(o.tenant,o.device)
			WHERE o.tenant=$1 AND o.site=$2 AND o.id<>ALL($6) AND o.held AND o.state IN(2,3) AND NOT o.quarantined AND (
				(o.state=3 AND o.lease_until<=$3)
				OR (o.state=2 AND p.cancel_ver IS NULL AND p.deadline>$3 AND o.enqueued_at+$5>$3
					AND d.capable AND d.generation=o.generation AND o.attempt<p.max_attempts
					AND (o.lease_until<=$3 OR (o.worker=$4 AND NOT EXISTS (
						SELECT FROM p104_event e WHERE e.operation=o.id AND e.kind='offer' AND e.fence=o.fence)))))
			ORDER BY o.enqueued_at,o.ordinal,o.id LIMIT 1`, q.tenant, q.site, now, worker, s.limits.OfflineMS, pq.Array(selected)).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) && holds < s.limits.Global {
			err = tx.QueryRowContext(ctx, persistentCandidate, q.tenant, q.site, now, s.limits.OfflineMS, s.limits.Tenant).Scan(&id)
		}
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return WorkerLease{}, err
		}
		o, err := readOp(ctx, tx, q.tenant, id)
		if err != nil {
			return WorkerLease{}, err
		}
		if !o.held || o.leaseUntil <= now {
			tag, err := tx.ExecContext(ctx, `UPDATE s4_op SET held=true,worker=$2,fence=fence+1,lease_until=$3,
				permit_until=0,first_reserved_at=CASE WHEN first_reserved_at=0 THEN $4 ELSE first_reserved_at END
				WHERE id=$1 AND fence=$5 AND worker=$6 AND (NOT held OR lease_until<=$4)`,
				o.id, worker, now+leaseMS, now, o.fence, o.worker)
			if err != nil {
				return WorkerLease{}, err
			}
			if n, err := tag.RowsAffected(); err != nil || n != 1 {
				return WorkerLease{}, ErrStale
			}
			o.fence++
		}
		if _, err := tx.ExecContext(ctx, `WITH turn AS(UPDATE p104_authority SET turn=turn+1 RETURNING turn)
			UPDATE s4_lane SET served=turn.turn FROM turn WHERE tenant=$1 AND site=$2`, q.tenant, q.site); err != nil {
			return WorkerLease{}, err
		}
		sum := sha256.Sum256([]byte(o.id))
		return WorkerLease{o.tenant, o.parent, o.id, o.generation, s.persistence.witness.Epoch, o.fence, hex.EncodeToString(sum[:])}, nil
	}
	if holds >= s.limits.Global {
		return WorkerLease{}, ErrBackpressure
	}
	return WorkerLease{}, ErrIdle
}

func (s *Store) workerOp(ctx context.Context, tx *sql.Tx, now int64, worker string, tenants []string, l WorkerLease) (opRow, []byte, error) {
	if s.persistence == nil || !token.MatchString(worker) || !slices.Contains(tenants, l.Tenant) ||
		!token.MatchString(l.Operation) || !validGeneration(l.Fence) || !validGeneration(l.Generation) {
		return opRow{}, nil, ErrScope
	}
	o, err := readOp(ctx, tx, l.Tenant, l.Operation)
	if err != nil {
		return o, nil, err
	}
	if o.parent != l.Parent || o.generation != l.Generation {
		return o, nil, ErrScope
	}
	if l.Epoch != s.persistence.witness.Epoch || o.fence != l.Fence || o.worker != worker || !o.held || o.leaseUntil <= now {
		return o, nil, ErrStale
	}
	if err = s.persistentStopped(ctx, tx, l.Tenant); err != nil {
		return o, nil, err
	}
	if o.quarantined || (o.state != waiting && o.state != active) {
		return o, nil, ErrClosed
	}
	if o.state == waiting && (o.cancel.Valid || now >= o.deadline || now >= o.enqueued+s.limits.OfflineMS) {
		return o, nil, ErrClosed
	}
	if ok, err := eligible(ctx, tx, o); err != nil || !ok {
		if err != nil {
			return o, nil, err
		}
		return o, nil, ErrScope
	}
	var digest []byte
	err = tx.QueryRowContext(ctx, `SELECT digest FROM p104_event
		WHERE tenant=$1 AND operation=$2 AND generation=$3 AND kind='wake' AND ordinal=1`,
		l.Tenant, l.Operation, l.Generation).Scan(&digest)
	if err != nil {
		return o, nil, err
	}
	if hex.EncodeToString(digest) != l.EventSHA {
		return o, nil, ErrConflict
	}
	return o, digest, nil
}

func (s *Store) CheckpointPersistent(ctx context.Context, worker string, tenants []string, l WorkerLease) (WorkerCheckpoint, error) {
	var c WorkerCheckpoint
	err := s.write(ctx, func(tx *sql.Tx, now int64) error {
		_, digest, err := s.workerOp(ctx, tx, now, worker, tenants, l)
		if err != nil {
			return err
		}
		c, err = checkpointTx(ctx, tx, l, digest)
		return err
	})
	return c, err
}

func checkpointTx(ctx context.Context, tx *sql.Tx, l WorkerLease, digest []byte) (WorkerCheckpoint, error) {
	var c WorkerCheckpoint
	err := tx.QueryRowContext(ctx, `INSERT INTO p104_checkpoint AS c VALUES($1,$2,$3,$4,$5,1)
		ON CONFLICT(operation) DO UPDATE SET fence=EXCLUDED.fence,
			revision=c.revision+(c.fence<EXCLUDED.fence)::int
		WHERE c.generation=EXCLUDED.generation AND c.epoch=EXCLUDED.epoch
			AND c.event_digest=EXCLUDED.event_digest AND c.fence<=EXCLUDED.fence
		RETURNING revision,fence`, l.Operation, l.Generation, digest, l.Epoch, l.Fence).Scan(&c.Revision, &c.Fence)
	return c, err
}

func (s *Store) AckPersistent(ctx context.Context, worker string, tenants []string, l WorkerLease) (WorkerProgress, error) {
	var result WorkerProgress
	err := s.write(ctx, func(tx *sql.Tx, now int64) error {
		o, digest, err := s.workerOp(ctx, tx, now, worker, tenants, l)
		if err != nil {
			return err
		}
		var ready bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM p104_checkpoint
			WHERE operation=$1 AND generation=$2 AND epoch=$3 AND fence=$4 AND event_digest=$5)`,
			l.Operation, l.Generation, l.Epoch, l.Fence, digest).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			return ErrConflict
		}
		result, err = s.ackTx(ctx, tx, now, worker, l, o, digest)
		return err
	})
	return result, err
}

func (s *Store) ackTx(ctx context.Context, tx *sql.Tx, now int64, worker string, l WorkerLease, o opRow, digest []byte) (WorkerProgress, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO p104_event VALUES($1,$2,$3,'ack',1,$4,$5,$6)
		ON CONFLICT DO NOTHING`, l.Tenant, l.Operation, l.Generation, digest, l.Fence, now); err != nil {
		return WorkerProgress{}, err
	}
	if o.claim != "" {
		// The previous Claim belongs to the edge. Absence of a durable
		// effect witness cannot grant another execution.
		if _, err := tx.ExecContext(ctx, `UPDATE s4_op SET state=8 WHERE id=$1 AND state=3`, o.id); err != nil {
			return WorkerProgress{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO p104_event VALUES($1,$2,$3,'hold',1,$4,$5,$6)
			ON CONFLICT DO NOTHING`, l.Tenant, l.Operation, l.Generation, digest, l.Fence, now); err != nil {
			return WorkerProgress{}, err
		}
		return WorkerProgress{State: "HOLD"}, bump(ctx, tx, o)
	}
	var attempt uint32
	err := tx.QueryRowContext(ctx, `SELECT ordinal FROM p104_event WHERE operation=$1 AND kind='offer' AND fence=$2`,
		l.Operation, l.Fence).Scan(&attempt)
	if err == nil {
		return WorkerProgress{"PUBLISHED", attempt}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return WorkerProgress{}, err
	}
	v, err := s.publishTx(ctx, tx, now, Lease{Operation: o.id, Tenant: o.tenant, Worker: worker, Fence: l.Fence}, o)
	if err != nil {
		return WorkerProgress{}, err
	}
	receipt := sha256.Sum256([]byte(identity("p104/offer/v1", o.tenant, o.id, l.EventSHA, l.Epoch, worker)))
	if _, err = tx.ExecContext(ctx, `INSERT INTO p104_event VALUES($1,$2,$3,'offer',$4,$5,$6,$7)`,
		o.tenant, o.id, o.generation, v.Attempt, receipt[:], l.Fence, now); err != nil {
		return WorkerProgress{}, err
	}
	return WorkerProgress{"PUBLISHED", v.Attempt}, nil
}

// AdvancePersistent combines short writes in one transaction. The checkpoint
// is written before the ACK; either both commit or neither is visible.
func (s *Store) AdvancePersistent(ctx context.Context, worker string, tenants []string, leases []WorkerLease) ([]WorkerProgress, error) {
	if len(leases) == 0 || len(leases) > 16 {
		return nil, ErrInvalid
	}
	var out []WorkerProgress
	err := s.write(ctx, func(tx *sql.Tx, now int64) error {
		for _, l := range leases {
			o, digest, err := s.workerOp(ctx, tx, now, worker, tenants, l)
			if err != nil {
				return err
			}
			if _, err = checkpointTx(ctx, tx, l, digest); err != nil {
				return err
			}
			progress, err := s.ackTx(ctx, tx, now, worker, l, o, digest)
			if err != nil {
				return err
			}
			out = append(out, progress)
		}
		return nil
	})
	return out, err
}

func (s *Store) RenewPersistent(ctx context.Context, worker string, tenants []string, l WorkerLease) error {
	return s.write(ctx, func(tx *sql.Tx, now int64) error {
		o, _, err := s.workerOp(ctx, tx, now, worker, tenants, l)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE s4_op SET lease_until=$2 WHERE id=$1`, o.id, now+leaseMS)
		return err
	})
}

// Readback provides no permit and never writes. A different tenant or request
// digest cannot use the historic outcome as a capability.
func (s *Store) ReadPersistent(ctx context.Context, tenants []string, l WorkerLease) (WorkerProgress, error) {
	if s.persistence == nil || !slices.Contains(tenants, l.Tenant) ||
		l.Epoch != s.persistence.witness.Epoch || !validGeneration(l.Fence) || !validGeneration(l.Generation) {
		return WorkerProgress{}, ErrScope
	}
	var result WorkerProgress
	err := s.db.QueryRowContext(ctx, `SELECT CASE WHEN o.state=8 THEN 'HOLD' WHEN o.state IN (4,5,6,7) THEN 'TERMINAL'
		WHEN o.claim<>'' THEN 'CLAIMED' WHEN ev.ordinal IS NOT NULL THEN 'PUBLISHED' ELSE 'PENDING' END,
		COALESCE(ev.ordinal,0)
		FROM s4_op o JOIN p104_event w ON w.operation=o.id AND w.kind='wake' AND w.ordinal=1
		LEFT JOIN p104_event ev ON ev.operation=o.id AND ev.kind='offer' AND ev.fence=$6
		WHERE o.tenant=$1 AND o.parent=$2 AND o.id=$3 AND o.generation=$4 AND encode(w.digest,'hex')=$5`,
		l.Tenant, l.Parent, l.Operation, l.Generation, l.EventSHA, l.Fence).Scan(&result.State, &result.Attempt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrScope
	}
	return result, err
}

func (s *Store) cancelPersistent(ctx context.Context, tenant string, r *t.CancelRequest) (*t.TaskView, error) {
	var result *t.TaskView
	err := s.controlWrite(ctx, func(tx *sql.Tx, _ int64) error {
		if _, err := tx.ExecContext(ctx, `UPDATE s4_parent SET ver=ver+1,cancel_ver=ver+1,cancel_key=$3
			WHERE tenant=$1 AND id=$2 AND cancel_ver IS NULL`, tenant, r.Task.ParentId, r.RequestKey); err != nil {
			return err
		}
		var err error
		result, err = view(ctx, tx, tenant, r.Task.ParentId)
		return err
	})
	return result, err
}

func (s *Store) DrainPersistent(ctx context.Context, tenant, id string) (int64, error) {
	if s.persistence == nil {
		return 0, ErrAuthority
	}
	var drained int64
	err := s.controlWrite(ctx, func(tx *sql.Tx, _ int64) error {
		tag, err := tx.ExecContext(ctx, `WITH page AS(
			SELECT o.id FROM s4_op o JOIN s4_parent p ON (o.tenant,o.parent)=(p.tenant,p.id)
			WHERE o.tenant=$1 AND o.parent=$2 AND p.cancel_ver IS NOT NULL AND o.state=2 AND o.claim=''
			ORDER BY o.ordinal LIMIT 256
		), closed AS(
			UPDATE s4_op o SET state=6,held=false,permit_until=0 FROM page WHERE o.id=page.id RETURNING o.id
		) DELETE FROM s4_outbox q USING closed WHERE q.id=closed.id`, tenant, id)
		if err != nil {
			return err
		}
		drained, err = tag.RowsAffected()
		if err != nil || drained == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE s4_parent SET ver=ver+1 WHERE tenant=$1 AND id=$2`, tenant, id)
		return err
	})
	return drained, err
}
