package tasks

import (
	"context"
	"errors"

	t "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
)

// Worker runs one durable offer step. A scheduler may call it repeatedly until
// idle, with its own cancellation and interval. An expired lease is recovered
// from the existing Operation before acquiring new reservations.
type Worker struct {
	store *Store
	id    string
}

func NewWorker(s *Store, id string) (*Worker, error) {
	if s == nil || !token.MatchString(id) {
		return nil, ErrInvalid
	}
	return &Worker{store: s, id: id}, nil
}

func (w *Worker) OfferNext(ctx context.Context) (*t.OperationOffer, error) {
	rows, e := w.store.db.QueryContext(ctx, `WITH n AS (SELECT floor(extract(epoch from clock_timestamp())*1000)::bigint now)
 SELECT o.id,o.tenant,o.worker,o.fence,o.lease_until,o.lease_until<=n.now
 FROM s4_op o JOIN s4_parent p ON p.tenant=o.tenant AND p.id=o.parent
 JOIN s4_device d ON d.tenant=o.tenant AND d.device=o.device CROSS JOIN n
 WHERE o.held AND o.state=2 AND o.claim='' AND NOT o.quarantined AND p.cancel_ver IS NULL
   AND d.capable AND d.generation=o.generation AND o.attempt<p.max_attempts
   AND o.next_offer<=n.now AND o.enqueued_at+$2>n.now AND p.deadline>n.now
   AND (o.lease_until<=n.now OR o.worker=$1) ORDER BY o.next_offer,o.id LIMIT 64`, w.id, w.store.limits.OfflineMS)
	if e != nil {
		return nil, e
	}
	type pending struct {
		lease   Lease
		expired bool
	}
	list := []pending{}
	for rows.Next() {
		var x pending
		if e = rows.Scan(&x.lease.Operation, &x.lease.Tenant, &x.lease.Worker, &x.lease.Fence, &x.lease.Until, &x.expired); e != nil {
			rows.Close()
			return nil, e
		}
		list = append(list, x)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	for _, x := range list {
		l := x.lease
		if x.expired {
			l, e = w.store.Takeover(ctx, l.Tenant, l.Operation, w.id)
			if errors.Is(e, ErrStale) {
				continue
			}
			if e != nil {
				return nil, e
			}
		}
		o, e := w.store.Publish(ctx, l)
		if errors.Is(e, ErrStale) || errors.Is(e, ErrClosed) || errors.Is(e, ErrBackoff) || errors.Is(e, ErrScope) {
			continue
		}
		return o, e
	}
	l, e := w.store.ReserveNext(ctx, w.id)
	if e != nil {
		return nil, e
	}
	return w.store.Publish(ctx, l)
}
