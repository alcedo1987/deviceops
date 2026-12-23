package tasks

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	p "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"google.golang.org/protobuf/proto"
)

// Runtime high-water marks are cumulative for this Go test process.
func capacityResources(t *testing.T) (int64, int64) {
	t.Helper()
	var usage syscall.Rusage
	must(t, syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
	rss := usage.Maxrss
	if runtime.GOOS != "darwin" {
		rss *= 1024
	}
	return rss, usage.Utime.Sec*1000 + int64(usage.Utime.Usec)/1000 + usage.Stime.Sec*1000 + int64(usage.Stime.Usec)/1000
}

func TestP104FullCapacity(t *testing.T) {
	f := frozenWorkerLoad(t)
	l := newWorkersLab(t, f.Queue)
	var lockWaits []int64
	var mu sync.Mutex
	observe := func(d time.Duration) {
		mu.Lock()
		lockWaits = append(lockWaits, d.Microseconds())
		mu.Unlock()
	}
	l.store.observeLock, l.peer.observeLock = observe, observe
	for i := 1; i <= f.CapacityRepeats; i++ {
		t.Run(fmt.Sprintf("full-%02d", i), func(t *testing.T) {
			mu.Lock()
			lockWaits = nil
			mu.Unlock()
			l.full(t, f, i, func() int64 {
				mu.Lock()
				defer mu.Unlock()
				return quantile(append([]int64(nil), lockWaits...), 99)
			})
		})
	}
}

func (l *workersLab) full(t *testing.T, f workerLoad, round int, lockP99 func() int64) {
	l.reset()
	ctx, cancel := context.WithTimeout(l.ctx, time.Duration(f.FullLimitMS+60000)*time.Millisecond)
	defer cancel()
	var walStart string
	must(t, l.store.db.QueryRowContext(ctx, `SELECT pg_current_wal_insert_lsn()::text`).Scan(&walStart))
	_, cpuStart := capacityResources(t)
	start := time.Now()
	plans := [2]*p.TaskRef{l.plan("a", "full-a", f.FullTargets[0]), l.plan("b", "full-b", f.FullTargets[1])}
	var wg sync.WaitGroup
	for _, worker := range []struct{ actor, origin string }{{"a", l.workerA}, {"b", l.workerB}} {
		log, err := os.CreateTemp(l.root, "ts-full-*")
		must(t, err)
		cmd := exec.CommandContext(ctx, "node", "../../../cli/packages/cli/dist/persistent-worker.js", worker.origin, l.root, worker.actor)
		cmd.Stdout, cmd.Stderr = log, log
		must(t, cmd.Start())
		wg.Go(func() { _ = cmd.Wait(); _ = log.Close() })
	}
	defer func() { cancel(); wg.Wait() }()
	completed := 0
	finished := map[string]bool{}
	peakQueue, peakHeld, backpressure := 0, 0, 0
	expanded := [2]bool{}
	for completed < f.FullTargets[0]+f.FullTargets[1] {
		if err := ctx.Err(); err != nil {
			t.Fatalf("capacity %d completed: %v", completed, err)
		}
		var queue, held int
		must(t, l.store.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM s4_outbox),(SELECT count(*) FROM s4_op WHERE held)`).Scan(&queue, &held))
		peakQueue, peakHeld = max(peakQueue, queue), max(peakHeld, held)
		if queue <= f.Queue-f.Page {
			for i, tenant := range []string{"a", "b"} {
				if expanded[i] {
					continue
				}
				n, err := l.store.Expand(ctx, tenant, plans[i].ParentId, f.Page)
				if errors.Is(err, ErrBackpressure) {
					backpressure++
					continue
				}
				must(t, err)
				queue += n
				peakQueue = max(peakQueue, queue)
				expanded[i] = n == 0
			}
		}

		rows, err := l.store.db.QueryContext(ctx, `SELECT o.tenant,o.device,o.id FROM s4_op o JOIN s4_outbox q ON q.id=o.id
			WHERE o.held AND o.state=2 AND o.attempt>0 AND o.permit_until>(extract(epoch FROM clock_timestamp())*1000)::bigint
			ORDER BY o.lease_until,o.enqueued_at,o.ordinal LIMIT $1`, f.EdgeBatch)
		must(t, err)
		type item struct{ tenant, device, id string }
		var ready []item
		for rows.Next() {
			var x item
			must(t, rows.Scan(&x.tenant, &x.device, &x.id))
			ready = append(ready, x)
		}
		rows.Close()
		must(t, rows.Err())
		if len(ready) == 0 {
			time.Sleep(3 * time.Millisecond)
			continue
		}
		type accepted struct {
			tenant   string
			offer    *p.OperationOffer
			claim    *p.ClaimReply
			original []byte
		}
		var group []accepted
		// The synthetic edge transport groups at most 16 independent requests.
		// It uses the same Claim / Report transitions as the single-frame path.
		must(t, l.store.write(ctx, func(tx *sql.Tx, now int64) error {
			for _, x := range ready {
				row, err := readOp(ctx, tx, x.tenant, x.id)
				if err != nil {
					return err
				}
				o := l.store.offer(row)
				c := new(p.ClaimReply)
				if err = l.store.claimTx(ctx, tx, now, x.tenant, x.device, reqFor(o, o.OperationId), c); err != nil {
					return err
				}
				switch c.Code {
				case okAck:
					group = append(group, accepted{tenant: x.tenant, offer: o, claim: c})
				case p.AckCode_ACK_CODE_EXPIRED, p.AckCode_ACK_CODE_STALE:
					continue
				default:
					return fmt.Errorf("unexpected claim %v", c.Code)
				}
			}
			return nil
		}))
		// Each effect starts only after the matching Claim group committed.
		for i := range group {
			w := &group[i]
			id := w.offer.OperationId
			ck(t, !finished[id], "repeated synthetic effect")
			finished[id] = true
			w.original, err = proto.Marshal(frame(w.offer, w.claim, 1, success))
			must(t, err)
		}
		if len(group) == 0 {
			continue
		}
		must(t, l.store.controlWrite(ctx, func(tx *sql.Tx, now int64) error {
			for _, w := range group {
				a := new(p.ReportAck)
				if err := l.store.reportTx(ctx, tx, now, w.tenant, w.offer.Target.DeviceId, w.original, a); err != nil {
					return err
				}
				if a.Code != okAck {
					return fmt.Errorf("unexpected receipt %v", a.Code)
				}
			}
			return nil
		}))
		completed += len(group)
		if completed/2000 != (completed-len(group))/2000 {
			t.Logf("P104_PROGRESS %d %dms", completed, time.Since(start).Milliseconds())
		}
	}
	for i, tenant := range []string{"a", "b"} {
		v, err := l.store.View(ctx, tenant, plans[i])
		must(t, err)
		ck(t, v.CleanupComplete && v.Counts.GetSucceeded() == uint64(f.FullTargets[i]), "outbox/resources remain %v", v)
	}
	elapsed := time.Since(start).Milliseconds()
	var receipts, claims, wakeAcks, workerA, workerB, duplicates int
	var walBytes int64
	var queueMS, chainMS, queueP50, queueP99, chainP50, chainP99 float64
	must(t, l.store.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM s4_report),
		(SELECT count(DISTINCT claim) FROM s4_op WHERE claim<>''),
		(SELECT count(*) FROM p104_event WHERE kind='ack'),
		count(*) FILTER(WHERE worker='worker-a'), count(*) FILTER(WHERE worker='worker-b'),
		count(*)-count(DISTINCT o.id),
		percentile_cont(0.95) WITHIN GROUP (ORDER BY o.first_reserved_at-o.enqueued_at),
		percentile_cont(0.95) WITHIN GROUP (ORDER BY r.first_at-o.enqueued_at),
		percentile_cont(0.50) WITHIN GROUP (ORDER BY o.first_reserved_at-o.enqueued_at),
		percentile_cont(0.99) WITHIN GROUP (ORDER BY o.first_reserved_at-o.enqueued_at),
		percentile_cont(0.50) WITHIN GROUP (ORDER BY r.first_at-o.enqueued_at),
		percentile_cont(0.99) WITHIN GROUP (ORDER BY r.first_at-o.enqueued_at),
		pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::pg_lsn)::bigint
		FROM s4_op o JOIN s4_report r ON r.id=o.id`, walStart).Scan(&receipts, &claims, &wakeAcks, &workerA, &workerB, &duplicates,
		&queueMS, &chainMS, &queueP50, &queueP99, &chainP50, &chainP99, &walBytes))
	rss, cpuEnd := capacityResources(t)
	evidenceRow(t, "CAPACITY", map[string]any{"mode": "full", "round": round, "elapsed_ms": elapsed, "targets": f.FullTargets,
		"peak_outbox": peakQueue, "peak_held": peakHeld, "backpressure_samples": backpressure, "claims": claims, "original_receipts": receipts,
		"effects": len(finished), "wake_acks": wakeAcks, "duplicate_effects": duplicates, "workerA": workerA, "workerB": workerB,
		"queue_ms": map[string]float64{"p50": queueP50, "p95": queueMS, "p99": queueP99}, "queued_to_receipt_ms": map[string]float64{"p50": chainP50, "p95": chainMS, "p99": chainP99},
		"independent_health_observations": 0, "edge_batch": f.EdgeBatch,
		"lock_p99_us": lockP99(), "go_peak_rss_bytes": rss, "go_cpu_ms": cpuEnd - cpuStart, "wal_bytes": walBytes,
		"throughput_per_second": float64(len(finished)) * 1000 / float64(elapsed)})
	ck(t, elapsed <= int64(f.FullLimitMS) && peakQueue <= f.Queue && peakHeld <= f.GlobalHeld && claims == completed && wakeAcks == completed &&
		receipts == completed && duplicates == 0 && workerA > 0 && workerB > 0, "capacity SLA %dms, %d/%d/%d worker %d/%d", elapsed, claims, wakeAcks, receipts, workerA, workerB)
}

func TestP104ExpansionCapacity(t *testing.T) {
	f := frozenWorkerLoad(t)
	bounded := os.Getenv("DEVICEOPS_P104_BOUNDED") == "1"
	limit := f.ExpansionTargets[0] + f.ExpansionTargets[1]
	if bounded {
		limit = f.Queue
	}
	l := newWorkersLab(t, limit)
	for n := 1; n <= f.CapacityRepeats; n++ {
		t.Run(fmt.Sprintf("expand-%02d", n), func(t *testing.T) {
			l.reset()
			_, cpuStart := capacityResources(t)
			start := time.Now()
			a := l.plan("a", "expand-a", f.ExpansionTargets[0])
			b := l.plan("b", "expand-b", f.ExpansionTargets[1])
			frozenMS := time.Since(start).Milliseconds()
			var walStart string
			must(t, l.store.db.QueryRowContext(l.ctx, `SELECT pg_current_wal_insert_lsn()::text`).Scan(&walStart))
			expand := time.Now()
			expanded, pages := 0, 0
			for i, tenant := range []string{"a", "b"} {
				task := []*p.TaskRef{a, b}[i]
				for {
					x, err := l.store.Expand(l.ctx, tenant, task.ParentId, f.Page)
					if bounded && errors.Is(err, ErrBackpressure) {
						break
					}
					must(t, err)
					if x == 0 {
						break
					}
					ck(t, x <= f.Page, "oversized page")
					expanded += x
					pages++
				}
			}
			expandMS := time.Since(expand).Milliseconds()
			var peak int
			must(t, l.store.db.QueryRowContext(l.ctx, `SELECT count(*) FROM s4_outbox`).Scan(&peak))
			ck(t, peak == expanded && peak <= limit && (!bounded && peak == 100000 || bounded && peak == limit), "unexpected outbox %d", peak)
			control := time.Now()
			for i, tenant := range []string{"a", "b"} {
				task := []*p.TaskRef{a, b}[i]
				v, err := l.store.Cancel(l.ctx, tenant, &p.CancelRequest{Task: task, RequestKey: "expand-cancel"})
				must(t, err)
				ck(t, v.DispatchClosed, "missing cancel latch")
			}
			cancelMS := time.Since(control).Milliseconds()
			drain := time.Now()
			for i, tenant := range []string{"a", "b"} {
				task := []*p.TaskRef{a, b}[i]
				for {
					count, err := l.store.DrainPersistent(l.ctx, tenant, task.ParentId)
					must(t, err)
					if count == 0 {
						break
					}
				}
				v, err := l.store.View(l.ctx, tenant, task)
				must(t, err)
				ck(t, v.CleanupComplete && v.Counts.GetCancelled() == uint64(f.ExpansionTargets[i]), "cancel denominator drift")
			}
			var count, held, offers, claims, receipts int
			var walBytes int64
			must(t, l.store.db.QueryRowContext(l.ctx, `SELECT (SELECT count(*) FROM s4_outbox),
				(SELECT count(*) FROM s4_op WHERE held),(SELECT count(*) FROM p104_event WHERE kind='offer'),
				(SELECT count(*) FROM s4_op WHERE claim<>''),(SELECT count(*) FROM s4_report),
				pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::pg_lsn)::bigint`, walStart).Scan(&count, &held, &offers, &claims, &receipts, &walBytes))
			ck(t, count == 0 && held == 0 && offers == 0 && claims == 0 && receipts == 0, "expand-only side effect")
			rss, cpuEnd := capacityResources(t)
			evidenceRow(t, "CAPACITY", map[string]any{"mode": "expand-cancel", "bounded": bounded, "round": n, "targets": f.ExpansionTargets, "frozen_ms": frozenMS,
				"expand_ms": expandMS, "cancel_ms": cancelMS, "drain_ms": time.Since(drain).Milliseconds(), "elapsed_ms": time.Since(start).Milliseconds(),
				"pages": pages, "expanded": expanded, "peak_outbox": peak, "peak_held": held, "offers": offers, "claims": claims, "effects": 0,
				"original_receipts": receipts, "wal_bytes_after_freeze": walBytes, "go_peak_rss_bytes": rss, "go_cpu_ms": cpuEnd - cpuStart})
		})
	}
}
