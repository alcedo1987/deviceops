package tasks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"google.golang.org/protobuf/proto"
)

func capacityPlan(t *testing.T, s *Store, ctx context.Context, tenant, round string, n int) *p.TaskRef {
	t.Helper()
	prefix := "s4-lab-" + round + "-"
	_, e := s.db.ExecContext(ctx, "INSERT INTO s4_device SELECT $1,$2::text||lpad(i::text,6,'0'),1,true FROM generate_series(0,$3::integer-1) i", tenant, prefix, n)
	must(t, e)
	ts := make([]*p.FrozenTarget, n)
	for i := range ts {
		site := "quiet"
		if i%5 != 4 {
			site = "hot"
		}
		ts[i] = target(fmt.Sprintf("%s%06d", prefix, i), site, fmt.Sprintf("p%d", i%4))
	}
	digest, e := s.Freeze(ctx, tenant, round, ts)
	must(t, e)
	r, e := s.Submit(ctx, tenant, &p.SubmitPlanRequest{SchemaMajor: 1, RequestKey: round, SnapshotId: round, SnapshotSha256: digest, ActionProfile: Profile, ActionRevision: 1, ActionSha256: ActionDigest(), Completion: p.CompletionPolicy_COMPLETION_POLICY_ALL, DeadlineUnixMs: time.Now().Add(8 * time.Minute).UnixMilli(), Budget: &p.Budget{MaxTargets: uint32(n), MaxActive: 32, MaxActivePerSite: 16, MaxActivePerPartition: 8, MaxDispatchAttemptsPerOperation: 3}})
	must(t, e)
	return r.Task
}

type capMeasurement struct {
	worker, tenant, operation string
	waitMS                    int64
	lockNS                    int64
}
type capacityTarget struct {
	tenant string
	task   *p.TaskRef
	n      int
}

func quantile(values []int64, p int) int64 {
	if len(values) == 0 {
		return 0
	}
	slices.Sort(values)
	return values[min((len(values)*p+99)/100-1, len(values)-1)]
}

func TestCapacity(t *testing.T) {
	db := openTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 160*time.Second)
	defer cancel()
	s, e := NewStore(db, Limits{64, 32, 30000})
	must(t, e)
	must(t, s.Migrate(ctx))
	mustTruncate := func() {
		t.Helper()
		_, e := db.ExecContext(ctx, "TRUNCATE s4_conflict,s4_report,s4_outbox,s4_op,s4_lane,s4_parent,s4_target,s4_snapshot,s4_device")
		must(t, e)
	}
	mustTruncate()
	lockNS := [2][]int64{}
	workers := [2]*Store{}
	pids := [2]int{}
	counters := [2]int{}
	tenantCounts := map[string]int{}
	for i := range workers {
		b := openTestDB(t)
		b.SetMaxOpenConns(1)
		workers[i], e = NewStore(b, Limits{64, 32, 30000})
		must(t, e)
		must(t, b.QueryRow("SELECT pg_backend_pid()").Scan(&pids[i]))
		workers[i].observeLock = func(d time.Duration) { lockNS[i] = append(lockNS[i], d.Nanoseconds()) }
	}
	ck(t, pids[0] != pids[1], "workers did not have independent PG sessions")
	clock := time.Now()
	plans := []capacityTarget{{"a", capacityPlan(t, s, ctx, "a", "primary", 8000), 8000}, {"b", capacityPlan(t, s, ctx, "b", "primary", 2000), 2000}}
	const pageSize = 256
	var outboxPeak int
	for _, pl := range plans {
		for range 2 {
			_, e := s.Expand(ctx, pl.tenant, pl.task.ParentId, pageSize)
			must(t, e)
		}
	}
	must(t, db.QueryRowContext(ctx, "SELECT count(*) FROM s4_outbox").Scan(&outboxPeak))
	ck(t, outboxPeak == 1024, "unexpected starting capacity queue: %d", outboxPeak)

	// Verify active-cap pressure independently, with both workers making competing writes.
	var maxHeld, over int
	for range 32 {
		first, e := s.ReserveNext(ctx, "quota-check")
		must(t, e)
		second, e := s.ReserveNext(ctx, "quota-check")
		must(t, e)
		ck(t, first.Tenant != second.Tenant, "eligible tenant skipped in a scheduler round")
	}
	must(t, db.QueryRow("SELECT count(*) FROM s4_op WHERE held").Scan(&maxHeld))
	ck(t, maxHeld == 64, "global cap not reached")
	_, e = s.ReserveNext(ctx, "quota-check")
	ck(t, errors.Is(e, ErrBudget), "global cap overshot: %v", e)
	must(t, db.QueryRow(`SELECT count(*) FROM (
  SELECT tenant FROM s4_op WHERE held GROUP BY tenant HAVING count(*)>32
  UNION ALL SELECT tenant FROM s4_op WHERE held GROUP BY tenant,site HAVING count(*)>16
  UNION ALL SELECT tenant FROM s4_op WHERE held GROUP BY tenant,partition_id HAVING count(*)>8
  UNION ALL SELECT tenant FROM s4_op WHERE held GROUP BY tenant,device,resource HAVING count(*)>1
 ) q`).Scan(&over))
	ck(t, over == 0, "capacity quota overshoot")
	// Expire one genuinely reserved Worker lease on the database clock. Use its
	// unchanged Operation in the drain rather than releasing or creating another.
	var takeoverID, takeoverTenant string
	must(t, db.QueryRow("SELECT id,tenant FROM s4_op WHERE held ORDER BY id LIMIT 1").Scan(&takeoverID, &takeoverTenant))
	_, e = db.Exec("UPDATE s4_op SET lease_until=(extract(epoch from clock_timestamp())*1000)::bigint-1 WHERE id=$1", takeoverID)
	must(t, e)
	mark := time.Now()
	next, e := workers[1].Takeover(ctx, takeoverTenant, takeoverID, "worker-2")
	must(t, e)
	takeoverDelay := time.Since(mark).Seconds() * 1000
	ck(t, next.Operation == takeoverID && next.Fence == 2, "takeover identity")
	// Drain the pressure-test reservations through the ordinary Publish, Claim and
	// Report path. The 2 worker sessions then contend for the remaining work.
	rs, e := db.Query("SELECT id,tenant,worker,fence,lease_until FROM s4_op WHERE held ORDER BY id")
	must(t, e)
	reserved := []Lease{}
	for rs.Next() {
		l := Lease{}
		must(t, rs.Scan(&l.Operation, &l.Tenant, &l.Worker, &l.Fence, &l.Until))
		reserved = append(reserved, l)
	}
	must(t, rs.Err())
	rs.Close()

	drainStart := time.Now()
	var mu sync.Mutex
	ledger := map[string]bool{}
	claimed := map[string]bool{}
	fail := make(chan error, 2)
	var expanded atomic.Bool
	run := func(i int) {
		w := workers[i]
		wid := fmt.Sprintf("worker-%d", i+1)
		commit := func(l Lease) error {
			o, e := w.Publish(ctx, l)
			if errors.Is(e, ErrStale) {
				l, e = w.Takeover(ctx, l.Tenant, l.Operation, wid)
				if e == nil {
					o, e = w.Publish(ctx, l)
				}
			}
			if e != nil {
				return e
			}
			c, e := w.Claim(ctx, l.Tenant, o.Target.DeviceId, reqFor(o, o.OperationId))
			if e != nil {
				return e
			}
			if c.Code != okAck {
				return fmt.Errorf("capacity claim %s", c.Code)
			}
			mu.Lock()
			dup := claimed[l.Operation]
			claimed[l.Operation] = true
			mu.Unlock()
			if dup {
				return fmt.Errorf("duplicate synthetic effect")
			}
			raw, e := proto.Marshal(frame(o, c, 1, success))
			if e != nil {
				return e
			}
			a, e := w.Report(ctx, l.Tenant, o.Target.DeviceId, raw)
			if e != nil {
				return e
			}
			if a.Code != okAck {
				return fmt.Errorf("capacity report %s", a.Code)
			}
			mu.Lock()
			ledger[l.Operation] = true
			tenantCounts[l.Tenant]++
			counters[i]++
			mu.Unlock()
			return nil
		}
		for j := i; j < len(reserved); j += 2 {
			if e := commit(reserved[j]); e != nil {
				fail <- e
				return
			}
		}
		for {
			l, e := w.ReserveNext(ctx, wid)
			if errors.Is(e, ErrIdle) {
				var waiting int
				if e = w.db.QueryRowContext(ctx, "SELECT count(*) FROM s4_op WHERE state=2 AND NOT held").Scan(&waiting); e != nil {
					fail <- e
					return
				}
				if expanded.Load() && waiting == 0 {
					fail <- nil
					return
				}
				select {
				case <-ctx.Done():
					fail <- ctx.Err()
					return
				case <-time.After(5 * time.Millisecond):
				}
				continue
			}
			if e != nil {
				fail <- e
				return
			}
			if e = commit(l); e != nil {
				fail <- e
				return
			}
		}
	}
	go run(0)
	go run(1)
	active := [2]bool{true, true}
	var firstErr error
	workFinished := 0
	for (active[0] || active[1]) && firstErr == nil {
		select {
		case x := <-fail:
			workFinished++
			if x != nil {
				firstErr = x
			}
		default:
		}
		if firstErr != nil {
			break
		}
		if e := ctx.Err(); e != nil {
			firstErr = e
			break
		}
		var queued int
		if e := db.QueryRowContext(ctx, "SELECT count(*) FROM s4_outbox").Scan(&queued); e != nil {
			firstErr = e
			break
		}
		if queued < 512 {
			for i, p := range plans {
				if !active[i] {
					continue
				}
				n, e := s.Expand(ctx, p.tenant, p.task.ParentId, pageSize)
				if e != nil {
					firstErr = e
					break
				}
				active[i] = n > 0
			}
		} else {
			time.Sleep(4 * time.Millisecond)
		}
	}
	expanded.Store(true)
	if firstErr != nil {
		cancel()
	}
	for workFinished < 2 {
		x := <-fail
		workFinished++
		if firstErr == nil && x != nil {
			firstErr = x
			cancel()
		}
	}
	if firstErr != nil {
		t.Fatalf("processed %d/10000: %v", len(ledger), firstErr)
	}

	drain := time.Since(drainStart).Seconds()
	elapsed := time.Since(clock).Seconds()
	ck(t, elapsed <= 60, "capacity replay %.3fs > 60s", elapsed)
	ck(t, len(ledger) == 10000 && len(claimed) == 10000 && counters[0] > 0 && counters[1] > 0 && tenantCounts["a"] == 8000 && tenantCounts["b"] == 2000, "capacity worker/tenant counts")
	for _, pl := range plans {
		v, e := s.View(ctx, pl.tenant, pl.task)
		must(t, e)
		ck(t, int(v.Counts.GetTotal()) == pl.n && int(v.Counts.Succeeded) == pl.n && v.CleanupComplete, "tenant %s not drained", pl.tenant)
		other := "a"
		if pl.tenant == "a" {
			other = "b"
		}
		_, e = s.View(ctx, other, pl.task)
		ck(t, errors.Is(e, ErrScope), "cross-tenant capacity exposure")
	}
	var reports, held, outbox int
	must(t, db.QueryRow("SELECT (SELECT count(*) FROM s4_report),(SELECT count(*) FROM s4_op WHERE held),(SELECT count(*) FROM s4_outbox)").Scan(&reports, &held, &outbox))
	ck(t, reports == 10000 && held == 0 && outbox == 0, "database drain counters: %d/%d/%d", reports, held, outbox)
	r, e := db.Query("SELECT tenant,first_reserved_at-enqueued_at,claimed_at-first_reserved_at FROM s4_op")
	must(t, e)
	waits, claims := []int64{}, []int64{}
	waitTenant := map[string][]int64{}
	for r.Next() {
		var k string
		var n, m int64
		must(t, r.Scan(&k, &n, &m))
		claims = append(claims, m)
		waits = append(waits, n)
		waitTenant[k] = append(waitTenant[k], n)
	}
	must(t, r.Err())
	r.Close()

	// 100k is a bounded-page expansion observation, not another 100k effects.
	obsStart := time.Now()
	obs := []capacityTarget{{"a", capacityPlan(t, s, ctx, "a", "observation", 80000), 80000}, {"b", capacityPlan(t, s, ctx, "b", "observation", 20000), 20000}}
	pages := [2]int{}
	es := pair(func(i int) error {
		p := obs[i]
		for {
			n, e := workers[i].Expand(ctx, p.tenant, p.task.ParentId, 256)
			if e != nil {
				return e
			}
			if n == 0 {
				return nil
			}
			if n > 256 {
				return fmt.Errorf("page ceiling")
			}
			pages[i]++
		}
	})
	for _, e := range es {
		must(t, e)
	}
	var observed int
	must(t, db.QueryRow("SELECT count(*) FROM s4_outbox").Scan(&observed))
	ck(t, observed == 100000, "observation outbox %d", observed)
	obsSeconds := time.Since(obsStart).Seconds()
	for _, pl := range obs {
		v, e := s.Cancel(ctx, pl.tenant, &p.CancelRequest{Task: pl.task, RequestKey: "observation-cleanup"})
		must(t, e)
		ck(t, int(v.Counts.GetTotal()) == pl.n && int(v.Counts.Cancelled) == pl.n && v.CleanupComplete, "observation cleanup")
	}
	must(t, db.QueryRow("SELECT (SELECT count(*) FROM s4_outbox),(SELECT count(*) FROM s4_op WHERE held)").Scan(&outbox, &held))
	ck(t, outbox == 0 && held == 0, "observation resources")
	writeResult(t, "S4_CAP_RESULTS", map[string]any{
		"status": "PASS", "scope": "10k synthetic effects plus 100k bounded-page expansion observation", "primaryTargets": 10000, "observationTargets": 100000,
		"primarySeconds": elapsed, "drainSeconds": drain, "observationSeconds": obsSeconds, "observationPages": pages, "observedOutboxPeak": observed,
		"primaryOutboxPeak": outboxPeak, "primaryOutboxHardBound": 1024, "outboxAfterDrain": outbox, "holdsAfterDrain": held, "primaryClaims": len(claimed), "primaryReports": reports,
		"globalPeakHeld": maxHeld, "quotaOvershoots": over, "duplicateEffects": len(claimed) - len(ledger), "workerCounts": counters, "tenantCounts": tenantCounts,
		"quietTenantFirstRound": true, "takeoverMS": takeoverDelay, "queueWaitP95MS": quantile(waits, 95), "reserveToClaimP95MS": quantile(claims, 95), "tenantQueueWaitP95MS": map[string]int64{"a": quantile(waitTenant["a"], 95), "b": quantile(waitTenant["b"], 95)},
		"claimsPerSecond": float64(len(claimed)) / drain, "reportsPerSecond": float64(reports) / drain, "hardware": runtime.GOOS + "/" + runtime.GOARCH, "logicalCPU": runtime.NumCPU(), "go": runtime.Version(),
		"dbLockWaitP95MS": float64(quantile(append(lockNS[0], lockNS[1]...), 95)) / 1e6, "pgVersion": os.Getenv("S4_PG_VERSION"),
	})
}
