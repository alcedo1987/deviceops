package tasks

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
)

func TestP104BackupStop(t *testing.T) {
	aRoot, bRoot := os.Getenv("DEVICEOPS_P104_RESTORE"), os.Getenv("DEVICEOPS_P104_STALE")
	if aRoot == "" || bRoot == "" {
		t.Skip("isolated restore clusters required")
	}
	l := newWorkersLab(t, 1024)
	task := l.plan("a", "stop", 4)
	l.expand("a", task, 256)
	dump := func(name string) string {
		t.Helper()
		dst := filepath.Join(l.root, name+".dump")
		pgTool(t, l.ctx, l.root, "pg_dump", "-Fc", "-d", "deviceops_e2e", "-f", dst)
		return dst
	}
	stale := dump("older")
	old := l.pull("a", l.workerA)
	l.ts(old, "a", l.workerA, "continue", false)
	offer, claim := l.claim(old)
	atCheck, err := l.store.claimStopRequested(l.ctx, old.Tenant, offer.Target.DeviceId, old.Operation, claim.ClaimId)
	must(t, err)
	ck(t, !atCheck, "pre-stop witness incorrect")
	next := l.pull("b", l.workerB)
	l.ts(next, "b", l.workerB, "continue", false)
	other := l.offer(next)
	var first, again map[string]int64
	l.post("a", l.duty, "/duty/a/stop", struct{}{}, 403, nil)
	l.post("old", l.duty, "/duty/a/stop", struct{}{}, 200, &first)
	l.post("old", l.duty, "/duty/a/stop", struct{}{}, 200, &again)
	ck(t, first["firstAt"] > 0 && first["firstAt"] == again["firstAt"], "stop readback changed")
	atCheck, err = l.peer.claimStopRequested(l.ctx, old.Tenant, offer.Target.DeviceId, old.Operation, claim.ClaimId)
	must(t, err)
	ck(t, atCheck, "post-stop recheck")
	stopped, err := l.peer.Poll(l.ctx, next.Tenant, other.Target.DeviceId, 1)
	must(t, err)
	ck(t, len(stopped) == 0, "post-stop new poll")
	_, err = l.peer.Claim(l.ctx, next.Tenant, other.Target.DeviceId, reqFor(other, other.OperationId))
	ck(t, errors.Is(err, ErrClosed), "post-stop first claim: %v", err)
	l.post("b", l.workerB, "/worker/ack", next, 409, nil)
	finalR := l.receipt(old, offer, claim)
	consistent := dump("consistent")
	witness := l.snapshot()
	for i, root := range []string{aRoot, bRoot} {
		source := consistent
		if i == 1 {
			source = stale
		}
		pgTool(t, l.ctx, root, "pg_restore", "--exit-on-error", "-d", "deviceops_e2e", source)
		candidate, err := ReadPersistentSnapshot(l.ctx, root)
		must(t, err)
		compare := ComparePersistentSnapshots(witness, candidate)
		if i == 0 {
			ck(t, compare.Matching && !compare.Writable, "consistent restore: %+v", compare)
		} else {
			ck(t, !compare.Matching && !compare.Writable && compare.Missing > 0, "stale restore: %+v", compare)
		}
		// Even with the copied witness a different postmaster/OID must stay
		// closed. Explicit genesis cannot adopt a prepopulated database.
		copy, err := os.ReadFile(filepath.Join(l.root, "worker-authority.json"))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(root, "worker-authority.json"), copy, 0600))
		for _, init := range []bool{false, true} {
			opened, err := OpenPersistent(l.ctx, root, init, 1024)
			ck(t, opened == nil && errors.Is(err, ErrAuthority), "restored writer accepted init=%v: %v", init, err)
		}
		evidenceRow(t, "BACKUP", map[string]any{"case": "W06", "consistent": i == 0, "comparison": compare, "writer_refusals": 2})
	}
	oldRaw := fmt.Sprintf("%x", sha256.Sum256(finalR))
	evidenceRow(t, "STOP", map[string]any{"case": "W07", "first_stop_ms": first["firstAt"], "post_stop_new_admissions": 0,
		"original_r_sha256": oldRaw, "held_claim_preserved": true, "historical_F07": "HOLD_AFTER_FINAL_RECHECK_BEFORE_LAUNCH",
		"historical_F08": "HOLD_FULL_PACKAGE_OR_STALE_JOURNAL", "new_local_effect_attempts": 0})
}

func pgTool(t *testing.T, ctx context.Context, root, tool string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, filepath.Join("/Library/PostgreSQL/18/bin", tool), append([]string{"-h", filepath.Join(root, "socket"), "-p", "15432", "-U", "postgres"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v %s", tool, err, out)
	}
}

func TestP104Overload(t *testing.T) {
	f := frozenWorkerLoad(t)
	l := newWorkersLab(t, f.Queue)
	a := l.plan("a", "load-a", 4096)
	b := l.plan("b", "load-b", 64)
	cancellations := make([]*p.TaskRef, 32)
	for i := range cancellations {
		cancellations[i] = l.plan("a", fmt.Sprintf("cancel-under-load-%d", i), 2)
		l.expand("a", cancellations[i], 256)
	}
	var lockMu sync.Mutex
	var waits []int64
	watch := func(d time.Duration) {
		lockMu.Lock()
		waits = append(waits, d.Microseconds())
		lockMu.Unlock()
	}
	l.store.observeLock, l.peer.observeLock = watch, watch
	for i := 0; i < 6; i++ {
		_, err := l.store.Expand(l.ctx, "a", a.ParentId, 256)
		if errors.Is(err, ErrBackpressure) {
			break
		}
		must(t, err)
	}
	l.expand("b", b, 256)
	// A third certificate is scoped to A and cannot write B's checkpoint or
	// call duty. Other role failures are verified on the independent listener.
	l.post("device", l.workerA, "/worker/pull", map[string]int{"limit": 1, "payload": 1}, 400, nil)
	l.post("device", l.duty, "/duty/a/stop", struct{}{}, 403, nil)

	var bp atomic.Int64
	stressDone := make(chan struct{})
	shutdown := make(chan struct{})
	go func() {
		defer close(stressDone)
		for {
			select {
			case <-shutdown:
				return
			default:
			}
			_, err := l.store.Expand(l.ctx, "a", a.ParentId, 16)
			if errors.Is(err, ErrBackpressure) {
				bp.Add(1)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	defer func() { close(shutdown); <-stressDone }()
	reports, cancels := []int64{}, []int64{}
	bCount, aCount, maxGap, gap := 0, 0, 0, 0
	firstB := 0
	for i := range 64 {
		x := l.pull("b", l.workerB)
		if x.Tenant == "b" {
			bCount++
			if firstB == 0 {
				firstB = i + 1
			}
			maxGap = max(maxGap, gap)
			gap = 0
			l.post("device", l.workerA, "/worker/checkpoint", x, 403, nil)
		} else {
			aCount++
			gap++
		}
		l.post("b", l.workerB, "/worker/checkpoint", x, 200, nil)
		l.post("b", l.workerB, "/worker/ack", x, 200, nil)
		offer, claim := l.claim(x)
		start := time.Now()
		l.receipt(x, offer, claim)
		reports = append(reports, time.Since(start).Microseconds())
		if i < 32 {
			start = time.Now()
			l.post("old", l.duty, "/duty/a/cancel", map[string]string{"parent": cancellations[i].ParentId, "request": "cancel-overload"}, 200, nil)
			cancels = append(cancels, time.Since(start).Microseconds())
		}
	}
	start := time.Now()
	var stop map[string]int64
	l.post("old", l.duty, "/duty/a/stop", struct{}{}, 200, &stop)
	stopUS := time.Since(start).Microseconds()
	ck(t, stop["firstAt"] > 0, "missing independent Stop under pressure")
	cancelled := 0
	for _, ref := range cancellations {
		var result map[string]int64
		l.post("old", l.duty, "/duty/a/drain", map[string]string{"parent": ref.ParentId}, 200, &result)
		v, err := l.store.View(l.ctx, "a", ref)
		must(t, err)
		ck(t, v.CleanupComplete && v.Counts.Active == 0, "cancel did not drain")
		cancelled += int(v.Counts.GetCancelled())
	}
	lockMu.Lock()
	lockP99 := quantile(append([]int64(nil), waits...), 99)
	lockMu.Unlock()
	limit := int64(f.ControlP99LimitMS) * 1000
	reportP99, cancelP99 := quantile(reports, 99), quantile(cancels, 99)
	ck(t, firstB <= 2 && maxGap <= 2 && bCount > 0 && aCount > 0, "tenant progress %d %d %d %d", aCount, bCount, firstB, maxGap)
	ck(t, bp.Load() > 0 && reportP99 <= limit && cancelP99 <= limit && stopUS <= limit, "overload bounds %d/%d/%d", bp.Load(), reportP99, cancelP99)
	evidenceRow(t, "PRESSURE", map[string]any{"case": "W08", "backpressure_responses": bp.Load(), "tenant_a": aCount, "tenant_b": bCount,
		"first_b_round": firstB, "max_a_turns_between_b": maxGap, "report_samples": len(reports), "cancel_samples": len(cancels),
		"report_p99_us": reportP99, "cancel_p99_us": cancelP99, "control_cancelled": cancelled, "lock_p99_us": lockP99, "stop_us": stopUS, "stop_acknowledged": true, "cleanup": true})
}
