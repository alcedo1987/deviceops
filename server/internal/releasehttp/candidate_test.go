//go:build darwin || linux

package releasehttp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"google.golang.org/protobuf/proto"
)

const fixtureStart = int64(1000000)

type fixtureAuthority struct {
	plan   Plan
	digest string
	now    int64
	facts  Facts
	permit bool
}

func (a *fixtureAuthority) Current(target Target, purpose string) (Grant, Facts, error) {
	return Grant{ID: "grant-" + purpose, PlanDigest: a.digest, Purpose: purpose, Target: a.plan.Target,
		ExpiresMS: a.plan.DeadlineMS, Current: a.permit}, a.facts, nil
}

type testWave struct {
	t    *testing.T
	a    *fixtureAuthority
	l    *Ledger
	dir  string
	plan []byte
}

func createWave(t *testing.T) *testWave {
	t.Helper()
	artifact := func(version string) Artifact {
		data := "artifact-" + version
		return Artifact{ID: "file-" + version, Version: version, Signer: "fixture-signer",
			URL: "https://fixture.invalid/" + version, SHA256: hash([]byte(data)), Size: int64(len(data))}
	}
	p := Plan{Schema: "release-http-wp2-v1", Transport: Mode, Platform: Platform,
		Target:  Target{Tenant: "tenant", Site: "lab", Device: "device", App: "test-app", WindowsBuild: "fixture-build", Boot: "boot"},
		Release: "release", Batch: "single-batch", Operation: "install-op", Command: "command", Attempt: "attempt", BeforeApp: "instance-a",
		Installer: InstallerProfile{Before: artifact("A"), After: artifact("B"), LaunchProfile: "fixture-silent",
			DownloadMS: 300000, SoftTimeoutMS: 120000, ClaimTTLMS: 5000},
		Health:      HealthProfile{Probe: "functional", WindowMS: 120000, DeadlineMS: 600000, SlotToleranceMS: 1000},
		NotBeforeMS: fixtureStart, DeadlineMS: fixtureStart + 1200000}
	data, err := EncodePlan(p)
	check(t, err)
	a := &fixtureAuthority{plan: p, digest: hash(data), now: fixtureStart, permit: true,
		facts: Facts{Target: p.Target, Version: "A", AppInstance: p.BeforeApp, Signer: p.Installer.Before.Signer,
			LaunchProfile: p.Installer.LaunchProfile,
			HTTPOnly:      true, Online: true, Fence: true, Healthy: true, Exclusive: true, RollbackQualified: true, ObservedMS: fixtureStart}}
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	w := &testWave{t: t, a: a, dir: dir, plan: data}
	w.open()
	t.Cleanup(func() { check(t, w.l.Close()) })
	return w
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func (w *testWave) open() {
	w.t.Helper()
	l, err := Open(w.dir, w.a, func() int64 { return w.a.now })
	check(w.t, err)
	w.l = l
}

func (w *testWave) snapshot() State {
	w.t.Helper()
	s, err := w.l.Snapshot()
	check(w.t, err)
	return s
}

func (w *testWave) advance(delta int64) {
	w.a.now += delta
	w.a.facts.ObservedMS = w.a.now
}

func (w *testWave) active() {
	w.t.Helper()
	check(w.t, w.l.Prepare(w.plan, "owner", 4))
	check(w.t, w.l.Activate(w.snapshot().Head))
}

func (w *testWave) reserve() Command {
	w.t.Helper()
	h := w.snapshot().Head
	var decoded Command
	c, reserved, err := w.l.Publish("send", h.Owner, h.Epoch, func(envelope *v1.Command) error {
		payload, err := proto.Marshal(envelope)
		if err != nil {
			return err
		}
		var copy v1.Command
		if err := proto.Unmarshal(payload, &copy); err != nil {
			return err
		}
		decoded, err = DecodeEnvelope(&copy)
		return err
	})
	check(w.t, err)
	if !reserved || decoded != c {
		w.t.Fatal("no new dispatch reservation or command envelope changed")
	}
	return c
}

func (w *testWave) claim(c Command, intent string) Claim {
	w.t.Helper()
	p, err := w.l.StartClaim(c.Target, c, intent)
	check(w.t, err)
	return p
}

func (w *testWave) report(p Claim, outcome string) {
	w.t.Helper()
	r := Receipt{ClaimID: p.ID, Seq: 1, Outcome: outcome}
	check(w.t, w.l.Report(p.Command.Target, p.Command, r))
	check(w.t, w.l.Report(p.Command.Target, p.Command, r))
}

func (w *testWave) version(c Command, instance string) VersionEvidence {
	return VersionEvidence{Target: c.Target, Operation: c.Operation, Version: c.Artifact.Version,
		Signer: c.Artifact.Signer, AppInstance: instance, ObservedMS: w.a.now}
}

func (w *testWave) health(c Command, instance string) {
	w.t.Helper()
	v := w.version(c, instance)
	check(w.t, w.l.ObserveVersion(v))
	for slot := range 3 {
		if slot > 0 {
			w.advance(60000)
		}
		challenge, err := w.l.IssueProbe(c.Operation, slot)
		check(w.t, err)
		check(w.t, w.l.RecordSample(Sample{Target: c.Target, Operation: c.Operation, AppInstance: instance,
			Challenge: challenge, Slot: slot, ObservedMS: w.a.now, Success: true}))
	}
	check(w.t, w.l.Verify(WindowEvidence{Target: c.Target, Operation: c.Operation, AppInstance: instance,
		StartMS: v.ObservedMS, EndMS: w.a.now, Complete: true, Quiescent: true}))
}

func (w *testWave) frozenEvidence(version, instance string) DrainEvidence {
	s := w.snapshot()
	op := s.operation()
	d := DrainEvidence{Target: op.Command.Target, Operation: op.Command.Operation, Freeze: s.Head.Freeze,
		Epoch: s.Head.Epoch, Resource: s.Head.Resource, Dispatches: op.Dispatches, Fence: true,
		Quiescent: true, NoPending: true, Healthy: true, Version: version, AppInstance: instance,
		Signer: op.Command.Artifact.Signer, ObservedMS: w.a.now}
	if op.Claim != nil {
		d.ClaimID = op.Claim.ID
	}
	return d
}

func TestT02CanonicalScopeAndOldIngress(t *testing.T) {
	w := createWave(t)
	duplicate := strings.Replace(string(w.plan), `"Schema":`, `"Schema":"ignored","Schema":`, 1)
	expect(t, w.l.Prepare([]byte(duplicate), "owner", 4), ErrDenied)
	expect(t, w.l.Prepare([]byte(strings.Replace(string(w.plan), Mode, "P2P", 1)), "owner", 4), ErrDenied)
	w.active()
	for _, route := range []string{"legacy_release", "cli", "poll", "heartbeat", "stream_replay", "retry", "prefetch", "attended", "manual_complete", "config", "remote"} {
		_, _, err := w.l.ReserveDispatch(route, "legacy", "owner", 1)
		expect(t, err, ErrDenied)
	}
	w.a.facts.HTTPOnly = false
	_, _, err := w.l.ReserveDispatch(ManagedStream, "send", "owner", 1)
	expect(t, err, ErrDenied)
	w.a.facts.HTTPOnly = true
	c := w.reserve()
	wrong := c.Target
	wrong.Tenant = "other"
	_, err = w.l.StartClaim(wrong, c, c.Attempt)
	expect(t, err, ErrDenied)
	old := c
	old.OwnerEpoch--
	_, err = w.l.StartClaim(c.Target, old, c.Attempt)
	expect(t, err, ErrDenied)
	_, err = w.l.StartClaim(c.Target, c, "wrong-intent")
	expect(t, err, ErrDenied)
	w.a.permit = false
	_, err = w.l.StartClaim(c.Target, c, c.Attempt)
	expect(t, err, ErrDenied)
	if w.snapshot().Install.Claim != nil {
		t.Fatal("invalid claim was persisted")
	}
}

func TestT03PrepareAndDispatchReopen(t *testing.T) {
	w := createWave(t)
	check(t, w.l.Prepare(w.plan, "owner", 4))
	old := w.snapshot().Head
	if second, err := Open(w.dir, w.a, func() int64 { return w.a.now }); err == nil {
		second.Close()
		t.Fatal("two active ledger writers")
	}
	_, _, err := w.l.ReserveDispatch(ManagedStream, "send", "owner", 1)
	expect(t, err, ErrDenied)
	check(t, w.l.Close())
	w.open()
	check(t, w.l.Prepare(w.plan, "owner", 4))
	if s := w.snapshot(); s.Head != old || s.Install.GrantID != "" || len(s.Install.Dispatches) != 0 {
		t.Fatalf("prepare consumed activation: %+v", s.Install)
	}
	check(t, w.l.Activate(old))
	expect(t, w.l.Activate(old), ErrConflict)
	c := w.reserve()
	check(t, w.l.Close())
	w.open()
	duplicate, reserved, err := w.l.ReserveDispatch(ManagedStream, "send", "owner", 1)
	check(t, err)
	if duplicate != c || reserved || len(w.snapshot().Install.Dispatches) != 1 {
		t.Fatal("dispatch replay changed original")
	}
}

func TestT04SendFailureKeepsReservation(t *testing.T) {
	w := createWave(t)
	w.active()
	lost := errors.New("synthetic transport response lost")
	_, reserved, err := w.l.Publish("send", "owner", 1, func(*v1.Command) error { return lost })
	expect(t, err, lost)
	if !reserved {
		t.Fatal("transport ran without a committed reservation")
	}
	check(t, w.l.Freeze(w.snapshot().Head))
	d := w.frozenEvidence("A", "instance-a")
	d.Dispatches = nil
	expect(t, w.l.Drain(w.snapshot().Head, d), ErrHold)
	check(t, w.l.Drain(w.snapshot().Head, w.frozenEvidence("A", "instance-a")))
}

func TestT04FreezeAndDispatchRace(t *testing.T) {
	for range 12 {
		w := createWave(t)
		w.active()
		head := w.snapshot().Head
		var reserveErr, freezeErr error
		var wg sync.WaitGroup
		wg.Go(func() { _, _, reserveErr = w.l.ReserveDispatch(ManagedStream, "send", head.Owner, head.Epoch) })
		wg.Go(func() { freezeErr = w.l.Freeze(head) })
		wg.Wait()
		if reserveErr == nil {
			expect(t, freezeErr, ErrConflict)
			check(t, w.l.Freeze(w.snapshot().Head))
			if len(w.snapshot().Install.Dispatches) != 1 {
				t.Fatal("inflight dispatch lost")
			}
		} else {
			expect(t, reserveErr, ErrDenied)
			check(t, freezeErr)
		}
		_, _, err := w.l.ReserveDispatch(ManagedStream, "late", head.Owner, head.Epoch)
		expect(t, err, ErrDenied)
	}
}

func TestT05HandoffSingleWinnerAndRetainedReceipt(t *testing.T) {
	w := createWave(t)
	w.active()
	c := w.reserve()
	p := w.claim(c, c.Attempt)
	check(t, w.l.Freeze(w.snapshot().Head))
	_, err := w.l.StartClaim(c.Target, c, c.Attempt)
	expect(t, err, ErrDenied)
	d := w.frozenEvidence("B", "instance-b")
	expect(t, w.l.Drain(w.snapshot().Head, d), ErrHold)
	w.report(p, "INSTALLED")
	d.Fence = false
	expect(t, w.l.Drain(w.snapshot().Head, d), ErrHold)
	d.Fence = true
	check(t, w.l.Drain(w.snapshot().Head, d))
	s := w.snapshot()
	results := make(chan error, 2)
	for _, next := range []string{"new-owner", "another-owner"} {
		go func() { results <- w.l.Transfer(s.Head, s.DrainDigest, next) }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) || (!errors.Is(first, ErrConflict) && !errors.Is(second, ErrConflict)) {
		t.Fatalf("unexpected handoff results: %v %v", first, second)
	}
	check(t, w.l.Report(c.Target, c, Receipt{ClaimID: p.ID, Seq: 2, Outcome: "OUTCOME_UNKNOWN"}))
	if state := w.snapshot(); state.Phase != "PAUSED" || state.Head.Epoch != 2 || state.Install.Outcome != "INSTALLED" || len(state.Install.Receipts) != 2 {
		t.Fatal("late receipt advanced transferred operation")
	}
	_, _, err = w.l.ReserveDispatch(ManagedStream, "late", "owner", 1)
	expect(t, err, ErrDenied)
}

func TestT07ClaimCASExpiryAndAckReopen(t *testing.T) {
	w := createWave(t)
	w.active()
	c := w.reserve()
	const clients = 12
	claims := make(chan Claim, clients)
	errs := make(chan error, clients)
	for range clients {
		go func() {
			p, err := w.l.StartClaim(c.Target, c, c.Attempt)
			claims <- p
			errs <- err
		}()
	}
	p := <-claims
	check(t, <-errs)
	for range clients - 1 {
		if got := <-claims; got != p {
			t.Fatal("concurrent claim got different identity")
		}
		check(t, <-errs)
	}
	check(t, w.l.Close())
	w.open()
	if got := w.claim(c, c.Attempt); got != p {
		t.Fatal("reopen changed claim")
	}
	w.advance(w.a.plan.Installer.ClaimTTLMS)
	_, err := w.l.StartClaim(c.Target, c, c.Attempt)
	expect(t, err, ErrDenied)
	w.report(p, "INSTALLED")
	check(t, w.l.Close())
	w.open()
	w.report(p, "INSTALLED")
	if len(w.snapshot().Install.Receipts) != 1 {
		t.Fatal("ack replay duplicated receipt")
	}
	expect(t, w.l.Report(c.Target, c, Receipt{ClaimID: p.ID, Seq: 1, Outcome: "OUTCOME_UNKNOWN"}), ErrConflict)
	if w.snapshot().Install.Verdict != "HOLD" {
		t.Fatal("conflicting receipt did not hold")
	}
}

func TestT09IndependentEvidenceAndGaps(t *testing.T) {
	w := createWave(t)
	w.active()
	c := w.reserve()
	p := w.claim(c, c.Attempt)
	v := w.version(c, "instance-b")
	expect(t, w.l.ObserveVersion(v), ErrHold)
	w.report(p, "INSTALLED")
	stale := v
	stale.AppInstance = c.BeforeApp
	expect(t, w.l.ObserveVersion(stale), ErrHold)
	check(t, w.l.ObserveVersion(v))
	challenge, err := w.l.IssueProbe(c.Operation, 0)
	check(t, err)
	sample := Sample{Target: c.Target, Operation: c.Operation, AppInstance: "other", Challenge: challenge,
		Slot: 0, ObservedMS: w.a.now, Success: true}
	expect(t, w.l.RecordSample(sample), ErrHold)
	sample.AppInstance = v.AppInstance
	check(t, w.l.RecordSample(sample))
	expect(t, w.l.RecordSample(sample), ErrDenied)
	w.advance(120000)
	expect(t, w.l.Verify(WindowEvidence{Target: c.Target, Operation: c.Operation, AppInstance: v.AppInstance,
		StartMS: v.ObservedMS, EndMS: w.a.now, Complete: true, Quiescent: true}), ErrHold)
	if w.snapshot().Install.Verdict != "" {
		t.Fatal("missing health slot passed")
	}
	expect(t, w.l.ExpireVerification(w.snapshot().Head), ErrDenied)
	w.advance(480000)
	check(t, w.l.ExpireVerification(w.snapshot().Head))
	if state := w.snapshot(); state.Install.Verdict != "INCONCLUSIVE_HOLD" || state.Phase != "FREEZING" {
		t.Fatal("expired incomplete window did not hold")
	}
}

type nativeDevice struct {
	w                  *testWave
	binary, db, marker string
}

func pairedDevice(w *testWave) *nativeDevice {
	w.t.Helper()
	binary := os.Getenv("DEVICEOPS_WP2_FIXTURE")
	if binary == "" {
		w.t.Skip("set DEVICEOPS_WP2_FIXTURE to the paired C++ offline fixture")
	}
	return &nativeDevice{w: w, binary: binary, db: filepath.Join(w.dir, "device.sqlite"), marker: filepath.Join(w.dir, "launches")}
}

func (n *nativeDevice) invoke(c Command, action string, args ...string) (string, error) {
	n.w.t.Helper()
	frame, err := c.FixtureFrame()
	check(n.w.t, err)
	return n.invokeFrame(frame, action, args...)
}

func (n *nativeDevice) invokeFrame(frame, action string, args ...string) (string, error) {
	n.w.t.Helper()
	f, err := os.CreateTemp(n.w.dir, "command-")
	check(n.w.t, err)
	defer os.Remove(f.Name())
	_, err = f.WriteString(frame)
	check(n.w.t, err)
	check(n.w.t, f.Close())
	argv := append([]string{action, n.db, f.Name()}, args...)
	b, err := exec.Command(n.binary, argv...).CombinedOutput()
	return strings.TrimSpace(string(b)), err
}

func (n *nativeDevice) run(c Command, action string, args ...string) string {
	n.w.t.Helper()
	out, err := n.invoke(c, action, args...)
	if err != nil {
		n.w.t.Fatalf("%s: %v: %s", action, err, out)
	}
	return out
}

func (n *nativeDevice) stage(c Command) Claim {
	n.w.t.Helper()
	n.run(c, "provision")
	intent := n.run(c, "stage", num(n.w.a.now), "normal")
	return n.w.claim(c, intent)
}

func (n *nativeDevice) execute(p Claim, fault string) (string, error) {
	return n.invoke(p.Command, "execute", num(n.w.a.now), p.ID, num(p.IssuedMS), num(p.ExpiresMS), fault, n.marker)
}

func (n *nativeDevice) launches(want int) {
	n.w.t.Helper()
	b, err := os.ReadFile(n.marker)
	if want == 0 && errors.Is(err, os.ErrNotExist) {
		return
	}
	check(n.w.t, err)
	if got := strings.Count(string(b), "\n"); got != want {
		n.w.t.Fatalf("got %d launches, want %d", got, want)
	}
}

func num(n int64) string { return strconv.FormatInt(n, 10) }

func TestPairedT01T09T10VerifiedAndRollback(t *testing.T) {
	w := createWave(t)
	n := pairedDevice(w)
	w.active()
	c := w.reserve()
	p := n.stage(c)
	result, err := n.execute(p, "normal")
	check(t, err)
	if result != "INSTALLED" {
		t.Fatal(result)
	}
	if got := n.run(c, "receipt", p.ID); got != result {
		t.Fatal(got)
	}
	w.report(p, result)
	n.launches(1)
	w.health(c, "instance-b")
	if w.snapshot().Install.Verdict != "VERIFIED" {
		t.Fatal("forward verification missing")
	}
	check(t, w.l.Freeze(w.snapshot().Head))
	frozen := num(int64(w.snapshot().Head.Freeze))
	n.run(c, "freeze", frozen)
	if tail := n.run(c, "tail", frozen); tail != fmt.Sprintf("done %s 1", p.ID) {
		t.Fatal(tail)
	}
	check(t, w.l.Drain(w.snapshot().Head, w.frozenEvidence("B", "instance-b")))
	s := w.snapshot()
	expect(t, w.l.StartRollback(s.Head, s.DrainDigest), ErrDenied) // Authority still sees A.
	w.a.facts.Version, w.a.facts.AppInstance = "B", "instance-b"
	check(t, w.l.StartRollback(s.Head, s.DrainDigest))
	reverse := w.reserve()
	if reverse.Operation == c.Operation || reverse.ResourceEpoch == c.ResourceEpoch || reverse.Artifact.Version != "A" {
		t.Fatalf("rollback did not bind a new operation: %+v", reverse)
	}
	r := n.stage(reverse)
	result, err = n.execute(r, "normal")
	check(t, err)
	w.report(r, result)
	w.health(reverse, "instance-restored-a")
	if state := w.snapshot(); state.Install.Verdict != "VERIFIED" || state.Rollback.Verdict != "ROLLBACK_VERIFIED" {
		t.Fatal("original and compensation verdicts not preserved")
	}
	n.launches(2)
}

func TestPairedT06RejectBadTransportArtifactAndStart(t *testing.T) {
	for _, fault := range []string{"bad-hash", "redirect", "bad-signature", "unsealed", "peer"} {
		t.Run(fault, func(t *testing.T) {
			w := createWave(t)
			n := pairedDevice(w)
			w.active()
			c := w.reserve()
			n.run(c, "provision")
			if got, err := n.invoke(c, "stage", num(w.a.now), fault); err == nil {
				t.Fatalf("bad artifact accepted: %s", got)
			}
			if got, err := n.invoke(c, "stage", num(w.a.now), "normal"); err == nil {
				t.Fatalf("replayed delivery reopened a held staging slot: %s", got)
			}
			n.launches(0)
		})
	}
	w := createWave(t)
	n := pairedDevice(w)
	w.active()
	c := w.reserve()
	p := n.stage(c)
	frame, err := c.FixtureFrame()
	check(t, err)
	if got, err := n.invokeFrame(frame+"magnet-uri\n", "stage", num(w.a.now), "normal"); err == nil {
		t.Fatalf("P2P extension accepted: %s", got)
	}
	if got, err := n.execute(p, "unsealed"); err == nil {
		t.Fatalf("tampered staging accepted: %s", got)
	}
	w.advance(w.a.plan.Installer.ClaimTTLMS)
	if got, err := n.execute(p, "normal"); err == nil {
		t.Fatalf("expired claim accepted: %s", got)
	}
	n.launches(0)
}

func TestPairedT07ProcessCrashLeavesClaim(t *testing.T) {
	w := createWave(t)
	n := pairedDevice(w)
	w.active()
	c := w.reserve()
	p := n.stage(c)
	_, err := n.execute(p, "crash")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 81 {
		t.Fatalf("expected child crash: %v", err)
	}
	got, err := n.execute(p, "normal")
	check(t, err)
	if got != "OUTCOME_UNKNOWN" {
		t.Fatal(got)
	}
	n.launches(1)
	w.report(p, got)
	check(t, w.l.Freeze(w.snapshot().Head))
	frozen := num(int64(w.snapshot().Head.Freeze))
	n.run(c, "freeze", frozen)
	if tail := n.run(c, "tail", frozen); tail != fmt.Sprintf("claimed %s 0", p.ID) {
		t.Fatal(tail)
	}
	d := w.frozenEvidence("A", "instance-a")
	d.Quiescent = false
	expect(t, w.l.Drain(w.snapshot().Head, d), ErrHold)
	d.Quiescent = true
	expect(t, w.l.Drain(w.snapshot().Head, d), ErrHold) // A quiescent tail alone does not resolve the effect.
	n.run(c, "reconcile", frozen, p.ID, "A", "instance-a")
	if tail := n.run(c, "tail", frozen); tail != fmt.Sprintf("done %s 1", p.ID) {
		t.Fatal(tail)
	}
	d.EffectKnown = true
	check(t, w.l.Drain(w.snapshot().Head, d))
	if s := w.snapshot(); s.Install.Verdict != "EFFECT_RECONCILED" || s.Install.Outcome != "OUTCOME_UNKNOWN" {
		t.Fatal("reconciliation lost original unknown result")
	}
	if result := n.run(c, "receipt", p.ID); result != "OUTCOME_UNKNOWN" {
		t.Fatal(result)
	}
}

func TestPairedT07TwoDeviceProcessesConsumeOneClaim(t *testing.T) {
	w := createWave(t)
	n := pairedDevice(w)
	w.active()
	c := w.reserve()
	p := n.stage(c)
	frame, err := c.FixtureFrame()
	check(t, err)
	path := filepath.Join(w.dir, "shared-command")
	check(t, os.WriteFile(path, []byte(frame), 0600))
	args := []string{"execute", n.db, path, num(w.a.now), p.ID, num(p.IssuedMS), num(p.ExpiresMS), "normal", n.marker}
	type reply struct {
		body string
		err  error
	}
	replies := make(chan reply, 2)
	for range 2 {
		go func() {
			out, err := exec.Command(n.binary, args...).CombinedOutput()
			replies <- reply{strings.TrimSpace(string(out)), err}
		}()
	}
	for range 2 {
		result := <-replies
		if result.err != nil || (result.body != "INSTALLED" && result.body != "OUTCOME_UNKNOWN") {
			t.Fatalf("unexpected device result: %+v", result)
		}
	}
	if result := n.run(c, "receipt", p.ID); result != "INSTALLED" {
		t.Fatal(result)
	}
	n.launches(1)
}

func TestPairedT08AndR01TailAndUnusedClaim(t *testing.T) {
	for fault, want := range map[string]string{"attended": "NEEDS_ATTENDED", "reboot": "REBOOT_REQUIRED", "tail": "OUTCOME_UNKNOWN"} {
		t.Run(fault, func(t *testing.T) {
			w := createWave(t)
			n := pairedDevice(w)
			w.active()
			c := w.reserve()
			p := n.stage(c)
			got, err := n.execute(p, fault)
			check(t, err)
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
			w.report(p, got)
			expect(t, w.l.ObserveVersion(w.version(c, "instance-b")), ErrHold)
			n.launches(1)
		})
	}
	w := createWave(t)
	n := pairedDevice(w)
	w.active()
	c := w.reserve()
	p := n.stage(c)
	check(t, w.l.Freeze(w.snapshot().Head))
	frozen := num(int64(w.snapshot().Head.Freeze))
	n.run(c, "freeze", frozen)
	if got, err := n.execute(p, "normal"); err == nil {
		t.Fatalf("local fence admitted unused old claim: %s", got)
	}
	if got := n.run(c, "tail", frozen); got != "cancelled - 1" {
		t.Fatal(got)
	}
	d := w.frozenEvidence("A", "instance-a")
	d.ClaimUnused = true
	check(t, w.l.Drain(w.snapshot().Head, d))
	s := w.snapshot()
	if s.Install.Verdict != "CANCELLED_NO_EFFECT" {
		t.Fatal("no-effect cancellation not recorded")
	}
	check(t, w.l.Transfer(s.Head, s.DrainDigest, "other-owner"))
	n.launches(0)
}

func TestPairedR03FailedCompensationKeepsOriginal(t *testing.T) {
	w := createWave(t)
	n := pairedDevice(w)
	w.active()
	c := w.reserve()
	p := n.stage(c)
	result, err := n.execute(p, "normal")
	check(t, err)
	w.report(p, result)
	check(t, w.l.Freeze(w.snapshot().Head))
	n.run(c, "freeze", num(int64(w.snapshot().Head.Freeze)))
	check(t, w.l.Drain(w.snapshot().Head, w.frozenEvidence("B", "instance-b")))
	s := w.snapshot()
	w.a.facts.Version, w.a.facts.AppInstance = "B", "instance-b"
	w.a.permit = false
	expect(t, w.l.StartRollback(s.Head, s.DrainDigest), ErrDenied)
	w.a.permit = true
	check(t, w.l.StartRollback(s.Head, s.DrainDigest))
	r := n.stage(w.reserve())
	result, err = n.execute(r, "tail")
	check(t, err)
	w.report(r, result)
	check(t, w.l.Freeze(w.snapshot().Head))
	n.run(r.Command, "freeze", num(int64(w.snapshot().Head.Freeze)))
	expect(t, w.l.Drain(w.snapshot().Head, w.frozenEvidence("B", "instance-b")), ErrHold)
	s = w.snapshot()
	if s.Install.Outcome != "INSTALLED" || s.Rollback.Outcome != "OUTCOME_UNKNOWN" || s.Rollback.Verdict == "ROLLBACK_VERIFIED" || s.Phase != "FREEZING" {
		t.Fatal("uncertain compensation changed original or released hold")
	}
	n.launches(2)
}
