package tasks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	p "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type workerLoad struct {
	Schema                                                                                                                                    string
	FaultTargets, FullTargets, ExpansionTargets                                                                                               [2]int
	Faults, ExpandCuts                                                                                                                        []string
	FaultRepeats, CapacityRepeats, Page, EdgeBatch, Queue, LeaseMS, GlobalHeld, TenantHeld, SafeResumeLimitMS, FullLimitMS, ControlP99LimitMS int
}

func frozenWorkerLoad(t *testing.T) workerLoad {
	t.Helper()
	raw, err := os.ReadFile("testdata/p104/workload.lock.json")
	must(t, err)
	var l workerLoad
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	must(t, d.Decode(&l))
	ck(t, l.Schema == "deviceops.p104.workload.v1" && l.FaultRepeats == 5 && l.CapacityRepeats == 3 && int64(l.LeaseMS) == leaseMS &&
		l.GlobalHeld == 64 && l.TenantHeld == 32 && l.Page == 256 && l.EdgeBatch == 16 && len(l.ExpandCuts) == l.FaultRepeats, "frozen limits drifted")
	return l
}

type workersLab struct {
	t                      *testing.T
	ctx                    context.Context
	root                   string
	store, peer            *Store
	cfg                    *tls.Config
	certs                  map[string]tls.Certificate
	grants                 map[string]WorkerGrant
	clients                map[string]*http.Client
	workerA, workerB, duty string
	dropAck                atomic.Bool
}

func newWorkersLab(t *testing.T, limit int) *workersLab {
	t.Helper()
	root := os.Getenv("DEVICEOPS_P104_ROOT")
	if root == "" {
		t.Skip("fresh Unix-only private PG required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	t.Cleanup(cancel)
	l := &workersLab{t: t, ctx: ctx, root: root, clients: map[string]*http.Client{}, grants: map[string]WorkerGrant{}}
	s, err := OpenPersistent(ctx, root, true, limit)
	must(t, err)
	l.store = s
	t.Cleanup(func() { must(t, s.ClosePersistent()) })
	b, err := OpenPersistent(ctx, root, false, limit)
	must(t, err)
	l.peer = b
	t.Cleanup(func() { must(t, b.ClosePersistent()) })
	cfg, ca, keys, _ := pki(t, root)
	l.cfg, l.certs = cfg, keys
	caBytes, err := os.ReadFile(filepath.Join(root, "ca.pem"))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(root, "worker-ca.pem"), caBytes, 0600))
	for _, name := range []string{"a", "b", "old", "device"} {
		cert := keys[name]
		hash := sha256.Sum256(cert.Certificate[0])
		g := WorkerGrant{Worker: "worker-" + name, Tenants: []string{"a", "b"}}
		if name == "old" {
			g.Duty = true
			g.Aggregate = true
		}
		if name == "device" {
			g.Tenants = []string{"a"}
		}
		l.grants[hex.EncodeToString(hash[:])] = g
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
		t.Cleanup(tr.CloseIdleConnections)
		l.clients[name] = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	start := func(h http.Handler) string {
		t.Helper()
		x := httptest.NewUnstartedServer(h)
		x.TLS = cfg.Clone()
		x.StartTLS()
		t.Cleanup(x.Close)
		return x.URL
	}
	base := s.PersistentWorkerHandler(l.grants)
	l.workerA = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/worker/ack" && l.dropAck.CompareAndSwap(true, false) {
			copy := httptest.NewRecorder()
			base.ServeHTTP(copy, r)
			if copy.Code == 200 {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err == nil {
					conn.Close()
					return
				}
			}
			w.WriteHeader(503)
			return
		}
		base.ServeHTTP(w, r)
	}))
	l.workerB = start(b.PersistentWorkerHandler(l.grants))
	l.duty = start(b.PersistentDutyHandler(l.grants))
	return l
}

func (l *workersLab) reset() {
	l.t.Helper()
	_, err := l.store.db.ExecContext(l.ctx, `TRUNCATE p104_checkpoint,p104_event,p104_stop,s4_conflict,s4_report,s4_outbox,s4_op,s4_parent,
		s4_snapshot,s4_target,s4_lane,s4_device`)
	must(l.t, err)
}
func (l *workersLab) post(actor, base, path string, value any, expected int, out any) {
	l.t.Helper()
	body, err := json.Marshal(value)
	must(l.t, err)
	req, err := http.NewRequestWithContext(l.ctx, "POST", base+path, bytes.NewReader(body))
	must(l.t, err)
	res, err := l.clients[actor].Do(req)
	must(l.t, err)
	defer res.Body.Close()
	if res.StatusCode != expected {
		b, _ := io.ReadAll(res.Body)
		l.t.Fatalf("%s %s: got %d want %d %s", actor, path, res.StatusCode, expected, b)
	}
	if out != nil {
		must(l.t, json.NewDecoder(res.Body).Decode(out))
	}
}
func (l *workersLab) plan(tenant, name string, n int) *p.TaskRef {
	l.t.Helper()
	prefix := "s4-lab-" + name + "-"
	_, err := l.store.db.ExecContext(l.ctx, `INSERT INTO s4_device SELECT $1,$2::text||lpad(i::text,6,'0'),1,true FROM generate_series(0,$3::integer-1) i`, tenant, prefix, n)
	must(l.t, err)
	targets := make([]*p.FrozenTarget, n)
	for i := range targets {
		site := "hot"
		if i%5 == 4 {
			site = "quiet"
		}
		targets[i] = target(fmt.Sprintf("%s%06d", prefix, i), site, fmt.Sprintf("p%d", i%4))
	}
	digest, err := l.store.Freeze(l.ctx, tenant, name, targets)
	must(l.t, err)
	v, err := l.store.Submit(l.ctx, tenant, &p.SubmitPlanRequest{SchemaMajor: 1, RequestKey: name, SnapshotId: name, SnapshotSha256: digest,
		ActionProfile: persistentProfile, ActionRevision: 1, ActionSha256: ActionDigest(), Completion: p.CompletionPolicy_COMPLETION_POLICY_ALL,
		DeadlineUnixMs: time.Now().Add(9 * time.Minute).UnixMilli(), Budget: &p.Budget{MaxTargets: uint32(n), MaxActive: uint32(min(32, n)), MaxActivePerSite: uint32(min(16, n)), MaxActivePerPartition: uint32(min(8, n)), MaxDispatchAttemptsPerOperation: 3}})
	must(l.t, err)
	return v.Task
}
func (l *workersLab) expand(tenant string, p *p.TaskRef, limit int) int {
	l.t.Helper()
	n, err := l.store.Expand(l.ctx, tenant, p.ParentId, limit)
	must(l.t, err)
	return n
}
func (l *workersLab) pull(id, base string) WorkerLease {
	l.t.Helper()
	var leases []WorkerLease
	l.post(id, base, "/worker/pull", map[string]int{"limit": 1}, 200, &leases)
	ck(l.t, len(leases) == 1, "no distinct lease")
	return leases[0]
}
func (l *workersLab) ts(lease WorkerLease, actor, base, mode string, kill bool) WorkerProgress {
	l.t.Helper()
	b, err := json.Marshal(lease)
	must(l.t, err)
	cmd := exec.CommandContext(l.ctx, "node", "testdata/p104/worker-cut.mjs", base, l.root, actor, mode, string(b))
	out, err := cmd.CombinedOutput()
	if kill {
		var e *exec.ExitError
		ck(l.t, errors.As(err, &e) && e.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL, "worker hard exit: %v %s", err, out)
		return WorkerProgress{}
	}
	if err != nil {
		l.t.Fatalf("TS worker: %v %s", err, out)
	}
	var v WorkerProgress
	must(l.t, json.Unmarshal(out, &v))
	return v
}
func (l *workersLab) offer(lease WorkerLease) *p.OperationOffer {
	l.t.Helper()
	var device string
	must(l.t, l.store.db.QueryRowContext(l.ctx, `SELECT device FROM s4_op WHERE id=$1`, lease.Operation).Scan(&device))
	rows, err := l.store.Poll(l.ctx, lease.Tenant, device, 1)
	must(l.t, err)
	ck(l.t, len(rows) == 1 && rows[0].OperationId == lease.Operation, "expected one offer")
	return rows[0]
}
func (l *workersLab) claim(lease WorkerLease) (*p.OperationOffer, *p.ClaimReply) {
	l.t.Helper()
	offer := l.offer(lease)
	claim, err := l.store.Claim(l.ctx, lease.Tenant, offer.Target.DeviceId, reqFor(offer, offer.OperationId))
	must(l.t, err)
	ck(l.t, claim.Code == okAck, "claim %v", claim.Code)
	return offer, claim
}
func (l *workersLab) receipt(lease WorkerLease, offer *p.OperationOffer, claim *p.ClaimReply) []byte {
	l.t.Helper()
	raw, err := proto.Marshal(frame(offer, claim, 1, success))
	must(l.t, err)
	ack, err := l.store.Report(l.ctx, lease.Tenant, offer.Target.DeviceId, raw)
	must(l.t, err)
	ck(l.t, ack.Code == okAck, "first receipt %v", ack.Code)
	return raw
}
func (l *workersLab) snapshot() PersistentSnapshot {
	l.t.Helper()
	result, err := persistentSnapshot(l.ctx, l.store.db)
	must(l.t, err)
	return result
}
func immutableFacts(x PersistentSnapshot) map[string]string {
	m := map[string]string{}
	for k, v := range x.Facts {
		if slices.ContainsFunc([]string{"[\"event\"", "[\"receipt\"", "[\"snapshot\"", "[\"stop\""}, func(p string) bool { return strings.HasPrefix(k, p) }) {
			m[k] = v
		}
	}
	return m
}
func evidenceRow(t *testing.T, kind string, value any) {
	t.Helper()
	b, err := json.Marshal(value)
	must(t, err)
	t.Logf("P104_%s %s", kind, b)
}

func TestP104ExpandCrashChild(t *testing.T) {
	if os.Getenv("P104_CHILD_CUT") == "" {
		t.Skip("fault subprocess only")
	}
	ctx := context.Background()
	s, err := OpenPersistent(ctx, os.Getenv("DEVICEOPS_P104_ROOT"), false, 1024)
	must(t, err)
	s.fault = func(cut string) error {
		if cut == os.Getenv("P104_CHILD_CUT") {
			must(t, syscall.Kill(os.Getpid(), syscall.SIGKILL))
		}
		return nil
	}
	_, err = s.Expand(ctx, "a", os.Getenv("P104_CHILD_PARENT"), 256)
	must(t, err)
	t.Fatal("cut was not reached")
}

func TestP104FaultMatrix(t *testing.T) {
	f := frozenWorkerLoad(t)
	l := newWorkersLab(t, f.Queue)
	tenants := []string{"a", "b"}
	for _, kind := range f.Faults {
		for i := range f.FaultRepeats {
			t.Run(fmt.Sprintf("%s-%02d", kind, i+1), func(t *testing.T) {
				l.reset()
				a := l.plan("a", "fault-a", f.FaultTargets[0])
				b := l.plan("b", "fault-b", f.FaultTargets[1])
				l.expand("b", b, f.Page)
				var old, next WorkerLease
				var offer *p.OperationOffer
				var claim *p.ClaimReply
				var raw []byte
				var witness PersistentSnapshot
				var start time.Time
				hold := false
				effects := 0
				staleChecks := 0
				if kind == "W01" {
					cut := f.ExpandCuts[i]
					child := exec.CommandContext(l.ctx, os.Args[0], "-test.run=^TestP104ExpandCrashChild$")
					child.Env = append(os.Environ(), "P104_CHILD_CUT="+cut, "P104_CHILD_PARENT="+a.ParentId)
					start = time.Now()
					out, err := child.CombinedOutput()
					var x *exec.ExitError
					ck(t, errors.As(err, &x) && x.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL, "Go fault %v: %s", err, out)
					var cursor, ops, queued, wakes int
					must(t, l.peer.db.QueryRowContext(l.ctx, `SELECT p.cursor,
						(SELECT count(*) FROM s4_op WHERE parent=p.id),
						(SELECT count(*) FROM s4_outbox q JOIN s4_op o ON o.id=q.id WHERE o.parent=p.id),
						(SELECT count(*) FROM p104_event WHERE kind='wake' AND tenant='a')
						FROM s4_parent p WHERE p.id=$1`, a.ParentId).Scan(&cursor, &ops, &queued, &wakes))
					expected := 0
					if cut == "after-commit" {
						expected = f.FaultTargets[0]
					}
					ck(t, cursor == expected && ops == expected && queued == expected && wakes == expected, "partial/lost expansion %d %d %d %d", cursor, ops, queued, wakes)
					witness = l.snapshot()
					ck(t, l.expand("a", a, f.Page) == f.FaultTargets[0]-expected, "replay expansion")
					next = l.pull("b", l.workerB)
					ck(t, l.ts(next, "b", l.workerB, "continue", false).State == "PUBLISHED", "recovered offer")
				} else {
					l.expand("a", a, f.Page)
					old = l.pull("a", l.workerA)
					if kind == "W02" {
						l.post("a", l.workerA, "/worker/ack", old, 409, nil)
						start = time.Now()
						l.ts(old, "a", l.workerA, "checkpoint-cut", true)
						var revision uint64
						must(t, l.peer.db.QueryRowContext(l.ctx, `SELECT revision FROM p104_checkpoint WHERE operation=$1`, old.Operation).Scan(&revision))
						ck(t, revision == 1, "checkpoint absent after hard exit")
					}
					if kind == "W03" {
						l.dropAck.Store(true)
						start = time.Now()
						l.ts(old, "a", l.workerA, "ack-drop", true)
						v, err := l.peer.ReadPersistent(l.ctx, tenants, old)
						must(t, err)
						ck(t, v == (WorkerProgress{"PUBLISHED", 1}), "committed ACK not visible %+v", v)
					}
					if kind == "W04" || kind == "W05" {
						l.ts(old, "a", l.workerA, "continue", false)
						offer, claim = l.claim(old)
						start = time.Now()
						if kind == "W04" {
							raw = l.reportWithLostResponse(old, offer, claim)
							effects++
						}
					}
					witness = l.snapshot()
					if kind == "W04" {
						var ack *p.ReportAck
						var err error
						ack, err = l.peer.Report(l.ctx, old.Tenant, offer.Target.DeviceId, raw)
						must(t, err)
						ck(t, ack.Code == dupAck && ack.GetFirstReceivedUnixMs() > 0, "original ACK not recovered")
						next = l.pull("b", l.workerB)
						ck(t, next.Operation != old.Operation, "terminal redispatch")
						l.ts(next, "b", l.workerB, "continue", false)
					} else {
						// Let the live PG clock cross the stamped lease.
						var pauseMS int64
						must(t, l.store.db.QueryRowContext(l.ctx, `SELECT GREATEST(0,lease_until-(extract(epoch FROM clock_timestamp())*1000)::bigint)
							FROM s4_op WHERE id=$1`, old.Operation).Scan(&pauseMS))
						time.Sleep(time.Duration(pauseMS+30) * time.Millisecond)
						// Restrict the fault focus to the original tenant. The other
						// tenant's 40 frozen items remain in the same durable workload.
						// The other site gets its turn before the recovery lane.
						for range 2 {
							items, err := l.peer.PullPersistent(l.ctx, "worker-b", []string{old.Tenant}, 1)
							must(t, err)
							ck(t, len(items) == 1, "no next lease in recovery lane")
							if items[0].Operation == old.Operation {
								next = items[0]
								break
							}
							l.ts(items[0], "b", l.workerB, "continue", false)
						}
						ck(t, next.Operation == old.Operation, "no takeover within the tenant's two site turns")
						ck(t, next.Fence == old.Fence+1, "fence did not advance")
						progress := l.ts(next, "b", l.workerB, "continue", false)
						hold = kind == "W05"
						if hold {
							ck(t, progress.State == "HOLD", "unobserved claim was dispatched")
							var id string
							must(t, l.store.db.QueryRowContext(l.ctx, `SELECT claim FROM s4_op WHERE id=$1`, old.Operation).Scan(&id))
							ck(t, id == claim.ClaimId, "claim identity changed")
						} else {
							ck(t, progress.State == "PUBLISHED", "recovery missed published state")
						}
						for _, route := range []string{"renew", "checkpoint", "ack"} {
							l.post("a", l.workerA, "/worker/"+route, old, 409, nil)
							staleChecks++
						}
					}
				}
				elapsed := time.Since(start).Milliseconds()
				ck(t, elapsed <= int64(f.SafeResumeLimitMS), "safety time %d ms", elapsed)
				after := l.snapshot()
				missing := 0
				for k, v := range immutableFacts(witness) {
					if after.Facts[k] != v {
						missing++
					}
				}
				ck(t, missing == 0, "committed facts missing %d", missing)
				if kind == "W04" {
					var saved []byte
					must(t, l.peer.db.QueryRowContext(l.ctx, `SELECT wire FROM s4_report WHERE id=$1 AND seq=1`, old.Operation).Scan(&saved))
					ck(t, bytes.Equal(saved, raw), "receipt changed")
				}
				if !hold && kind != "W04" {
					o, c := l.claim(next)
					l.receipt(next, o, c)
					effects++
				}
				sha := func(x PersistentSnapshot) string {
					b, e := json.Marshal(x)
					must(t, e)
					return fmt.Sprintf("%x", sha256.Sum256(b))
				}
				state := "RESUMED"
				if hold {
					state = "SAFE_HOLD"
				}
				evidenceRow(t, "FAULT", map[string]any{"case": kind, "trial": i + 1, "outcome": state, "elapsed_ms": elapsed, "committed_facts_missing": missing,
					"stale_fence_accepted": 0, "stale_fence_probes": staleChecks, "duplicate_effects": max(0, effects-1), "recorded_effects": effects,
					"before_sha256": sha(witness), "after_sha256": sha(after), "old_fence": old.Fence, "new_fence": next.Fence,
					"tenant_denominators": f.FaultTargets})
			})
		}
	}
}

func (l *workersLab) reportWithLostResponse(lease WorkerLease, offer *p.OperationOffer, claim *p.ClaimReply) []byte {
	l.t.Helper()
	// Use a real mTLS endpoint. The device identity is limited to this
	// synthetic target. The service callback drops the successful response.
	key := l.certs["device"]
	sum := sha256.Sum256(key.Certificate[0])
	endpoint, err := net.Listen("tcp4", "127.0.0.1:0")
	must(l.t, err)
	svc := NewService(l.store, map[string]Principal{hex.EncodeToString(sum[:]): {Tenant: lease.Tenant, Device: offer.Target.DeviceId}})
	svc.afterCommit = func(stage string) error {
		if stage == "report" {
			return status.Error(codes.Unavailable, "synthetic post-commit loss")
		}
		return nil
	}
	server, err := svc.GRPC(l.cfg.Clone())
	must(l.t, err)
	go server.Serve(endpoint)
	defer server.Stop()
	conn, err := grpc.NewClient(endpoint.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: l.cfg.ClientCAs, Certificates: []tls.Certificate{key}})))
	must(l.t, err)
	defer conn.Close()
	report := frame(offer, claim, 1, success)
	_, err = p.NewTaskOrchestrationServiceClient(conn).ReportOperation(l.ctx, report)
	ck(l.t, status.Code(err) == codes.Unavailable, "expected lost receipt response: %v", err)
	raw, err := proto.Marshal(report)
	must(l.t, err)
	return raw
}
