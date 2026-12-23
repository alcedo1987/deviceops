package tasks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	legacy "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/server"
	oldstore "github.com/QF1987/terminal-agent-go/internal/store"
	_ "github.com/lib/pq"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const dev = "s4-lab-device"
const old = "s4-lab-old"
const okAck = p.AckCode_ACK_CODE_COMMITTED
const dupAck = p.AckCode_ACK_CODE_DUPLICATE
const success = p.Effect_EFFECT_VERIFIED_SUCCESS
const uncertain = p.Effect_EFFECT_UNKNOWN

func ck(t *testing.T, v bool, format string, args ...any) {
	t.Helper()
	if !v {
		t.Fatalf(format, args...)
	}
}
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func get[V any](t *testing.T, v V, e error) V { t.Helper(); must(t, e); return v }
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("S4_PG_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL required")
	}
	ck(t, strings.HasPrefix(dsn, "host=/private/tmp/deviceops-s4-wp2.") && strings.Contains(dsn, "/socket user=wp2local dbname=postgres "), "unexpected database scope")
	db, e := sql.Open("postgres", dsn)
	must(t, e)
	t.Cleanup(func() { db.Close() })
	must(t, db.Ping())
	var safe bool
	must(t, db.QueryRow("SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')='' AND current_setting('fsync')='on'").Scan(&safe))
	ck(t, safe, "PG isolation")
	return db
}
func pki(t *testing.T, dir string) (*tls.Config, *x509.CertPool, map[string]tls.Certificate, map[string]Principal) {
	t.Helper()
	now := time.Now()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "slice4-host-ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &k.PublicKey, k)
	must(t, e)
	ca, e = x509.ParseCertificate(der)
	must(t, e)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	must(t, os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	ids := map[string]tls.Certificate{}
	grants := map[string]Principal{}
	for i, v := range []struct {
		name  string
		grant Principal
	}{{"server", Principal{}}, {"a", Principal{Tenant: "a", Manage: true}}, {"b", Principal{Tenant: "b", Manage: true}}, {"device", Principal{Tenant: "a", Device: dev}}, {"old", Principal{Tenant: "a", Device: old}}} {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "slice4-" + v.name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
		if i == 0 {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		b, e := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, k)
		must(t, e)
		kb, e := x509.MarshalPKCS8PrivateKey(key)
		must(t, e)
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})
		priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
		c, e := tls.X509KeyPair(cert, priv)
		must(t, e)
		ids[v.name] = c
		if i != 0 {
			grants[fmt.Sprintf("%x", sha256.Sum256(b))] = v.grant
			must(t, os.WriteFile(filepath.Join(dir, v.name+".pem"), cert, 0600))
			must(t, os.WriteFile(filepath.Join(dir, v.name+".key"), priv, 0600))
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{ids["server"]}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, pool, ids, grants
}

type legacyBacklog struct {
	*oldstore.MockStore
	read atomic.Bool
}

func (s *legacyBacklog) GetPendingCommands(id string) ([]device.Command, error) {
	s.read.Store(true)
	return []device.Command{{ID: "legacy", CommandID: "legacy", DeviceID: id, CommandType: "reboot", Status: "pending"}}, nil
}

type lab struct {
	t                                  *testing.T
	ctx                                context.Context
	s                                  *Store
	client                             map[string]p.TaskOrchestrationServiceClient
	web                                map[string]*http.Client
	endpoint, certDir, webURL, journal string
	loss                               *atomic.Int32
}

func fixture(t *testing.T, db *sql.DB) *lab {
	ctx := context.Background()
	s, e := NewStore(db, Limits{64, 32, 30000})
	must(t, e)
	must(t, s.Migrate(ctx))
	dir := t.TempDir()
	cfg, pool, ids, grants := pki(t, dir)
	svc := NewService(s, grants)
	loss := new(atomic.Int32)
	svc.afterCommit = func(phase string) error {
		if (phase == "claim" && loss.CompareAndSwap(1, 0)) || (phase == "report" && loss.CompareAndSwap(2, 0)) {
			return status.Error(codes.Unavailable, "fixture drops post-commit response")
		}
		return nil
	}
	srv, e := svc.GRPC(cfg)
	must(t, e)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	must(t, e)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	h := httptest.NewUnstartedServer(svc.ReadHandler())
	h.TLS = cfg.Clone()
	h.StartTLS()
	t.Cleanup(h.Close)
	l := &lab{t: t, ctx: ctx, s: s, client: map[string]p.TaskOrchestrationServiceClient{}, web: map[string]*http.Client{}, endpoint: ln.Addr().String(), webURL: h.URL, certDir: dir, loss: loss}
	for _, n := range []string{"a", "b", "device", "old"} {
		cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{ids[n]}}
		conn, e := grpc.NewClient(l.endpoint, grpc.WithTransportCredentials(credentials.NewTLS(cfg)), grpc.WithDisableRetry())
		must(t, e)
		t.Cleanup(func() { conn.Close() })
		l.client[n] = p.NewTaskOrchestrationServiceClient(conn)
		tr := &http.Transport{TLSClientConfig: cfg.Clone()}
		t.Cleanup(tr.CloseIdleConnections)
		l.web[n] = &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	return l
}

func (v *lab) reset(t *testing.T) {
	v.t = t
	v.journal = t.TempDir()
	v.s.fault = nil
	v.s.limits = Limits{64, 32, 30000}
	v.loss.Store(0)
	v.exec("TRUNCATE s4_conflict,s4_report,s4_outbox,s4_op,s4_lane,s4_parent,s4_target,s4_snapshot,s4_device")
}
func (v *lab) exec(q string, a ...any) { v.t.Helper(); _, e := v.s.db.Exec(q, a...); must(v.t, e) }
func (v *lab) count(q string, a ...any) int {
	v.t.Helper()
	var n int
	must(v.t, v.s.db.QueryRow(q, a...).Scan(&n))
	return n
}
func target(d, site, part string) *p.FrozenTarget {
	return &p.FrozenTarget{DeviceId: d, ResourceId: "proof", Generation: 1, SiteId: site, PartitionId: part}
}
func targets(n int) []*p.FrozenTarget {
	a := make([]*p.FrozenTarget, n)
	for i := range a {
		a[i] = target(fmt.Sprintf("s4-lab-%04d", i), "main", "p0")
	}
	return a
}
func (v *lab) register(tenant string, ts []*p.FrozenTarget) {
	v.t.Helper()
	for _, r := range ts {
		must(v.t, v.s.SetDevice(v.ctx, tenant, r.DeviceId, r.Generation, true))
	}
}
func (v *lab) plan(tenant, key string, ts []*p.FrozenTarget, configure func(*p.SubmitPlanRequest)) (*p.TaskRef, *p.SubmitPlanRequest) {
	v.t.Helper()
	v.register(tenant, ts)
	digest, e := v.s.Freeze(v.ctx, tenant, key, ts)
	must(v.t, e)
	req := &p.SubmitPlanRequest{SchemaMajor: 1, RequestKey: key, SnapshotId: key, SnapshotSha256: digest, ActionProfile: Profile, ActionRevision: 1, ActionSha256: ActionDigest(), Completion: p.CompletionPolicy_COMPLETION_POLICY_ALL, DeadlineUnixMs: time.Now().Add(5 * time.Minute).UnixMilli(), Budget: &p.Budget{MaxTargets: uint32(max(32, len(ts))), MaxActive: uint32(v.s.limits.Tenant), MaxActivePerSite: uint32(min(16, v.s.limits.Tenant)), MaxActivePerPartition: uint32(min(8, v.s.limits.Tenant)), MaxDispatchAttemptsPerOperation: 3}}
	if configure != nil {
		configure(req)
	}
	view, e := v.client[tenant].SubmitPlan(v.ctx, req)
	must(v.t, e)
	return view.Task, req
}
func (v *lab) expand(tenant string, r *p.TaskRef, page int) int {
	v.t.Helper()
	n, e := v.s.Expand(v.ctx, tenant, r.ParentId, page)
	must(v.t, e)
	return n
}
func (v *lab) view(tenant string, r *p.TaskRef) *p.TaskView {
	v.t.Helper()
	x, e := v.client[tenant].GetTask(v.ctx, r)
	must(v.t, e)
	return x
}
func (v *lab) cancel(tenant string, r *p.TaskRef) *p.TaskView {
	v.t.Helper()
	x, e := v.client[tenant].Cancel(v.ctx, &p.CancelRequest{Task: r, RequestKey: "cancel"})
	must(v.t, e)
	return x
}
func (v *lab) reserve(worker string) Lease {
	v.t.Helper()
	l, e := v.s.ReserveNext(v.ctx, worker)
	must(v.t, e)
	return l
}
func (v *lab) publish(l Lease) *p.OperationOffer {
	v.t.Helper()
	o, e := v.s.Publish(v.ctx, l)
	must(v.t, e)
	return o
}
func (v *lab) one() (*p.TaskRef, Lease, *p.OperationOffer) {
	v.t.Helper()
	r, _ := v.plan("a", "test", []*p.FrozenTarget{target(dev, "site", "part")}, nil)
	v.expand("a", r, 256)
	l := v.reserve("w1")
	return r, l, v.publish(l)
}
func reqFor(o *p.OperationOffer, key string) *p.ClaimRequest {
	return &p.ClaimRequest{OperationId: o.OperationId, AttemptKey: key, DispatchFence: o.DispatchFence, Generation: o.Target.Generation, ActionSha256: o.ActionSha256}
}
func (v *lab) claim(o *p.OperationOffer, key string) *p.ClaimReply {
	v.t.Helper()
	r, e := v.client["device"].ClaimOperation(v.ctx, reqFor(o, key))
	must(v.t, e)
	return r
}
func frame(o *p.OperationOffer, c *p.ClaimReply, seq uint64, ef p.Effect) *p.OperationReport {
	return &p.OperationReport{SchemaMajor: 1, OperationId: o.OperationId, ClaimId: c.ClaimId, Generation: o.Target.Generation, EventSeq: seq, Effect: ef, EvidenceSha256: ActionDigest()}
}
func (v *lab) report(o *p.OperationOffer, c *p.ClaimReply, seq uint64, ef p.Effect) *p.ReportAck {
	v.t.Helper()
	r, e := v.client["device"].ReportOperation(v.ctx, frame(o, c, seq, ef))
	must(v.t, e)
	return r
}
func (v *lab) cpp(role, mode, id, fault string, exit int, out string) {
	v.t.Helper()
	ctx, done := context.WithTimeout(v.ctx, 5*time.Second)
	defer done()
	cmd := exec.CommandContext(ctx, os.Getenv("S4_CPP_RUNNER"), v.endpoint, v.certDir, role, v.journal, mode, id, fault)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, e := cmd.Output()
	actual := 0
	if e != nil {
		var ex *exec.ExitError
		if !errors.As(e, &ex) {
			v.t.Fatal(e)
		}
		actual = ex.ExitCode()
	}
	ck(v.t, actual == exit && (out == "" || strings.TrimSpace(string(raw)) == out), "C++ %s/%s: exit %d: %s %s", mode, fault, actual, raw, stderr.String())
}
func (v *lab) file(id, n string) []byte {
	v.t.Helper()
	b, e := os.ReadFile(filepath.Join(v.journal, id, n))
	must(v.t, e)
	return b
}
func (v *lab) absent(id, n string) {
	v.t.Helper()
	_, e := os.Stat(filepath.Join(v.journal, id, n))
	ck(v.t, os.IsNotExist(e), "unexpected journal file %s: %v", n, e)
}
func (v *lab) ids() []string {
	v.t.Helper()
	r, e := v.s.db.Query("SELECT id FROM s4_op ORDER BY ordinal")
	must(v.t, e)
	defer r.Close()
	out := []string{}
	for r.Next() {
		var id string
		must(v.t, r.Scan(&id))
		out = append(out, id)
	}
	must(v.t, r.Err())
	return out
}
func (v *lab) idle() {
	v.t.Helper()
	_, e := v.s.ReserveNext(v.ctx, "idle")
	ck(v.t, errors.Is(e, ErrIdle), "expected idle: %v", e)
}
func (v *lab) held(n int) {
	v.t.Helper()
	ck(v.t, v.count("SELECT count(*) FROM s4_op WHERE held") == n, "held resources != %d", n)
}
func pair(fn func(i int) error) []error {
	es := make([]error, 2)
	var wg sync.WaitGroup
	for i := range es {
		wg.Add(1)
		go func() { defer wg.Done(); es[i] = fn(i) }()
	}
	wg.Wait()
	return es
}

func TestHostLockedScenarios(t *testing.T) {
	db := openTestDB(t)
	v := fixture(t, db)
	cases := map[string]func(){}
	cases["H01"] = func() {
		r, _ := v.plan("a", "empty", nil, nil)
		x := v.view("a", r)
		ck(v.t, x.State == p.ParentState_PARENT_STATE_SUCCEEDED && x.Counts.Total != nil && x.Counts.GetTotal() == 0 && x.CleanupComplete && len(v.ids()) == 0, "empty denominator")
	}
	cases["H02"] = func() {
		r, q := v.plan("a", "dup", targets(1), nil)
		x := v.view("a", r)
		y, e := v.client["a"].SubmitPlan(v.ctx, q)
		must(v.t, e)
		ck(v.t, proto.Equal(x, y), "duplicate plan changed")
	}
	cases["H03"] = func() {
		r, q := v.plan("a", "same", targets(1), nil)
		x := v.view("a", r)
		q.DeadlineUnixMs++
		_, e := v.client["a"].SubmitPlan(v.ctx, q)
		ck(v.t, status.Code(e) == codes.AlreadyExists && proto.Equal(x, v.view("a", r)), "changed plan accepted: %v", e)
	}
	cases["H04"] = func() {
		ts := targets(5)
		r, q := v.plan("a", "stable", ts, nil)
		var saved []string
		for _, size := range []int{1, 2, 256} {
			if saved != nil {
				v.exec("TRUNCATE s4_conflict,s4_report,s4_outbox,s4_op,s4_lane,s4_parent")
				_, e := v.client["a"].SubmitPlan(v.ctx, q)
				must(v.t, e)
			}
			for v.expand("a", r, size) > 0 {
			}
			cur := v.ids()
			ck(v.t, len(cur) == 5, "missing stable ids")
			if saved != nil {
				ck(v.t, slices.Equal(saved, cur), "page-size identity drift")
			}
			saved = cur
		}
	}
	cases["H05"] = func() {
		r, _ := v.plan("a", "fault", targets(3), nil)
		for _, stage := range []string{"after-child", "after-outbox", "after-cursor"} {
			hit := errors.New(stage)
			v.s.fault = func(n string) error {
				if n == stage {
					return hit
				}
				return nil
			}
			_, e := v.s.Expand(v.ctx, "a", r.ParentId, 2)
			ck(v.t, errors.Is(e, hit), "fault %s: %v", stage, e)
			ck(v.t, len(v.ids()) == 0 && v.count("SELECT count(*) FROM s4_outbox") == 0 && v.count("SELECT cursor FROM s4_parent") == 0, "partial commit %s", stage)
		}
		v.s.fault = nil
		ck(v.t, v.expand("a", r, 2) == 2, "retry")
	}
	cases["H06"] = func() {
		r, _ := v.plan("a", "ack", targets(3), nil)
		hit := errors.New("commit ack lost")
		v.s.fault = func(n string) error {
			if n == "after-commit" {
				return hit
			}
			return nil
		}
		_, e := v.s.Expand(v.ctx, "a", r.ParentId, 2)
		ck(v.t, errors.Is(e, hit), "missing commit fault: %v", e)
		v.s.fault = nil
		ck(v.t, v.count("SELECT cursor FROM s4_parent") == 2 && v.expand("a", r, 2) == 1 && v.count("SELECT count(*) FROM s4_outbox") == 3, "cursor not resumed")
	}
	cases["H07"] = func() {
		r, _ := v.plan("a", "race", targets(4), nil)
		for _, e := range pair(func(i int) error { _, e := v.s.Expand(v.ctx, "a", r.ParentId, 2); return e }) {
			must(v.t, e)
		}
		ck(v.t, v.count("SELECT count(*) FROM s4_op WHERE ordinal BETWEEN 0 AND 3") == 4 && v.count("SELECT cursor FROM s4_parent") == 4, "noncontiguous")
	}
	cases["H08"] = func() {
		ts := targets(3)
		r, _ := v.plan("a", "revoked", ts, nil)
		must(v.t, v.s.SetDevice(v.ctx, "a", ts[0].DeviceId, 1, false))
		v.expand("a", r, 256)
		must(v.t, v.s.SetDevice(v.ctx, "a", ts[1].DeviceId, 2, true))
		must(v.t, v.s.Sweep(v.ctx, "a", r.ParentId))
		x := v.view("a", r)
		ck(v.t, x.Counts.GetTotal() == 3 && x.Counts.Excluded == 2 && x.Counts.Waiting == 1, "frozen denominator or exclusion")
	}
	cases["H09"] = func() {
		r, _ := v.plan("a", "worker-race", []*p.FrozenTarget{target(dev, "s", "p")}, nil)
		v.expand("a", r, 256)
		ls := make([]Lease, 2)
		es := pair(func(i int) error { var e error; ls[i], e = v.s.ReserveNext(v.ctx, fmt.Sprintf("w%d", i)); return e })
		w := 0
		if es[0] != nil {
			w = 1
		}
		must(v.t, es[w])
		ck(v.t, errors.Is(es[1-w], ErrIdle), "duplicate reservation: %v", es)
		o := v.publish(ls[w])
		ck(v.t, v.claim(o, "first").Code == okAck && v.claim(o, "other").Code != okAck, "two claims")
		v.held(1)
	}
	cases["H10"] = func() {
		_, l, o := v.one()
		v.exec("UPDATE s4_op SET lease_until=0,next_offer=0 WHERE id=$1", l.Operation)
		w, e := NewWorker(v.s, "w2")
		must(v.t, e)
		no, e := w.OfferNext(v.ctx)
		must(v.t, e)
		ck(v.t, no.OperationId == l.Operation && no.DispatchFence == l.Fence+1 && no.OperationId == o.OperationId, "unstable takeover")
	}
	cases["H11"] = func() {
		_, l, o := v.one()
		v.exec("UPDATE s4_op SET permit_until=1 WHERE id=$1", l.Operation)
		ck(v.t, v.claim(o, "late").Code == p.AckCode_ACK_CODE_EXPIRED, "expired Claim accepted")
	}
	cases["H12"] = func() {
		_, l, o := v.one()
		c := v.claim(o, "old")
		v.exec("UPDATE s4_op SET lease_until=0,next_offer=0 WHERE id=$1", l.Operation)
		_, e := v.s.Takeover(v.ctx, "a", l.Operation, "w2")
		must(v.t, e)
		_, e = v.s.Publish(v.ctx, l)
		ck(v.t, errors.Is(e, ErrStale) && v.report(o, c, 1, success).Code == okAck, "old fence accepted or claim lost: %v", e)
	}
	cases["H13"] = func() {
		a, _, o := v.one()
		r, _ := v.plan("a", "resource-conflict", []*p.FrozenTarget{target(dev, "s", "p")}, nil)
		v.expand("a", r, 256)
		v.idle()
		c := v.claim(o, "owner")
		ck(v.t, v.report(o, c, 1, success).Code == okAck, "owner report")
		l := v.reserve("w2")
		ck(v.t, l.Operation != o.OperationId && v.view("a", a).CleanupComplete, "resource not reusable after drain")
	}
	cases["H14"] = func() {
		for _, x := range []struct {
			name                                 string
			glob, tenant, site, part             int
			acrossTenant, acrossSite, acrossPart bool
			count                                int
		}{
			{"global", 3, 2, 2, 2, true, true, true, 3}, {"tenant", 4, 2, 2, 2, false, true, true, 2}, {"site", 4, 4, 2, 2, false, false, true, 2}, {"part", 4, 4, 4, 2, false, true, false, 2}} {
			v.exec("TRUNCATE s4_conflict,s4_report,s4_outbox,s4_op,s4_lane,s4_parent,s4_target,s4_snapshot,s4_device")
			v.s.limits = Limits{x.glob, x.tenant, 30000}
			for i := range 2 {
				tenant := "a"
				if i == 1 && x.acrossTenant {
					tenant = "b"
				}
				ts := targets(4)
				for j, tar := range ts {
					tar.DeviceId = fmt.Sprintf("s4-lab-%d-%d", i, j)
					if x.acrossSite {
						tar.SiteId = fmt.Sprint(j)
					}
					if x.acrossPart {
						tar.PartitionId = fmt.Sprint(j)
					}
				}
				r, _ := v.plan(tenant, fmt.Sprintf("quota-%d", i), ts, func(q *p.SubmitPlanRequest) {
					q.Budget.MaxActivePerSite = uint32(x.site)
					q.Budget.MaxActivePerPartition = uint32(x.part)
				})
				v.expand(tenant, r, 256)
			}
			for range x.count {
				v.reserve("w")
			}
			_, e := v.s.ReserveNext(v.ctx, "w")
			ck(v.t, errors.Is(e, ErrBudget) || errors.Is(e, ErrIdle), "quota %s overshot: %v", x.name, e)
			v.held(x.count)
			ck(v.t, v.count("SELECT count(*) FROM s4_outbox") == 8, "outbox not bounded")
		}
	}
	cases["H15"] = func() {
		ts := targets(7)
		ts[6].SiteId = "quiet"
		r, _ := v.plan("a", "sites", ts, nil)
		v.expand("a", r, 256)
		v.reserve("w1")
		l := v.reserve("w2")
		o := v.publish(l)
		ck(v.t, o.Target.SiteId == "quiet", "quiet site starved")
	}
	cases["H16"] = func() {
		r, _ := v.plan("a", "hot", targets(7), nil)
		v.expand("a", r, 256)
		q, _ := v.plan("b", "quiet", targets(1), nil)
		v.expand("b", q, 256)
		a, b := v.reserve("w1"), v.reserve("w2")
		ck(v.t, a.Tenant != b.Tenant, "quiet tenant starved")
	}
	cases["H17"] = func() {
		r, _, o := v.one()
		v.cpp("device", "poll", o.OperationId, "none", 0, "POLL 1")
		v.cpp("device", "run", o.OperationId, "none", 0, "DONE")
		ck(v.t, v.view("a", r).CleanupComplete, "reconnected op did not drain")
		x, _ := v.plan("a", "offline", []*p.FrozenTarget{target(dev, "s", "p")}, nil)
		v.expand("a", x, 256)
		v.exec("UPDATE s4_op SET enqueued_at=0 WHERE parent=$1", x.ParentId)
		must(v.t, v.s.Sweep(v.ctx, "a", x.ParentId))
		ck(v.t, v.view("a", x).Counts.Failed == 1, "offline deadline not enforced")
		v.idle()
	}
	cases["H18"] = func() {
		_, _, o := v.one()
		id := o.OperationId
		v.cpp("device", "run", id, "none", 0, "DONE")
		a := v.file(id, "effect")
		v.cpp("device", "recover", id, "none", 0, "DONE")
		ck(v.t, bytes.Equal(a, v.file(id, "effect")) && v.count("SELECT count(*) FROM s4_report") == 1 && v.count("SELECT count(*) FROM s4_op WHERE claim<>''") == 1, "duplicate effect")
	}
	cases["H19"] = func() {
		_, _, o := v.one()
		id := o.OperationId
		v.loss.Store(1)
		v.cpp("device", "run", id, "none", 0, "RETRY")
		v.absent(id, "effect")
		original := v.count("SELECT claimed_at FROM s4_op")
		v.cpp("device", "recover", id, "none", 0, "DONE")
		c := &p.ClaimReply{}
		must(v.t, proto.Unmarshal(v.file(id, "claim.pb"), c))
		ck(v.t, c.Code == dupAck && c.IssuedUnixMs == int64(original) && v.count("SELECT count(*) FROM s4_report") == 1, "claim ACK not replayed")
	}
	cases["H20"] = func() {
		_, _, o := v.one()
		id := o.OperationId
		v.cpp("device", "run", id, "before-effect", 42, "")
		v.file(id, "intent")
		v.absent(id, "effect")
		v.cpp("device", "recover", id, "none", 0, "DONE")
		v.file(id, "effect")
		ck(v.t, v.count("SELECT count(*) FROM s4_report") == 1, "lost intent")
	}
	cases["H21"] = func() {
		_, _, o := v.one()
		id := o.OperationId
		v.cpp("device", "run", id, "after-effect", 42, "")
		a := v.file(id, "effect")
		v.absent(id, "report.pb")
		v.cpp("device", "recover", id, "none", 0, "DONE")
		ck(v.t, bytes.Equal(a, v.file(id, "effect")) && v.count("SELECT count(*) FROM s4_report") == 1, "effect not recovered")
	}
	cases["H22"] = func() {
		_, _, o := v.one()
		id := o.OperationId
		v.loss.Store(2)
		v.cpp("device", "run", id, "none", 0, "RETRY")
		sum := sha256.Sum256(v.file(id, "report.pb"))
		var dbsum, dbwire []byte
		var first int64
		must(v.t, db.QueryRow("SELECT digest,first_at,wire FROM s4_report").Scan(&dbsum, &first, &dbwire))
		ck(v.t, bytes.Equal(sum[:], dbsum) && bytes.Equal(dbwire, v.file(id, "report.pb")), "wire not original")
		v.cpp("device", "recover-all", id, "none", 0, "DONE")
		ack := &p.ReportAck{}
		must(v.t, proto.Unmarshal(v.file(id, "delivered"), ack))
		ck(v.t, ack.Code == dupAck && ack.GetFirstReceivedUnixMs() == first && v.count("SELECT count(*) FROM s4_report") == 1, "first receipt lost")
		v.absent(id, "report.pb")
	}
	cases["H23"] = func() {
		r, l, o := v.one()
		_, e := v.s.Publish(v.ctx, l)
		ck(v.t, errors.Is(e, ErrBackoff), "no initial backoff")
		for i := 2; i <= 3; i++ {
			v.exec("UPDATE s4_op SET next_offer=0 WHERE id=$1", l.Operation)
			o = v.publish(l)
			ck(v.t, int(o.Attempt) == i, "attempt mismatch")
		}
		v.exec("UPDATE s4_op SET next_offer=0 WHERE id=$1", l.Operation)
		_, e = v.s.Publish(v.ctx, l)
		ck(v.t, errors.Is(e, ErrBackoff), "too many offers")
		c := v.claim(o, "max")
		ck(v.t, v.report(o, c, 1, uncertain).Code == okAck && v.view("a", r).Counts.Unknown == 1, "unknown effect falsely terminal")
		v.held(1)
	}
	cases["H24"] = func() {
		r, _, o := v.one()
		c := v.claim(o, "unknown")
		ck(v.t, v.report(o, c, 1, uncertain).Code == okAck, "unknown report")
		x := v.view("a", r)
		ck(v.t, x.State == p.ParentState_PARENT_STATE_BLOCKED && !x.CleanupComplete, "unknown falsely clean")
		ck(v.t, v.claim(o, "retry").Code != okAck, "new claim")
		v.held(1)
	}
	cases["H25"] = func() {
		r, _ := v.plan("a", "before", targets(3), nil)
		x := v.cancel("a", r)
		ck(v.t, x.Counts.Cancelled == 3 && x.Counts.Unexpanded == 0 && x.CleanupComplete && len(v.ids()) == 0, "logical tail")
	}
	cases["H26"] = func() {
		r, _ := v.plan("a", "mid", targets(4), nil)
		for _, e := range pair(func(i int) error {
			if i == 0 {
				_, e := v.s.Expand(v.ctx, "a", r.ParentId, 2)
				if errors.Is(e, ErrClosed) {
					return nil
				}
				return e
			}
			_, e := v.s.Cancel(v.ctx, "a", &p.CancelRequest{Task: r, RequestKey: "race"})
			return e
		}) {
			must(v.t, e)
		}
		x := v.view("a", r)
		ck(v.t, x.Counts.GetTotal() == 4 && x.Counts.Cancelled == 4 && x.CleanupComplete && v.count("SELECT count(*) FROM s4_outbox") == 0, "raced accounting")
	}
	cases["H27"] = func() {
		r, _ := v.plan("a", "before-offer", targets(1), nil)
		v.expand("a", r, 256)
		l := v.reserve("w1")
		v.cancel("a", r)
		_, e := v.s.Publish(v.ctx, l)
		ck(v.t, errors.Is(e, ErrClosed) && v.count("SELECT count(*) FROM s4_outbox") == 0, "publication after cancel")
		v.held(0)
	}
	cases["H28"] = func() {
		r, _, o := v.one()
		v.cancel("a", r)
		ck(v.t, v.claim(o, "late").Code == p.AckCode_ACK_CODE_CANCELLED, "late claim admitted")
	}
	cases["H29"] = func() {
		r, _, o := v.one()
		c := v.claim(o, "first")
		x := v.cancel("a", r)
		ck(v.t, c.Code == okAck && x.Counts.Active == 1 && v.claim(o, "first").Code == dupAck, "original claim lost")
		rr, _ := v.plan("a", "second", []*p.FrozenTarget{target(dev, "s", "p")}, nil)
		v.expand("a", rr, 256)
		ck(v.t, v.report(o, c, 1, success).Code == okAck, "claimed predecessor report")
		oo := v.publish(v.reserve("w2"))
		v.cancel("a", rr)
		ck(v.t, v.claim(oo, "second").Code == p.AckCode_ACK_CODE_CANCELLED, "cancel-first claim admitted")
	}
	cases["H30"] = func() {
		r, _, o := v.one()
		id := o.OperationId
		v.cpp("device", "run", id, "claim", 42, "")
		x := v.cancel("a", r)
		ck(v.t, x.Counts.Active == 1 && x.State == p.ParentState_PARENT_STATE_CANCELLING, "pending stop marked cancelled")
		v.cpp("device", "recover", id, "none", 0, "DONE")
		x = v.view("a", r)
		v.file(id, "verified-stop")
		v.absent(id, "effect")
		ck(v.t, x.Counts.Cancelled == 1 && x.CleanupComplete, "verified stop not converged")
	}
	cases["H31"] = func() {
		r, _ := v.plan("a", "storm", targets(3), nil)
		v.expand("a", r, 1)
		versions := make([]uint64, 2)
		for _, e := range pair(func(i int) error {
			x, e := v.client["a"].Cancel(v.ctx, &p.CancelRequest{Task: r, RequestKey: fmt.Sprint("cancel-", i)})
			if e == nil {
				versions[i] = x.GetCancelVersion()
			}
			return e
		}) {
			must(v.t, e)
		}
		x := v.cancel("a", r)
		ck(v.t, versions[0] > 0 && versions[0] == versions[1] && x.GetCancelVersion() == x.ViewVersion && x.Counts.Cancelled == 3, "cancel storm changed version")
	}
	cases["H32"] = func() {
		r, _, o := v.one()
		c := v.claim(o, "active")
		v.cancel("a", r)
		ck(v.t, v.report(o, c, 1, success).Code == okAck, "late legitimate report rejected")
		x := v.view("a", r)
		ck(v.t, x.Counts.Succeeded == 1 && x.CleanupComplete && x.DispatchClosed, "late result reopened parent")
		v.idle()
	}
	cases["H33"] = func() {
		r, _ := v.plan("a", "old", []*p.FrozenTarget{target(old, "s", "p")}, nil)
		must(v.t, v.s.SetDevice(v.ctx, "a", old, 1, false))
		v.expand("a", r, 256)
		v.cpp("old", "poll", "-", "none", 0, "POLL 0")
		ck(v.t, v.view("a", r).Counts.Excluded == 1 && v.count("SELECT count(*) FROM s4_outbox") == 0, "unsupported fallback")
	}
	cases["H34"] = func() {
		r, _, _ := v.one()
		x := v.view("a", r)
		_, e := v.client["b"].GetTask(v.ctx, r)
		ck(v.t, status.Code(e) == codes.PermissionDenied, "cross get: %v", e)
		_, e = v.client["b"].Cancel(v.ctx, &p.CancelRequest{Task: r, RequestKey: "steal"})
		ck(v.t, status.Code(e) == codes.PermissionDenied && proto.Equal(x, v.view("a", r)), "cross mutation: %v", e)
	}
	cases["H35"] = func() {
		r, _, _ := v.one()
		for _, format := range []string{"events", "export", "view"} {
			url := v.webURL + "/tasks/v1/a/" + r.ParentId + "/" + format
			yes, e := v.web["a"].Get(url)
			must(v.t, e)
			line, _ := bufio.NewReader(yes.Body).ReadString('\n')
			yes.Body.Close()
			ck(v.t, yes.StatusCode == 200 && strings.Contains(line, r.ParentId) && yes.Header.Get("Cache-Control") == "private, no-store", "authorized %s", format)
			for _, tenant := range []string{"a", "b"} {
				no, e := v.web["b"].Get(v.webURL + "/tasks/v1/" + tenant + "/" + r.ParentId + "/" + format)
				must(v.t, e)
				line, _ := bufio.NewReader(no.Body).ReadString('\n')
				no.Body.Close()
				ck(v.t, no.StatusCode == 403 && !strings.Contains(line, r.ParentId) && no.Header.Get("Cache-Control") == "private, no-store", "cross %s", format)
			}
		}
	}
	cases["H36"] = func() {
		_, _, o := v.one()
		c := v.claim(o, "sole")
		ck(v.t, c.Code == okAck, "expected managed owner")
		m := oldstore.NewMockStore()
		cmd := &device.Command{ID: "legacy", DeviceID: dev}
		ck(v.t, m.CreateCommand(*cmd) != nil, "legacy store accepted managed device")
		s := server.NewDeviceGRPCServer(m, server.NewConnectionManager())
		x, e := s.PushCommand(v.ctx, &legacy.Command{CommandId: "legacy", DeviceId: dev})
		must(v.t, e)
		ck(v.t, !x.GetAccepted() && x.GetMessage() == "TASK_ORCHESTRATION_REQUIRED", "legacy direct push accepted")
		ck(v.t, oldstore.NewPGStore(db).CreateCommand(*cmd) != nil, "legacy PG insert accepted managed device")
		pending := &legacyBacklog{MockStore: m}
		g := grpc.NewServer()
		legacy.RegisterCommandServiceServer(g, server.NewCommandGRPCServer(pending, server.NewConnectionManager()))
		ln, e := net.Listen("tcp4", "127.0.0.1:0")
		must(v.t, e)
		go func() { _ = g.Serve(ln) }()
		defer g.Stop()
		conn, e := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		must(v.t, e)
		defer conn.Close()
		ctx, cancel := context.WithTimeout(v.ctx, 300*time.Millisecond)
		defer cancel()
		stream, e := legacy.NewCommandServiceClient(conn).CommandStream(ctx, &legacy.CommandStreamRequest{DeviceId: dev})
		must(v.t, e)
		msg, e := stream.Recv()
		ck(v.t, pending.read.Load() && msg == nil && status.Code(e) == codes.DeadlineExceeded, "legacy pending delivered: %v", e)
		v.held(1)
	}
	cases["H37"] = func() {
		_, _, o := v.one()
		c := v.claim(o, "seq")
		ck(v.t, v.report(o, c, 2, success).Code != okAck, "gap committed")
		a := v.report(o, c, 1, p.Effect_EFFECT_IN_PROGRESS)
		b := v.report(o, c, 2, success)
		d := v.report(o, c, 2, success)
		ck(v.t, a.Code == okAck && b.Code == okAck && d.Code == dupAck && b.GetFirstReceivedUnixMs() == d.GetFirstReceivedUnixMs() && v.report(o, c, 3, p.Effect_EFFECT_IN_PROGRESS).Code == p.AckCode_ACK_CODE_STALE, "sequence projection")
	}
	cases["H38"] = func() {
		r, _, o := v.one()
		c := v.claim(o, "conflict")
		f := frame(o, c, 1, success)
		a, e := v.client["device"].ReportOperation(v.ctx, f)
		must(v.t, e)
		old, e := proto.Marshal(f)
		must(v.t, e)
		f.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x11})
		b, e := v.client["device"].ReportOperation(v.ctx, f)
		must(v.t, e)
		var raw []byte
		must(v.t, db.QueryRow("SELECT digest FROM s4_report").Scan(&raw))
		digest := sha256.Sum256(old)
		ck(v.t, a.Code == okAck && b.Code == p.AckCode_ACK_CODE_CONFLICT && bytes.Equal(raw, digest[:]) && v.view("a", r).Counts.Unknown == 1 && v.count("SELECT count(*) FROM s4_conflict") == 1, "conflict overwrote original")
	}
	cases["H39"] = func() {
		ts := []*p.FrozenTarget{target(dev, "s", "p"), target(dev, "s", "p"), target(old, "s", "p")}
		ts[1].ResourceId = "proof2"
		r, _ := v.plan("a", "mixed", ts, func(q *p.SubmitPlanRequest) {
			q.Completion = p.CompletionPolicy_COMPLETION_POLICY_AT_LEAST
			q.RequiredSuccesses = proto.Uint32(1)
		})
		must(v.t, v.s.SetDevice(v.ctx, "a", old, 1, false))
		v.expand("a", r, 256)
		o := v.publish(v.reserve("w1"))
		c := v.claim(o, "success")
		v.report(o, c, 1, success)
		o = v.publish(v.reserve("w2"))
		c = v.claim(o, "failure")
		v.report(o, c, 1, uncertain)
		ck(v.t, v.view("a", r).State == p.ParentState_PARENT_STATE_BLOCKED, "unknown counted success")
		v.report(o, c, 2, p.Effect_EFFECT_VERIFIED_FAILURE)
		x := v.view("a", r)
		ck(v.t, x.State == p.ParentState_PARENT_STATE_PARTIAL && x.Counts.Succeeded == 1 && x.Counts.Failed == 1 && x.Counts.Excluded == 1 && x.CleanupComplete, "threshold projection")
	}
	cases["H40"] = func() {
		r, _, o := v.one()
		c := v.claim(o, "drain")
		v.held(1)
		x := v.view("a", r)
		ck(v.t, !x.CleanupComplete && x.Counts.Active == 1, "premature drain")
		ck(v.t, v.report(o, c, 1, success).Code == okAck, "terminal")
		v.held(0)
		v.exec("INSERT INTO s4_outbox(id) VALUES($1)", o.OperationId)
		ck(v.t, !v.view("a", r).CleanupComplete, "stale outbox falsely reported clean")
		v.exec("DELETE FROM s4_outbox WHERE id=$1", o.OperationId)
		x = v.view("a", r)
		n := v.count("SELECT count(*) FROM s4_target")
		ledger := v.count("SELECT count(*) FROM s4_op WHERE state=4")
		ck(v.t, x.CleanupComplete && int(x.Counts.GetTotal()) == n && int(x.Counts.Succeeded) == ledger && ledger == n && v.count("SELECT count(*) FROM s4_outbox") == 0, "independent ledger recompute")
	}
	raw, e := os.ReadFile(os.Getenv("S4_SCENARIOS"))
	must(t, e)
	var catalog struct{ Host []struct{ ID, Expect string } }
	must(t, json.Unmarshal(raw, &catalog))
	ck(t, len(catalog.Host) == 40 && len(cases) == 40, "unexpected locked scenario count")
	type evidence struct {
		ID       string  `json:"id"`
		Status   string  `json:"status"`
		Expected string  `json:"expected"`
		Millis   float64 `json:"ms"`
	}
	results := []evidence{}
	start := time.Now()
	for i, item := range catalog.Host {
		id := item.ID
		ck(t, id == fmt.Sprintf("H%02d", i+1) && cases[id] != nil, "unknown locked scenario %s", id)
		s := time.Now()
		passed := t.Run(id, func(tt *testing.T) { v.reset(tt); cases[id]() })
		verdict := "FAIL"
		if passed {
			verdict = "PASS"
		}
		results = append(results, evidence{id, verdict, item.Expect, float64(time.Since(s)) / float64(time.Millisecond)})
	}
	elapsed := time.Since(start).Seconds()
	ck(t, elapsed <= 30, "warm H suite exceeded 30 seconds: %.3f", elapsed)
	writeResult(t, "S4_RESULTS", map[string]any{"elapsedSeconds": elapsed, "catalogSha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "scenarios": results})
}

func writeResult(t *testing.T, env string, val any) {
	t.Helper()
	b, e := json.MarshalIndent(val, "", "  ")
	must(t, e)
	must(t, os.WriteFile(os.Getenv(env), append(b, '\n'), 0600))
}
