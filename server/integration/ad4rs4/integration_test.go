//go:build rs4dev

package ad4rs4_test

import (
	"context"
	"database/sql"
	broker "github.com/QF1987/device-agent/protectedtransport"
	c "github.com/QF1987/deviceops-protected-proto/contract"
	"github.com/QF1987/deviceops-protected-proto/localtest"
	pb "github.com/QF1987/deviceops-protected-proto/terminal_agent/protected/v1"
	auth "github.com/QF1987/deviceops-protected-proto/transport"
	wire "github.com/QF1987/deviceops-protected-proto/wire"
	host "github.com/QF1987/terminal-agent-go/internal/protectedhost"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"os"
	"path/filepath"
	"testing"
	"time"
)

var work = func() string {
	if p := os.Getenv("RS4_WORKROOT"); p != "" {
		return p
	}
	// Go runs these tests from server/integration/ad4rs4.
	root, err := filepath.Abs("../../..")
	if err != nil {
		panic(err)
	}
	return root
}()

type lab struct {
	child   *childProcess
	conn    *grpc.ClientConn
	address string
	ctx     context.Context
	keys    localtest.Keys
	a, ba   *c.Authority
	store   *host.Store
	db      *sql.DB
	worker  *broker.OwnedWorker
	client  *auth.Client
	rpc     pb.ProtectedBrokerClient
	dir     string
}

func setup(t *testing.T, o broker.WorkerOptions) *lab {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	t.Cleanup(cancel)
	bdir := filepath.Join(work, "device-agent/.rs4-build")
	keys, e := localtest.New(selectedWorkerImage(bdir), filepath.Join(bdir, "rs4-owned-app"))
	if e != nil {
		t.Fatal(e)
	}
	dir, e := os.MkdirTemp(filepath.Join(work, "runtime"), "case-")
	if e != nil {
		t.Fatal(e)
	}
	p := keys.Signed.Body
	p.BrokerDBPath = filepath.Join(dir, "broker.sqlite")
	p.BrokerReceiptPath = filepath.Join(dir, "broker-result.pb")
	keys.Resign(p)
	a, e := keys.Authority()
	if e != nil {
		t.Fatal(e)
	}
	ba, e := keys.Authority()
	if e != nil {
		t.Fatal(e)
	}
	_ = os.WriteFile(filepath.Join(dir, "case.txt"), []byte(t.Name()), 0600)
	dsn := os.Getenv("RS4_PG_DSN")
	if dsn == "" {
		dsn = "host=" + filepath.Join(work, "runtime/pgsocket") + " port=55432 dbname=deviceops_rs4_dev sslmode=disable"
	}
	db, e := sql.Open("postgres", dsn)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	s, e := host.Open(ctx, db, a, keys.Permit)
	if e != nil {
		t.Fatal(e)
	}
	o.Path = selectedWorkerImage(bdir)
	o.DBPath = filepath.Join(dir, "broker.sqlite")
	child := startChild(t, ctx, keys, o, dir)
	tlsConfig := auth.TLSConfig(keys.HostCert, keys.TLSRoot, false)
	tlsConfig.ServerName = "localhost"
	conn, e := grpc.NewClient(child.hello.Address, grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)), grpc.WithDisableRetry())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { conn.Close() })
	rpc := pb.NewProtectedBrokerClient(conn)
	client, e := auth.OpenClient(ctx, rpc, a, keys.HostCert.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	t.Log("evidence", dir, "PG schema", keys.Signed.Body.Schema)
	return &lab{ctx: ctx, keys: keys, a: a, ba: ba, store: s, db: db, client: client, rpc: rpc, dir: dir, child: child, conn: conn, address: child.hello.Address}
}
func TestPGMTLSCppOwnedOSOriginalActualJoin(t *testing.T) {
	l := setup(t, broker.WorkerOptions{})
	h, e := l.store.Head(l.ctx)
	if e != nil {
		t.Fatal(e)
	}
	op, e := l.store.H1(l.ctx, h)
	if e != nil {
		t.Fatal(e)
	}
	h, e = l.store.Head(l.ctx)
	if e != nil {
		t.Fatal(e)
	}
	out, e := l.store.H2(l.ctx, op, h)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.store.Run(l.ctx, op, l.client); e != nil {
		t.Fatal(e)
	}
	r, e := l.store.Original(l.ctx, out.Operation)
	if e != nil {
		t.Fatal(e)
	}
	f, e := wire.Decode(r.Result)
	if e != nil || f.Kind != wire.FormalClaim || len(f.Members) != 8 {
		t.Fatal("no joined original", e)
	}
	for _, m := range f.Members {
		if m.State != wire.JoinedClaim {
			t.Fatal("not joined")
		}
	}
}

// selectedWorkerImage exists only in rs4dev tests. It cannot load production
// credentials, change worker paths in a signed profile, or open an authority.
func selectedWorkerImage(bdir string) string {
	if os.Getenv("AD5_TEST_NATIVE_WITNESS") == "1" {
		return filepath.Join(work, "runtime/native-worker-local")
	}
	return filepath.Join(bdir, "protected-broker-local-candidate")
}
