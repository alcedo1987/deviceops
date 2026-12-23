//go:build rs4dev && ad5native

package ad4rs4_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	broker "github.com/QF1987/device-agent/protectedtransport"
	bridge "github.com/QF1987/device-agent/protectedtransport/androidbridge"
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

func TestNativeEmbeddedAPKIdentityMTLSSQLiteOriginalJoin(t *testing.T) {
	if os.Getenv("AD5_TEST_NATIVE_WITNESS") != "1" {
		t.Fatal("native engine variant must be explicitly selected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	world, e := os.MkdirTemp(filepath.Join(work, "runtime"), "embedded-fixture-")
	must(t, e)
	dir := filepath.Join(world, "lib")
	must(t, os.Mkdir(dir, 0700))
	for dest, source := range map[string]string{broker.NativeWorkerName: filepath.Join(work, "runtime/native-worker-local"), broker.NativeTargetName: filepath.Join(work, "device-agent/.rs4-build/rs4-owned-app")} {
		b, e := os.ReadFile(source)
		must(t, e)
		must(t, os.WriteFile(filepath.Join(dir, dest), b, 0755))
	}
	apk := filepath.Join(world, "base.apk")
	must(t, os.WriteFile(apk, []byte("HOST_FIXTURE_NOT_AN_ANDROID_APK"), 0600))
	signer := sha256.Sum256([]byte("offline fixture signer"))
	identity, e := broker.ReadEmbeddedIdentity(dir, apk, broker.EmbeddedPackage, 1, hex.EncodeToString(signer[:]), os.Geteuid())
	must(t, e)
	k, e := localtest.New(filepath.Join(dir, broker.NativeWorkerName), filepath.Join(dir, broker.NativeTargetName))
	must(t, e)
	p := k.Signed.Body
	p.BrokerDBPath = filepath.Join(world, "native.sqlite")
	p.BrokerReceiptPath = filepath.Join(world, "receipt.pb")
	b := p.Binding
	b.AppProfile = wire.Hash(identity.Hash())
	var def wire.OriginalDefinition
	must(t, json.Unmarshal(b.Definition, &def))
	def.Profile = hex.EncodeToString(b.AppProfile[:])
	b.Definition = c.Canonical(def)
	p.Binding = c.NewIntent(b, b.Head, b.Operation, b.Issued, b.Until)
	k.Resign(p)
	a, e := k.Authority()
	must(t, e)
	ba, e := k.Authority()
	must(t, e)
	opts := broker.EmbeddedOptions{Identity: identity, Certificate: k.BrokerCert, ClientRoots: k.TLSRoot, EvidenceSigner: k.Evidence, ProvisionFresh: true}
	handle := bridge.OpenEmbedded(dir, apk, broker.EmbeddedPackage, 1, hex.EncodeToString(signer[:]), os.Geteuid())
	if handle == 0 {
		t.Fatal("private JNI identity open")
	}
	defer bridge.Close(handle)
	must(t, bridge.Attach(ctx, handle, ba, opts))
	address := bridge.Address(handle)
	if address == "" {
		t.Fatal("missing protected endpoint")
	}
	tls := auth.TLSConfig(k.HostCert, k.TLSRoot, false)
	tls.ServerName = "localhost"
	conn, e := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(tls)), grpc.WithDisableRetry())
	must(t, e)
	defer conn.Close()
	rpc := pb.NewProtectedBrokerClient(conn)
	client, e := auth.OpenClient(ctx, rpc, a, k.HostCert.Certificate[0])
	must(t, e)
	dsn := os.Getenv("RS4_PG_DSN")
	if dsn == "" {
		t.Fatal("explicit approved private PG required")
	}
	db, e := sql.Open("postgres", dsn)
	must(t, e)
	defer db.Close()
	store, e := host.Open(ctx, db, a, k.Permit)
	must(t, e)
	head, e := store.Head(ctx)
	must(t, e)
	op, e := store.H1(ctx, head)
	must(t, e)
	head, e = store.Head(ctx)
	must(t, e)
	original, e := store.H2(ctx, op, head)
	must(t, e)
	must(t, store.Run(ctx, op, client))

	settled, e := store.Original(ctx, original.Operation)
	must(t, e)
	if !settled.Claimed || len(settled.Result) == 0 {
		t.Fatal("missing original result")
	}
	var recorded []byte
	must(t, db.QueryRowContext(ctx, "SELECT original FROM \""+p.Schema+"\".results").Scan(&recorded))
	formal, e := wire.Decode(recorded)
	must(t, e)
	if formal.Kind != wire.FormalClaim || len(formal.Members) != 8 {
		t.Fatal("missing original formal eight-member receipt")
	}
	for _, m := range formal.Members {
		if m.State != wire.JoinedClaim {
			t.Fatal("unjoined original")
		}
	}
	// A raw Binder DATA frame cannot bypass mTLS/Open/Authenticate or create Entry.
	if bridge.Submit(handle, []byte("not a frame")) != bridge.BindingRejected {
		t.Fatal("raw Binder bypass")
	}
	if e := bridge.Attach(ctx, handle, ba, opts); e == nil {
		t.Fatal("duplicate endpoint capability")
	}
	wrong := identity
	wrong.SignerSHA256 = hex.EncodeToString(make([]byte, 32))
	if _, e := broker.StartEmbeddedEndpoint(ctx, ba, broker.EmbeddedOptions{Identity: wrong}); e == nil {
		t.Fatal("identity mismatch")
	}
	t.Log("host fixture: fixed embedded names/UID/signer+APK hash to signed AppProfile; actual mTLS/session→native SQLite B1-B4→original8 join; not Android runtime")
}
