//go:build integration

package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

const carrierFixtureUser = store.RBACProtectedUserID
const carrierFixtureToken = "carrier-synthetic-device-token"

func carrierFixturePG(t *testing.T) (*sql.DB, *sql.DB, *store.PGStore) {
	t.Helper()
	db := pgtest.Open(t)
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	app.SetMaxOpenConns(1)
	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES ('carrier-fixture','fixture')`)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-recovery-carrier-fixture")
	if err := store.SeedData(app); err != nil {
		t.Fatal(err)
	}
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	t.Setenv(capability.EnvMaxAgeSeconds, "")
	grantJarvisFixtureRole(t, db, carrierFixtureUser, "", "", "operation.reboot.draft.create")
	return db, app, store.NewPGStore(app)
}

func carrierFixtureDevice(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,
		stats,token,platform,capabilities,capabilities_received_at)
		VALUES ($1,$1,'fixture','','online',clock_timestamp(),'','{}',clock_timestamp(),
		'{}',$2,'macos','{"supportedFeatures":["capability_manifest_v1","command_reboot"]}',clock_timestamp())`, id, carrierFixtureToken)
	w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,
		short_code,device_token,platform,approved_at)
		VALUES ($1,$1,'carrier-fixture','active','112233',$2,'macos',clock_timestamp())`, id, carrierFixtureToken)
}

func carrierFixtureQueue(t *testing.T, db *sql.DB, pg *store.PGStore, id, digest string) store.JarvisReboot {
	t.Helper()
	ctx := t.Context()
	w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '1 hour',1,$3,'browser')`, digest, carrierFixtureUser, uuid.NewString())
	job, err := pg.CreateJarvisRecovery(ctx, id, store.JarvisRecoveryReboot, "synthetic carrier fixture", carrierFixtureUser, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	job, err = pg.ApproveJarvisRecovery(ctx, job.ID, job.SHA256, carrierFixtureUser)
	if err != nil {
		t.Fatal(err)
	}
	credential := store.RBACManagementActor{ActorUserID: carrierFixtureUser}
	rawDigest, err := hex.DecodeString(digest)
	if err != nil {
		t.Fatal(err)
	}
	copy(credential.SessionDigest[:], rawDigest)
	in, err := json.Marshal(map[string]string{"proposal_sha256": job.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	operation := store.OperationInput{Verb: store.OperationRebootRecovery, ObjectID: job.ID, Input: in}
	preview, err := pg.PreviewOperation(ctx, credential, operation)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := pg.SubmitOperation(ctx, credential, preview.Proof.Input, preview.Proof, uuid.NewString())
	if err != nil || receipt.State != "queued" {
		t.Fatalf("native Recovery work order: %+v %v", receipt, err)
	}
	dispatch, err := pg.GetJarvisReboot(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	return dispatch
}

func TestJarvisActionDraftCarrierNativePostgres(t *testing.T) {
	db, app, pg := carrierFixturePG(t)
	srv := NewServer(pg, nil, "")
	carrier := &jarvisRecoveryCarrier{srv: srv, pg: pg}
	var pid int
	if err := app.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, app, `SET default_transaction_isolation='serializable'`)
	w1aPGExec(t, db, `CREATE TABLE public.carrier_fixture_claims (job uuid, backend integer, isolation text, scope_lock boolean)`)
	w1aPGExec(t, db, `CREATE FUNCTION public.record_carrier_fixture_claim() RETURNS trigger
		LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
		BEGIN
			INSERT INTO public.carrier_fixture_claims
			VALUES (NEW.job_id, pg_backend_pid(), current_setting('transaction_isolation'), EXISTS (
				SELECT FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid() AND granted AND mode='ShareLock'
				AND classid::bigint=1146507088 AND objid::bigint=1395666993 AND objsubid=1));
			RETURN NEW;
		END $$`)
	w1aPGExec(t, db, `CREATE TRIGGER record_carrier_fixture_claim AFTER UPDATE OF reserved_at ON jarvis.recovery_dispatches
		FOR EACH ROW WHEN (OLD.reserved_at IS NULL AND NEW.reserved_at IS NOT NULL)
		EXECUTE FUNCTION public.record_carrier_fixture_claim()`)
	t.Run("single connection and transaction", func(t *testing.T) {
		const id = "carrier-fixture-single"
		carrierFixtureDevice(t, db, id)
		want := carrierFixtureQueue(t, db, pg, id, strings.Repeat("a", 64))
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		got, err := carrier.reserve(ctx, id, carrierFixtureToken, "")
		if err != nil || got == nil || got.CommandID != want.CommandID || got.ReservedAt == nil || got.State != "EFFECT_UNKNOWN" {
			t.Fatalf("single-connection reserve = %+v, %v", got, err)
		}
		w1aPGAssert(t, db, "reservation held ScopeAuthority on the only app backend under READ COMMITTED",
			`SELECT count(*)=1 AND bool_and(backend=$2 AND isolation='read committed' AND scope_lock)
			 FROM public.carrier_fixture_claims WHERE job=$1`, want.JobID, pid)
		if repeated, err := carrier.reserve(ctx, id, carrierFixtureToken, ""); err != nil || repeated != nil {
			t.Fatalf("reservation repeated: %+v, %v", repeated, err)
		}
	})
	t.Run("last two seconds", func(t *testing.T) {
		const id = "carrier-fixture-final-window"
		carrierFixtureDevice(t, db, id)
		want := carrierFixtureQueue(t, db, pg, id, strings.Repeat("b", 64))
		w1aPGExec(t, db, `UPDATE jarvis.recovery_dispatches SET expires_at=clock_timestamp()+interval '2 seconds' WHERE job_id=$1`, want.JobID)
		if got, err := carrier.reserve(t.Context(), id, carrierFixtureToken, ""); err != nil || got != nil {
			t.Fatalf("reservation in final window: %+v, %v", got, err)
		}
		w1aPGAssert(t, db, "the final window leaves no reservation", `SELECT reserved_at IS NULL FROM jarvis.recovery_dispatches WHERE job_id=$1`, want.JobID)
	})
	t.Run("device permissions grant no native governance and a replaced session cannot resume old work", func(t *testing.T) {
		const id = "carrier-native-regrant"
		carrierFixtureDevice(t, db, id)
		digest := strings.Repeat("f", 64)
		queued := carrierFixtureQueue(t, db, pg, id, digest)
		const deviceOnly = "carrier-device-only"
		if err := pg.CreateUser(store.User{ID: deviceOnly, Username: deviceOnly, Role: "operator", ScopeMode: store.ScopeGlobal}); err != nil {
			t.Fatal(err)
		}
		grantJarvisFixtureRole(t, db, deviceOnly, "", "", "device.read", "device.reboot")
		deviceOnlyDigest := strings.Repeat("1", 64)
		if err := pg.CreateToken(store.AuthToken{TokenHash: deviceOnlyDigest, UserID: deviceOnly, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.QueueJarvisReboot(t.Context(), queued.JobID, queued.ProposalSHA, deviceOnly, deviceOnlyDigest); !errors.Is(err, store.ErrJarvisAgentForbidden) {
			t.Fatalf("ordinary device operator reached native governance queue: %v", err)
		}
		w1aPGExec(t, db, `DELETE FROM iam.auth_tokens WHERE token_hash=$1`, digest)
		if err := pg.CreateToken(store.AuthToken{TokenHash: digest, UserID: carrierFixtureUser, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if got, err := carrier.reserve(t.Context(), id, carrierFixtureToken, ""); err != nil || got != nil {
			t.Fatalf("a new session resumed an old native command: %+v %v", got, err)
		}
		w1aPGAssert(t, db, "the revoked native command is closed without an appointment",
			`SELECT state='EXPIRED' AND reserved_at IS NULL FROM jarvis.recovery_dispatches WHERE job_id=$1`, queued.JobID)
	})
	for _, tc := range []struct {
		name, digest, statement string
		err                     error
	}{
		{"logout", "c", `DELETE FROM iam.auth_tokens WHERE token_hash=$1 AND $2<>''`, nil},
		{"capability", "d", `UPDATE fleet.devices SET capabilities='{}' WHERE id=$2 AND $1<>''`, nil},
		{"enrollment", "e", `UPDATE fleet.device_enrollments SET status='revoked', revoked_at=clock_timestamp() WHERE device_id=$2 AND $1<>''`, store.ErrStrictEnrollmentInactive},
	} {
		t.Run(tc.name+" wins after discovery", func(t *testing.T) {
			id := "carrier-fixture-race-" + tc.name
			digest := strings.Repeat(tc.digest, 64)
			carrierFixtureDevice(t, db, id)
			queued := carrierFixtureQueue(t, db, pg, id, digest)
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var blocker int
			if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(t.Context(), tc.statement, digest, id); err != nil {
				t.Fatal(err)
			}
			type result struct {
				claim *store.JarvisReboot
				err   error
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan result, 1)
			go func() {
				claim, err := carrier.reserve(ctx, id, carrierFixtureToken, "")
				done <- result{claim, err}
			}()
			carrierAwaitBlocked(t, ctx, db, pid, blocker)
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			got := <-done
			if got.claim != nil || !errors.Is(got.err, tc.err) {
				t.Fatalf("reservation after %s: %+v, %v", tc.name, got.claim, got.err)
			}
			state := "QUEUED"
			if tc.name == "logout" {
				state = "EXPIRED"
			}
			w1aPGAssert(t, db, "winning mutation leaves dispatch unreserved",
				`SELECT state=$2 AND reserved_at IS NULL FROM jarvis.recovery_dispatches WHERE job_id=$1`, queued.JobID, state)
		})
	}
}

func carrierAwaitBlocked(t *testing.T, ctx context.Context, db *sql.DB, pid, blocker int) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		if err := db.QueryRowContext(ctx, `SELECT $2::integer=ANY(pg_blocking_pids($1))`, pid, blocker).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("claim did not reach the row lock barrier")
		case <-tick.C:
		}
	}
}

func TestJarvisActionDraftCarrierMTLSLeaseTakeoverPostgres(t *testing.T) {
	db, _, pg := carrierFixturePG(t)
	const id = "carrier-fixture-mtls"
	carrierFixtureDevice(t, db, id)
	srv := NewServer(pg, nil, "")
	srv.EnableUnifiedDashboard()
	client := carrierFixtureMTLSClient(t, srv, id)
	readLease := func() (string, time.Time) {
		t.Helper()
		var gen string
		var expires time.Time
		if err := db.QueryRowContext(t.Context(), `SELECT l.stream_generation,l.expires_at FROM jarvis.action_draft_online_leases l
			JOIN fleet.device_enrollments e ON e.id=l.enrollment_id AND e.approved_at=l.enrollment_generation
			WHERE l.device_id=$1 AND l.channel='jarvis_recovery'`, id).Scan(&gen, &expires); err != nil {
			t.Fatal(err)
		}
		return gen, expires
	}
	_, stopOld := carrierOpenFixtureStream(t, client, id)
	old, _ := readLease()
	_, stopNew := carrierOpenFixtureStream(t, client, id)
	current, currentExpiry := readLease()
	if old == current {
		t.Fatal("takeover reused the first stream generation")
	}
	if renewed, err := pg.RenewJarvisRebootStream(t.Context(), id, carrierFixtureToken, old); err != nil || renewed {
		t.Fatalf("old stream renewal affected takeover: %v, %v", renewed, err)
	}
	stopOld()
	if err := pg.ReleaseJarvisRebootStream(t.Context(), id, old); err != nil {
		t.Fatal(err)
	}
	if got, expiry := readLease(); got != current || expiry.Before(currentExpiry) {
		t.Fatalf("old stream exit affected takeover: %s, %v", got, expiry)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	carrierAwaitCondition(t, ctx, db, `SELECT stream_generation=$2 AND expires_at>$3
		FROM jarvis.action_draft_online_leases WHERE device_id=$1`, id, current, currentExpiry)
	stopNew()
	carrierAwaitCondition(t, ctx, db, `SELECT NOT EXISTS(SELECT FROM jarvis.action_draft_online_leases WHERE device_id=$1)`, id)
}

func carrierFixtureMTLSClient(t *testing.T, srv *Server, id string) *grpc.ClientConn {
	t.Helper()
	cert, roots, _ := jarvisFixtureTLS(t)
	clientCert, _, _ := jarvisFixtureClient(t, cert, id)
	rpc, err := srv.NewJarvisRecoveryGRPC(cert, roots)
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(64 << 10)
	go func() { _ = rpc.Serve(listener) }()
	t.Cleanup(rpc.Stop)
	conn, err := grpc.NewClient("passthrough:///carrier-fixture", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}, ServerName: "127.0.0.1",
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func carrierFixtureCredential(t *testing.T, id string) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", id, "x-device-token", carrierFixtureToken,
		jarvisRebootStreamHeader, jarvisRebootStreamVersion)), cancel
}

func carrierOpenFixtureStream(t *testing.T, conn *grpc.ClientConn, id string) (grpc.ServerStreamingClient[v1.Command], context.CancelFunc) {
	t.Helper()
	ctx, cancel := carrierFixtureCredential(t, id)
	stream, err := v1.NewCommandServiceClient(conn).CommandStream(ctx, &v1.CommandStreamRequest{DeviceId: id})
	if err != nil {
		t.Fatal(err)
	}
	header, err := stream.Header()
	if err != nil || len(header.Get(jarvisRebootStreamHeader)) != 1 {
		t.Fatalf("authenticated stream header: %v, %v", header, err)
	}
	return stream, cancel
}

func carrierAwaitCondition(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var met bool
		if err := db.QueryRowContext(ctx, query, args...).Scan(&met); err != nil {
			t.Fatal(err)
		}
		if met {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("recovery lease did not reach the expected state")
		case <-tick.C:
		}
	}
}
