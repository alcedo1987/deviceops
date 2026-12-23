//go:build integration

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

const (
	w1cFixtureDevice = "w1c-fixture-device"
	w1cFixtureToken  = "w1c-loopback-registration"
	w1cFixtureName   = "terminal-file.test"
)

// These tables exist only in an isolated test schema. W1c has no
// production listing, artifact, upload or scheduler schema.
type w1cFixtureQueue struct {
	db *sql.DB
	st *store.PGStore
}

func (q w1cFixtureQueue) ReserveTerminalFileCommand(ctx context.Context, deviceID, generation string) (*v1.Command, error) {
	var command *v1.Command
	var claimErr error
	err := q.st.WithScopeAuthority(ctx, false, func() {
		command, claimErr = q.claim(ctx, deviceID, generation)
	})
	if err != nil {
		return nil, err
	}
	return command, claimErr
}

func (q w1cFixtureQueue) claim(ctx context.Context, deviceID, generation string) (*v1.Command, error) {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id, actor, policyID string
	var revision int64
	var body []byte
	err = tx.QueryRowContext(ctx, `SELECT id::text,actor,policy_id::text,revision,body FROM w1c_fixture_outbox
		WHERE device_id=$1 AND delivery='queued' AND expires_at>now() ORDER BY id LIMIT 1`, deviceID).
		Scan(&id, &actor, &policyID, &revision, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var active bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM fleet.device_enrollments
		WHERE device_id=$1 AND status='active' AND device_token IS NOT NULL)`, deviceID).Scan(&active); err != nil {
		return nil, err
	}
	if !active {
		return nil, store.ErrStrictEnrollmentInactive
	}
	resolved, err := q.st.ApplicableFilePullPolicyTx(ctx, tx, actor, deviceID, policyID)
	if err != nil && !errors.Is(err, store.ErrTerminalPolicyNotFound) &&
		!errors.Is(err, store.ErrTerminalPolicyDeviceNotFound) && !errors.Is(err, store.ErrTerminalPolicyForbidden) {
		return nil, err
	}
	if err != nil || resolved.Revision != revision {
		if _, err = tx.ExecContext(ctx, `UPDATE w1c_fixture_outbox SET delivery='blocked'
			WHERE id=$1 AND delivery='queued'`, id); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	res, err := tx.ExecContext(ctx, `UPDATE w1c_fixture_outbox SET delivery='reserved',generation=$2::uuid
		WHERE id=$1 AND delivery='queued' AND expires_at>now()`, id, generation)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return nil, err
	}
	var command v1.Command
	if err := proto.Unmarshal(body, &command); err != nil {
		return nil, err
	}
	return &command, tx.Commit()
}

func (q w1cFixtureQueue) FinishTerminalFileDelivery(ctx context.Context, deviceID, generation, commandID string, state TerminalFileDeliveryState) error {
	res, err := q.db.ExecContext(ctx, `UPDATE w1c_fixture_outbox SET delivery=$4
		WHERE id=$1 AND device_id=$2 AND generation=$3::uuid AND delivery='reserved'`, commandID, deviceID, generation, state)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return ErrTerminalFileReceiptConflict
	}
	return err
}

func (q w1cFixtureQueue) RecordTerminalFileReceipt(ctx context.Context, deviceID, generation string, req *v1.CommandResult, digest [32]byte) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner, stream, delivery string
	var frame []byte
	err = tx.QueryRowContext(ctx, `SELECT device_id,generation::text,delivery,body FROM w1c_fixture_outbox
		WHERE id=$1 AND generation IS NOT NULL AND expires_at>now() FOR UPDATE`, req.CommandId).
		Scan(&owner, &stream, &delivery, &frame)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTerminalFileReceiptConflict
	}
	if err != nil {
		return err
	}
	if owner != deviceID {
		return ErrTerminalFileTargetMismatch
	}
	if stream != generation || !(delivery == "reserved" || delivery == "sent" || delivery == "delivery_uncertain") {
		return ErrTerminalFileReceiptConflict
	}
	receipt := req.GetTerminalFile()
	var oldDigest []byte
	err = tx.QueryRowContext(ctx, `SELECT digest FROM w1c_fixture_receipts WHERE command_id=$1 AND seq=$2`,
		req.CommandId, receipt.GetSeq()).Scan(&oldDigest)
	if err == nil {
		if string(oldDigest) != string(digest[:]) {
			return ErrTerminalFileReceiptConflict
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var previous *v1.TerminalFileReceipt
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT body FROM w1c_fixture_receipts
		WHERE command_id=$1 ORDER BY seq DESC LIMIT 1`, req.CommandId).Scan(&prior)
	if err == nil {
		previous = new(v1.TerminalFileReceipt)
		if err := proto.Unmarshal(prior, previous); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var command v1.Command
	if err := proto.Unmarshal(frame, &command); err != nil {
		return err
	}
	if err := ValidateTerminalFileReceipt(&command, previous, req); err != nil {
		return err
	}
	raw, err := proto.Marshal(receipt)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO w1c_fixture_receipts(command_id,seq,digest,body)
		VALUES($1,$2,$3,$4)`, req.CommandId, receipt.GetSeq(), digest[:], raw); err != nil {
		return err
	}
	return tx.Commit()
}

type w1cFixture struct {
	db      *sql.DB
	st      *store.PGStore
	queue   w1cFixtureQueue
	carrier *TerminalFilePullCarrier
	policy  *store.TerminalFilePullPolicy
}

func newW1cFixture(t *testing.T) w1cFixture {
	t.Helper()
	db := pgtest.Open(t)
	st := c5PGAdminStore(t, db)
	w1aPGExec(t, db, `
		CREATE TABLE w1c_fixture_outbox (
			id uuid PRIMARY KEY, actor text NOT NULL, device_id text NOT NULL, policy_id uuid NOT NULL,
			revision bigint NOT NULL, expires_at timestamptz NOT NULL, body bytea NOT NULL,
			delivery text NOT NULL DEFAULT 'queued', generation uuid);
		CREATE TABLE w1c_fixture_receipts (
			command_id uuid NOT NULL REFERENCES w1c_fixture_outbox(id), seq bigint NOT NULL,
			digest bytea NOT NULL, body bytea NOT NULL, PRIMARY KEY(command_id,seq));
		INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
		VALUES ('w1c-fixture-device','Fixture','synthetic','','online',now(),'1.0.0','{}',now(),'{}','linux');
	`)
	if err := st.CreateInstallerKey(t.Context(), store.EnrollmentInstallerKey{ID: "w1c-fixture-issuer", SecretHash: store.HashInstallerKey("w1c-synthetic-secret"),
		ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token,platform)
		VALUES($1,'w1c-fixture-hardware','w1c-fixture-issuer','active','131337',$2,'linux')`, w1cFixtureDevice, w1cFixtureToken)
	q := w1cFixtureQueue{db: db, st: st}
	carrier, err := NewTerminalFilePullCarrier(TerminalFilePullCarrierConfig{Enrollment: st, Backend: q, PollInterval: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	item, err := st.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyPull, store.TerminalPolicyMutation{Reason: "Isolated W1c listing fixture",
		Item: &store.PullPolicyInput{Name: "Fixture", Platform: "linux", OrgNodeID: []byte("null"), Path: "/srv/deviceops/fixture",
			Extensions: []string{"*.log"}, MaxMB: 1, Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	return w1cFixture{db, st, q, carrier, item.(*store.TerminalFilePullPolicy)}
}

func (f w1cFixture) capability(t *testing.T, declared bool) {
	t.Helper()
	d := device.DeviceCapability{ProtoVersion: 1}
	if declared {
		d.SupportedFeatures = []string{"capability_manifest_v1", "terminal_file_pull"}
	}
	if err := f.st.UpdateDeviceCapabilities(w1cFixtureDevice, d); err != nil {
		t.Fatal(err)
	}
}

func (f w1cFixture) enqueue(t *testing.T) *v1.Command {
	t.Helper()
	now := time.Now()
	cmd := &v1.Command{DeviceId: w1cFixtureDevice, CommandId: uuid.NewString(), CommandType: "terminal_file_list",
		IssuedAt: now.UnixMilli(), TimeoutSeconds: 20, TerminalFile: &v1.TerminalFileCommand{Version: 1,
			Action: &v1.TerminalFileCommand_List{List: &v1.TerminalFileListCommand{
				ListingId: uuid.NewString(), Policy: &v1.TerminalFilePolicyBinding{PolicyId: f.policy.ID,
					PolicyRevision: uint64(f.policy.Revision), Root: f.policy.Path,
					Extensions: f.policy.Extensions, MaxBytes: uint64(f.policy.MaxMB) << 20},
				MaxEntries: 200, DeadlineUnixMs: now.Add(20 * time.Second).UnixMilli(),
				EntryExpiresUnixMs: now.Add(2 * time.Minute).UnixMilli(),
			}}}}
	body, err := proto.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, f.db, `INSERT INTO w1c_fixture_outbox(id,actor,device_id,policy_id,revision,expires_at,body)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, cmd.CommandId, c5PGAdmin, cmd.DeviceId, f.policy.ID, f.policy.Revision, now.Add(20*time.Second), body)
	return cmd
}

func TestTerminalFilePullCarrierPG(t *testing.T) {
	t.Run("queue-cas-and-uncertain-no-replay", func(t *testing.T) {
		f := newW1cFixture(t)
		command := f.enqueue(t)
		otherDB := pgtest.Peer(t, f.db)
		queues := []w1cFixtureQueue{f.queue, {db: otherDB, st: store.NewPGStore(otherDB)}}
		type attempt struct {
			generation string
			got        *v1.Command
			err        error
		}
		start, results := make(chan struct{}), make(chan attempt, 2)
		var workers sync.WaitGroup
		for _, q := range queues {
			workers.Go(func() {
				<-start
				gen := uuid.NewString()
				got, err := q.ReserveTerminalFileCommand(t.Context(), w1cFixtureDevice, gen)
				results <- attempt{gen, got, err}
			})
		}
		close(start)
		workers.Wait()
		close(results)
		var winner string
		for result := range results {
			if result.err != nil {
				t.Fatal(result.err)
			}
			if result.got != nil {
				if winner != "" || result.got.CommandId != command.CommandId {
					t.Fatal("fixture queue did not claim exactly once")
				}
				winner = result.generation
			}
		}
		if winner == "" {
			t.Fatal("fixture queue did not reserve a command")
		}
		if err := f.queue.FinishTerminalFileDelivery(t.Context(), w1cFixtureDevice, winner, command.CommandId, TerminalFileDeliveryUncertain); err != nil {
			t.Fatal(err)
		}
		for _, q := range queues {
			got, err := q.ReserveTerminalFileCommand(t.Context(), w1cFixtureDevice, uuid.NewString())
			if err != nil || got != nil {
				t.Fatalf("uncertain frame was eligible for replay: %v", err)
			}
		}
		w1aPGExec(t, f.db, `UPDATE w1c_fixture_outbox SET expires_at=now()-interval '1 second' WHERE id=$1`, command.CommandId)
		w1aPGAssert(t, f.db, "expired delivery was requeued", `SELECT delivery='delivery_uncertain' AND expires_at<now() FROM w1c_fixture_outbox WHERE id=$1`, command.CommandId)
	})

	t.Run("authenticated-stream-replacement-and-receipt-replay", func(t *testing.T) {
		f := newW1cFixture(t)
		cc := w1cFixtureClient(t, f.carrier, w1cFixtureDevice)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		ctx = w1cFixtureContext(ctx)
		f.capability(t, true)
		command := f.enqueue(t)
		stream, gen := w1cOpenFixtureStream(t, ctx, cc)
		got, err := stream.Recv()
		if err != nil || !proto.Equal(got, command) {
			t.Fatalf("mTLS stream did not receive reserved command: %v", err)
		}
		req := w1cFixtureListingReceipt(command)
		resultCtx := metadata.AppendToOutgoingContext(ctx, TerminalFilePullGenerationHeader, gen)
		rpc := v1.NewDeviceServiceClient(cc)
		for i := 0; i < 2; i++ {
			result, err := rpc.ReportCommandResult(resultCtx, req)
			if err != nil || !result.GetAccepted() {
				t.Fatalf("receipt attempt %d: %v", i, err)
			}
		}
		w1aPGAssert(t, f.db, "duplicate receipt rewrote ledger", `SELECT count(*)=1 FROM w1c_fixture_receipts`)
		conflict := proto.Clone(req).(*v1.CommandResult)
		conflict.TerminalFile.GetListing().Truncated = true
		if _, err := rpc.ReportCommandResult(resultCtx, conflict); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("same sequence with a different receipt: %v", err)
		}
		_, newGen := w1cOpenFixtureStream(t, ctx, cc)
		if newGen == gen {
			t.Fatal("reconnect reused generation")
		}
		if _, err := rpc.ReportCommandResult(resultCtx, req); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale generation receipt was accepted: %v", err)
		}
	})

	t.Run("capability-version-enrollment-and-policy-recheck", func(t *testing.T) {
		f := newW1cFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		ctx = w1cFixtureContext(ctx)
		cc := w1cFixtureClient(t, f.carrier, w1cFixtureDevice)
		requirePreflight := func(code string) {
			t.Helper()
			var failure *TerminalFilePreflightError
			if err := f.carrier.Preflight(ctx, w1cFixtureDevice); !errors.As(err, &failure) || failure.Code != code {
				t.Fatalf("preflight %s: %v", code, err)
			}
		}
		requirePreflight("DEVICE_CAPABILITY_REQUIRED")
		f.capability(t, true)
		requirePreflight("DEVICE_NOT_READY")
		old, err := v1.NewCommandServiceClient(cc).CommandStream(ctx, &v1.CommandStreamRequest{DeviceId: w1cFixtureDevice})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := old.Recv(); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("old protocol unexpectedly negotiated: %v", err)
		}
		requirePreflight("DEVICE_PROTOCOL_UNSUPPORTED")
		stream, _ := w1cOpenFixtureStream(t, ctx, cc)
		if err := f.carrier.Preflight(ctx, w1cFixtureDevice); err != nil {
			t.Fatal(err)
		}
		f.capability(t, false)
		requirePreflight("DEVICE_CAPABILITY_REQUIRED")
		cmd := f.enqueue(t)
		_, err = f.st.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyPull, store.TerminalPolicyMutation{
			Key: f.policy.ID, Revision: f.policy.Revision, Reason: "Disable before synthetic dispatch",
			Item: &store.PullPolicyInput{Name: f.policy.Name, Platform: f.policy.Platform, OrgNodeID: []byte("null"),
				Path: f.policy.Path, Extensions: f.policy.Extensions, MaxMB: f.policy.MaxMB, Enabled: false}})
		if err != nil {
			t.Fatal(err)
		}
		f.capability(t, true)
		w1cWaitForDelivery(t, f.db, cmd.CommandId, "blocked")
		w1aPGExec(t, f.db, `UPDATE fleet.device_enrollments SET status='revoked' WHERE device_id=$1`, w1cFixtureDevice)
		if _, err := stream.Recv(); status.Code(err) != codes.Unauthenticated {
			t.Fatalf("revoked registration did not terminate secure stream: %v", err)
		}
	})

	t.Run("certificate-target-binding", func(t *testing.T) {
		f := newW1cFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cc := w1cFixtureClient(t, f.carrier, "w1c-other-fixture")
		stream, err := v1.NewCommandServiceClient(cc).CommandStream(w1cFixtureContext(ctx),
			&v1.CommandStreamRequest{DeviceId: w1cFixtureDevice, TerminalFilePullVersion: proto.Uint32(1)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("certificate for another device was accepted: %v", err)
		}
	})
}

func w1cFixtureContext(ctx context.Context) context.Context {
	return metadata.AppendToOutgoingContext(ctx, deviceIDMetadataKey, w1cFixtureDevice, deviceTokenMetadataKey, w1cFixtureToken)
}

func w1cOpenFixtureStream(t *testing.T, ctx context.Context, cc grpc.ClientConnInterface) (grpc.ServerStreamingClient[v1.Command], string) {
	t.Helper()
	stream, err := v1.NewCommandServiceClient(cc).CommandStream(ctx,
		&v1.CommandStreamRequest{DeviceId: w1cFixtureDevice, TerminalFilePullVersion: proto.Uint32(1)})
	if err != nil {
		t.Fatal(err)
	}
	header, err := stream.Header()
	if err != nil {
		t.Fatal(err)
	}
	generation, mark := header.Get(TerminalFilePullGenerationHeader), header.Get(TerminalFilePullStreamHeader)
	if len(generation) != 1 || len(mark) != 1 || mark[0] != "v1" {
		t.Fatal("authenticated carrier marker missing")
	}
	return stream, generation[0]
}

func w1cFixtureListingReceipt(command *v1.Command) *v1.CommandResult {
	list := command.GetTerminalFile().GetList()
	return &v1.CommandResult{CommandId: command.CommandId, DeviceId: command.DeviceId, Status: "success",
		ExecutedAt: time.Now().UnixMilli(), TerminalFile: &v1.TerminalFileReceipt{
			Version: 1, Seq: 1, Result: &v1.TerminalFileReceipt_Listing{Listing: &v1.TerminalFileListingReceipt{
				ListingId: list.ListingId, PolicyId: list.Policy.PolicyId, PolicyRevision: list.Policy.PolicyRevision,
			}},
		}}
}

func w1cWaitForDelivery(t *testing.T, db *sql.DB, commandID, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		var got string
		if err := db.QueryRowContext(ctx, `SELECT delivery FROM w1c_fixture_outbox WHERE id=$1`, commandID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got == want {
			return
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	t.Fatalf("fixture outbox did not reach %s", want)
}

func w1cFixtureClient(t *testing.T, carrier *TerminalFilePullCarrier, certificateDevice string) *grpc.ClientConn {
	t.Helper()
	serverCA, serverCAKey := w1cFixtureCA(t, 1)
	deviceCA, deviceCAKey := w1cFixtureCA(t, 2)
	deviceRoots := x509.NewCertPool()
	deviceRoots.AddCert(deviceCA)
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(serverCA)
	serverLeaf := w1cFixtureLeaf(t, serverCA, serverCAKey, 3, "")
	clientLeaf := w1cFixtureLeaf(t, deviceCA, deviceCAKey, 4, certificateDevice)
	rpc, err := carrier.GRPCServer(serverLeaf, deviceRoots)
	if err != nil {
		t.Fatal(err)
	}
	listener := bufconn.Listen(1 << 20)
	done := make(chan error, 1)
	go func() { done <- rpc.Serve(listener) }()
	t.Cleanup(func() {
		rpc.Stop()
		_ = listener.Close()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close isolated carrier: %v", err)
		}
	})
	cc, err := grpc.NewClient("passthrough:///w1c-fixture",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{clientLeaf},
			ServerName: w1cFixtureName, MinVersion: tls.VersionTLS12})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func w1cFixtureCA(t *testing.T, serial int64) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return root, key
}

func w1cFixtureLeaf(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, serial int64, id string) tls.Certificate {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}
	if id == "" {
		template.DNSNames = []string{w1cFixtureName}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		p, err := url.Parse(TerminalFileDeviceURIPrefix + id)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{p}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.Raw}, PrivateKey: leafKey}
}
