package tasks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	p "github.com/QF1987/terminal-agent-go/gen/terminal_agent/tasks/v1"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/lib/pq"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

const boundaryPG = "/Library/PostgreSQL/18/bin"

type boundaryTrailer struct{ stop bool }

func (*boundaryTrailer) Method() string               { return "ClaimOperation" }
func (*boundaryTrailer) SetHeader(metadata.MD) error  { return nil }
func (*boundaryTrailer) SendHeader(metadata.MD) error { return nil }
func (s *boundaryTrailer) SetTrailer(md metadata.MD) error {
	s.stop = append(md.Get("x-deviceops-task-stop"), "")[0] == "true"
	return nil
}

func boundaryAdmin(t *testing.T, ctx context.Context, root string) *sql.DB {
	t.Helper()
	dsn, err := labrecovery.DSN(root)
	must(t, err)
	db, err := sql.Open("postgres", strings.Replace(dsn, "user=deviceops_lab_app", "user=boundary_admin", 1))
	must(t, err)
	t.Cleanup(func() { db.Close() })
	var safe bool
	err = db.QueryRowContext(ctx, `SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')=''
		AND current_database()='deviceops_e2e' AND current_user='boundary_admin'
		AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)`).Scan(&safe)
	ck(t, err == nil && safe, "private boundary fixture required: %v", err)
	return db
}

func boundaryCopy(t *testing.T, ctx context.Context, source, target, archive string) {
	t.Helper()
	for _, part := range []struct{ root, command string }{{source, "pg_dump"}, {target, "pg_restore"}} {
		args := []string{"-h", filepath.Join(part.root, "socket"), "-p", "15432", "-U", "boundary_admin", "-d", "deviceops_e2e"}
		if part.command == "pg_dump" {
			args = append(args, "-Fc", "-f", archive)
		} else {
			args = append(args, "--exit-on-error", archive)
		}
		out, err := exec.CommandContext(ctx, filepath.Join(boundaryPG, part.command), args...).CombinedOutput()
		ck(t, err == nil, "%s: %v %s", part.command, err, out)
	}
}

func boundaryDenied(t *testing.T, err error) {
	t.Helper()
	var pg *pq.Error
	if !errors.Is(err, labrecovery.ErrBoundary) && (!errors.As(err, &pg) || pg.Code != "25006") {
		t.Fatalf("expected closed writer, got %v", err)
	}
}

func TestRecoveryBoundaryPG(t *testing.T) {
	live, older, matching := os.Getenv("DEVICEOPS_BOUNDARY_LIVE"), os.Getenv("DEVICEOPS_BOUNDARY_OLDER"), os.Getenv("DEVICEOPS_BOUNDARY_MATCHING")
	authority := os.Getenv("DEVICEOPS_BOUNDARY_WITNESS")
	if live == "" {
		t.Skip("dedicated Unix-only recovery boundary fixture required")
	}
	ck(t, live != older && live != matching && older != matching, "distinct disposable clusters required")
	fi, err := os.Lstat(authority)
	ck(t, regexp.MustCompile(`^/private/tmp/deviceops-recovery-witness\.[A-Za-z0-9]+$`).MatchString(authority) &&
		err == nil && fi.IsDir() && fi.Mode().Perm() == 0700, "private external witness directory")
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	admin := boundaryAdmin(t, ctx, live)
	olderAdmin := boundaryAdmin(t, ctx, older)
	matchingAdmin := boundaryAdmin(t, ctx, matching)
	for _, d := range []*sql.DB{admin, olderAdmin, matchingAdmin} {
		var empty bool
		must(t, d.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_tables WHERE schemaname='public')`).Scan(&empty))
		ck(t, empty, "fixture must start empty")
	}
	application, err := labrecovery.Open(ctx, live)
	must(t, err)
	defer application.Close()
	must(t, store.InitSchema(application))
	jobs := labrecovery.NewJobs(application)
	must(t, jobs.Migrate(ctx))
	target := "mac-" + strings.Repeat("a", 64)
	oldStore, err := NewLabRecoveryStore(application, target)
	must(t, err)
	must(t, oldStore.Migrate(ctx))
	must(t, oldStore.SetDevice(ctx, RecoveryTenant, RecoveryDevice, 1, true))
	run := func(db *sql.DB, sql string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, sql, args...)
		must(t, err)
	}
	run(application, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('fixture','fixture')`)
	run(application, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES($1,'fixture','lab','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, target)
	const deviceCredential = "boundary-synthetic-device"
	run(application, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,platform,device_token)
		VALUES($1,'fixture','fixture','active','fixture','mac',$2)`, target, deviceCredential)
	pgStore := store.NewPGStore(application)
	must(t, pgStore.CreateUser(store.User{ID: "fixture-operator", Username: "fixture-operator", Role: "operator", ScopeMode: store.ScopeGlobal}))
	must(t, pgStore.CreateToken(store.AuthToken{UserID: "fixture-operator", TokenHash: "fixture-approval", ExpiresAt: time.Now().Add(time.Hour)}))

	journal := filepath.Join(live, "mac", "recovery-journal")
	must(t, os.MkdirAll(journal, 0700))
	witness := filepath.Join(authority, "floor.json")
	run(admin, labrecovery.BoundarySchema)
	run(admin, "INSERT INTO recovery_boundary.binding VALUES(true,$1,5,$2)", witness, journal)
	var rawFloor []byte
	seal := func(epoch int, anchors map[string]map[string]string) {
		t.Helper()
		must(t, admin.QueryRowContext(ctx, "SELECT recovery_boundary.floor()").Scan(&rawFloor))
		var row map[string]json.RawMessage
		must(t, json.Unmarshal(rawFloor, &row))
		row["epoch"] = json.RawMessage([]byte{byte('0' + epoch)})
		row["schema"] = json.RawMessage(`"recovery-boundary.v1"`)
		row["journal"], err = json.Marshal(anchors)
		must(t, err)
		raw, err := json.Marshal(row)
		must(t, err)
		temporary := witness + ".next"
		must(t, os.WriteFile(temporary, raw, 0600))
		must(t, os.Rename(temporary, witness))
	}
	allow := func(db *sql.DB, write bool) bool {
		t.Helper()
		var result bool
		must(t, db.QueryRowContext(ctx, "SELECT recovery_boundary.allowed($1)", write).Scan(&result))
		return result
	}
	epochPath := filepath.Join(live, "recovery-writer.epoch")
	open := func(root string) (*sql.DB, *Store) {
		t.Helper()
		db, err := labrecovery.OpenBoundDatabase(ctx, root)
		must(t, err)
		t.Cleanup(func() { db.Close() })
		s, err := NewBoundLabRecoveryStore(db, target)
		must(t, err)
		return db, s
	}
	readonlyDB, readOnly := open(live)
	if err := readOnly.SetDevice(ctx, RecoveryTenant, RecoveryDevice, 1, true); err == nil {
		t.Fatal("missing external witness admitted a write")
	}
	ck(t, !allow(readonlyDB, true), "missing witness")
	seal(5, map[string]map[string]string{})
	must(t, os.WriteFile(epochPath, []byte("5\n"), 0600))
	writer, ledger := open(live)
	must(t, labrecovery.RequireBoundary(ctx, writer))
	jobs = labrecovery.NewJobs(writer)
	digest := strings.Repeat("a", 64)
	const job = "boundary-event"
	_, err = jobs.Propose(ctx, job, target, labrecovery.Restart, digest, nil)
	must(t, err)
	a, err := jobs.Approve(ctx, labrecovery.Approval{EventID: job, Target: target, Digest: digest, ActorName: "fixture",
		ActorID: "fixture-operator", CredentialDigest: "fixture-approval", Scope: labrecovery.Scope{Unrestricted: true}})
	must(t, err)
	targets := []*p.FrozenTarget{{DeviceId: RecoveryDevice, ResourceId: RecoveryResource, Generation: 1, SiteId: "lab", PartitionId: "mac", ActionOrdinal: 1}}
	sum, err := ledger.Freeze(ctx, RecoveryTenant, job, targets)
	must(t, err)
	v, err := ledger.Submit(ctx, RecoveryTenant, &p.SubmitPlanRequest{SchemaMajor: 1, RequestKey: job, SnapshotId: job, SnapshotSha256: sum,
		ActionProfile: RecoveryProfile, ActionRevision: 1, ActionSha256: RecoveryActionDigest(), DeadlineUnixMs: a.Expires.UnixMilli(),
		Completion: p.CompletionPolicy_COMPLETION_POLICY_ALL, Budget: &p.Budget{MaxTargets: 1, MaxActive: 1, MaxActivePerSite: 1, MaxActivePerPartition: 1, MaxDispatchAttemptsPerOperation: 1}})
	must(t, err)
	_, err = ledger.Expand(ctx, RecoveryTenant, v.Task.ParentId, 1)
	must(t, err)
	run(writer, `UPDATE lab_recovery.jobs SET state='DISPATCHED',task_id=$2 WHERE id=$1`, job, v.Task.ParentId)
	worker, err := NewWorker(ledger, "fixture-worker")
	must(t, err)
	offer, err := worker.OfferNext(ctx)
	must(t, err)
	op := offer.OperationId
	deviceCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("x-device-id", target, "x-device-token", deviceCredential))
	offers, err := ledger.Poll(deviceCtx, RecoveryTenant, RecoveryDevice, 1)
	must(t, err)
	ck(t, len(offers) == 1 && offers[0].OperationId == op, "positive Offer control")
	boundaryCopy(t, ctx, live, older, filepath.Join(authority, "older.dump"))
	request := &p.ClaimRequest{OperationId: op, AttemptKey: op, Generation: 1, DispatchFence: offer.DispatchFence, ActionSha256: RecoveryActionDigest()}
	claim, err := ledger.Claim(deviceCtx, RecoveryTenant, RecoveryDevice, request)
	must(t, err)
	ck(t, claim.Code == okAck, "positive Claim control")
	journalOp := filepath.Join(journal, op)
	must(t, os.Mkdir(journalOp, 0700))
	claimRaw, err := proto.Marshal(claim)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(journalOp, "claim.pb"), claimRaw, 0600))

	// Controlled executor: the real Go Claim RPC emits the same trailer
	// read by Transport. Only the launch/callback sink is simulated.
	_, _, certs, _ := pki(t, t.TempDir())
	cert, err := x509.ParseCertificate(certs["device"].Certificate[0])
	must(t, err)
	sid := sha256.Sum256(cert.Raw)
	svc := NewService(ledger, map[string]Principal{hex.EncodeToString(sid[:]): {Tenant: RecoveryTenant, Device: RecoveryDevice}})
	tc := credentials.TLSInfo{}
	tc.State.VerifiedChains = [][]*x509.Certificate{{cert}}
	recheck := func() (time.Time, bool) {
		t.Helper()
		trailer := new(boundaryTrailer)
		c := grpc.NewContextWithServerTransportStream(peer.NewContext(deviceCtx, &peer.Peer{AuthInfo: tc}), trailer)
		x, err := svc.ClaimOperation(c, request)
		must(t, err)
		ck(t, x.Code == dupAck && x.ClaimId == claim.ClaimId && x.IssuedUnixMs == claim.IssuedUnixMs, "recheck changed Claim")
		return time.Now(), trailer.stop
	}
	lastConfirmation, blindStop := recheck()
	ck(t, !blindStop, "pre-stop recheck")
	stopTime, err := jobs.Stop(ctx, target)
	must(t, err)
	stopReturned := time.Now()
	_, visibleStop := recheck()
	ck(t, visibleStop, "Stop committed before final recheck must reach the device")
	effectDirectory := t.TempDir()
	launch := func(sample string, stop bool) (int, int) {
		sentinel := filepath.Join(effectDirectory, sample)
		callbacks := 0
		callback := func() { callbacks++ }
		if !stop {
			must(t, os.WriteFile(sentinel, []byte("synthetic launch"), 0600))
			callback()
		}
		if _, err := os.Stat(sentinel); err == nil {
			return 1, callbacks
		}
		return 0, callbacks
	}
	visibleLaunch, visibleCallback := launch("visible", visibleStop)
	blindLaunch, blindCallback := launch("blind", blindStop)
	launchAt := time.Now()
	t.Logf("F07 visible_stop launches=%d callbacks=%d; blind_stop launches=%d callbacks=%d check_to_stop_return=%s check_to_launch=%s",
		visibleLaunch, visibleCallback, blindLaunch, blindCallback, stopReturned.Sub(lastConfirmation), launchAt.Sub(lastConfirmation))
	ck(t, visibleLaunch == 0 && visibleCallback == 0 && blindLaunch == 1 && blindCallback == 1, "misclassified F07 timing")

	report := &p.OperationReport{SchemaMajor: 1, OperationId: op, ClaimId: claim.ClaimId, Generation: 1, EventSeq: 1, Effect: uncertain}
	raw, err := proto.Marshal(report)
	must(t, err)
	ack, err := ledger.Report(deviceCtx, RecoveryTenant, RecoveryDevice, raw)
	must(t, err)
	ck(t, ack.Code == okAck && ack.GetFirstReceivedUnixMs() > 0, "original unknown receipt")
	rPath := filepath.Join(journalOp, "accepted-report.pb")
	must(t, os.WriteFile(rPath, raw, 0600))
	sha := func(buf []byte) string { x := sha256.Sum256(buf); return hex.EncodeToString(x[:]) }
	seal(6, map[string]map[string]string{op: {"claim": sha(claimRaw), "r": sha(raw)}})
	run(admin, "UPDATE recovery_boundary.binding SET minimum_epoch=6 WHERE singleton")
	ck(t, !allow(writer, true), "previous epoch retained writing authority")
	must(t, os.WriteFile(epochPath, []byte("6\n"), 0600))
	current, currentLedger := open(live)
	must(t, labrecovery.RequireBoundary(ctx, current))
	_, err = current.ExecContext(ctx, "UPDATE s4_parent SET ver=1 WHERE id=$1", v.Task.ParentId)
	boundaryDenied(t, err)
	replayed, err := currentLedger.Report(deviceCtx, RecoveryTenant, RecoveryDevice, raw)
	must(t, err)
	ck(t, replayed.Code == dupAck && replayed.GetFirstReceivedUnixMs() == ack.GetFirstReceivedUnixMs(), "current writer cannot reconcile original")
	boundaryCopy(t, ctx, live, matching, filepath.Join(authority, "matching.dump"))

	// Old and low-epoch writers both try to change the already consumed
	// unknown operation to terminal with a later receipt.
	report.EventSeq = 2
	report.Effect = success
	report.EvidenceSha256 = bytes.Repeat([]byte{1}, 32)
	later, err := proto.Marshal(report)
	must(t, err)
	for _, w := range []*Store{oldStore, ledger} {
		_, err := w.Report(deviceCtx, RecoveryTenant, RecoveryDevice, later)
		boundaryDenied(t, err)
	}
	late := proto.Clone(request).(*p.ClaimRequest)
	late.DispatchFence++
	_, err = ledger.Claim(deviceCtx, RecoveryTenant, RecoveryDevice, late)
	boundaryDenied(t, err)
	ck(t, allow(matchingAdmin, false) && !allow(olderAdmin, false), "restored floor proof")
	legacyCopyDB, err := labrecovery.Open(ctx, older)
	must(t, err)
	defer legacyCopyDB.Close()
	legacyCopy, err := NewLabRecoveryStore(legacyCopyDB, target)
	must(t, err)
	// This cut still has the published, unconsumed Offer. The old controller
	// presents its original fence to an inherited database guard.
	_, err = legacyCopy.Claim(deviceCtx, RecoveryTenant, RecoveryDevice, request)
	boundaryDenied(t, err)
	for _, root := range []string{older, matching} {
		must(t, os.WriteFile(filepath.Join(root, "recovery-writer.epoch"), []byte("6\n"), 0600))
		db, s := open(root)
		ck(t, !allow(db, true), "restored database promoted")
		visible, err := s.Poll(deviceCtx, RecoveryTenant, RecoveryDevice, 1)
		must(t, err)
		ck(t, len(visible) == 0, "restored database leaked Offer")
		copyWorker, err := NewWorker(s, "restore-fixture")
		must(t, err)
		_, err = copyWorker.OfferNext(ctx)
		boundaryDenied(t, err)
		_, err = s.Claim(deviceCtx, RecoveryTenant, RecoveryDevice, request)
		boundaryDenied(t, err)
		_, err = s.Report(deviceCtx, RecoveryTenant, RecoveryDevice, later)
		boundaryDenied(t, err)
	}
	must(t, os.Rename(rPath, rPath+".held"))
	ck(t, !allow(current, true), "lagged journal not detected")
	_, err = currentLedger.Claim(deviceCtx, RecoveryTenant, RecoveryDevice, request)
	boundaryDenied(t, err)
	must(t, os.Rename(rPath+".held", rPath))

	// Replace the running implementation with the frozen old controller
	// binary, using independent synthetic certs and no real device.
	oldArtifact := os.Getenv("DEVICEOPS_BOUNDARY_OLD_CONTROLLER")
	ck(t, oldArtifact == filepath.Join(authority, "previous-lab-recovery"), "expected frozen previous controller")
	taskTLS := filepath.Join(live, "task-tls")
	must(t, os.Mkdir(taskTLS, 0700))
	tlsTemp := t.TempDir()
	cfg, _, oldCerts, _ := pki(t, tlsTemp)
	writeCert := func(path string, der []byte) {
		must(t, os.WriteFile(filepath.Join(taskTLS, path), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	}
	ca, err := os.ReadFile(filepath.Join(tlsTemp, "ca.pem"))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(taskTLS, "ca.crt"), ca, 0600))
	writeCert("agent.crt", oldCerts["device"].Certificate[0])
	writeCert("server.crt", cfg.Certificates[0].Certificate[0])
	key, err := x509.MarshalPKCS8PrivateKey(cfg.Certificates[0].PrivateKey)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(taskTLS, "server.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	for i, role := range []string{"worker", "operator", "observer", "duty"} {
		must(t, os.WriteFile(filepath.Join(live, role+".token"), bytes.Repeat([]byte{byte('a' + i)}, 64), 0600))
	}
	artifactCtx, artifactCancel := context.WithTimeout(ctx, 4*time.Second)
	output, err := exec.CommandContext(artifactCtx, oldArtifact, "serve", live, target).CombinedOutput()
	artifactCancel()
	var exit *exec.ExitError
	ck(t, errors.As(err, &exit) && exit.ExitCode() == 1 && strings.Contains(string(output), "42501") && !strings.Contains(string(output), "listeners ready"),
		"old controller did not fail before listeners: %v %s", err, output)

	var state, gotClaim string
	var fence, first int64
	var gotWire []byte
	var count int
	var gotStop time.Time
	must(t, admin.QueryRowContext(ctx, `SELECT o.state::text,o.claim,o.fence,r.first_at,r.wire,
		(SELECT count(*) FROM s4_report),(SELECT stopped_at FROM lab_recovery.stops WHERE target=$2)
		FROM s4_op o JOIN s4_report r ON o.id=r.id AND r.seq=1 WHERE o.id=$1`, op, target).
		Scan(&state, &gotClaim, &fence, &first, &gotWire, &count, &gotStop))
	ck(t, state == "8" && gotClaim == claim.ClaimId && fence == int64(offer.DispatchFence) && first == ack.GetFirstReceivedUnixMs() &&
		bytes.Equal(gotWire, raw) && count == 1 && gotStop.Equal(stopTime), "unknown ledger or original identity moved")
	task, err := currentLedger.View(ctx, RecoveryTenant, v.Task)
	must(t, err)
	ck(t, task.State == p.ParentState_PARENT_STATE_BLOCKED && task.Counts.Unknown == 1, "unknown effect is not HOLD")
	t.Log("F05 exact copy comparison=true; stale copy comparison=false; missing witness and lagged journal closed; new offers=0 new claims=0")
	t.Log("F08 unknown_state_artifact_switch_tested=true (controller executable); old/low-epoch accepted writes=0; unknown original Claim, R bytes and first timestamps unchanged")
}
