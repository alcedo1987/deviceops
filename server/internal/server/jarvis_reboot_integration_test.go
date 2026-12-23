//go:build integration

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func exerciseJarvisRebootTLS(t *testing.T, db *sql.DB, st *store.PGStore, cookies map[string]*http.Cookie, job store.JarvisRecovery, other string) {
	t.Helper()
	pgExec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const deviceToken, otherToken = "recovery-fixture-token", "recovery-other-token"
	pgExec(`INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES ('jarvis-reboot-fixture','fixture')`)
	pgExec(`INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token)
		VALUES ($1,'fixture-a','jarvis-reboot-fixture','active','fixture',$3),
			($2,'fixture-b','jarvis-reboot-fixture','active','fixture',$4)`, job.DeviceID, other, deviceToken, otherToken)
	pgExec(`UPDATE fleet.devices SET platform='macos',capabilities=$2,capabilities_received_at=clock_timestamp() WHERE id=$1`,
		job.DeviceID, `{"protoVersion":1,"supportedFeatures":["capability_manifest_v1","command_reboot"]}`)

	cert, roots, caPath := jarvisFixtureTLS(t)
	clientCert, clientCertPath, clientKeyPath := jarvisFixtureClient(t, cert, job.DeviceID)
	otherCert, _, _ := jarvisFixtureClient(t, cert, other)
	lab := NewServer(st, nil, "")
	lab.EnableUnifiedDashboard()
	lab.EnableLabRecoveryDashboard(labrecovery.NewJobs(nil))
	if labRPC, err := lab.NewJarvisRecoveryGRPC(cert, roots); err == nil {
		labRPC.Stop()
		t.Fatal("lab gateway mounted the formal reboot transport")
	}
	srv := NewServer(st, nil, "https://dashboard.test")
	srv.EnableUnifiedDashboard()
	rpc, err := srv.NewJarvisRecoveryGRPC(cert, roots)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = rpc.Serve(lis) }()
	defer rpc.Stop()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	hit := func(role, method, path string, body any, code int) *httptest.ResponseRecorder {
		t.Helper()
		var raw string
		if body != nil {
			raw = string(jarvisTestJSON(t, body))
		}
		w := fileACLSend(h, dashboardReleaseRequest(method, jarvisBusinessRoot+path, raw, cookies[role]))
		p001Status(t, w, code)
		return w
	}
	if w := hit("admin", "GET", "/capabilities", nil, 200); !strings.Contains(w.Body.String(), `"recovery_dispatch":true`) {
		t.Fatal("TLS listener didn't enable dispatch capability")
	}

	address := lis.Addr().String()
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientCert},
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	streams := v1.NewCommandServiceClient(conn)
	receipts := v1.NewDeviceServiceClient(conn)
	ctxFor := func(duration time.Duration, id, token string) (context.Context, context.CancelFunc) {
		base, cancel := context.WithTimeout(t.Context(), duration)
		return metadata.NewOutgoingContext(base, metadata.Pairs("x-device-id", id, "x-device-token", token,
			jarvisRebootStreamHeader, jarvisRebootStreamVersion)), cancel
	}

	insecureConn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer insecureConn.Close()
	plain, closePlain := ctxFor(time.Second, job.DeviceID, deviceToken)
	badStream, err := v1.NewCommandServiceClient(insecureConn).CommandStream(plain, &v1.CommandStreamRequest{DeviceId: job.DeviceID})
	if err == nil {
		_, err = badStream.Recv()
	}
	closePlain()
	if err == nil {
		t.Fatal("plaintext transport was accepted")
	}
	oneWay, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots})))
	if err != nil {
		t.Fatal(err)
	}
	defer oneWay.Close()
	noCert, stopNoCert := ctxFor(time.Second, job.DeviceID, deviceToken)
	badStream, err = v1.NewCommandServiceClient(oneWay).CommandStream(noCert, &v1.CommandStreamRequest{DeviceId: job.DeviceID})
	if err == nil {
		_, err = badStream.Recv()
	}
	stopNoCert()
	if err == nil {
		t.Fatal("enrollment token was accepted without a device certificate")
	}

	unauth, cancelUnauth := ctxFor(time.Second, job.DeviceID, "invalid")
	badStream, err = streams.CommandStream(unauth, &v1.CommandStreamRequest{DeviceId: job.DeviceID})
	if err == nil {
		_, err = badStream.Recv()
	}
	cancelUnauth()
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong device credential: %v", err)
	}
	mismatch, stopMismatch := ctxFor(time.Second, other, otherToken)
	badStream, err = streams.CommandStream(mismatch, &v1.CommandStreamRequest{DeviceId: other})
	if err == nil {
		_, err = badStream.Recv()
	}
	stopMismatch()
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("certificate issued for a different device: %v", err)
	}

	queueBody := map[string]string{"proposal_sha256": job.SHA256}
	jobPath := "/recovery/" + job.ID
	hit("viewer", "POST", jobPath+"/dispatch", queueBody, 403)
	hit("other", "POST", jobPath+"/dispatch", queueBody, 403)
	hit("admin", "POST", jobPath+"/dispatch", map[string]string{"proposal_sha256": strings.Repeat("0", 64)}, 409)
	var attempt store.JarvisReboot
	jarvisTestRead(t, hit("admin", "POST", jobPath+"/dispatch", queueBody, 202), &attempt)
	hit("admin", "POST", jobPath+"/dispatch", queueBody, 409)

	ctx, cancel := ctxFor(8*time.Second, job.DeviceID, deviceToken)
	defer cancel()
	result := &v1.CommandResult{DeviceId: job.DeviceID, CommandId: attempt.CommandID, Status: "scheduled"}
	if _, err := receipts.ReportCommandResult(ctx, result); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("receipt before reservation: %v", err)
	}
	stream, err := streams.CommandStream(ctx, &v1.CommandStreamRequest{DeviceId: job.DeviceID})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := stream.Recv()
	if err != nil || cmd.GetCommandId() != attempt.CommandID || cmd.GetDeviceId() != job.DeviceID ||
		cmd.GetCommandType() != "reboot" || cmd.GetPayloadJson() != store.JarvisRebootPayload {
		t.Fatalf("unexpected recovery envelope: %v", err)
	}
	if w := hit("operator", "GET", jobPath+"/execution", nil, 200); !strings.Contains(w.Body.String(), `"state":"EFFECT_UNKNOWN"`) {
		t.Fatal("reservation was not durable before delivery")
	}

	foreign, cancelForeign := ctxFor(time.Second, other, otherToken)
	otherConn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{otherCert},
	})))
	if err != nil {
		t.Fatal(err)
	}
	defer otherConn.Close()
	_, err = v1.NewDeviceServiceClient(otherConn).ReportCommandResult(foreign,
		&v1.CommandResult{DeviceId: other, CommandId: attempt.CommandID, Status: "scheduled"})
	cancelForeign()
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("foreign receipt: %v", err)
	}
	for range 2 {
		if ack, err := receipts.ReportCommandResult(ctx, result); err != nil || !ack.GetAccepted() {
			t.Fatalf("same receipt should be accepted idempotently: %v", err)
		}
	}
	result.Status = "failed"
	if _, err := receipts.ReportCommandResult(ctx, result); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("conflicting receipt: %v", err)
	}
	replay, cancelReplay := ctxFor(300*time.Millisecond, job.DeviceID, deviceToken)
	again, err := streams.CommandStream(replay, &v1.CommandStreamRequest{DeviceId: job.DeviceID})
	if err == nil {
		_, err = again.Recv()
	}
	cancelReplay()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("unexpected replay or refusal: %v", err)
	}
	jarvisTestRead(t, hit("operator", "GET", jobPath+"/execution", nil, 200), &attempt)
	if attempt.State != "SCHEDULED" || attempt.HealthAt != nil || attempt.ReservedAt == nil {
		t.Fatalf("scheduled is not verified health: %s", attempt.State)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	hit("admin", "POST", "/catalog/signers", store.JarvisSigner{Track: store.JarvisRecoveryObserverTrack, KeyID: "fixture-health",
		PublicKey: public, Purpose: "observer", ValidFrom: time.Now().Add(-time.Hour), ValidUntil: time.Now().Add(time.Hour)}, 201)

	health := jarvisFixtureHealth(attempt)
	sign := func(value store.JarvisRebootHealth) jarvisSigningBody {
		original := jarvisTestJSON(t, value)
		return jarvisSigningBody{Original: original, Signature: ed25519.Sign(private, append([]byte(store.JarvisRecoveryHealthDomain), original...))}
	}
	wrong := health
	wrong.BootAfter = wrong.BootBefore
	hit("admin", "POST", jobPath+"/health", sign(wrong), 409)
	wrong = health
	wrong.DeviceID = other
	hit("admin", "POST", jobPath+"/health", sign(wrong), 409)
	proof := sign(health)
	hit("viewer", "POST", jobPath+"/health", proof, 403)
	jarvisTestRead(t, hit("admin", "POST", jobPath+"/health", proof, 200), &attempt)
	if attempt.State != "VERIFIED" || attempt.HealthKeyID != "fixture-health" || attempt.HealthAt == nil {
		t.Fatal("independent boot evidence was not stored")
	}
	hit("admin", "POST", jobPath+"/health", proof, 409)
	cancel()

	// A queued dispatcher subsequently loses the named session. The dedicated
	// stream must stay live without handing out the command.
	pendingJob, err := st.CreateJarvisRecovery(t.Context(), job.DeviceID, store.JarvisRecoveryReboot, "fixture session check", store.RBACProtectedUserID, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.ApproveJarvisRecovery(t.Context(), pendingJob.ID, pendingJob.SHA256, store.RBACProtectedUserID); err != nil {
		t.Fatal(err)
	}
	hit("admin", "POST", "/recovery/"+pendingJob.ID+"/dispatch", map[string]string{"proposal_sha256": pendingJob.SHA256}, 202)
	pgExec(`DELETE FROM iam.auth_tokens WHERE token_hash=$1`, hashDashboardAuthToken(cookies["admin"].Value))
	expiredScope, stopExpiredScope := ctxFor(300*time.Millisecond, job.DeviceID, deviceToken)
	blocked, err := streams.CommandStream(expiredScope, &v1.CommandStreamRequest{DeviceId: job.DeviceID})
	if err == nil {
		_, err = blocked.Recv()
	}
	stopExpiredScope()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("dispatch after session revocation: %v", err)
	}
	pgExec(`UPDATE jarvis.recovery_dispatches SET expires_at=clock_timestamp()-interval '1 second' WHERE job_id=$1`, pendingJob.ID)

	replacementRaw := "synthetic-native-recovery-replacement-session"
	if err := st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(replacementRaw),
		UserID: store.RBACProtectedUserID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cookies["admin"] = &http.Cookie{Name: dashboardAuthCookieName, Value: replacementRaw}
	if native := os.Getenv("DEVICEOPS_JARVIS_NATIVE_FIXTURE"); native != "" {
		nativeJob, err := st.CreateJarvisRecovery(t.Context(), job.DeviceID, store.JarvisRecoveryReboot, "fixture native client", store.RBACProtectedUserID, time.Minute, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = st.ApproveJarvisRecovery(t.Context(), nativeJob.ID, nativeJob.SHA256, store.RBACProtectedUserID); err != nil {
			t.Fatal(err)
		}
		var nativeAttempt store.JarvisReboot
		jarvisTestRead(t, hit("admin", "POST", "/recovery/"+nativeJob.ID+"/dispatch",
			map[string]string{"proposal_sha256": nativeJob.SHA256}, 202), &nativeAttempt)
		evidence := filepath.Join(t.TempDir(), "callback")
		output, err := exec.CommandContext(t.Context(), native, address, caPath, clientCertPath, clientKeyPath,
			job.DeviceID, deviceToken, evidence).CombinedOutput()
		if err != nil {
			t.Fatalf("native fake executor: %v %s", err, output)
		}
		raw, err := os.ReadFile(evidence)
		if err != nil || string(raw) != nativeAttempt.CommandID {
			t.Fatalf("native callback proof: %v", err)
		}
		got, err := st.GetJarvisReboot(t.Context(), nativeJob.ID)
		if err != nil || got.State != "SCHEDULED" || got.ReservedAt == nil || got.HealthAt != nil {
			t.Fatalf("native receipt did not persist: %v", err)
		}
		jarvisTestRead(t, hit("admin", "POST", "/recovery/"+nativeJob.ID+"/health", sign(jarvisFixtureHealth(got)), 200), &got)
		if got.State != "VERIFIED" {
			t.Fatal("native attempt did not verify after the independent signature")
		}
		t.Log("native C++ mTLS stream, fake executor receipt and independent health passed")
	}
	var legacy int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM ops.commands`).Scan(&legacy); err != nil || legacy != 0 {
		t.Fatalf("Jarvis escaped into the legacy command queue: %d %v", legacy, err)
	}
}

func jarvisFixtureHealth(attempt store.JarvisReboot) store.JarvisRebootHealth {
	after := attempt.ReservedAt.Unix() + 1
	if delay := time.Until(time.Unix(after, 0)); delay > 0 {
		time.Sleep(delay)
	}
	return store.JarvisRebootHealth{
		JobID: attempt.JobID, DeviceID: attempt.DeviceID, CommandID: attempt.CommandID, ProposalSHA: attempt.ProposalSHA,
		KeyID: "fixture-health", Verdict: "HEALTHY", ObservedAt: time.Now().Unix(),
		BootBefore: attempt.ReservedAt.Unix() - 120, BootAfter: after, EvidenceSHA: strings.Repeat("d", 64),
	}
}

func jarvisFixtureTLS(t *testing.T) (tls.Certificate, *x509.CertPool, string) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	path := filepath.Join(t.TempDir(), "fixture-ca.pem")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool, path
}

func jarvisFixtureClient(t *testing.T, authority tls.Certificate, deviceID string) (tls.Certificate, string, string) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	id, err := url.Parse("urn:deviceops:jarvis-device:" + deviceID)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), URIs: []*url.URL{id}, NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority.Leaf, public, authority.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "device-cert.pem"), filepath.Join(dir, "device-key.pem")
	for _, file := range []struct {
		path, typ string
		data      []byte
	}{
		{certPath, "CERTIFICATE", der}, {keyPath, "PRIVATE KEY", keyDER},
	} {
		if err := os.WriteFile(file.path, pem.EncodeToMemory(&pem.Block{Type: file.typ, Bytes: file.data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, certPath, keyPath
}
