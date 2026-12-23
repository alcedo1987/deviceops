//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type w2a1SetupRig struct {
	origin                                 *httptest.Server
	setup                                  *store.SetupStore
	db                                     *sql.DB
	pg                                     *store.PGStore
	users                                  map[string]string
	password                               string
	org, otherOrg, correctionOrg, labelKey string
	kit, otherKit, androidKit              string
	androidBytes                           []byte
	kitSigner                              ed25519.PrivateKey
}

func w2a1Random(t *testing.T, size int) []byte {
	t.Helper()
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func newW2a1SetupRig(t *testing.T, namespace string) *w2a1SetupRig {
	t.Helper()
	root, dsn := w1aPGFixture(t)
	db := w1aPGNamespace(t, root, dsn, namespace)
	w1aPGInit(t, db)
	return newW2a1SetupRigForDatabase(t, db)
}

func newW2a1SetupRigForDatabase(t *testing.T, db *sql.DB) *w2a1SetupRig {
	t.Helper()
	pg := store.NewPGStore(db)
	parent := t.TempDir()
	artifacts := filepath.Join(parent, "setup")
	if err := os.Mkdir(artifacts, 0700); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(w2a1Random(t, 24))
	t.Setenv("FILE_STORAGE_DIR", parent)
	t.Setenv("FILE_HTTP_HOST", "")
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", hex.EncodeToString(w2a1Random(t, 32)))
	f := seedPhase1Browser(t, db, pg, password, parent)
	path := func(zone, site string) string {
		return store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: zone}, {Key: f.LabelKey, Value: site}})
	}
	rig := &w2a1SetupRig{db: db, pg: pg, users: f.Users, password: password,
		org: path("东区", "A"), otherOrg: path("西区", "B"), correctionOrg: path("备用区", "A"), labelKey: f.LabelKey}
	rig.androidBytes = []byte("approved synthetic APK fixture bytes")
	rig.kit = rig.addKit(t, artifacts, "windows", "A", "本地合成装机套件.zip", []byte("private synthetic Windows bundle"))
	rig.otherKit = rig.addKit(t, artifacts, "windows", "B", "跨范围合成套件.zip", []byte("private synthetic other bundle"))
	rig.androidKit = rig.addKit(t, artifacts, "android", "A", "本地合成 Android 装机套件.apk", rig.androidBytes)
	setup, err := store.NewSetupStore(pg, store.SetupStoreConfig{
		PepperID: "fixture-a", Pepper: w2a1Random(t, 32), SessionKey: w2a1Random(t, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer(pg, NewConnectionManager(), "")
	server.EnableUnifiedDashboard()
	kitPublicKey, kitSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rig.kitSigner = kitSigner
	rig.setup = setup
	rig.origin = httptest.NewUnstartedServer(server.WithRecoveryNavigation(AuthMiddleware(SetupRouter(server), pg)))
	origin := "https://" + rig.origin.Listener.Addr().String()
	if err := server.EnableSetup(setup, SetupHTTPConfig{Origin: origin, ArtifactRoot: artifacts,
		GRPCAddress: "127.0.0.1:9443", GRPCServerName: "127.0.0.1", TrustedKitSigner: kitPublicKey}); err != nil {
		t.Fatal(err)
	}
	rig.origin.StartTLS()
	t.Cleanup(rig.origin.Close)
	return rig
}

func (f *w2a1SetupRig) addKit(t *testing.T, dirname, platform, label, name string, data []byte) string {
	t.Helper()
	id := uuid.NewString()
	file := filepath.Join(dirname, id+filepath.Ext(name))
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	typeName := "system"
	if platform == "android" {
		typeName = "apk"
	}
	w1aPGExec(t, f.db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,
		owner_user_id,purpose,platform,artifact_version,setup_only)
		VALUES($1,$2,$3,$4,$5,$6,'restricted',$7,$8,$9,'installer_bundle',$10,'1.0.0',true)`,
		id, name, len(data), typeName, fmt.Sprintf("%x", sha256.Sum256(data)), file, f.labelKey, label, f.users["admin"], platform)
	return id
}

func (f *w2a1SetupRig) cookie(t *testing.T, role string) *http.Cookie {
	t.Helper()
	server := NewServer(f.pg, nil, "")
	server.EnableUnifiedDashboard()
	return w1aPGLogin(t, server.WithRecoveryNavigation(AuthMiddleware(SetupRouter(server), f.pg)), f.users[role], f.password)
}

func (f *w2a1SetupRig) request(ctx context.Context, method, path string, input any, cookie *http.Cookie, bearer string) (int, []byte, error) {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.origin.URL+path, body)
	if err != nil {
		return 0, nil, err
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if cookie != nil || path == "/setup/api/redeem" {
		req.Header.Set("Origin", f.origin.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	reply, err := f.origin.Client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer reply.Body.Close()
	b, err := io.ReadAll(io.LimitReader(reply.Body, 1024<<10))
	return reply.StatusCode, b, err
}

func (f *w2a1SetupRig) expect(t *testing.T, method, path string, input any, cookie *http.Cookie, bearer string, want int, out any) []byte {
	t.Helper()
	got, body, err := f.request(t.Context(), method, path, input, cookie, bearer)
	if err != nil || got != want {
		t.Fatalf("%s %s status %d, want %d: %v", method, path, got, want, err)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatal(err)
		}
	}
	return body
}

type w2a1RedeemView struct {
	setupSessionView
	ReadToken     string `json:"read_token"`
	ArtifactToken string `json:"artifact_token"`
	HandoffToken  string `json:"handoff_token"`
	PairingTicket string `json:"pairing_ticket"`
}

func (f *w2a1SetupRig) issue(t *testing.T, cookie *http.Cookie, organization, kit, approval string) store.SetupCode {
	t.Helper()
	var c store.SetupCode
	f.expect(t, "POST", setupManagementPath+"/codes", store.SetupIssue{OrgNodeID: organization, KitMode: "single", ApprovalMode: approval, FileID: kit, MaxUses: 10}, cookie, "", 201, &c)
	return c
}

func (f *w2a1SetupRig) redeem(t *testing.T, code, platform string) w2a1RedeemView {
	t.Helper()
	var r w2a1RedeemView
	f.expect(t, "POST", "/setup/api/redeem", store.SetupRedeem{RequestID: uuid.NewString(), Code: code, Platform: platform}, nil, "", 201, &r)
	if r.SessionID == "" || r.ReadToken == "" || r.Kit == nil {
		t.Fatal("redemption did not supply the scoped installation receipt")
	}
	return r
}

func (f *w2a1SetupRig) grpc(t *testing.T, secure bool, trustedName string) *grpc.ClientConn {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var opts []grpc.ServerOption
	var transport credentials.TransportCredentials = insecure.NewCredentials()
	if secure {
		opts = append(opts, grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS12, Certificates: f.origin.TLS.Certificates,
		})))
		roots := x509.NewCertPool()
		roots.AddCert(f.origin.Certificate())
		transport = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: trustedName})
	}
	opts = append(opts, SetupGRPCOptions(f.pg, f.setup, secure)...)
	server := grpc.NewServer(opts...)
	RegisterServices(server, f.pg, NewConnectionManager())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(transport))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func w2a1EnrollRequest(h setupHandoffView, platform, id, code string) *v1.EnrollRequest {
	now := time.Now().UTC().Truncate(time.Second)
	nonce := uuid.NewString()
	return &v1.EnrollRequest{
		DeviceId: id, InstallerKeyId: h.InstallerKeyID, Platform: platform, ShortCode: code,
		HardwareFingerprintHash: fmt.Sprintf("%x", sha256.Sum256([]byte(id))),
		Nonce:                   nonce, TimestampUnixSeconds: now.Unix(),
		InstallerKeyProof: store.InstallerKeyProof(h.InstallerKey, id, nonce, now),
	}
}

func (f *w2a1SetupRig) reportInstalled(t *testing.T, r w2a1RedeemView, h setupHandoffView) {
	t.Helper()
	for _, step := range []struct{ stage, token string }{{"verify", h.VerifyToken}, {"install", h.InstallToken}} {
		f.expect(t, "POST", "/setup/api/report/"+r.SessionID,
			store.SetupReport{EventID: uuid.NewString(), Stage: step.stage, BundleSHA256: r.Kit.SHA256}, nil, step.token, 200, nil)
	}
}

func TestP2W2a1SetupAndroidPairAndTLSFirstHeartbeat(t *testing.T) {
	rig := newW2a1SetupRig(t, "w2a1_pair_tls")
	admin := rig.cookie(t, "admin")
	op := rig.cookie(t, "operator")
	viewer := rig.cookie(t, "viewer")
	noScope := rig.cookie(t, "profileOnly")
	rig.expect(t, "GET", setupManagementPath+"/sessions", nil, noScope, "", 403, nil)
	rig.expect(t, "GET", setupManagementPath+"/sessions", nil, nil, hex.EncodeToString(w2a1Random(t, 32)), 401, nil)
	rig.expect(t, "POST", setupManagementPath+"/codes", store.SetupIssue{OrgNodeID: rig.org, KitMode: "single", ApprovalMode: "auto", FileID: rig.androidKit, MaxUses: 10}, op, "", 403, nil)
	rig.expect(t, "POST", setupManagementPath+"/codes", store.SetupIssue{}, viewer, "", 403, nil)
	issued := rig.issue(t, admin, rig.org, rig.androidKit, "auto")
	a := rig.redeem(t, issued.Code, "android")
	b := rig.redeem(t, issued.Code, "android")
	if a.SessionID == b.SessionID || a.PairingTicket == b.PairingTicket {
		t.Fatal("concurrent setup receipts did not receive distinct identities")
	}
	for _, r := range []w2a1RedeemView{a, b} {
		body := rig.expect(t, "POST", "/setup/api/artifact", map[string]string{"install_session_id": r.SessionID}, nil, r.ArtifactToken, 200, nil)
		if !bytes.Equal(body, rig.androidBytes) {
			t.Fatal("setup did not stream the approved frozen APK")
		}
	}
	in := store.SetupPair{SessionID: a.SessionID, Code: issued.Code, APKSHA256: a.Kit.SHA256}
	rig.expect(t, "POST", "/setup/api/android/pair", in, nil, b.PairingTicket, 404, nil)
	var wg sync.WaitGroup
	type result struct {
		got int
		h   setupHandoffView
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		wg.Go(func() {
			got, body, err := rig.request(t.Context(), "POST", "/setup/api/android/pair", in, nil, a.PairingTicket)
			var handoff setupHandoffView
			if got == 200 && err == nil {
				err = json.Unmarshal(body, &handoff)
			}
			results <- result{got, handoff, err}
		})
	}
	wg.Wait()
	close(results)
	var material setupHandoffView
	wins := 0
	for r := range results {
		if r.err != nil || r.got != 200 && r.got != 404 {
			t.Fatalf("pairing conflict produced %d: %v", r.got, r.err)
		}
		if r.got == 200 {
			wins++
			material = r.h
		}
	}
	if wins != 1 || material.InstallerKeyID == "" || material.InstallerKey == "" || !material.UseTLS || material.BundleSHA256 != a.Kit.SHA256 {
		t.Fatal("same-ticket claim did not publish exactly one valid TLS setup receipt")
	}
	rig.reportInstalled(t, a, material)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	deviceID := "w2a1-android-" + uuid.NewString()
	creds := w2a1EnrollRequest(material, "android", deviceID, "489923")
	plain := v1.NewDeviceServiceClient(rig.grpc(t, false, ""))
	if _, err := plain.Enroll(ctx, creds); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("plaintext enrolled protected setup device: %v", err)
	}
	if _, err := plain.Heartbeat(ctx, &v1.HeartbeatRequest{DeviceId: "non-setup-legacy-fixture"}); err != nil {
		t.Fatalf("historical plaintext compatibility failed: %v", err)
	}
	wrongName := v1.NewDeviceServiceClient(rig.grpc(t, true, "wrong-name.invalid"))
	if _, err := wrongName.Heartbeat(ctx, &v1.HeartbeatRequest{DeviceId: deviceID}); status.Code(err) != codes.Unavailable {
		t.Fatalf("wrong server certificate name was accepted or misclassified: %v", err)
	}
	tlsClient := v1.NewDeviceServiceClient(rig.grpc(t, true, "127.0.0.1"))
	active, err := tlsClient.Enroll(ctx, creds)
	if err != nil || active.GetStatus() != v1.EnrollmentStatus_ENROLLMENT_STATUS_ACTIVE || active.GetDeviceToken() == "" {
		t.Fatalf("authorized TLS auto enrollment failed: %v", err)
	}
	w1aPGAssert(t, rig.db, "registration must not be a heartbeat", `SELECT stage='pending' AND approved_at IS NOT NULL AND first_heartbeat_at IS NULL
	  FROM fleet.setup_install_sessions WHERE install_session_id=$1`, a.SessionID)
	heartbeat := &v1.HeartbeatRequest{DeviceId: deviceID}
	wrong := metadata.AppendToOutgoingContext(ctx, deviceIDMetadataKey, deviceID, deviceTokenMetadataKey, "bad-fixture")
	if _, err := tlsClient.Heartbeat(wrong, heartbeat); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad heartbeat credential accepted: %v", err)
	}
	authenticated := metadata.AppendToOutgoingContext(ctx, deviceIDMetadataKey, deviceID, deviceTokenMetadataKey, active.GetDeviceToken())
	if _, err := plain.Heartbeat(authenticated, heartbeat); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("protected device heartbeat accepted on plaintext: %v", err)
	}
	for range 2 {
		if _, err := tlsClient.Heartbeat(authenticated, heartbeat); err != nil {
			t.Fatalf("valid TLS device heartbeat failed: %v", err)
		}
	}
	w1aPGAssert(t, rig.db, "one authenticated post-approval heartbeat advances completion", `SELECT stage='complete' AND first_heartbeat_at>approved_at
	  FROM fleet.setup_install_sessions WHERE install_session_id=$1`, a.SessionID)
	rig.expect(t, "GET", "/setup/api/status/"+a.SessionID, nil, nil, b.ReadToken, 404, nil)
	var view struct {
		Session setupSessionView `json:"session"`
	}
	body := rig.expect(t, "GET", "/setup/api/status/"+a.SessionID, nil, nil, a.ReadToken, 200, &view)
	if view.Session.Stage != "complete" || bytes.Contains(body, []byte(active.GetDeviceToken())) || view.Session.OrgNodeID != "" {
		t.Fatal("public status failed verified completion or minimal projection")
	}
}
