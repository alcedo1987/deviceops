//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestOTAFixtureCarrierMutualTLSPG(t *testing.T) {
	db := pgtest.Open(t)
	pg := store.NewPGStore(db)
	const deviceID = "ota-carrier-synthetic"
	const issuer = "ota-fixture-issuer"
	token := strings.Repeat("a", 64)
	tokenDigest := sha256.Sum256([]byte(token))
	profile := uuid.NewString()
	ca, key := w1cFixtureCA(t, 600)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	gateway := w1cFixtureLeaf(t, ca, key, 601, "")
	clientLeaf := w1cFixtureLeaf(t, ca, key, 602, deviceID)
	otherLeaf := w1cFixtureLeaf(t, ca, key, 603, deviceID)
	certDigest := sha256.Sum256(clientLeaf.Certificate[0])
	if err := pg.CreateInstallerKey(t.Context(), store.EnrollmentInstallerKey{ID: issuer,
		SecretHash: store.HashInstallerKey("ota-carrier-synthetic-only"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,
		platform,os_arch,capabilities,capabilities_received_at,token)
		VALUES ($1,'Synthetic','','','online',now(),'1.0','{}',now(),'{}','linux','x86_64',
			'{"protoVersion":1,"supportedFeatures":["ota_v1"]}',now(),$2)`, deviceID, token)
	w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,
		device_token,platform,approved_at) VALUES($1,'ota-fixture-hardware',$2,'active','913417',$3,'linux',now())`, deviceID, issuer, token)
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_profiles(profile_id,revision,platform,arch,model_code,hw_revision,adapter_code,
		native_recovery,required_free_bytes,requires_external_power,min_release_seq,policy_digest)
		VALUES($1,1,'linux','x86_64','fixture','r1','fixture_v1','NONE',1024,false,1,decode(repeat('aa',32),'hex'))`, profile)
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_fixture_devices(device_id,profile_id,profile_revision,enrollment_id,enrollment_approved_at,
		enrollment_token_sha256,installed_version,boot_ref,observed_at,free_bytes,externally_powered,is_idle,certificate_sha256)
		SELECT device_id,$2,1,id,approved_at,$3,'1.0',decode(repeat('aa',32),'hex'),now(),4096,true,true,$4
		FROM fleet.device_enrollments WHERE device_id=$1`, deviceID, profile, tokenDigest[:], certDigest[:])
	srv := NewServer(pg, nil, "")
	closeObjects, err := srv.EnableFixtureOTA(t.TempDir()+"/objects", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeObjects)
	handler, stop, err := srv.NewFixtureOTACarrier()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{gateway}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(func() { stop(); server.Close() })
	otaVersion := uint32(1)
	exercise := func(cert tls.Certificate, auth string, request *v1.CommandStreamRequest, expected codes.Code) {
		t.Helper()
		cc, err := grpc.NewClient(server.Listener.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(
			&tls.Config{ServerName: w1cFixtureName, RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})))
		if err != nil {
			t.Fatal(err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		ctx = metadata.AppendToOutgoingContext(ctx, deviceIDMetadataKey, deviceID, deviceTokenMetadataKey, auth)
		stream, err := v1.NewOTAServiceClient(cc).OTACommandStream(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		headers, err := stream.Header()
		if expected == codes.OK {
			if err != nil || len(headers.Get(otaLeaseHeader)) != 1 {
				t.Fatalf("unable to negotiate fixture lease: %v", err)
			}
			return
		}
		// grpc-go can expose a trailers-only rejection through Recv rather than Header.
		if err == nil {
			_, err = stream.Recv()
		}
		if status.Code(err) != expected || len(headers.Get(otaLeaseHeader)) != 0 {
			t.Fatalf("expected %s without lease, got %v", expected, err)
		}
	}
	good := &v1.CommandStreamRequest{DeviceId: deviceID, OtaVersion: &otaVersion}
	exercise(otherLeaf, token, good, codes.Unauthenticated)
	exercise(clientLeaf, strings.Repeat("b", 64), good, codes.Unauthenticated)
	exercise(clientLeaf, token, &v1.CommandStreamRequest{DeviceId: deviceID, OtaVersion: &otaVersion,
		TerminalConfigVersion: &otaVersion}, codes.InvalidArgument)
	exercise(clientLeaf, token, good, codes.OK)
	w1aPGAssert(t, db, "rejected negotiation never writes outbox or audit",
		`SELECT NOT EXISTS (SELECT FROM delivery.terminal_ota_outbox) AND NOT EXISTS (SELECT FROM delivery.terminal_ota_audit)`)
}

func TestOTAArtifactPublishHTTPPG(t *testing.T) {
	db := pgtest.Open(t, "timezone=Asia/Shanghai")
	w1aPGAssert(t, db, "non-UTC fixture", `SELECT current_setting('TimeZone')='Asia/Shanghai'`)
	pg := store.NewPGStore(db)
	const actor, ordinary = "fixture-ota-publisher", "fixture-ota-legacy-admin"
	const password = "synthetic-only-unused-password-hash"
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-fixture-administrator")
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	cookies := map[string]*http.Cookie{}
	for _, id := range []string{actor, ordinary} {
		if err := pg.CreateUser(store.User{ID: id, Username: id, Role: "admin", ScopeMode: store.ScopeGlobal, PasswordHash: password}); err != nil {
			t.Fatal(err)
		}
		key := sha256.Sum256([]byte(id))
		raw := hex.EncodeToString(key[:])
		if err := pg.CreateHumanLoginToken(t.Context(), store.AuthToken{TokenHash: hashDashboardAuthToken(raw), UserID: id,
			ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, password); err != nil {
			t.Fatal(err)
		}
		cookies[id] = &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
	}
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES ('ota-upload-synthetic','Synthetic','','','offline',now(),'1.0','{}',now(),'{}')`)
	role := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'fixture OTA parcel publisher')`, role)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, actor, role)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		VALUES($1,'device.read'),($1,'ota.read'),($1,'ota.artifact.publish'),($1,'ota.artifact.revoke'),($1,'ota.job.preview')`, role)
	now := time.Now().UTC()
	blob := []byte(otaFixtureHeader + "offline fixture payload")
	m, trust, _, _ := otaArtifactFixture(t, blob)
	m.ValidFromMS, m.ValidUntilMS = now.Add(-time.Minute).UnixMilli(), now.Add(time.Minute).UnixMilli()
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_signers(environment,key_id,public_key,valid_from,valid_until)
		VALUES('fixture',$1,$2,$3,$4)`, trust.KeyID, trust.PublicKey, now.Add(-time.Hour), now.Add(time.Hour))
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_profiles(profile_id,revision,platform,arch,model_code,hw_revision,adapter_code,
		native_recovery,required_free_bytes,requires_external_power,min_release_seq,policy_digest)
		VALUES($1,1,$2,$3,$4,$5,'fixture_v1','NONE',1024,false,9,decode(repeat('aa',32),'hex'))`,
		m.ProfileID, m.Platform, m.Arch, m.Model, m.HardwareRevision)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sign := func(d otaManifest) ([]byte, []byte) {
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return raw, ed25519.Sign(key, append([]byte(otaManifestDomain), raw...))
	}
	manifest, signature := sign(m)
	srv := NewServer(pg, nil, w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	cleanup, err := srv.EnableFixtureOTA(t.TempDir()+"/objects", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	send := func(method, path, who, idem, ct, body string, want int) []byte {
		t.Helper()
		r := w1aPGRequest(method, path, body, cookies[who])
		if method == http.MethodPost {
			r.Header.Set("Content-Type", ct)
			if idem != "" {
				r.Header.Set("Idempotency-Key", idem)
			}
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Origin", w1aPGOrigin)
		}
		w := w1aPGServe(h, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("OTA %s HTTP status %d, expected %d: %s", path, w.Code, want, w.Body)
		}
		return w.Body.Bytes()
	}
	upload := func(who, idem string, manifest, signature, contents []byte, tail string, want int) []byte {
		t.Helper()
		var body bytes.Buffer
		multi := multipart.NewWriter(&body)
		for _, v := range []struct {
			name  string
			bytes []byte
		}{{"manifest", manifest}, {"signature", signature}, {"blob", contents}} {
			part, err := multi.CreateFormFile(v.name, v.name+".fixture")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write(v.bytes); err != nil {
				t.Fatal(err)
			}
		}
		if err := multi.Close(); err != nil {
			t.Fatal(err)
		}
		body.WriteString(tail)
		return send(http.MethodPost, otaManagementPath+"/artifacts", who, idem, multi.FormDataContentType(), body.String(), want)
	}
	upload(ordinary, uuid.NewString(), manifest, signature, blob, "", 403)
	bad := bytes.Clone(signature)
	bad[0] ^= 1
	upload(actor, uuid.NewString(), manifest, bad, blob, "", 503)
	upload(actor, uuid.NewString(), append(bytes.Clone(manifest), '\n'), signature, blob, "", 400)
	upload(actor, uuid.NewString(), manifest, signature, blob[:len(blob)-1], "", 400)
	upload(actor, uuid.NewString(), manifest, signature, blob, "extra", 400)
	w1aPGAssert(t, db, "rejected upload leaves no durable artifacts", `SELECT NOT EXISTS(SELECT FROM delivery.files WHERE purpose='ota_firmware')
		AND NOT EXISTS(SELECT FROM delivery.terminal_ota_artifacts) AND NOT EXISTS(SELECT FROM delivery.terminal_ota_outbox)`)
	idem := uuid.NewString()
	a := upload(actor, idem, manifest, signature, blob, "", 201)
	if b := upload(actor, idem, manifest, signature, blob, "", 201); !bytes.Equal(a, b) {
		t.Fatal("signed upload replay changed its reply")
	}
	m.ReleaseSequence++
	changed, signed := sign(m)
	upload(actor, idem, changed, signed, blob, "", 409)
	w1aPGAssert(t, db, "idempotency leaves one artifact and audit", `SELECT (SELECT count(*) FROM delivery.terminal_ota_artifacts)=1
		AND (SELECT count(*) FROM delivery.terminal_ota_idempotency)=1 AND (SELECT count(*) FROM delivery.terminal_ota_audit)=1`)

	const fixtureQuota = 100
	for i := 1; i < fixtureQuota; i++ {
		fill := m
		fill.ArtifactID = uuid.NewString()
		raw, sig := sign(fill)
		upload(actor, uuid.NewString(), raw, sig, blob, "", 201)
	}
	if replay := upload(actor, idem, manifest, signature, blob, "", 201); !bytes.Equal(a, replay) {
		t.Fatal("signed upload replay changed its reply at full quota")
	}
	upload(actor, idem, changed, signed, blob, "", 409)
	tampered := bytes.Clone(blob)
	tampered[len(tampered)-1] ^= 1
	upload(actor, idem, manifest, signature, tampered, "", 400)
	excess := m
	excess.ArtifactID = uuid.NewString()
	raw, sig := sign(excess)
	upload(actor, uuid.NewString(), raw, sig, blob, "", 409)
	w1aPGAssert(t, db, "full quota replay and rejection leave rows unchanged",
		`SELECT (SELECT count(*) FROM delivery.terminal_ota_artifacts)=$1
		AND (SELECT count(*) FROM delivery.terminal_ota_idempotency)=$1 AND (SELECT count(*) FROM delivery.terminal_ota_audit)=$1`, fixtureQuota)
	t.Log("full quota: same request 201, digest conflict 409, tampered blob 400, new upload 409")

	path := otaManagementPath + "/artifacts/" + otaTestArtifactID
	var detail map[string]any
	if err := json.Unmarshal(send(http.MethodGet, path, actor, "", "", "", 200), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["trust_state"] != "verified" || detail["signature"] != nil || detail["object_id"] != nil {
		t.Fatalf("unsafe OTA view: %v", detail)
	}
	zone, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	local := now.In(zone)
	body, err := json.Marshal(map[string]any{"file_id": otaTestArtifactID, "device_ids": []string{"ota-upload-synthetic"},
		"window_start": local.Add(-time.Minute).Format(time.RFC3339), "window_end": local.Add(2 * time.Minute).Format(time.RFC3339),
		"iana_zone": "Asia/Shanghai", "batch_size": 1})
	if err != nil {
		t.Fatal(err)
	}
	var preview map[string]any
	if err := json.Unmarshal(send(http.MethodPost, otaManagementPath+"/jobs/preview", actor, "",
		"application/json", string(body), 200), &preview); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"window_start", "window_end"} {
		value, _ := preview[field].(string)
		if _, err := time.Parse(time.RFC3339, value); err != nil || !strings.HasSuffix(value, "Z") {
			t.Fatalf("preview %s is not RFC3339 UTC: %q", field, value)
		}
	}
	out := send(http.MethodPost, path+"/revoke", actor, uuid.NewString(), "application/json",
		`{"expected_row_version":"1","reason_code":"TRUST_REVOKED"}`, 200)
	if !strings.Contains(string(out), `"trust_state":"revoked"`) {
		t.Fatalf("signed fixture did not revoke: %s", out)
	}
}
