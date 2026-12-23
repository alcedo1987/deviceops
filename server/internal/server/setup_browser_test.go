//go:build integration

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestP2W2a1SetupFourViewportBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_SETUP_BROWSER") != "1" {
		t.Skip("set DEVICEOPS_TEST_SETUP_BROWSER=1 for the isolated PostgreSQL and Chrome setup matrix")
	}
	var rig *w2a1SetupRig
	if os.Getenv("DEVICEOPS_BATCH0_FIXTURE_DSN") != "" {
		rig = newW2a1SetupRigForDatabase(t, pgtest.Open(t))
	} else {
		rig = newW2a1SetupRig(t, "w2a1_setup_browser")
	}
	admin := rig.cookie(t, "admin")
	visibleCode := rig.issue(t, admin, rig.org, rig.kit, "manual")
	hiddenCode := rig.issue(t, admin, rig.otherOrg, rig.otherKit, "manual")
	hidden := rig.redeem(t, hiddenCode.Code, "windows")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	tlsClient := v1.NewDeviceServiceClient(rig.grpc(t, true, "127.0.0.1"))
	pendingSession := func(shortCode string) string {
		visible := rig.redeem(t, visibleCode.Code, "windows")
		var material setupHandoffView
		body := map[string]string{"install_session_id": visible.SessionID}
		rig.expect(t, http.MethodPost, "/setup/api/handoff", body, nil, visible.HandoffToken, 200, &material)
		rig.expect(t, http.MethodPost, "/setup/api/artifact", body, nil, material.ArtifactToken, 200, nil)
		rig.reportInstalled(t, visible, material)
		deviceID := "w2a1-browser-" + uuid.NewString()
		pending, err := tlsClient.Enroll(ctx, w2a1EnrollRequest(material, "windows", deviceID, shortCode))
		if err != nil || pending.GetStatus() != v1.EnrollmentStatus_ENROLLMENT_STATUS_PENDING {
			t.Fatalf("could not seed a pending setup session through TLS gRPC: %v", err)
		}
		return visible.SessionID
	}
	deviceShortCode := "521488"
	visible := pendingSession(deviceShortCode)
	batchA, batchB := pendingSession("521489"), pendingSession("521490")
	var upload bytes.Buffer
	archive := zip.NewWriter(&upload)
	entry, err := archive.Create("fixture.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, "Isolated signed setup fixture"); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	version := "2.0.0"
	digest := fmt.Sprintf("%x", sha256.Sum256(upload.Bytes()))
	signature := ed25519.Sign(rig.kitSigner, setupKitSignatureMessage("windows", version, digest))
	share := dashboardShareTokenPrefix + hex.EncodeToString(w2a1Random(t, 32))
	if err := rig.pg.CreateToken(store.AuthToken{TokenHash: hashDashboardShareToken(share), UserID: rig.users["admin"],
		ExpiresAt: time.Now().Add(time.Hour), ShareScope: &store.ShareScope{Path: "/dashboard", Global: true}}); err != nil {
		t.Fatal(err)
	}
	service := hex.EncodeToString(w2a1Random(t, 32))
	user := store.User{ID: "w2a1-fixture-service", Username: "w2a1-fixture-service", PasswordHash: "unusable-fixture",
		Role: "viewer", PrincipalKind: store.PrincipalService, ServiceTarget: "w2a1-synthetic", ScopeMode: store.ScopeRestricted}
	if err := rig.pg.CreateUser(user); err != nil {
		t.Fatal(err)
	}
	if err := rig.pg.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(service), UserID: user.ID,
		ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	noScope := rig.cookie(t, "profileOnly")
	manifest, err := json.Marshal(map[string]any{
		"origin": rig.origin.URL, "users": rig.users, "password": rig.password, "ignoreFixtureTLSErrors": true,
		"labelKey": rig.labelKey, "allowedOrgLabel": "东区", "hiddenOrgLabel": "西区",
		"allowedSessionID": visible, "hiddenSessionID": hidden.SessionID,
		"pendingSessionID": visible, "pendingShortCode": deviceShortCode,
		"overrideOrgLabel": "备用区", "allowedOrgID": rig.org, "hiddenOrgID": rig.otherOrg,
		"overrideOrgID": rig.correctionOrg,
		"forbiddenCookies": []map[string]any{
			{"kind": "share", "name": dashboardCookieName, "value": share, "expect": 401},
			{"kind": "service", "name": dashboardAuthCookieName, "value": service, "expect": 401},
			{"kind": "noScope", "name": noScope.Name, "value": noScope.Value, "expect": 403},
		},
		"batch": []map[string]string{{"id": batchA, "shortCode": "521489"}, {"id": batchB, "shortCode": "521490"}},
		"upload": map[string]string{
			"name": "w2a1-approved-upload.zip", "version": version, "bytes": base64.StdEncoding.EncodeToString(upload.Bytes()),
			"signature": base64.RawURLEncoding.EncodeToString(signature),
		},
		"androidKitBytesBase64": base64.StdEncoding.EncodeToString(rig.androidBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/setup.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(key); ok {
			command.Env = append(command.Env, key+"="+value)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_SETUP_BROWSER_FIXTURE="+string(manifest))
	output, err := command.CombinedOutput()
	for _, secret := range []string{rig.password, share, service, noScope.Value} {
		output = bytes.ReplaceAll(output, []byte(secret), []byte("[redacted]"))
	}
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
	w1aPGAssert(t, rig.db, "real browser upload, approval, and setup audits", `SELECT
		(SELECT count(*) FROM fleet.setup_codes) > 2 AND (SELECT count(*) FROM fleet.setup_install_sessions) > 2
		AND (SELECT count(*) FROM fleet.setup_install_sessions WHERE install_session_id IN ($1,$2,$3)
			AND stage='pending' AND approved_at IS NOT NULL AND first_heartbeat_at IS NULL)=3
		AND (SELECT count(*) FROM fleet.setup_audit WHERE install_session_id IN ($1,$2,$3) AND event_type='approved')=3
		AND EXISTS(SELECT 1 FROM delivery.files WHERE setup_only AND sha256=$4)`, visible, batchA, batchB, digest)
}
