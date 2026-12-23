//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type step5COTACase struct {
	Mode, NativeDevice, AgentDevice, Thread string
}

func TestOperationReviewStep5COTAChromePG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated Step 5C Chrome")
	}
	db := pgtest.Open(t)
	app, _ := jarvisBuddyTestPools(t, db)
	pg := store.NewPGStore(app)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEVICEOPS_OPERATION_PREVIEW_KEY", hex.EncodeToString(key[:]))
	password := "Synthetic-Step5C-OTA-Only"
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", password)
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	const maker, checker = "5c-ota-maker", "5c-ota-checker"
	for _, id := range []string{maker, checker} {
		if err := pg.CreateUser(store.User{ID: id, Username: id, PasswordHash: string(hash), Role: "viewer"}); err != nil {
			t.Fatal(err)
		}
	}
	grantJarvisFixtureRole(t, db, maker, "", "", "device.read", "file.read", "ota.read", "ota.artifact.publish", "ota.job.preview",
		"ota.job.create", "ota.stop", "ota.apply.request", "operation.ota_upgrade.draft.create", "agent.thread.read", "agent.thread.write",
		"agent.action_draft.read", "agent.action_draft.create", "agent.action_draft.confirm")
	grantJarvisFixtureRole(t, db, checker, "", "", "device.read", "file.read", "ota.read",
		"operation.ota_upgrade.review.decide", "ota.apply.approve", "agent.action_draft.approve")

	root := filepath.Join(t.TempDir(), "objects")
	handlers := []http.Handler{}
	for range 2 {
		s := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
		s.EnableUnifiedDashboard()
		s.EnableJarvisAgentChat()
		stop, err := s.EnableFixtureOTA(root, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		s.StartRBACAuthorityEvents(t.Context())
		handlers = append(handlers, s.WithRecoveryNavigation(AuthMiddleware(SetupRouter(s), pg)))
	}
	cookie := w1aPGLogin(t, handlers[0], maker, password)

	blob := []byte(otaFixtureHeader + "slice 5C synthetic OTA")
	m, trust, _, _ := otaArtifactFixture(t, blob)
	now := time.Now().UTC()
	m.ValidFromMS, m.ValidUntilMS = now.Add(-time.Minute).UnixMilli(), now.Add(time.Hour).UnixMilli()
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_signers(environment,key_id,public_key,valid_from,valid_until)
		VALUES('fixture',$1,$2,$3,$4)`, trust.KeyID, trust.PublicKey, now.Add(-time.Hour), now.Add(2*time.Hour))
	w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_profiles(profile_id,revision,platform,arch,model_code,hw_revision,adapter_code,
		native_recovery,required_free_bytes,requires_external_power,min_release_seq,policy_digest)
		VALUES($1,1,$2,$3,$4,$5,'fixture_v1','NONE',1024,false,9,decode(repeat('aa',32),'hex'))`,
		m.ProfileID, m.Platform, m.Arch, m.Model, m.HardwareRevision)
	raw, _ := json.Marshal(m)
	signing := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	sig := ed25519.Sign(signing, append([]byte(otaManifestDomain), raw...))
	var body bytes.Buffer
	multi := multipart.NewWriter(&body)
	for _, part := range []struct {
		name string
		data []byte
	}{{"manifest", raw}, {"signature", sig}, {"blob", blob}} {
		out, err := multi.CreateFormFile(part.name, part.name+".fixture")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = out.Write(part.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := multi.Close(); err != nil {
		t.Fatal(err)
	}
	r := w1aPGRequest(http.MethodPost, otaManagementPath+"/artifacts", body.String(), cookie)
	r.Header.Set("Content-Type", multi.FormDataContentType())
	r.Header.Set("Idempotency-Key", uuid.NewString())
	w1aPGExpect(t, handlers[0], r, 201)

	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('step5c-ota-fixture','synthetic')`)
	start, end := now.Add(-time.Minute).Truncate(time.Minute), now.Add(20*time.Minute).Truncate(time.Minute)
	var cases []step5COTACase
	var peers []store.OTADevicePeer
	for i, mode := range []string{"dual_review", "self_confirm", "direct"} {
		c := step5COTACase{Mode: mode, NativeDevice: fmt.Sprintf("step5c-ota-ui-native-%d", i),
			AgentDevice: fmt.Sprintf("step5c-ota-ui-agent-%d", i), Thread: uuid.NewString()}
		for j, deviceID := range []string{c.NativeDevice, c.AgentDevice} {
			token := strings.Repeat("a", 64)
			digest := sha256.Sum256([]byte(token))
			cert := sha256.Sum256([]byte("synthetic cert " + deviceID))
			w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,
				platform,os_arch,capabilities,capabilities_received_at,token)
				VALUES ($1,'Synthetic','','','online',now(),'1.0','{}',now(),'{}','linux','arm64',
					'{"protoVersion":1,"supportedFeatures":["ota_v1"]}',now(),$2)`, deviceID, token)
			w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,
				device_token,platform,approved_at) VALUES($1,$1,'step5c-ota-fixture','active',$2,$3,'linux',now())`,
				deviceID, fmt.Sprintf("5c%03d", 2*i+j), token)
			w1aPGExec(t, db, `INSERT INTO delivery.terminal_ota_fixture_devices(device_id,profile_id,profile_revision,enrollment_id,enrollment_approved_at,
				enrollment_token_sha256,installed_version,boot_ref,observed_at,free_bytes,externally_powered,is_idle,certificate_sha256)
				SELECT device_id,$2,1,id,approved_at,$3,'1.0',decode(repeat('aa',32),'hex'),now(),4096,true,true,$4
				FROM fleet.device_enrollments WHERE device_id=$1`, deviceID, m.ProfileID, digest[:], cert[:])
			peers = append(peers, store.OTADevicePeer{DeviceID: deviceID, TokenSHA256: digest, CertificateSHA256: cert,
				LeaseEpoch: 100, StreamSHA256: sha256.Sum256([]byte("synthetic stream " + deviceID)), Fixture: true})
		}
		preview, err := pg.PreviewOTAJob(store.WithOTADashboardSession(t.Context(), hashDashboardAuthToken(cookie.Value)), maker,
			store.OTAJobInput{ArtifactID: m.ArtifactID, DeviceIDs: []string{c.AgentDevice},
				WindowStart: start, WindowEnd: end, IANATimeZone: "UTC", BatchSize: 1})
		if err != nil {
			t.Fatal(err)
		}
		candidate, _ := json.Marshal(map[string]any{"operation_candidate": map[string]any{
			"verb": "ota.stage", "object_id": m.ArtifactID, "device_ids": []string{c.AgentDevice},
			"input": map[string]any{"file_id": m.ArtifactID, "window_start": start.Format(time.RFC3339),
				"window_end": end.Format(time.RFC3339), "iana_zone": "UTC", "batch_size": 1,
				"preview_sha256": hex.EncodeToString(preview.PreviewDigest[:])},
		}})
		w1aPGExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
			SELECT $1,id,created_at,gen_random_uuid(),sha256('fixture'::bytea),2 FROM iam.users WHERE id=$2`, c.Thread, maker)
		w1aPGExec(t, db, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,status,result_payload,actor_authz_version,completed_at)
			VALUES(gen_random_uuid(),$1,1,gen_random_uuid(),sha256('fixture'::bytea),'ops_run','completed',$2::jsonb,1,clock_timestamp())`, c.Thread, string(candidate))
		cases = append(cases, c)
	}

	makerServer := httptest.NewServer(handlers[0])
	defer makerServer.Close()
	reviewerServer := httptest.NewServer(handlers[1])
	defer reviewerServer.Close()
	fixture := map[string]any{"makerOrigin": makerServer.URL, "reviewerOrigin": reviewerServer.URL,
		"cases": cases, "start": start.Format("2006-01-02T15:04"), "end": end.Format("2006-01-02T15:04")}
	run := func() {
		t.Helper()
		raw, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/operation-review-step5c-ota.spec.mjs")
		for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
			if v, ok := os.LookupEnv(name); ok {
				cmd.Env = append(cmd.Env, name+"="+v)
			}
		}
		cmd.Env = append(cmd.Env, "DEVICEOPS_STEP5C_OTA_FIXTURE="+string(raw), "DEVICEOPS_STEP5C_CHROME_PASSWORD="+password)
		logs, err := cmd.CombinedOutput()
		t.Logf("%s", bytes.ReplaceAll(logs, []byte(password), []byte("[redacted]")))
		if err != nil {
			t.Fatal(err)
		}
	}
	run()
	var counts string
	if err := db.QueryRowContext(t.Context(), `SELECT jsonb_build_object(
		'native', (SELECT count(*) FROM ops.operation_requests WHERE verb='ota.stage' AND state='queued' AND source='native'),
		'jarvis', (SELECT count(*) FROM ops.operation_requests WHERE verb='ota.stage' AND state='queued' AND source='agent_draft'),
		'self', (SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='self_confirm'),
		'dual', (SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='dual_review'),
		'permits', (SELECT count(*) FROM ops.operation_permits WHERE state='queued'),
		'jobs', (SELECT count(*) FROM delivery.terminal_ota_jobs))::text`).Scan(&counts); err != nil {
		t.Fatal(err)
	}
	t.Logf("OTA synthetic PG ledger before reservation %s", counts)
	w1aPGAssert(t, db, "six actual UI requests, decisions, jobs and permits", `SELECT
		(SELECT count(*) FROM ops.operation_requests WHERE verb='ota.stage' AND state='queued' AND source='native')=3 AND
		(SELECT count(*) FROM ops.operation_requests WHERE verb='ota.stage' AND state='queued' AND source='agent_draft')=3 AND
		(SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='self_confirm' AND decider_user_id='5c-ota-maker')=2 AND
		(SELECT count(*) FROM ops.operation_decisions WHERE decision='approve' AND effective_mode='dual_review' AND decider_user_id='5c-ota-checker')=2 AND
		(SELECT count(*) FROM ops.operation_permits WHERE state='queued')=6 AND
		(SELECT count(*) FROM delivery.terminal_ota_jobs)=6`)
	var phaseStage store.OTACommand
	for index, peer := range peers {
		out, err := pg.ReserveOTACommand(t.Context(), peer)
		if err != nil || out.Action != store.OTAStage {
			t.Fatalf("fixture stage did not reserve the exact reviewed device: %+v %v", out, err)
		}
		if index == 0 {
			phaseStage = out
		}
		w1aPGAssert(t, db, "reservation identity", `SELECT EXISTS(SELECT 1 FROM delivery.terminal_ota_attempts WHERE attempt_id=$1 AND device_id=$2)`, out.AttemptID, peer.DeviceID)
	}
	w1aPGAssert(t, db, "one reserved row and one outbox slice per exact reviewed target", `SELECT
		(SELECT count(*) FROM ops.operation_permits WHERE state='claimed')=6 AND
		(SELECT count(*) FROM delivery.terminal_ota_outbox)=6 AND
		(SELECT count(DISTINCT device_id) FROM ops.operation_permits WHERE state='claimed')=6 AND
		NOT EXISTS(SELECT 1 FROM ops.commands)`)
	t.Log("OPERATION_REVIEW_STEP5C_OTA_PG_PASS jobs=6 permits=6 outbox=6 unauthorized_command=0")

	if replay, err := pg.RecordOTAReceipt(t.Context(), peers[0], store.OTAReceipt{
		Command: phaseStage, Sequence: 1, Outcome: "STAGED", Reason: "OK", ObservedAt: time.Now().UTC(),
	}); err != nil || replay {
		t.Fatalf("expected a new isolated fixture STAGED receipt: %v %v", replay, err)
	}
	fixture["phaseJob"], fixture["phaseDevice"] = phaseStage.JobID, peers[0].DeviceID
	run()
	w1aPGAssert(t, db, "one human decision and one domain APPLY approval/outbox from the same work order", `SELECT EXISTS(
		SELECT 1 FROM ops.operation_requests r JOIN ops.operation_decisions d ON d.request_id=r.id
		JOIN ops.operation_domain_bindings b ON b.request_id=r.id
		JOIN delivery.terminal_ota_approvals a ON a.approval_id=b.ota_approval_id
		WHERE r.verb='ota.apply' AND r.state='queued' AND d.decision='approve' AND a.approved_at IS NOT NULL
		  AND d.decider_user_id=a.approver_id AND a.requester_id='5c-ota-maker' AND a.approver_id='5c-ota-checker'
		) AND (SELECT count(*) FROM delivery.terminal_ota_outbox WHERE action='APPLY')=1`)
	t.Log("OPERATION_REVIEW_STEP5C_OTA_PHASE_PG_PASS decisions=1 approvals=1 apply_outbox=1")
}
