//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestPhase2Wave2TerminalConfigBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_TERMINAL_CONFIG_BROWSER") != "1" {
		t.Skip("opt in to isolated C-2 Chrome with DEVICEOPS_TEST_TERMINAL_CONFIG_BROWSER=1")
	}
	db := pgtest.Open(t)
	const password = "Synthetic-Phase2-C2-Chrome-Only"
	published := t.TempDir()
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("FILE_STORAGE_DIR", published)
	t.Setenv("FILE_HTTP_HOST", "")
	t.Setenv("DEVICEOPS_OPERATION_PREVIEW_KEY", strings.Repeat("56", 32))
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("31", 32))
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	pg := store.NewPGStore(db)
	base := seedPhase1Browser(t, db, pg, password, published)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	const macID = "phase2-config-fixture-macos"
	deviceTokens := map[string]string{base.DeviceID: strings.Repeat("a", 64), base.OtherDeviceID: strings.Repeat("b", 64)}
	for id, token := range deviceTokens {
		w1aPGExec(t, db, `UPDATE fleet.devices SET platform='linux',agent_version='1.25.0',token=$2 WHERE id=$1`, id, token)
		w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET platform='linux',approved_at=clock_timestamp(),
			approved_by=$3,device_token=$2 WHERE device_id=$1 AND status='active'`, id, token, base.Users["admin"])
	}
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform,os_arch,agent_version)
		VALUES ($1,'C-2 合成 macOS', 'fixture','','online',NOW(),'fixture-2','{}',NOW(),'{}','macos','arm64','1.25.0')`, macID)
	for _, label := range []store.LabelValue{{Key: base.LabelKey, Value: "A"}, {Key: base.OrganizationKey, Value: "东区"}} {
		if err := pg.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: macID, Key: label.Key, Value: label.Value, Source: store.LabelSourceManual}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{base.DeviceID, base.OtherDeviceID, macID} {
		features := []string{"capability_manifest_v1", "config_runtime_v1"}
		if id != macID {
			features = append(features, "config_business_file_v1")
		}
		if err := pg.UpdateDeviceCapabilities(id, device.DeviceCapability{ProtoVersion: 1, SupportedFeatures: features}); err != nil {
			t.Fatal(err)
		}
	}
	const westOperator = "phase2-config-browser-west"
	admin, err := pg.GetUserByUsername(base.Users["admin"])
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateUser(store.User{ID: westOperator, Username: westOperator, PasswordHash: admin.PasswordHash}); err != nil {
		t.Fatal(err)
	}
	base.Users["westOperator"] = westOperator
	grantJarvisFixtureRole(t, db, admin.ID, "", "", "operation.config_file_deploy.draft.create")
	grantJarvisFixtureRole(t, db, admin.ID, "", "", store.RBACActionDraftCreate, store.RBACActionDraftConfirm)
	const checker = "5c-configuration-reviewer"
	if err := pg.CreateUser(store.User{ID: checker, Username: checker, PasswordHash: admin.PasswordHash, Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	base.Users["checker"] = checker
	grantJarvisFixtureRole(t, db, checker, "", "", "device.read", "file.read",
		"operation.config_file_deploy.review.decide", store.RBACActionDraftApprove)
	// The business preview feeds the shared work order and dispatches to a
	// synthetic device using the real typed mTLS transport.
	profileID, westProfileID := uuid.NewString(), uuid.NewString()
	eastPath := []store.LabelValue{{Key: base.OrganizationKey, Value: "东区"}, {Key: base.LabelKey, Value: "A"}}
	westPath := []store.LabelValue{{Key: base.OrganizationKey, Value: "西区"}, {Key: base.LabelKey, Value: "B"}}
	grantJarvisFixtureRole(t, db, westOperator, base.ProjectID, store.OrganizationNodeID(base.ProjectID, westPath),
		"device.read", "device.organization.read", "file.read", "config.read", "config.preview.read", "config.preview", "config.confirm", "config.rollback")
	for id, path := range map[string][]store.LabelValue{base.DeviceID: eastPath, base.OtherDeviceID: westPath} {
		raw, err := json.Marshal(path)
		if err != nil {
			t.Fatal(err)
		}
		w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET target_org_project_id=$2,target_org_labels=$3::jsonb
			WHERE device_id=$1 AND status='active'`, id, base.ProjectID, string(raw))
	}
	for _, profile := range []struct{ id, name, org string }{
		{profileID, "C-2 东区合成业务档案", store.OrganizationNodeID(base.ProjectID, eastPath)},
		{westProfileID, "C-2 西区合成业务档案", store.OrganizationNodeID(base.ProjectID, westPath)},
	} {
		w1aPGExec(t, db, `INSERT INTO ops.terminal_app_config_profiles(id,name,platform,org_node_id,org_project_id,org_path_node_id,root,paths,services,enabled,revision,created_by,updated_by)
			VALUES($1,$2,'linux',$3,$4,$3,'/srv/deviceops-browser',ARRAY['settings.json'],ARRAY['browser-config.service'],TRUE,1,$5,$5)`,
			profile.id, profile.name, profile.org, base.ProjectID, admin.ID)
	}
	if profile, err := pg.ApplicableAppConfigProfile(ctx, base.Users["admin"], base.DeviceID, profileID); err != nil || profile.ID != profileID {
		t.Fatalf("approved east fixture profile is not selectable: %v", err)
	}
	if _, err := pg.ApplicableAppConfigProfile(ctx, base.Users["admin"], base.OtherDeviceID, profileID); !errors.Is(err, store.ErrTerminalPolicyNotFound) {
		t.Fatalf("east fixture profile unexpectedly crossed organization: %v", err)
	}
	if profile, err := pg.ApplicableAppConfigProfile(ctx, westOperator, base.OtherDeviceID, westProfileID); err != nil || profile.ID != westProfileID {
		t.Fatalf("restricted west operator has no applicable fixture profile: %v", err)
	}
	var revision uint64
	if err := db.QueryRow(`SELECT revision FROM ops.terminal_parameter_definitions WHERE key='agent_log_level'`).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.StartRBACAuthorityEvents(ctx)
	carrier, err := srv.NewManagedTerminalConfigCarrier(true)
	if err != nil {
		t.Fatal(err)
	}
	srv.BindTerminalConfigManagement(carrier, true)
	makerRouter := http.NewServeMux()
	makerRouter.Handle("POST "+dashboardOpsCookiePath+"/__step5c_config_fixture/candidate", configBrowserOperationCandidate(db, pg, admin.ID, base.DeviceID))
	makerRouter.Handle("/", srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg)))
	makerHTTP := httptest.NewServer(makerRouter)
	t.Cleanup(makerHTTP.Close)
	origin := makerHTTP.URL
	reviewer := NewServer(pg, NewConnectionManager(), "")
	reviewer.EnableUnifiedDashboard()
	reviewer.StartRBACAuthorityEvents(ctx)
	reviewer.BindTerminalConfigManagement(carrier, true)
	reviewerOrigin := w1dBrowserOrigin(t, reviewer, pg)
	mux := NewDeviceCarrier(nil, carrier)
	f := startDeviceCarrierFixtureWithLifetime(t, mux, 6*time.Minute)
	t.Cleanup(mux.Stop)
	done := make(chan error, 2)
	for _, id := range []string{base.DeviceID, base.OtherDeviceID} {
		token := deviceTokens[id]
		f.client.Certificates = []tls.Certificate{f.issue(t, id)}
		connection := f.connect(t)
		client := v1.NewTerminalConfigServiceClient(connection)
		stream, streamErr := client.ConfigCommandStream(configCarrierTestMetadata(ctx, id, token, ""),
			&v1.CommandStreamRequest{DeviceId: id, TerminalConfigVersion: proto.Uint32(TerminalConfigVersion)})
		if streamErr != nil {
			t.Fatal(streamErr)
		}
		header, streamErr := stream.Header()
		if streamErr != nil {
			t.Fatal(streamErr)
		}
		generation := header.Get(TerminalConfigGenerationHeader)
		if len(generation) != 1 || !validTerminalFileUUID(generation[0]) {
			t.Fatal("synthetic device failed carrier negotiation")
		}
		responseContext := configCarrierTestMetadata(ctx, id, token, generation[0])
		go func() { done <- runConfigBrowserDevice(responseContext, stream, client, revision) }()
	}
	heartbeatDone := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				heartbeatDone <- nil
				return
			case <-ticker.C:
				_, err := db.ExecContext(ctx, `UPDATE fleet.devices SET last_heartbeat=NOW(),capabilities_received_at=NOW() WHERE id IN ($1,$2,$3)`,
					base.DeviceID, base.OtherDeviceID, macID)
				if err != nil && ctx.Err() == nil {
					heartbeatDone <- err
					return
				}
			}
		}
	}()
	manifest, err := json.Marshal(map[string]any{"baseURL": origin, "deviceID": base.DeviceID, "otherDeviceID": base.OtherDeviceID,
		"macDeviceID": macID, "profileID": profileID, "westProfileID": westProfileID, "users": base.Users, "labelKey": base.LabelKey,
		"reviewerURL": reviewerOrigin})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/config-deployment-flow.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(key); ok {
			command.Env = append(command.Env, key+"="+value)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_CONFIG_BROWSER_FIXTURE="+string(manifest), "DEVICEOPS_CONFIG_BROWSER_PASSWORD="+password)
	output, browserErr := command.CombinedOutput()
	cancel()
	t.Logf("%s", bytes.ReplaceAll(output, []byte(password), []byte("[redacted]")))
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatalf("synthetic typed device failed: %v", err)
		}
	}
	if err := <-heartbeatDone; err != nil {
		t.Fatal("synthetic device heartbeat failed")
	}
	if browserErr != nil {
		t.Fatal(browserErr)
	}
	w1aPGAssert(t, db, "browser commands and rollback have durable typed receipts", `SELECT
		EXISTS(SELECT FROM ops.terminal_config_targets WHERE device_id=$1 AND state='APPLIED')
		AND EXISTS(SELECT FROM ops.terminal_config_targets WHERE device_id=$1 AND state='ROLLED_BACK')
		AND EXISTS(SELECT FROM ops.terminal_config_targets WHERE device_id=$2 AND state='APPLIED')`, base.DeviceID, base.OtherDeviceID)
	w1aPGAssert(t, db, "both explicit confirmation reasons survive the HTTP UI workflow and complete with an mTLS permit", `SELECT count(*)=2
		AND count(*) FILTER (WHERE task.reason=$2)=1 AND count(*) FILTER (WHERE task.reason=$3)=1
		FROM ops.terminal_config_previews p JOIN ops.operation_requests r ON r.id=p.operation_request_id
		JOIN ops.operation_permits permit ON permit.request_id=r.id
		JOIN ops.terminal_config_tasks task ON task.id=p.task_id JOIN ops.operation_decisions d ON d.request_id=r.id
		WHERE p.actor_id=$1 AND p.snapshot->>'kind'='business_config' AND p.used_at IS NOT NULL AND task.actor_id=$1
		  AND r.source='native' AND r.state='completed' AND permit.state='succeeded'
		  AND d.effective_mode='self_confirm' AND d.decider_user_id=$1`, admin.ID,
		"preview_proof", `C-2 核对 "preview_proof" 字段说明`)
	w1aPGAssert(t, db, "inline and uploaded browser originals are separate global-private artifacts", `SELECT
		count(*)=2 AND count(DISTINCT file_name)=2 AND bool_and(scope_mode='legacy_global' AND storage_mode='config_private')
		FROM delivery.files WHERE owner_user_id=$1 AND purpose='business_config'
		  AND file_name IN ('configuration.json','w2c-private-browser.json') AND sha256 IN ($2,$3)`, admin.ID,
		fmt.Sprintf("%x", sha256.Sum256([]byte("{\"state\":\"first\"}\n"))),
		fmt.Sprintf("%x", sha256.Sum256([]byte("{\"state\":\"<b>literal</b>\"}\n"))))
	w1aPGAssert(t, db, "all native and Agent C-2 modes completed one typed effect under the original requester", `SELECT
		count(*)=7 AND count(*) FILTER(WHERE r.source='native' AND r.effective_mode='direct')=1
		AND count(*) FILTER(WHERE r.source='native' AND r.effective_mode='self_confirm')=2
		AND count(*) FILTER(WHERE r.source='native' AND r.effective_mode='dual_review')=1
		AND count(DISTINCT r.effective_mode) FILTER(WHERE r.source='agent_draft')=3
		AND count(*) FILTER(WHERE r.effective_mode='dual_review' AND d.decider_user_id=$2)=2
		AND bool_and(r.state='completed' AND permit.state='succeeded' AND task.actor_id=$1)
		FROM ops.terminal_config_previews p JOIN ops.operation_requests r ON r.id=p.operation_request_id
		JOIN ops.operation_permits permit ON permit.request_id=r.id
		JOIN ops.terminal_config_tasks task ON task.id=p.task_id
		LEFT JOIN ops.operation_decisions d ON d.request_id=r.id
		WHERE p.actor_id=$1 AND p.snapshot->>'kind'='business_config' AND p.used_at IS NOT NULL`, admin.ID, checker)
	var proof struct {
		Business *int `json:"business"`
		External *int `json:"externalRequests"`
		CSP      *int `json:"cspViolations"`
		Native   *int `json:"nativeModes"`
		Agent    *int `json:"agentModes"`
	}
	var markers int
	for _, line := range bytes.Split(output, []byte("\n")) {
		payload, found := bytes.CutPrefix(line, []byte("W2C_CONFIG_BROWSER_PASS "))
		if !found {
			continue
		}
		markers++
		if err := json.Unmarshal(payload, &proof); err != nil {
			t.Fatalf("invalid C-2 browser evidence: %v", err)
		}
	}
	if markers != 1 || proof.Business == nil || *proof.Business != 2 ||
		proof.Native == nil || *proof.Native != 3 || proof.Agent == nil || *proof.Agent != 3 ||
		proof.External == nil || *proof.External != 0 || proof.CSP == nil || *proof.CSP != 0 {
		t.Fatal("C-2 browser marker lacks its inherited and native/Agent modes proof")
	}
	t.Logf("OPERATION_REVIEW_C2_CHROME_PASS business=%d external_requests=%d csp_violations=%d",
		*proof.Business, *proof.External, *proof.CSP)
	t.Logf("OPERATION_REVIEW_STEP5C_C2_CHROME_PASS native_config=%d jarvis_config=%d external_requests=%d csp_violations=%d",
		*proof.Native, *proof.Agent, *proof.External, *proof.CSP)
}

func runConfigBrowserDevice(ctx context.Context, stream grpc.ServerStreamingClient[v1.Command], client v1.TerminalConfigServiceClient, revision uint64) error {
	level := "info"
	current := []byte("{\"state\":\"local\"}\n")
	backups := map[string][]byte{}
	sha := func(content []byte) []byte { sum := sha256.Sum256(content); return sum[:] }
	for {
		command, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		change := command.GetTerminalConfig()
		if change == nil {
			return fmt.Errorf("unexpected non-config envelope")
		}
		receipt := &v1.TerminalConfigReceipt{Version: TerminalConfigVersion, Seq: 1, TaskId: change.GetTaskId(), AttemptId: change.GetAttemptId()}
		switch operation := change.GetOperation().(type) {
		case *v1.TerminalConfigCommand_Inspect:
			receipt.Phase = v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_INSPECTED
			if operation.Inspect.GetBinding() != nil {
				digest := sha(current)
				receipt.ObservedSha256 = digest
				receipt.Observation = &v1.TerminalConfigObservation{Target: &v1.TerminalConfigObservation_File{File: &v1.ConfigFileObservation{
					Exists: true, SizeBytes: uint64(len(current)), State: v1.ConfigFileState_CONFIG_FILE_STATE_AVAILABLE, Sha256: digest,
				}}}
			} else {
				values := []*v1.ParameterPatch{{Key: "agent_log_level", DefinitionRevision: revision, Value: &v1.ParameterPatch_Text{Text: level}}}
				digest, err := terminalConfigProjectionSHA256(values)
				if err != nil {
					return err
				}
				receipt.Observation = &v1.TerminalConfigObservation{Target: &v1.TerminalConfigObservation_Parameters{Parameters: &v1.ParameterProjection{
					Values: values, ProjectionSha256: digest,
				}}}
			}
		case *v1.TerminalConfigCommand_RuntimeApply:
			level = operation.RuntimeApply.GetValues()[0].GetText()
			receipt.Phase = v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED
			receipt.TargetSha256 = operation.RuntimeApply.GetTargetProjectionSha256()
			receipt.ObservedSha256 = receipt.TargetSha256
		case *v1.TerminalConfigCommand_FileApply:
			apply := operation.FileApply
			backups[command.GetCommandId()] = bytes.Clone(current)
			receipt.BackupSha256 = sha(current)
			current = bytes.Clone(apply.GetContent())
			receipt.TargetSha256, receipt.ObservedSha256 = sha(current), sha(current)
			receipt.Phase = v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_RELOADED
			if apply.GetBinding().GetAction() == v1.ConfigApplyAction_CONFIG_APPLY_ACTION_REBOOT_REQUIRED {
				receipt.Phase = v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED_PENDING_REBOOT
			}
		case *v1.TerminalConfigCommand_FileRollback:
			rollback := operation.FileRollback
			backup, ok := backups[rollback.GetOriginalCommandId()]
			if !ok || !bytes.Equal(sha(backup), rollback.GetBackupSha256()) {
				return fmt.Errorf("rollback did not bind the synthetic original")
			}
			current = bytes.Clone(backup)
			receipt.Phase = v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_ROLLED_BACK
			digest := sha(current)
			receipt.BackupSha256, receipt.TargetSha256, receipt.ObservedSha256 = digest, digest, digest
		default:
			return fmt.Errorf("unexpected synthetic browser operation %T", operation)
		}
		ack, err := client.ReportConfigResult(ctx, &v1.CommandResult{CommandId: command.GetCommandId(), DeviceId: command.GetDeviceId(),
			ExecutedAt: time.Now().UnixMilli(), TerminalConfig: receipt})
		if err != nil || !ack.GetAccepted() {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("synthetic browser receipt rejected (phase %s): %v", receipt.Phase, err)
		}
	}
}

func configBrowserOperationCandidate(db *sql.DB, pg *store.PGStore, user, device string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameOriginDashboardWrite(r) || r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			http.NotFound(w, r)
			return
		}
		ctx := r.Context()
		owner, err := pg.ReadRBACManagementSession(ctx, accountCookieDigest(r))
		if err != nil || owner != user {
			http.NotFound(w, r)
			return
		}
		var in struct {
			PreviewID string `json:"preview_id"`
			SHA256    string `json:"preview_sha256"`
		}
		if !readOperationJSON(w, r, &in) {
			return
		}
		if !validTerminalFileUUID(in.PreviewID) || len(in.SHA256) != 64 {
			http.Error(w, "invalid fixture preview", 400)
			return
		}
		params, err := json.Marshal(store.ConfigOperationInput{PreviewSHA256: in.SHA256, Reason: "5C isolated Agent config candidate"})
		if err != nil {
			http.Error(w, "invalid fixture input", 500)
			return
		}
		candidate, err := json.Marshal(map[string]any{"operation_candidate": store.OperationInput{
			Verb: store.OperationConfigConfirm, ObjectID: in.PreviewID, DeviceIDs: []string{device}, Input: params,
		}})
		if err != nil {
			http.Error(w, "invalid fixture candidate", 500)
			return
		}
		thread := uuid.NewString()
		_, err = db.ExecContext(ctx, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
			SELECT $1,id,created_at,gen_random_uuid(),sha256('5C C-2 fixture'::bytea),2 FROM iam.users WHERE id=$2`, thread, user)
		if err == nil {
			_, err = db.ExecContext(ctx, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,status,
				result_payload,actor_authz_version,completed_at) SELECT gen_random_uuid(),$1,1,gen_random_uuid(),
				sha256('5C C-2 fixture'::bytea),'ops_run','completed',$2::jsonb,authz_version,clock_timestamp()
				FROM iam.rbac_authority WHERE id=1`, thread, string(candidate))
		}
		if err != nil {
			http.Error(w, "failed to seed fixture candidate", 500)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"thread_id": thread})
	}
}
