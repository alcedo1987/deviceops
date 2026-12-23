//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
)

func TestRBACStep4ConfigReadCapabilitiesPG(t *testing.T) {
	fixture := newW1cFixture(t)
	pg, db := fixture.st, fixture.db
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("DEVICEOPS_OPERATION_PREVIEW_KEY", strings.Repeat("56", 32))
	files, err := filepath.EvalSymlinks(t.TempDir())
	c5PGMust(t, err)
	t.Setenv("FILE_STORAGE_DIR", files)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	project, node, otherNode := c5PGOrganization(t, pg)
	const devID = w1cFixtureDevice
	token := strings.Repeat("a", 64)
	w1aPGExec(t, db, `UPDATE fleet.devices SET agent_version='1.25.0',token=$2 WHERE id=$1`, devID, token)
	w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
		VALUES($1,'c5_area','west','manual'),($1,'c5_site','A','manual')`, devID)
	w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET target_org_project_id=$2,approved_at=clock_timestamp(),approved_by=$3,device_token=$4,
		target_org_labels='[{"key":"c5_area","value":"west"},{"key":"c5_site","value":"A"}]' WHERE device_id=$1`,
		devID, project.ID, c5PGAdmin, token)
	c5PGMust(t, pg.UpdateDeviceCapabilities(devID, device.DeviceCapability{ProtoVersion: 1,
		SupportedFeatures: []string{"capability_manifest_v1", "config_business_file_v1"}}))
	profile := uuid.NewString()
	pathOption := configProfileOptions(&store.TerminalAppConfigProfile{ID: profile,
		TerminalPolicyMeta: store.TerminalPolicyMeta{Revision: 1}}, "path", []string{"settings.json"})[0].ID
	w1aPGExec(t, db, `INSERT INTO ops.terminal_app_config_profiles
		(id,name,platform,org_node_id,org_project_id,org_path_node_id,root,paths,enabled,revision,created_by,updated_by)
		VALUES($1,'Scoped fixture configuration','linux',$2,$3,$2,'/srv/deviceops-test',ARRAY['settings.json'],true,1,$4,$4)`,
		profile, node, project.ID, c5PGAdmin)

	admin, err := pg.GetUserByUsername("admin")
	c5PGMust(t, err)
	grantJarvisFixtureRole(t, db, admin.ID, "", "", "operation.config_file_deploy.draft.create")
	for _, entry := range []struct {
		user    string
		actions []string
	}{
		{"config-reader", nil},
		{"config-previewer", []string{"config.preview.read", "config.preview"}},
		{"config-rollback", []string{"config.rollback"}},
		{"config-other-file", []string{"config.preview.read", "config.preview"}},
		{"config-other-rollback", nil},
	} {
		c5PGMust(t, pg.CreateUser(store.User{ID: entry.user, Username: entry.user, Role: "viewer",
			ScopeMode: store.ScopeRestricted, PasswordHash: admin.PasswordHash}))
		grantJarvisFixtureRole(t, db, entry.user, project.ID, node, append([]string{"device.read", "config.read"}, entry.actions...)...)
	}
	grantJarvisFixtureRole(t, db, "config-previewer", project.ID, node, "file.read")
	grantJarvisFixtureRole(t, db, "config-other-file", project.ID, otherNode, "file.read")
	grantJarvisFixtureRole(t, db, "config-other-rollback", project.ID, otherNode, "config.rollback")

	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	carrier, err := srv.NewManagedTerminalConfigCarrier(true)
	c5PGMust(t, err)
	srv.BindTerminalConfigManagement(carrier, true)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	const password = "synthetic-c5-admin-fixture"
	adminCookie := w1aPGLogin(t, handler, "admin", password)
	actor := store.TerminalConfigActor{UserID: admin.ID, SessionDigest: decodeConfigSHA(hashDashboardAuthToken(adminCookie.Value))}
	const oldText = "{\"state\":\"approved\"}\n"
	const newText = "{\"state\":\"candidate\"}\n"
	old := &store.File{FileType: "system", OwnerUserID: admin.ID, CreatedBy: admin.Username,
		FileMetadata: store.FileMetadata{Purpose: store.FilePurposeBusinessConfig, Platform: "linux"},
		ScopeMode:    store.FileRestricted, ScopeKey: "c5_site", ScopeValue: "A"}
	next := &store.File{FileType: "system", OwnerUserID: admin.ID, CreatedBy: admin.Username,
		FileMetadata: store.FileMetadata{Purpose: store.FilePurposeBusinessConfig, Platform: "linux"}, ScopeMode: store.FileGlobalShared}
	c5PGMust(t, srv.persistConfigArtifact(ctx, old, "settings.json", []byte(oldText), nil))
	c5PGMust(t, srv.persistConfigArtifact(ctx, next, "settings.json", []byte(newText), nil))
	oldSHA, backup := decodeConfigSHA(old.SHA256), sha256.Sum256([]byte("{\"state\":\"local\"}\n"))
	previewSpec := store.TerminalConfigPreviewSpec{
		Kind: store.TerminalConfigBusinessKind, ArtifactID: old.FileID, ArtifactSHA256: oldSHA,
		Binding: &store.TerminalConfigBinding{ProfileID: profile, ProfileRevision: 1, Platform: "linux",
			Root: "/srv/deviceops-test", RelativePath: "settings.json", Action: "reboot_required"},
		Targets: []store.TerminalConfigPreviewTarget{{DeviceID: devID, Platform: "linux", State: "QUEUED",
			BaselineSHA256: backup[:], TargetSHA256: oldSHA}},
	}
	createBaselinePreview := func() store.TerminalConfigPreview {
		t.Helper()
		preview, err := pg.CreateTerminalConfigPreview(ctx, actor, previewSpec)
		c5PGMust(t, err)
		return preview
	}
	initial := createBaselinePreview()

	router := NewDeviceCarrier(nil, carrier)
	transport := startDeviceCarrierFixture(t, router)
	t.Cleanup(router.Stop)
	transport.client.Certificates = []tls.Certificate{transport.issue(t, devID)}
	client := v1.NewTerminalConfigServiceClient(transport.connect(t))
	deviceCtx, cancelDevice := context.WithCancel(ctx)
	defer cancelDevice()
	stream, err := client.ConfigCommandStream(configCarrierTestMetadata(deviceCtx, devID, token, ""),
		&v1.CommandStreamRequest{DeviceId: devID, TerminalConfigVersion: proto.Uint32(TerminalConfigVersion)})
	c5PGMust(t, err)
	headers, err := stream.Header()
	c5PGMust(t, err)
	gens := headers.Get(TerminalConfigGenerationHeader)
	if len(gens) != 1 {
		t.Fatal("fixture config carrier did not issue a generation")
	}
	done := make(chan error, 1)
	go func() {
		done <- runConfigBrowserDevice(configCarrierTestMetadata(deviceCtx, devID, token, gens[0]), stream, client, 1)
	}()
	stopDevice := sync.OnceFunc(func() {
		cancelDevice()
		c5PGMust(t, <-done)
	})
	defer stopDevice()

	sendConfirmation := func(preview store.TerminalConfigPreview) *httptest.ResponseRecorder {
		t.Helper()
		confirm, err := json.Marshal(configConfirmInput{PreviewID: preview.ID, PreviewSHA: hex.EncodeToString(preview.RequestSHA256),
			Idempotency: uuid.NewString(), Reason: "Synthetic approved baseline"})
		c5PGMust(t, err)
		return w1aPGServe(handler, w1aPGRequest(http.MethodPost, terminalConfigPath, string(confirm), adminCookie).WithContext(ctx))
	}
	c5PGMust(t, os.WriteFile(old.StoragePath, []byte(newText), 0600))
	tampered := sendConfirmation(initial)
	if tampered.Code != http.StatusConflict || !strings.Contains(tampered.Body.String(), `"BASELINE_STALE"`) {
		t.Fatalf("altered artifact passed the confirmation integrity check: %d %s", tampered.Code, tampered.Body.String())
	}
	w1aPGAssert(t, db, "bad artifact neither consumes preview nor queues task", `SELECT
		EXISTS(SELECT 1 FROM ops.terminal_config_previews WHERE id=$1 AND used_at IS NULL)
		AND NOT EXISTS(SELECT 1 FROM ops.terminal_config_tasks WHERE origin_preview_id=$1)`, initial.ID)
	c5PGMust(t, os.WriteFile(old.StoragePath, []byte(oldText), 0600))
	created := sendConfirmation(createBaselinePreview())
	if created.Code != http.StatusAccepted {
		t.Fatalf("known-good artifact confirmation: %d %s", created.Code, created.Body.String())
	}
	var task struct {
		ID string `json:"task_id"`
	}
	c5PGMust(t, json.Unmarshal(created.Body.Bytes(), &task))
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var applied bool
		c5PGMust(t, db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.terminal_config_targets
			WHERE task_id=$1 AND device_id=$2 AND state='APPLIED_PENDING_REBOOT' AND backup_sha256=$3)`,
			task.ID, devID, backup[:]).Scan(&applied))
		if applied {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture baseline task did not receive its applied receipt")
		case <-ticker.C:
		}
	}

	type capabilities struct {
		CanWrite     bool `json:"can_write"`
		AllowPreview bool `json:"allow_previews"`
		Items        []struct {
			CanWrite    bool `json:"can_write"`
			CanRollback bool `json:"can_rollback"`
		} `json:"items"`
	}
	get := func(t *testing.T, path string, cookie *http.Cookie, out any) {
		t.Helper()
		w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, path, "", cookie), http.StatusOK)
		jarvisTestRead(t, w, out)
	}
	taskPath := terminalConfigPath + "/" + task.ID
	for _, fixture := range []struct {
		user                           string
		canWrite, canPreview, rollback bool
		diff                           bool
	}{
		{"admin", true, true, true, true},
		{"config-reader", false, false, false, false},
		{"config-previewer", true, true, false, true},
		{"config-rollback", true, false, true, false},
		{"config-other-file", true, true, false, false},
		{"config-other-rollback", true, false, false, false},
	} {
		t.Run(fixture.user, func(t *testing.T) {
			cookie := adminCookie
			if fixture.user != "admin" {
				cookie = w1aPGLogin(t, handler, fixture.user, password)
			}
			var list, detail, targets capabilities
			get(t, terminalConfigPath, cookie, &list)
			get(t, taskPath, cookie, &detail)
			get(t, taskPath+"/targets", cookie, &targets)
			if list.CanWrite != fixture.canWrite || list.AllowPreview != fixture.canPreview ||
				len(list.Items) != 1 || list.Items[0].CanWrite != fixture.canWrite || detail.CanWrite != fixture.canWrite ||
				len(targets.Items) != 1 || targets.Items[0].CanRollback != fixture.rollback {
				t.Fatalf("unexpected configuration capabilities: list=%+v detail=%+v targets=%+v", list, detail, targets)
			}
			if !fixture.canPreview {
				return
			}
			var options struct {
				CanWrite bool `json:"can_write"`
				Files    []struct {
					ID string `json:"id"`
				} `json:"files"`
			}
			get(t, terminalConfigPath+"/options?device_id="+devID, cookie, &options)
			visible := make(map[string]bool, len(options.Files))
			for _, file := range options.Files {
				visible[file.ID] = true
			}
			if !options.CanWrite || !visible[next.FileID] || visible[old.FileID] != fixture.diff {
				t.Fatalf("unexpected configuration option scope: %+v", options)
			}
			var view struct {
				ID      string `json:"preview_id"`
				Targets []struct {
					Status string                   `json:"status"`
					Reason string                   `json:"diff_reason"`
					Diff   []terminalConfigDiffLine `json:"diff"`
				} `json:"targets"`
			}
			body, err := json.Marshal(map[string]any{"kind": configKindBusiness, "device_ids": []string{devID},
				"profile_id": profile, "profile_revision": "1", "path_option_id": pathOption,
				"activation_mode": "reboot_required", "file_id": next.FileID})
			c5PGMust(t, err)
			w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, terminalConfigPath+"/previews", string(body), cookie), http.StatusCreated)
			jarvisTestRead(t, w, &view)
			wantDiff := []terminalConfigDiffLine{{Kind: "remove", Text: "{\"state\":\"approved\"}"}, {Kind: "add", Text: "{\"state\":\"candidate\"}"}}
			wantReason := ""
			if !fixture.diff {
				wantDiff, wantReason = nil, "original_unavailable"
			}
			assertDiff := func() {
				t.Helper()
				if len(view.Targets) != 1 || view.Targets[0].Status != "READY" || view.Targets[0].Reason != wantReason ||
					!slices.Equal(view.Targets[0].Diff, wantDiff) {
					t.Fatalf("unexpected configuration preview: %+v", view)
				}
			}
			assertDiff()
			previewPath := terminalConfigPath + "/previews/" + view.ID
			view.Targets = nil
			get(t, previewPath, cookie, &view)
			assertDiff()
		})
	}

	srv.BindTerminalConfigManagement(carrier, false)
	var archivedList, archivedTargets capabilities
	get(t, terminalConfigPath, adminCookie, &archivedList)
	get(t, taskPath+"/targets", adminCookie, &archivedTargets)
	if !archivedList.CanWrite || archivedList.AllowPreview || len(archivedTargets.Items) != 1 || !archivedTargets.Items[0].CanRollback {
		t.Fatalf("closed preview admission changed history or rollback: list=%+v targets=%+v", archivedList, archivedTargets)
	}
	srv.BindTerminalConfigManagement(nil, false)
	var disconnected capabilities
	get(t, taskPath+"/targets", adminCookie, &disconnected)
	if len(disconnected.Items) != 1 || disconnected.Items[0].CanRollback {
		t.Fatalf("rollback was offered without a carrier: %+v", disconnected)
	}

	// Stop the synthetic transport so the rollback checks can inspect the queued attempt.
	stopDevice()
	router.Stop()
	recovery, err := srv.NewManagedTerminalConfigCarrier(false)
	c5PGMust(t, err)
	srv.BindTerminalConfigManagement(recovery, false)
	t.Run("rollback_http", func(t *testing.T) {
		targets, err := pg.ListTerminalConfigTargets(ctx, actor, task.ID, store.TerminalConfigListQuery{})
		c5PGMust(t, err)
		if len(targets.Items) != 1 || !targets.Items[0].CanRollback {
			t.Fatal("missing rollback-eligible synthetic target")
		}
		row := targets.Items[0]
		input := configRollbackInput{RowVersion: configRevision(row.RowVersion), OriginalCommandID: row.OriginalCommandID,
			BackupSHA: hex.EncodeToString(row.BackupSHA256), Idempotency: uuid.NewString(), Reason: "Restore the approved synthetic backup"}
		body, err := json.Marshal(input)
		c5PGMust(t, err)
		rollbackPath := taskPath + "/targets/" + devID + "/rollback"
		reader := w1aPGLogin(t, handler, "config-reader", password)
		outside := w1aPGLogin(t, handler, "config-other-rollback", password)
		allowed := w1aPGLogin(t, handler, "config-rollback", password)
		w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, rollbackPath, string(body), reader), http.StatusForbidden)
		w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, rollbackPath, string(body), outside), http.StatusNotFound)
		crossOrigin := w1aPGRequest(http.MethodPost, rollbackPath, string(body), allowed)
		crossOrigin.Header.Set("Origin", "https://cross-origin.invalid")
		w1aPGExpect(t, handler, crossOrigin, http.StatusForbidden)
		stale := input
		stale.RowVersion++
		staleBody, err := json.Marshal(stale)
		c5PGMust(t, err)
		w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, rollbackPath, string(staleBody), allowed), http.StatusConflict)
		w1aPGAssert(t, db, "rejected requests leave the rollback queue and target unchanged", `SELECT
			NOT EXISTS(SELECT FROM ops.terminal_config_attempts WHERE task_id=$1 AND device_id=$2 AND op='rollback')
			AND EXISTS(SELECT FROM ops.terminal_config_targets WHERE task_id=$1 AND device_id=$2 AND row_version=$3)`,
			task.ID, devID, row.RowVersion)

		for _, attempt := range []string{"queue", "replay"} {
			t.Run(attempt, func(t *testing.T) {
				w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, rollbackPath, string(body), allowed), http.StatusAccepted)
				var result struct {
					TaskID   string `json:"task_id"`
					DeviceID string `json:"device_id"`
				}
				jarvisTestRead(t, w, &result)
				if result.TaskID != task.ID || result.DeviceID != devID {
					t.Fatalf("unexpected rollback acknowledgement: %+v", result)
				}
			})
		}
		w1aPGAssert(t, db, "only one rollback attempt, authority stamp and audit are persisted", `SELECT
			(SELECT count(*)=1 AND bool_and(a.actor_id='config-rollback' AND a.original_command_id=$3 AND a.state='QUEUED'
				AND auth.attempt_id IS NOT NULL) FROM ops.terminal_config_attempts a
				LEFT JOIN ops.terminal_config_attempt_authority auth ON auth.attempt_id=a.id
				WHERE a.task_id=$1 AND a.device_id=$2 AND a.op='rollback')
			AND (SELECT count(*)=1 FROM ops.terminal_config_audit WHERE task_id=$1 AND device_id=$2 AND action='rollback_queued')
			AND EXISTS(SELECT FROM ops.terminal_config_targets WHERE task_id=$1 AND device_id=$2
				AND row_version=$4 AND state='ROLLBACK_QUEUED')`, task.ID, devID, input.OriginalCommandID, row.RowVersion+1)

		t.Run("managed_reservation_and_receipt", func(t *testing.T) {
			generation := uuid.NewString()
			reserve := func() (*v1.Command, capability.Action) {
				t.Helper()
				var cmd *v1.Command
				var action capability.Action
				c5PGMust(t, recovery.withAuthority(ctx, func(held context.Context) error {
					var err error
					cmd, action, err = recovery.reserveCommand(held, devID, generation)
					return err
				}))
				return cmd, action
			}
			cmd, action := reserve()
			change := cmd.GetTerminalConfig()
			rollback := change.GetFileRollback()
			if rollback == nil || action != capability.ActionConfigBusinessFile || cmd.GetDeviceId() != devID ||
				cmd.GetPayloadJson() != "" || change.GetTaskId() != task.ID ||
				rollback.GetOriginalCommandId() != row.OriginalCommandID || rollback.GetBinding().GetProfileId() != profile ||
				!bytes.Equal(rollback.GetExpectedCurrentSha256(), oldSHA) ||
				!bytes.Equal(rollback.GetBackupSha256(), backup[:]) || !bytes.Equal(rollback.GetTargetSha256(), backup[:]) {
				t.Fatalf("missing typed rollback tied to the approved backup: action=%s command=%v", action, cmd)
			}
			if repeated, _ := reserve(); repeated != nil {
				t.Fatal("an in-flight rollback was reserved again")
			}
			c5PGMust(t, recovery.backend.FinishTerminalConfigDelivery(ctx, devID, generation, cmd.GetCommandId(), TerminalConfigDeliverySent))
			receipt := &v1.CommandResult{CommandId: cmd.GetCommandId(), DeviceId: devID,
				TerminalConfig: &v1.TerminalConfigReceipt{Version: 1, Seq: 1, TaskId: task.ID, AttemptId: change.GetAttemptId(),
					Phase:        v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_ROLLED_BACK,
					BackupSha256: backup[:], TargetSha256: backup[:], ObservedSha256: backup[:]}}
			wire, err := proto.Marshal(receipt)
			c5PGMust(t, err)
			digest := sha256.Sum256(wire)
			c5PGMust(t, recovery.backend.RecordTerminalConfigReceipt(ctx, devID, generation, receipt, digest))
			c5PGMust(t, recovery.backend.RecordTerminalConfigReceipt(ctx, devID, generation, receipt, digest))
			w1aPGAssert(t, db, "rollback settlement is durable and a repeated receipt is idempotent", `SELECT
				EXISTS(SELECT FROM ops.terminal_config_targets WHERE task_id=$1 AND device_id=$2
					AND state='ROLLED_BACK' AND rollback_until IS NULL)
				AND (SELECT count(*)=1 FROM ops.terminal_config_receipts WHERE attempt_id=$3 AND phase='ROLLED_BACK')`,
				task.ID, devID, change.GetAttemptId())
		})
	})
}

func TestTerminalConfigAuthorityWithWaitingWriterPG(t *testing.T) {
	fixture := newW1cFixture(t)
	pg, db := fixture.st, fixture.db
	const deviceID = w1cFixtureDevice
	w1aPGExec(t, db, `UPDATE fleet.devices SET agent_version='1.25.0' WHERE id=$1`, deviceID)
	c5PGMust(t, pg.UpdateDeviceCapabilities(deviceID, device.DeviceCapability{ProtoVersion: 1,
		SupportedFeatures: []string{"capability_manifest_v1", "config_runtime_v1"}}))

	ctx := t.Context()
	admin, err := pg.GetUserByUsername("admin")
	c5PGMust(t, err)
	session := sha256.Sum256([]byte("synthetic config authority fixture"))
	c5PGMust(t, pg.CreateHumanLoginToken(ctx, store.AuthToken{UserID: admin.ID, TokenHash: hex.EncodeToString(session[:]),
		ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, admin.PasswordHash))
	actor := store.TerminalConfigActor{UserID: admin.ID, SessionDigest: session[:]}
	info, warn := "info", "warn"
	before := store.TerminalConfigParameter{Key: "agent_log_level", DefinitionRevision: 1, Text: &info}
	after := store.TerminalConfigParameter{Key: "agent_log_level", DefinitionRevision: 1, Text: &warn}
	baseline, err := terminalConfigProjectionSHA256([]*v1.ParameterPatch{before.Wire()})
	c5PGMust(t, err)
	target, err := terminalConfigProjectionSHA256([]*v1.ParameterPatch{after.Wire()})
	c5PGMust(t, err)
	preview, err := pg.CreateTerminalConfigPreview(ctx, actor, store.TerminalConfigPreviewSpec{
		Kind: store.TerminalConfigRuntimeKind,
		Targets: []store.TerminalConfigPreviewTarget{{DeviceID: deviceID, Platform: "linux", State: "QUEUED",
			BaselineSHA256: baseline, TargetSHA256: target, BaselineParameters: []store.TerminalConfigParameter{before},
			Parameters: []store.TerminalConfigParameter{after}}},
	})
	c5PGMust(t, err)
	task, err := pg.ConfirmTerminalConfigPreview(ctx, actor, store.TerminalConfigConfirmInput{PreviewID: preview.ID,
		PreviewSHA256: preview.RequestSHA256, IdempotencyKey: uuid.NewString(), Reason: "Synthetic scope authority fixture"})
	c5PGMust(t, err)
	srv := NewServer(pg, NewConnectionManager(), "")
	carrier, err := srv.NewManagedTerminalConfigCarrier(true)
	c5PGMust(t, err)
	srv.BindTerminalConfigManagement(carrier, true)

	peer := pgtest.Peer(t, db)
	peer.SetMaxOpenConns(1)
	var writerPID int
	c5PGMust(t, peer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID))
	writer := store.NewPGStore(peer)
	writerCtx, cancelWriter := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWriter()
	readerCtx, cancelReader := context.WithTimeout(ctx, 5*time.Second)
	defer cancelReader()
	writerAcquired := make(chan struct{})
	writerDone := make(chan error, 1)
	generation := uuid.NewString()
	var attemptID string
	c5PGMust(t, carrier.withAuthority(readerCtx, func(held context.Context) error {
		go func() {
			writerDone <- writer.WithScopeAuthorityContext(writerCtx, true, func(context.Context) {
				close(writerAcquired)
			})
		}()

		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			var waiting bool
			err := db.QueryRowContext(held, `SELECT EXISTS(SELECT FROM pg_locks
				WHERE pid=$1 AND locktype='advisory' AND mode='ExclusiveLock' AND NOT granted)`, writerPID).Scan(&waiting)
			if err != nil {
				return fmt.Errorf("observe the pending scope authority writer: %w", err)
			}
			if waiting {
				break
			}
			select {
			case <-writerAcquired:
				return fmt.Errorf("writer acquired scope authority before the shared callback completed")
			case <-held.Done():
				return fmt.Errorf("writer did not queue for scope authority: %w", held.Err())
			case <-ticker.C:
			}
		}

		// Without the lease on held, a new shared transaction lock waits behind the writer.
		reserved, err := pg.ReserveTerminalConfigAttempt(held, deviceID, generation, true,
			func(ctx context.Context, _ *sql.Tx, row store.TerminalConfigDispatch) error {
				return srv.authorizeTerminalConfigApply(ctx, row)
			})
		if err != nil {
			return fmt.Errorf("reserve while the scope authority writer waits: %w", err)
		}
		if reserved == nil || reserved.Task.ID != task.ID {
			return fmt.Errorf("did not reserve the queued configuration task %s", task.ID)
		}
		attemptID = reserved.Attempt.ID
		result := &v1.CommandResult{CommandId: reserved.Attempt.CommandID, DeviceId: deviceID,
			TerminalConfig: &v1.TerminalConfigReceipt{Version: 1, Seq: 1, TaskId: task.ID, AttemptId: attemptID,
				Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED, TargetSha256: target, ObservedSha256: target}}
		body, err := proto.Marshal(result)
		if err != nil {
			return err
		}
		if err := pg.RecordTerminalConfigAttemptReceipt(held, deviceID, generation, result, sha256.Sum256(body)); err != nil {
			return fmt.Errorf("record receipt while the scope authority writer waits: %w", err)
		}
		select {
		case <-writerAcquired:
			return fmt.Errorf("writer acquired scope authority before the shared callback completed")
		default:
			return nil
		}
	}))
	select {
	case err := <-writerDone:
		c5PGMust(t, err)
	case <-writerCtx.Done():
		t.Fatalf("writer did not acquire scope authority after shared release: %v", writerCtx.Err())
	}
	select {
	case <-writerAcquired:
	default:
		t.Fatal("writer finished without entering its exclusive callback")
	}
	w1aPGAssert(t, db, "the receipt and target status were committed", `SELECT
		EXISTS(SELECT FROM ops.terminal_config_receipts WHERE attempt_id=$1 AND seq=1 AND phase='APPLIED')
		AND EXISTS(SELECT FROM ops.terminal_config_targets WHERE task_id=$2 AND device_id=$3 AND state='APPLIED')`,
		attemptID, task.ID, deviceID)
}
