//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestRBACStep4CommandAuthorityPG(t *testing.T) {
	ctx := t.Context()
	db := pgtest.Open(t)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-command-test-password")
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	if err := store.SeedData(db); err != nil {
		t.Fatal(err)
	}
	// Run queue and carrier through the real app role.
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	pg := store.NewPGStore(app)

	const actorID, passwordHash = "step4-command-person", "synthetic-password-hash"
	const deviceID, token = "step4-command-device", "synthetic-dispatch-device-token"
	const secondID, secondToken = "step4-command-second", "synthetic-dispatch-second-token"
	role := uuid.NewString()
	w1aPGExec(t, db, `INSERT INTO iam.users(id,username,password_hash) VALUES ($1,$1,$2)`, actorID, passwordHash)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES ($1,'Synthetic command operator')`, role)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES ($1,'device.read'),($1,'device.reboot'),($1,'operation.reboot.draft.create')`, role)
	w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings (user_id,role_id,selector) VALUES ($1,$2,'global')`, actorID, role)
	w1aPGExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES ('step4-command-key','synthetic')`)
	for _, entry := range [][2]string{{deviceID, token}, {secondID, secondToken}} {
		w1aPGExec(t, db, `INSERT INTO fleet.devices (id,name,type,platform,address,status,last_heartbeat,firmware,config,installed_at,stats,capabilities,capabilities_received_at)
			VALUES ($1,$1,'windows','windows','','online',now(),'fixture','{}',now(),'{}',
			'{"supportedFeatures":["capability_manifest_v1","command_reboot"]}',now())`, entry[0])
		w1aPGExec(t, db, `INSERT INTO fleet.device_enrollments
			(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,approved_at,device_token)
			VALUES ($1,$1,'step4-command-key','active','step4',now(),$2)`, entry[0], entry[1])
	}
	cookieValue := strings.Repeat("a", 64)
	digest := hashDashboardAuthToken(cookieValue)
	if err := pg.CreateHumanLoginToken(ctx, store.AuthToken{TokenHash: digest, UserID: actorID,
		ExpiresAt: time.Now().Add(time.Hour), SessionKind: store.AuthSessionBrowser}, passwordHash); err != nil {
		t.Fatal(err)
	}
	actor := store.CommandActor{UserID: actorID, SessionDigest: digest}
	cm := NewConnectionManager()
	httpSrv := NewServer(pg, cm, "")
	httpSrv.EnableUnifiedDashboard()
	handler := SetupRouter(httpSrv)
	deviceSrv := NewDeviceGRPCServer(pg, cm)
	streamSrv := NewCommandGRPCServer(pg, cm)
	deviceContext := metadata.NewIncomingContext(ctx, metadata.Pairs(deviceIDMetadataKey, deviceID, deviceTokenMetadataKey, token))
	newCommand := func() device.Command {
		cid := uuid.NewString()
		return device.Command{ID: "CMD-" + cid, CommandID: cid, DeviceID: deviceID,
			CommandType: device.CommandTypeReboot, PayloadJSON: `{"force":false}`,
			TimeoutSeconds: 60, Status: device.CommandStatusPending, IssuedAt: time.Now().UnixMilli()}
	}
	credential := store.RBACManagementActor{ActorUserID: actorID}
	digestBytes, err := hex.DecodeString(digest)
	if err != nil {
		t.Fatal(err)
	}
	copy(credential.SessionDigest[:], digestBytes)
	operationInput := store.OperationInput{Verb: store.OperationRebootDevice, DeviceIDs: []string{deviceID}}
	queue := func(t *testing.T) device.Command {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/devices/"+deviceID+"/reboot", strings.NewReader(`{"force":false}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://example.com")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Idempotency-Key", uuid.NewString())
		req.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: cookieValue})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		var receipt struct {
			RequestID string `json:"request_id"`
		}
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.RequestID == "" {
			t.Fatalf("unified reboot alias = %d: %s", w.Code, w.Body)
		}
		var commandID string
		if err := db.QueryRowContext(ctx, `SELECT command_id FROM ops.operation_domain_bindings
			WHERE request_id=$1 AND command_id IS NOT NULL`, receipt.RequestID).Scan(&commandID); err != nil {
			t.Fatal(err)
		}
		row, err := pg.GetCommandByUUID(commandID)
		if err != nil {
			t.Fatal(err)
		}
		return *row
	}
	hint := func(callCtx context.Context) bool {
		out, err := deviceSrv.Heartbeat(callCtx, &v1.HeartbeatRequest{DeviceId: deviceID})
		if err != nil {
			t.Error(err)
			return false
		}
		return out.GetHasPendingCommand()
	}
	poll := func() []PollCommand {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/poll", nil)
		req.Header.Set(deviceTokenMetadataKey, token)
		w := httptest.NewRecorder()
		httpSrv.handleDevicePoll(w, req)
		var out PollResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Errorf("poll status %d body %s", w.Code, w.Body.String())
		}
		return out.Commands
	}
	state := func(t *testing.T, cmd device.Command, want string) {
		t.Helper()
		var got string
		if err := db.QueryRowContext(ctx, `SELECT settlement_state FROM ops.command_authority WHERE command_id=$1`,
			cmd.CommandID).Scan(&got); err != nil || got != want {
			t.Fatalf("command state %q, want %q: %v", got, want, err)
		}
	}
	revoke := func(t *testing.T) {
		w1aPGExec(t, db, `DELETE FROM iam.rbac_role_actions WHERE role_id=$1 AND action='device.reboot'`, role)
	}
	regrant := func(t *testing.T) {
		w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions (role_id,action) VALUES ($1,'device.reboot')`, role)
	}

	t.Run("one_claim_after_heartbeat_and_receipt_after_issuer_revocation", func(t *testing.T) {
		cmd := queue(t)
		if hint(ctx) || !hint(deviceContext) {
			t.Fatal("Heartbeat did not distinguish unavailable device credentials from live authority")
		}
		state(t, cmd, "pending")
		if _, err := deviceSrv.PushCommand(ctx, commandFrame(cmd)); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("direct PushCommand bypass: %v", err)
		}
		start := make(chan struct{})
		pollResults := make(chan []PollCommand, 1)
		frames := make(chan []*v1.Command, 1)
		hints := make(chan bool, 1)
		go func() { <-start; pollResults <- poll() }()
		go func() {
			<-start
			capture := &captureCommandStream{ctx: deviceContext}
			streamSrv.pushCommand(deviceID, cmd, capture)
			frames <- capture.commands
		}()
		go func() { <-start; hints <- hint(deviceContext) }()
		close(start)
		if n := len(<-pollResults) + len(<-frames); n != 1 {
			t.Fatalf("concurrent Stream and Poll reservations: %d", n)
		}
		<-hints
		state(t, cmd, "claimed")
		revoke(t)
		if hint(deviceContext) || len(poll()) != 0 {
			t.Fatal("reserved command returned to the outbox")
		}
		if err := pg.SettleAuthorizedCommand(ctx, secondID, secondToken, cmd.CommandID, device.CommandStatusCompleted, "done"); !errors.Is(err, store.ErrStrictCommandNotOwned) {
			t.Fatalf("wrong device receipt: %v", err)
		}
		req := &v1.CommandResult{CommandId: cmd.CommandID, DeviceId: deviceID, Status: "completed", Message: "done"}
		for i := 0; i < 2; i++ {
			out, err := deviceSrv.ReportCommandResult(deviceContext, req)
			if err != nil || !out.GetAccepted() {
				t.Fatalf("terminal receipt %d: %v", i, err)
			}
		}
		state(t, cmd, "settled")
		regrant(t)
		if hint(deviceContext) || len(poll()) != 0 {
			t.Fatal("settled command revived after regrant")
		}
	})

	t.Run("revoke_and_regrant_before_any_scan", func(t *testing.T) {
		cmd := queue(t)
		// This privileged fixture intentionally leaves authz_version unchanged.
		// A newly granted generation must still revoke the original command.
		revoke(t)
		regrant(t)
		if hint(deviceContext) || len(poll()) != 0 {
			t.Fatal("old command survived a grant-generation change")
		}
		capture := &captureCommandStream{ctx: deviceContext}
		streamSrv.pushCommand(deviceID, cmd, capture)
		if len(capture.commands) != 0 {
			t.Fatal("old command reached CommandStream")
		}
		state(t, cmd, "revoked")
	})

	t.Run("unrelated_account_authority_version_preserves_command", func(t *testing.T) {
		const unrelated = "step4-command-unrelated"
		w1aPGExec(t, db, `INSERT INTO iam.users(id,username,password_hash) VALUES ($1,$1,'synthetic')`, unrelated)
		w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES ($1,$2,'global')`, unrelated, role)
		cmd := queue(t)
		before, err := pg.RBACAuthorityVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := pg.SetUserRBACDisabled(t.Context(), unrelated, true); err != nil {
			t.Fatal(err)
		}
		after, err := pg.RBACAuthorityVersion(ctx)
		if err != nil || after != before+1 {
			t.Fatalf("fixture did not change RBAC version once: %d→%d, %v", before, after, err)
		}
		received := poll()
		if len(received) != 1 || received[0].CommandID != cmd.CommandID {
			t.Fatalf("unrelated principal revocation blocked device command: %+v", received)
		}
		state(t, cmd, "claimed")
		if err := pg.SettleAuthorizedCommand(ctx, deviceID, token, cmd.CommandID, device.CommandStatusCompleted, "done"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("moving_out_and_back_preserves_scope_but_retires_old_command", func(t *testing.T) {
		const project, dimension = "step4-command-project", "command_site"
		east := store.OrganizationNodeID(project, []store.LabelValue{{Key: dimension, Value: "east"}})
		w1aPGExec(t, db, `INSERT INTO fleet.label_keys(key,kind,controlled) VALUES ($1,'dimension',true)`, dimension)
		w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES ($1,'east'),($1,'west')`, dimension)
		w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES ($1,'Synthetic command sites',ARRAY[$2]::text[])`, project, dimension)
		w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
			VALUES ($1,$2,'[{"key":"command_site","value":"east"}]')`, project, east)
		move := func(site string) {
			t.Helper()
			if err := pg.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: deviceID, Key: dimension, Value: site, Source: "manual"}); err != nil {
				t.Fatal(err)
			}
		}
		move("east")
		w1aPGExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1`, actorID)
		w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
			VALUES ($1,$2,'device_node',$3,$4)`, actorID, role, project, east)
		stale := queue(t)
		move("west")
		move("east")
		fresh := queue(t)
		received := poll()
		if len(received) != 1 || received[0].CommandID != fresh.CommandID {
			t.Fatalf("node movement did not distinguish stale and new approvals: %+v", received)
		}
		state(t, stale, "revoked")
		state(t, fresh, "claimed")
		if err := pg.SettleAuthorizedCommand(ctx, deviceID, token, fresh.CommandID, device.CommandStatusCompleted, "done"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("legacy_and_maintenance_fail_closed", func(t *testing.T) {
		cmd := newCommand()
		if err := pg.CreateCommand(cmd); !errors.Is(err, store.ErrOperationDenied) {
			t.Fatalf("raw controlled command was accepted: %v", err)
		}
		if err := pg.QueueAuthorizedCommand(ctx, cmd, "device.reboot", actor, evaluateAuthorizedCommand); !errors.Is(err, store.ErrOperationDenied) {
			t.Fatalf("old authorized queue was accepted: %v", err)
		}
		w1aPGExec(t, db, `INSERT INTO ops.commands(id,command_id,device_id,command_type,payload_json,status,timeout_seconds,issued_at,created_by)
			VALUES($1,$2,$3,'reboot','{"force":false}','pending',60,clock_timestamp(),'legacy fixture')`, cmd.ID, cmd.CommandID, deviceID)
		if hint(deviceContext) || len(poll()) != 0 {
			t.Fatal("legacy command without authority reached a carrier")
		}
		row, err := pg.GetCommandByUUID(cmd.CommandID)
		if err != nil || row.Status != device.CommandStatusRejected || !strings.Contains(row.ResultMessage, "AUTHORITY_MISSING") {
			t.Fatalf("missing authority was not terminalized: %+v %v", row, err)
		}
		if err := pg.QueueMaintenanceCommand(ctx, newCommand(), "device.reboot", evaluateAuthorizedCommand); !errors.Is(err, store.ErrCommandMaintenanceLogin) {
			t.Fatalf("ordinary app login obtained maintenance authority: %v", err)
		}
		const maintainer = "step4_command_maintainer"
		w1aPGExec(t, db, `CREATE ROLE deviceops_command_maintenance NOLOGIN;
			CREATE ROLE step4_command_maintainer LOGIN;
			GRANT deviceops_app,deviceops_command_maintenance TO step4_command_maintainer`)
		var targetRole string
		if err := db.QueryRowContext(ctx, `SELECT 'devops_maint_' ||
			substring(encode(sha256(convert_to(id||':'||instance_id::text,'UTF8')),'hex') FOR 48)
			FROM fleet.devices WHERE id=$1`, deviceID).Scan(&targetRole); err != nil {
			t.Fatal(err)
		}
		quotedRole := pq.QuoteIdentifier(targetRole)
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if _, err := db.ExecContext(cleanup, `DROP ROLE step4_command_maintainer; DROP ROLE deviceops_command_maintenance; DROP ROLE IF EXISTS `+quotedRole); err != nil {
				t.Errorf("clean up simulated maintenance roles: %v", err)
			}
		})
		dsn := strings.Replace(pgtest.RoleDSN(t, db, "deviceops_app"), " user=deviceops_app", " user="+maintainer, 1)
		maintenanceDB, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { maintenanceDB.Close() })
		maintenance := store.NewPGStore(maintenanceDB)
		queued := newCommand()
		if err := maintenance.CheckCommandMaintenanceLogin(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := maintenance.QueueMaintenanceCommand(ctx, queued, "device.reboot", evaluateAuthorizedCommand); !errors.Is(err, store.ErrCommandAuthorityDenied) {
			t.Fatalf("maintenance login obtained an ordinary target: %v", err)
		}
		w1aPGExec(t, db, `CREATE ROLE `+quotedRole+` NOLOGIN; GRANT `+quotedRole+` TO step4_command_maintainer`)
		if err := maintenance.QueueMaintenanceCommand(t.Context(), queued, "device.reboot", evaluateAuthorizedCommand); err != nil {
			t.Fatal(err)
		}
		var audited string
		if err := db.QueryRowContext(ctx, `SELECT actor_user_id FROM ops.command_authority
			WHERE command_id=$1 AND origin_kind='maintenance' AND session_id IS NULL`, queued.CommandID).Scan(&audited); err != nil || audited != maintainer {
			t.Fatalf("maintenance audit actor = %q: %v", audited, err)
		}
		w1aPGExec(t, db, `REVOKE deviceops_command_maintenance FROM step4_command_maintainer`)
		w1aPGExec(t, db, `GRANT deviceops_command_maintenance TO step4_command_maintainer`)
		if len(poll()) != 0 {
			t.Fatal("maintenance command revived after a regrant")
		}
		state(t, queued, "revoked")

		w1aPGExec(t, db, `UPDATE iam.rbac_authority SET emergency_read_only=true,authz_version=authz_version+1 WHERE id=1`)
		if _, err := pg.PreviewOperation(ctx, credential, operationInput); !errors.Is(err, store.ErrOperationDenied) {
			t.Fatalf("emergency read-only allowed issue: %v", err)
		}
		if err := maintenance.QueueMaintenanceCommand(t.Context(), newCommand(), "device.reboot", evaluateAuthorizedCommand); !errors.Is(err, store.ErrCommandAuthorityDenied) {
			t.Fatalf("emergency read-only allowed maintenance issue: %v", err)
		}
	})
}
