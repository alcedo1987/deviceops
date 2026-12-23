//go:build integration

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

const phase1BrowserDeviceToken = "phase1-loopback-mtls-device-token"

type phase1BrowserFixture struct {
	Users                map[string]string `json:"users"`
	DeviceID             string            `json:"deviceID"`
	OtherDeviceID        string            `json:"otherDeviceID"`
	TaskID               string            `json:"taskID"`
	BatchID              string            `json:"batchID"`
	AttendTaskID         string            `json:"attendTaskID"`
	AttendBatchID        string            `json:"attendBatchID"`
	FileID               string            `json:"fileID"`
	FileSHA              string            `json:"fileSHA"`
	PriorFileID          string            `json:"priorFileID"`
	PriorFileSHA         string            `json:"priorFileSHA"`
	OtherFileID          string            `json:"otherFileID"`
	SetupBundleName      string            `json:"setupBundleName"`
	SetupBundleSHA       string            `json:"setupBundleSHA"`
	OtherSetupBundleName string            `json:"otherSetupBundleName"`
	LabelKey             string            `json:"labelKey"`
	OrganizationKey      string            `json:"organizationKey"`
	ProjectID            string            `json:"projectID"`
	ProjectName          string            `json:"projectName"`
	PendingDeviceID      string            `json:"pendingDeviceID"`
	OtherPendingDeviceID string            `json:"otherPendingDeviceID"`
}

func seedPhase1Browser(t *testing.T, db *sql.DB, st *store.PGStore, password, files string) phase1BrowserFixture {
	t.Helper()
	f := phase1BrowserFixture{
		Users: map[string]string{"admin": store.RBACProtectedUserID, "operator": "phase1-operator", "viewer": "phase1-viewer",
			"globalViewer": "phase1-global-viewer", "globalOperator": "phase1-global-operator", "profileOnly": "phase1-profile-only", "accountSecurity": "phase1-account-security"},
		DeviceID: "phase1-fixture-a", OtherDeviceID: "phase1-fixture-b",
		TaskID: "33333333-3333-4333-8333-333333333333", BatchID: "44444444-4444-4444-8444-444444444444",
		AttendTaskID: "55555555-5555-4555-8555-555555555555", AttendBatchID: "66666666-6666-4666-8666-666666666666",
		FileID: "11111111-1111-4111-8111-111111111111", PriorFileID: "22222222-2222-4222-8222-222222222222",
		OtherFileID: "77777777-7777-4777-8777-777777777777", LabelKey: "phase1-fixture-site",
		SetupBundleName: "phase1-install-a.zip", OtherSetupBundleName: "phase1-install-b.zip",
		OrganizationKey: "phase1-fixture-zone", ProjectID: "phase1-fixture", ProjectName: "Phase 1 合成项目",
		PendingDeviceID: "phase1-enroll-pending", OtherPendingDeviceID: "phase1-enroll-hidden",
	}
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pg := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		must(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	must(err)
	pg(`INSERT INTO iam.users(id,username,password_hash,role,scope_mode,principal_kind)
		VALUES($1,$1,$2,'admin','global','human')`, f.Users["admin"], string(hash))
	pg(`INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
		SELECT $1,id,'global' FROM iam.rbac_roles WHERE builtin_key=$2`, f.Users["admin"], store.RBACProtectedRoleKey)
	for _, account := range []string{"operator", "viewer", "globalViewer", "globalOperator", "profileOnly", "accountSecurity"} {
		username := f.Users[account]
		must(st.CreateUser(store.User{ID: username, Username: username, PasswordHash: string(hash)}))
	}
	for _, key := range []string{f.LabelKey, f.OrganizationKey} {
		must(st.UpsertLabelKey(ctx, store.LabelKey{Key: key, Kind: store.LabelKindDimension, Controlled: true}))
	}
	for _, pair := range []store.LabelValue{{Key: f.LabelKey, Value: "A"}, {Key: f.LabelKey, Value: "B"},
		{Key: f.OrganizationKey, Value: "东区"}, {Key: f.OrganizationKey, Value: "西区"}, {Key: f.OrganizationKey, Value: "备用区"}} {
		must(st.UpsertLabelValue(ctx, pair))
	}
	must(st.UpsertProject(ctx, store.Project{ID: f.ProjectID, DisplayName: f.ProjectName, Dimensions: []string{f.OrganizationKey, f.LabelKey}}))
	for _, path := range [][]store.LabelValue{
		{{Key: f.OrganizationKey, Value: "东区"}, {Key: f.LabelKey, Value: "A"}},
		{{Key: f.OrganizationKey, Value: "备用区"}, {Key: f.LabelKey, Value: "A"}},
		{{Key: f.OrganizationKey, Value: "西区"}, {Key: f.LabelKey, Value: "B"}},
	} {
		_, created, err := st.RegisterOrganizationPath(ctx, f.ProjectID, path)
		must(err)
		if !created {
			t.Fatal("fixture organization path was not newly seeded")
		}
	}

	pg(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform,os_arch)
		VALUES ($1,'Phase 1 合成设备 A','fixture','','online',NOW(),'fixture-2','{}',NOW(),'{}','windows','x86_64'),
		       ($2,'Phase 1 跨范围设备 B','fixture','','online',NOW(),'fixture-2','{}',NOW(),'{}','windows','x86_64')`, f.DeviceID, f.OtherDeviceID)
	must(store.SeedData(db))
	seedBrowserTerminalPolicies(t, st, f.Users["admin"],
		store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: "东区"}, {Key: f.LabelKey, Value: "A"}}),
		store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: "西区"}, {Key: f.LabelKey, Value: "B"}}),
	)
	matched := store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: "东区"}, {Key: f.LabelKey, Value: "A"}})
	read := []string{"device.read", "device.monitor.read", "device.organization.read", "device.label.read",
		"release.read", "reports.p2p.read", "agent.thread.read", "agent.tool.read", "governance.read", "file.read",
		"terminal_file.read", "terminal_policy.applicable.read", "setup.read", "config.read"}
	write := []string{"device.reboot", "remote_desktop.session.manage", "agent.thread.write", "agent.run.cancel",
		"release.create", "release.lifecycle", "setup.approve", "config.preview.read", "config.preview", "config.confirm", "config.rollback"}
	operatorRole := grantJarvisFixtureRole(t, db, f.Users["operator"], f.ProjectID, matched, append(append([]string{}, read...), write...)...)
	viewerRole := grantJarvisFixtureRole(t, db, f.Users["viewer"], f.ProjectID, matched, read...)
	backup := store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: "备用区"}, {Key: f.LabelKey, Value: "A"}})
	for _, binding := range [][2]string{{f.Users["operator"], operatorRole}, {f.Users["viewer"], viewerRole}} {
		pg(`INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id) VALUES($1,$2,'device_node',$3,$4)`,
			binding[0], binding[1], f.ProjectID, backup)
	}
	grantJarvisFixtureRole(t, db, f.Users["globalViewer"], "", "", read...)
	grantJarvisFixtureRole(t, db, f.Users["globalOperator"], "", "", append(append([]string{}, read...), write...)...)
	for i, id := range []string{f.DeviceID, f.OtherDeviceID} {
		must(st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: id, Key: f.LabelKey, Value: []string{"A", "B"}[i], Source: store.LabelSourceManual}))
		must(st.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: id, Key: f.OrganizationKey, Value: []string{"东区", "西区"}[i], Source: store.LabelSourceManual}))
	}
	pg(`UPDATE fleet.devices SET capabilities=$1,capabilities_received_at=clock_timestamp() WHERE id=$2`,
		`{"protoVersion":2,"firmwareVersion":"fixture-2","supportedFeatures":["capability_manifest_v1","command_reboot","remote_desktop_vnc","release_install_attended","release_install_silent","release_download","command_app_upgrade","heartbeat_metrics"]}`, f.DeviceID)
	// The visible Scope-check logs precede the synthetic Canary observation window.
	pg(`INSERT INTO telemetry.fault_logs(id,device_id,timestamp,type,severity,message,resolved)
		VALUES ('phase1-a-log',$1,NOW()-interval '5 minutes','software','high','phase1-scope-a-log',false),
		       ('phase1-b-log',$2,NOW()-interval '5 minutes','software','critical','phase1-private-b-log',false)`, f.DeviceID, f.OtherDeviceID)
	const installKeyID = "phase1-fixture-key"
	must(st.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{ID: installKeyID, SecretPlaintext: "phase1-fixture-proof",
		LabelKey: f.LabelKey, LabelValue: "A", RequireApproval: true, CreatedBy: f.Users["admin"], ExpiresAt: time.Now().Add(time.Hour)}))
	pg(`INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token,hostname,platform,label_key,label_value)
		VALUES ($1,'phase1-active-a',$5,'active','418622',$7,'phase1-device-a','windows',$6,'A'),
		       ($2,'phase1-active-b',$5,'active','418633','phase1-other-loopback-token','phase1-device-b','windows',$6,'B'),
		       ($3,'phase1-pending-a',$5,'pending','418644',NULL,'phase1-pending-a','windows',$6,'A'),
		       ($4,'phase1-pending-b',$5,'pending','418655',NULL,'phase1-pending-b','windows',$6,'B')`,
		f.DeviceID, f.OtherDeviceID, f.PendingDeviceID, f.OtherPendingDeviceID, installKeyID, f.LabelKey, phase1BrowserDeviceToken)
	const setupBundleID = "99999999-9999-4999-8999-999999999999"
	for _, file := range []struct{ id, name, mode, value, version, fileType, purpose string }{
		{f.FileID, "phase1-current.exe", "global_shared", "", "2.0.0", "windows_app", "business_app"},
		{f.PriorFileID, "phase1-prior.exe", "global_shared", "", "1.0.0", "windows_app", "business_app"},
		{f.OtherFileID, "phase1-private-b-file.exe", "restricted", "B", "1.0.0", "windows_app", "business_app"},
		{setupBundleID, f.SetupBundleName, "restricted", "A", "1.2.3", "system", store.FilePurposeInstallerBundle},
		{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", f.OtherSetupBundleName, "restricted", "B", "2.4.6", "system", store.FilePurposeInstallerBundle},
	} {
		data := []byte("Local synthetic fixture " + file.name)
		if file.purpose == store.FilePurposeInstallerBundle {
			var archive bytes.Buffer
			writer := zip.NewWriter(&archive)
			entry, err := writer.Create("fixture.txt")
			must(err)
			_, err = entry.Write(data)
			must(err)
			must(writer.Close())
			data = archive.Bytes()
		}
		digest := sha256.Sum256(data)
		hexDigest := hex.EncodeToString(digest[:])
		path := filepath.Join(files, file.name)
		must(os.WriteFile(path, data, 0600))
		key := ""
		if file.mode == "restricted" {
			key = f.LabelKey
		}
		pg(`INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id,
			purpose,platform,artifact_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'windows',$12)`,
			file.id, file.name, len(data), file.fileType, hexDigest, path, file.mode, key, file.value, f.Users["admin"], file.purpose, file.version)
		switch file.id {
		case f.FileID:
			f.FileSHA = hexDigest
		case f.PriorFileID:
			f.PriorFileSHA = hexDigest
		case setupBundleID:
			f.SetupBundleSHA = hexDigest
		}
	}
	pg(`INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,status,created_by,total_devices,pending_devices,needs_attended_devices,upgrade_kind)
		VALUES ($1,'Phase 1 合成升级',$3,'windows_app','draft',$4,1,1,0,'business_app'),
		       ($2,'Phase 1 人工接管',$3,'windows_app','running',$4,1,0,1,'business_app')`,
		f.TaskID, f.AttendTaskID, f.FileID, f.Users["admin"])
	pg(`INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,status,total_devices,pending_devices)
		VALUES ($1,$3,1,'pending',1,1), ($2,$4,1,'pushing',1,0)`, f.TaskID, f.AttendTaskID, f.BatchID, f.AttendBatchID)
	pg(`INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status,error_code)
		VALUES ($1,$3,$4,'pending',NULL), ($2,$3,$4,'needs_attended','NEEDS_ATTENDED')`, f.BatchID, f.AttendBatchID, f.DeviceID, f.FileID)
	seedPhase1BrowserReadModels(t, st, f)
	// Model an existing terminal that reported the legacy enrollment spelling.
	pg(`UPDATE fleet.devices SET platform='win' WHERE id=$1`, f.DeviceID)
	return f
}

func seedPhase1BrowserReadModels(t *testing.T, st *store.PGStore, f phase1BrowserFixture) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	cpu, zero := "Phase 1 fixture CPU", float32(0)
	for i := range 2 {
		at := now.Add(time.Duration(i-1) * 10 * time.Second)
		uptime, rx, tx := int32(100+i*10), int64(i*1024), int64(i*2048)
		_, err := st.PersistDeviceObservability(ctx, store.DeviceObservabilityReport{
			DeviceID: f.DeviceID, Platform: "windows", OSArch: "x86_64", ReportedAt: &at, ReceivedAt: at,
			Inventory: &store.DeviceInventory{CPUModel: &cpu}, Metrics: &store.DeviceTelemetrySample{
				CPUPercent: &zero, UptimeSeconds: &uptime, NetworkRxBytes: &rx, NetworkTxBytes: &tx,
			}, Network: &store.DeviceNetworkInfo{NetType: "ETHERNET"},
		})
		must(err)
	}
	_, err := st.PersistDeviceObservability(ctx, store.DeviceObservabilityReport{
		DeviceID: f.DeviceID,
		Inventory: &store.DeviceInventory{
			CPUModel: &cpu, MemoryTotalBytes: int64Pointer(8 << 30), SystemDiskTotalBytes: int64Pointer(64 << 30),
		},
		Metrics: &store.DeviceTelemetrySample{
			MemoryPercent: float32Pointer(31.5), DiskPercent: float32Pointer(25),
			NetworkRxBytes: int64Pointer(0), NetworkTxBytes: int64Pointer(960), UptimeSeconds: int32Pointer(0),
		},
	})
	must(err)
	must(st.CreateRemoteDesktopSession(ctx, store.RemoteDesktopSession{
		ID: "88888888-8888-4888-8888-888888888888", DeviceID: f.DeviceID, Entry: "chat", Status: store.RemoteDesktopStatusPending,
		InitiatorUsername: "phase1-audit-private-actor", ClientIP: "192.0.2.91",
	}))
	confirm := time.Now().UTC()
	must(st.ActivateRemoteDesktopSession(ctx, "88888888-8888-4888-8888-888888888888", confirm, now.Add(time.Hour)))
	ended := time.Now().UTC()
	must(st.EndRemoteDesktopSession(ctx, "88888888-8888-4888-8888-888888888888", store.RemoteDesktopStatusEnded,
		store.RemoteDesktopReasonManual, "", ended, ended.Sub(confirm).Milliseconds()))
	must(st.SetP2PConfig(ctx, store.P2PConfig{}))
	must(st.SetRateLimitConfig(ctx, store.RateLimitConfig{BPSLimit: 2 * 1024 * 1024, MaxConcurrentPushes: 3}))
	for i := range 11 {
		must(st.InsertRateLimitSample(ctx, syntheticBandwidth(now.Add(-time.Duration(i)*time.Minute))))
	}
}

type phase1ReleaseRecorder struct {
	captureCommandStream
	mu       sync.Mutex
	attended int
}

func (r *phase1ReleaseRecorder) Send(command *v1.Command) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch command.GetCommandType() {
	case "prefetch":
		return nil
	case "install_attended":
		r.attended++
		return nil
	default:
		return errors.New("unexpected synthetic release command")
	}
}

func phase1BrowserRecoveryDevice(ctx context.Context, srv *Server, t *testing.T, id string) (*atomic.Int64, <-chan error) {
	t.Helper()
	serverCert, roots, _ := jarvisFixtureTLS(t)
	clientCert, _, _ := jarvisFixtureClient(t, serverCert, id)
	rpc, err := srv.NewJarvisRecoveryGRPC(serverCert, roots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rpc.Stop)
	go func() { _ = rpc.Serve(listener) }()
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithNoProxy(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientCert},
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var receipts atomic.Int64
	worker := make(chan error, 1)
	ready := make(chan error, 1)
	go func() {
		deviceCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-device-id", id, "x-device-token", phase1BrowserDeviceToken,
			jarvisRebootStreamHeader, jarvisRebootStreamVersion))
		stream, err := v1.NewCommandServiceClient(conn).CommandStream(deviceCtx, &v1.CommandStreamRequest{DeviceId: id})
		if err == nil {
			_, err = stream.Header()
		}
		ready <- err
		if err != nil {
			return
		}
		for {
			cmd, err := stream.Recv()
			if err != nil {
				if ctx.Err() != nil {
					err = nil
				}
				worker <- err
				return
			}
			if cmd.GetDeviceId() != id || cmd.GetCommandType() != "reboot" || cmd.GetPayloadJson() != store.JarvisRebootPayload {
				worker <- errors.New("unexpected command on the synthetic recovery stream")
				return
			}
			response, err := v1.NewDeviceServiceClient(conn).ReportCommandResult(deviceCtx, &v1.CommandResult{
				DeviceId: id, CommandId: cmd.GetCommandId(), Status: "scheduled",
			})
			if err != nil || !response.GetAccepted() {
				worker <- errors.New("synthetic recovery receipt was not accepted")
				return
			}
			receipts.Add(1)
		}
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("synthetic recovery stream did not open")
	}
	return &receipts, worker
}

// This is a browser fixture clock, scoped to a successful Canary observation
// of the synthetic task. Independent signature verification remains real.
func phase1BrowserClock(t *testing.T, db *sql.DB, f phase1BrowserFixture, inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, jarvisBusinessRoot+"/canary/") || !strings.HasSuffix(r.URL.Path, "/advance") {
			inner.ServeHTTP(w, r)
			return
		}
		recorder := httptest.NewRecorder()
		inner.ServeHTTP(recorder, r)
		if recorder.Code == http.StatusOK {
			var plan store.JarvisCanary
			if err := json.Unmarshal(recorder.Body.Bytes(), &plan); err != nil {
				t.Error("synthetic Canary fixture returned an invalid plan")
				http.Error(w, "fixture unavailable", http.StatusInternalServerError)
				return
			}
			if plan.State == "OBSERVING" && plan.BatchID == f.BatchID {
				_, err := db.ExecContext(r.Context(), `WITH plan AS (
					UPDATE jarvis.canary_plans SET observing_at=NOW()-interval '2 minutes' WHERE id=$1 RETURNING id
				), installed AS (
					UPDATE delivery.release_batch_devices SET status='installed',installed_at=NOW()-interval '80 seconds'
					WHERE batch_id=$2 AND device_id=$3 AND EXISTS (SELECT 1 FROM plan) RETURNING device_id
				)
				INSERT INTO telemetry.device_telemetry_samples(device_id,received_at,source) SELECT device_id,NOW()-interval '10 seconds','agent_report' FROM installed`,
					plan.ID, f.BatchID, f.DeviceID)
				if err != nil {
					t.Error("could not advance the isolated Canary fixture clock")
					http.Error(w, "fixture unavailable", http.StatusInternalServerError)
					return
				}
			}
		}
		for key, values := range recorder.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(recorder.Body.Bytes())
	})
}

func TestJarvisPhase1FourViewportThreeRoleBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to the local Phase 1 browser matrix")
	}
	db := pgtest.Open(t)
	// Three browser contexts load dashboard sections concurrently. Leave room
	// for the authority connections and the synthetic terminal's command stream.
	db.SetMaxOpenConns(32)
	w1aPGAssert(t, db, "Phase 1 chrome uses an isolated PostgreSQL 18.3 Unix socket", `SELECT
		current_setting('server_version_num')='180003' AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''`)
	const password = "Synthetic-Phase1-Chrome-Only"
	files := t.TempDir()
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("FILE_STORAGE_DIR", files)
	t.Setenv("FILE_HTTP_HOST", "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("31", 32))
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := store.NewPGStore(db)
	f := seedPhase1Browser(t, db, st, password, files)
	w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET approved_at=clock_timestamp(), approved_by=$2
		WHERE device_id=$1 AND status='active'`, f.DeviceID, f.Users["admin"])
	for id, labels := range map[string][]store.LabelValue{
		f.PendingDeviceID:      {{Key: f.OrganizationKey, Value: "东区"}, {Key: f.LabelKey, Value: "A"}},
		f.OtherPendingDeviceID: {{Key: f.OrganizationKey, Value: "西区"}, {Key: f.LabelKey, Value: "B"}},
	} {
		w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET target_org_project_id=$2,target_org_labels=$3::jsonb
			WHERE device_id=$1 AND status='pending'`, id, f.ProjectID, string(jarvisTestJSON(t, labels)))
	}
	east := store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: "东区"}, {Key: f.LabelKey, Value: "A"}})
	backup := store.OrganizationNodeID(f.ProjectID, []store.LabelValue{{Key: f.OrganizationKey, Value: "备用区"}, {Key: f.LabelKey, Value: "A"}})
	grantJarvisFixtureRole(t, db, f.Users["operator"], f.ProjectID, east, "enrollment.read", "enrollment.approve", "remote_desktop.audit.read")
	grantJarvisFixtureRole(t, db, f.Users["operator"], f.ProjectID, backup, "enrollment.read", "enrollment.approve")
	grantJarvisFixtureRole(t, db, f.Users["viewer"], f.ProjectID, east, "enrollment.read", "remote_desktop.audit.read")
	for _, key := range []string{"globalViewer", "globalOperator"} {
		grantJarvisFixtureRole(t, db, f.Users[key], "", "", "enrollment.read", "remote_desktop.audit.read")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	stream := &phase1ReleaseRecorder{captureCommandStream: captureCommandStream{ctx: ctx}}
	connections := NewConnectionManager()
	connections.Register(f.DeviceID, stream)
	previousCommander := store.GetCommanderInstance()
	t.Cleanup(func() { store.SetCommander(previousCommander) })
	store.SetCommander(NewGRPCCommander(st, connections))
	srv := NewServer(st, connections, "")
	srv.EnableUnifiedDashboard()
	srv.EnableRBACManagement()
	receipts, worker := phase1BrowserRecoveryDevice(ctx, srv, t, f.DeviceID)

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	server := &http.Server{Handler: phase1BrowserClock(t, db, f, h), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()

	// Chrome can outlive the normal heartbeat timeout when it checks 14
	// independent contexts. Keep only the two synthetic rows current.
	heartbeats := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				heartbeats <- nil
				return
			case <-ticker.C:
				if _, err := db.ExecContext(ctx, `UPDATE fleet.devices SET last_heartbeat=NOW() WHERE id IN ($1,$2)`, f.DeviceID, f.OtherDeviceID); err != nil && ctx.Err() == nil {
					heartbeats <- err
					return
				}
			}
		}
	}()
	manifest, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/phase1.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "PHASE1_BROWSER_ORIGIN=http://"+listener.Addr().String(), "PHASE1_BROWSER_PASSWORD="+password, "PHASE1_BROWSER_FIXTURE="+string(manifest))
	output, err := cmd.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(output, []byte(password), []byte("[redacted]")))
	cancel()
	if err != nil {
		stats := db.Stats()
		t.Logf("fixture pool: open=%d active=%d waiting=%d wait_total=%s", stats.OpenConnections, stats.InUse, stats.WaitCount, stats.WaitDuration)
		t.Fatal(err)
	}
	if err := <-worker; err != nil {
		t.Fatal(err)
	}
	if err := <-heartbeats; err != nil {
		t.Fatal(err)
	}
	var verified int
	err = db.QueryRowContext(t.Context(), `SELECT count(*) FROM jarvis.recovery_dispatches WHERE device_id=$1 AND state='VERIFIED'
		AND receipt_status='scheduled' AND health_signature IS NOT NULL`, f.DeviceID).Scan(&verified)
	if err != nil || verified != 1 || receipts.Load() != 1 {
		t.Fatalf("browser did not verify exactly one independently signed mTLS recovery: verified=%d, receipts=%d, error=%v", verified, receipts.Load(), err)
	}
	stream.mu.Lock()
	attended := stream.attended
	stream.mu.Unlock()
	// Release push now queues an authorized command. Use the real HTTP carrier
	// to reserve it with the synthetic terminal's active enrollment credential.
	poll := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+f.DeviceID+"/poll", nil).WithContext(t.Context())
	poll.Header.Set(deviceTokenMetadataKey, phase1BrowserDeviceToken)
	result := httptest.NewRecorder()
	h.ServeHTTP(result, poll)
	var polled PollResponse
	if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &polled) != nil ||
		polled.DeviceID != f.DeviceID || len(polled.Commands) != 1 || polled.Commands[0].CommandType != "DOWNLOAD_READY" {
		t.Fatalf("expected one authorized synthetic batch download, status=%d commands=%d", result.Code, len(polled.Commands))
	}
	attempt, err := st.GetReleaseAttendance(t.Context(), f.AttendBatchID, f.DeviceID)
	if err != nil || attended != 1 || attempt == nil || attempt.State != store.ReleaseAttendanceAttending {
		t.Fatalf("browser did not leave one independently auditable attended install in progress (delivery count=%d, storage error=%v)", attended, err)
	}
}
