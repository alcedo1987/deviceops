//go:build integration

package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

const (
	w1dBrowserOldDevice  = "phase1-fixture-old"
	w1dBrowserRawBody    = "synthetic <script>window.__w1dExecuted = true</script>\n"
	w1dBrowserLongPolicy = "用于核对终端拉取表格相邻列布局的合成超长白名单策略名称包含完整汉字且保持可定位"
	w1dBrowserLongFile   = "terminal_file_layout_regression_for_device_file_transfer_with_a_long_synthetic_name_1234567890_1234567890_1234567890_1234567890_1234567890.log"
)

type w1dBrowserManifest struct {
	Users              map[string]string `json:"users"`
	BaseURL            string            `json:"baseURL"`
	DisabledBaseURL    string            `json:"disabledBaseURL"`
	DeviceID           string            `json:"deviceID"`
	OldDeviceID        string            `json:"oldDeviceID"`
	OutOfScopeDeviceID string            `json:"outOfScopeDeviceID"`
	OutOfScopeOrgID    string            `json:"outOfScopeOrgID"`
	EarlyExpiredPullID string            `json:"earlyExpiredPullID"`
	OutOfScopePullID   string            `json:"outOfScopePullID"`
	ReadyPullID        string            `json:"readyPullID"`
	LabelKey           string            `json:"labelKey"`
	LongPolicyName     string            `json:"longPolicyName"`
	LongFileName       string            `json:"longFileName"`
}

func TestPhase2Wave1TerminalFilesBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_TERMINAL_FILES_BROWSER") != "1" {
		t.Skip("opt in to isolated C-4 Chrome with DEVICEOPS_TEST_TERMINAL_FILES_BROWSER=1")
	}
	db := pgtest.Open(t)
	const password = "Synthetic-Phase2-C4-Chrome-Only"
	published := t.TempDir()
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("FILE_STORAGE_DIR", published)
	t.Setenv("FILE_HTTP_HOST", "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("31", 32))
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	pg := store.NewPGStore(db)
	base := seedPhase1Browser(t, db, pg, password, published)
	eastNode := store.OrganizationNodeID(base.ProjectID, []store.LabelValue{
		{Key: base.OrganizationKey, Value: "东区"}, {Key: base.LabelKey, Value: "A"},
	})
	grantJarvisFixtureRole(t, db, base.Users["operator"], base.ProjectID, eastNode,
		"terminal_file.listing.read", "terminal_file.create", "terminal_file.content.read", "terminal_file.delete")
	w1aPGExec(t, db, `UPDATE ops.terminal_file_pull_policies SET name=$1 WHERE name=$2`, w1dBrowserLongPolicy, browserMatchingTerminalPolicy)
	fixture := w1dBrowserManifest{Users: base.Users, DeviceID: base.DeviceID, OldDeviceID: w1dBrowserOldDevice,
		OutOfScopeDeviceID: base.OtherDeviceID, LabelKey: base.LabelKey, LongPolicyName: w1dBrowserLongPolicy, LongFileName: w1dBrowserLongFile,
		OutOfScopeOrgID: store.OrganizationNodeID(base.ProjectID, []store.LabelValue{
			{Key: base.OrganizationKey, Value: "西区"}, {Key: base.LabelKey, Value: "B"},
		})}
	w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform,os_arch)
		SELECT $1,'合成旧终端',type,address,'online',NOW(),firmware,config,installed_at,stats,platform,os_arch
		FROM fleet.devices WHERE id=$2`, fixture.OldDeviceID, fixture.DeviceID)
	for _, pair := range []store.LabelValue{{Key: base.OrganizationKey, Value: "东区"}, {Key: base.LabelKey, Value: "A"}} {
		if err := pg.UpsertDeviceLabel(t.Context(), store.DeviceLabel{
			DeviceID: fixture.OldDeviceID, Key: pair.Key, Value: pair.Value, Source: store.LabelSourceManual,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.UpdateDeviceCapabilities(fixture.DeviceID, device.DeviceCapability{ProtoVersion: 1,
		FirmwareVersion: "fixture-c4", SupportedFeatures: []string{"capability_manifest_v1", "terminal_file_pull"}}); err != nil {
		t.Fatal(err)
	}
	files, _ := w1dTemporaryStorage(t)
	upload := NewTerminalFileUploadHandler(files, pg)
	seedW1dBrowserJobs(t, db, pg, upload, &fixture)

	server := NewServer(pg, NewConnectionManager(), "")
	server.EnableUnifiedDashboard()
	carrier, err := server.EnableTerminalFilePull(files)
	if err != nil {
		t.Fatal(err)
	}
	fixture.BaseURL = w1dBrowserOrigin(t, server, pg)
	disabled := NewServer(pg, NewConnectionManager(), "")
	disabled.EnableUnifiedDashboard()
	fixture.DisabledBaseURL = w1dBrowserOrigin(t, disabled, pg)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	connection := w1cFixtureClient(t, carrier, fixture.DeviceID)
	headers := metadata.AppendToOutgoingContext(ctx, deviceIDMetadataKey, fixture.DeviceID, deviceTokenMetadataKey, phase1BrowserDeviceToken)
	stream, err := v1.NewCommandServiceClient(connection).CommandStream(headers,
		&v1.CommandStreamRequest{DeviceId: fixture.DeviceID, TerminalFilePullVersion: proto.Uint32(1)})
	if err != nil {
		t.Fatal(err)
	}
	responseHeaders, err := stream.Header()
	if err != nil {
		t.Fatal(err)
	}
	markers := responseHeaders.Get(TerminalFilePullStreamHeader)
	gens := responseHeaders.Get(TerminalFilePullGenerationHeader)
	if len(markers) != 1 || markers[0] != TerminalFilePullVersionHeader || len(gens) != 1 {
		t.Fatal("synthetic carrier did not complete authenticated negotiation")
	}
	report := metadata.AppendToOutgoingContext(headers, TerminalFilePullGenerationHeader, gens[0])
	deviceDone := make(chan error, 1)
	go func() {
		defer func() { close(deviceDone) }()
		deviceDone <- runW1dBrowserDevice(t, report, stream, v1.NewDeviceServiceClient(connection), upload)
	}()
	heartbeatDone := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				heartbeatDone <- nil
				return
			case <-ticker.C:
				_, err := db.ExecContext(ctx, `UPDATE fleet.devices SET last_heartbeat=NOW() WHERE id IN ($1,$2,$3)`,
					fixture.DeviceID, fixture.OldDeviceID, fixture.OutOfScopeDeviceID)
				if err != nil && ctx.Err() == nil {
					heartbeatDone <- err
					return
				}
			}
		}
	}()
	manifest, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/terminal-files.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY"} {
		if value, ok := os.LookupEnv(key); ok {
			command.Env = append(command.Env, key+"="+value)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_TERMINAL_FILES_BROWSER_FIXTURE="+string(manifest), "DEVICEOPS_TERMINAL_FILES_BROWSER_PASSWORD="+password)
	output, browserErr := command.CombinedOutput()
	cancel()
	t.Logf("%s", bytes.ReplaceAll(output, []byte(password), []byte("[redacted]")))
	if err, ok := <-deviceDone; !ok || err != nil {
		t.Fatalf("synthetic carrier responder failed: %v", err)
	}
	if err := <-heartbeatDone; err != nil {
		t.Fatal("isolated browser device heartbeat fixture failed")
	}
	if browserErr != nil {
		t.Fatal(browserErr)
	}
	w1aPGAssert(t, db, "expected 4 RAW and 4 ZIP artifacts created and removed through actual browser routes",
		`SELECT count(*)=8 AND count(*) FILTER (WHERE encoding='raw')=4 AND count(*) FILTER (WHERE encoding='zip')=4
		  FROM ops.terminal_file_pull_jobs WHERE reason='离线合成浏览器核验' AND stage='ready' AND deleted_at IS NOT NULL`)
}

func w1dBrowserOrigin(t *testing.T, srv *Server, db *store.PGStore) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	router := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), db))
	server := &http.Server{Handler: router, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return "http://" + listener.Addr().String()
}

func seedW1dBrowserJobs(t *testing.T, db *sql.DB, pg *store.PGStore, upload http.Handler, fixture *w1dBrowserManifest) {
	t.Helper()
	ctx := t.Context()
	admin := fixture.Users["admin"]
	policies, err := pg.ListApplicableFilePullPolicies(ctx, admin, fixture.DeviceID, store.TerminalPolicyQuery{Page: 1, PageSize: 10})
	if err != nil || len(policies.Policies) != 1 {
		t.Fatalf("expected one applicable synthetic policy: %v", err)
	}
	flow := w1dTestFlow{store: pg, actor: admin, device: fixture.DeviceID, policy: policies.Policies[0].ID}
	body := []byte(w1dBrowserRawBody)
	job, command := flow.prepareRaw(t, body)
	req := w1dUploadRequest(t, command, body, fixture.DeviceID)
	resp := httptest.NewRecorder()
	upload.ServeHTTP(resp, req)
	if resp.Code != http.StatusCreated {
		t.Fatalf("could not seed read-only ready browser record: HTTP %d", resp.Code)
	}
	// Exercise the displayed filename of a seeded RAW result without altering the
	// actual app.log/service.log browser transfers or their downloaded contents.
	w1aPGExec(t, db, `UPDATE ops.terminal_file_pull_jobs SET manifest=jsonb_set(manifest,'{0,name}',to_jsonb($2::text)) WHERE pull_id=$1`,
		job.PullID, w1dBrowserLongFile)
	fixture.ReadyPullID = job.PullID
	fixture.EarlyExpiredPullID = seedW1dBrowserExpired(t, db, fixture.DeviceID, admin, w1dBrowserLongPolicy)
	fixture.OutOfScopePullID = seedW1dBrowserExpired(t, db, fixture.OutOfScopeDeviceID, admin, browserOtherTerminalPolicy)
}

func seedW1dBrowserExpired(t *testing.T, db *sql.DB, deviceID, actor, policyName string) string {
	t.Helper()
	id := uuid.NewString()
	w1aPGExec(t, db, `WITH job AS (
		INSERT INTO ops.terminal_file_pull_jobs(pull_id,command_id,listing_id,device_id,actor_id,actor_display,policy_id,
		    policy_revision,org_provenance,policy_name_snapshot,encoding,reason,stage,stage_version,max_bytes,created_at,deadline_at,expired_at)
		SELECT $1,$2,$3,$4,$5,$5,id,revision,'{}',name,'raw','合成提前到期','expired',2,1048576,
		    NOW()-interval '2 minutes',NOW()-interval '1 minute',NOW()-interval '1 minute'
		FROM ops.terminal_file_pull_policies WHERE name=$6
		RETURNING pull_id,device_id,policy_id,policy_revision,actor_id
	)
	INSERT INTO ops.terminal_file_pull_audit(pull_id,source_device_id,actor_type,actor_id,action,policy_id,policy_revision,stage_after)
	SELECT pull_id,device_id,'system',actor_id,'expired',policy_id,policy_revision,'expired' FROM job`,
		id, uuid.NewString(), uuid.NewString(), deviceID, actor, policyName)
	return id
}

type w1dBrowserFile struct {
	entry *v1.TerminalFileEntry
	body  []byte
}

func runW1dBrowserDevice(t *testing.T, ctx context.Context, stream grpc.ServerStreamingClient[v1.Command],
	client v1.DeviceServiceClient, upload http.Handler) error {
	last := make(map[string]w1dBrowserFile)
	for {
		command, err := stream.Recv()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if command.GetTerminalFile().GetList() != nil {
			clear(last)
			result := w1cFixtureListingReceipt(command)
			var entries []*v1.TerminalFileEntry
			for _, name := range []string{"app.log", "service.log", w1dBrowserLongFile} {
				body := []byte(w1dBrowserRawBody)
				entry := &v1.TerminalFileEntry{EntryId: uuid.NewString(), Name: name, SizeBytes: uint64(len(body)),
					ModifiedAtUnixMs: time.Now().UnixMilli()}
				last[entry.EntryId] = w1dBrowserFile{entry, body}
				entries = append(entries, entry)
			}
			result.GetTerminalFile().GetListing().Entries = entries
			if _, err := client.ReportCommandResult(ctx, result); err != nil {
				return fmt.Errorf("report synthetic directory: %w", err)
			}
			continue
		}
		if err := w1dBrowserDevicePull(t, ctx, client, upload, command, last); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

func w1dBrowserDevicePull(t *testing.T, ctx context.Context, client v1.DeviceServiceClient,
	upload http.Handler, command *v1.Command, last map[string]w1dBrowserFile) error {
	pull := command.GetTerminalFile().GetPull()
	if pull == nil {
		return errors.New("synthetic responder received an unsupported frame")
	}
	var selected []w1dBrowserFile
	for _, id := range pull.GetEntryIds() {
		file, exists := last[id]
		if !exists {
			return errors.New("synthetic responder received an unknown entry ID")
		}
		selected = append(selected, file)
	}
	base := &v1.TerminalFilePullReceipt{
		PullId: pull.GetPullId(), PolicyId: pull.GetPolicy().GetPolicyId(), PolicyRevision: pull.GetPolicy().GetPolicyRevision(),
		AttemptId: pull.GetUpload().GetAttemptId(),
	}
	report := func(seq uint32, phase v1.TerminalFilePullPhase, result *v1.TerminalFilePullReceipt) error {
		result.Phase = phase
		_, err := client.ReportCommandResult(ctx, &v1.CommandResult{
			DeviceId: command.GetDeviceId(), CommandId: command.GetCommandId(), ExecutedAt: time.Now().UnixMilli(),
			TerminalFile: &v1.TerminalFileReceipt{Version: 1, Seq: seq,
				Result: &v1.TerminalFileReceipt_Pull{Pull: result}},
		})
		return err
	}
	if err := report(1, v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_PACKING, proto.CloneOf(base)); err != nil {
		return fmt.Errorf("report synthetic packing: %w", err)
	}
	body, err := w1dBrowserArchive(pull.GetEncoding(), selected)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(body)
	base.Bytes, base.Sha256 = uint64(len(body)), digest[:]
	prepared := proto.CloneOf(base)
	for _, file := range selected {
		prepared.Manifest = append(prepared.Manifest, file.entry)
	}
	if err := report(2, v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_PREPARED, prepared); err != nil {
		return fmt.Errorf("report synthetic preparation: %w", err)
	}
	// The first table GET and hidden-page observation have a genuine in-flight
	// window. No test changes the browser's polling interval or device time.
	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	req := w1dUploadRequest(t, command, body, command.GetDeviceId()).WithContext(ctx)
	response := httptest.NewRecorder()
	upload.ServeHTTP(response, req)
	if response.Code != http.StatusCreated {
		return fmt.Errorf("synthetic upload HTTP status %d", response.Code)
	}
	return report(3, v1.TerminalFilePullPhase_TERMINAL_FILE_PULL_PHASE_UPLOAD_ACKNOWLEDGED, base)
}

func w1dBrowserArchive(encoding v1.TerminalFileEncoding, files []w1dBrowserFile) ([]byte, error) {
	if encoding == v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_RAW && len(files) == 1 {
		return files[0].body, nil
	}
	if encoding != v1.TerminalFileEncoding_TERMINAL_FILE_ENCODING_ZIP || len(files) == 0 {
		return nil, errors.New("invalid synthetic pack request")
	}
	var body bytes.Buffer
	archive := zip.NewWriter(&body)
	for _, file := range files {
		entry, err := archive.CreateHeader(&zip.FileHeader{Name: file.entry.Name, Method: zip.Store})
		if err != nil {
			return nil, err
		}
		if _, err := entry.Write(file.body); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return body.Bytes(), nil
}
