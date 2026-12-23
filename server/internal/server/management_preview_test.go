package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const (
	managementDemoPassword = "DeviceOps-Review-Stage2"
	managementDemoTask     = "synthetic-task-a"
	managementDemoBatch    = "synthetic-batch-a"
	managementOtherTask    = "synthetic-task-b"
	managementOtherBatch   = "synthetic-batch-b"
	managementMixedTask    = "synthetic-task-mixed"
)

type managementTestStore struct {
	*dashboardReleaseStore
}

func (s *managementTestStore) GetDevice(id string) (*device.Device, error) {
	dev, err := s.MockStore.GetDevice(id)
	if err != nil || dev == nil {
		return dev, err
	}
	copy := *dev
	copy.Platform = "windows"
	copy.Type = "synthetic-windows"
	return &copy, nil
}

func (s *managementTestStore) GetReleaseBatchByID(id string) (*store.ReleaseBatch, error) {
	for _, batches := range s.batches {
		for _, batch := range batches {
			if batch.BatchID == id {
				return batch, nil
			}
		}
	}
	return nil, sql.ErrNoRows
}

func (s *managementTestStore) GetReleaseBatchDevices(id, status string, page, size int) ([]*store.ReleaseBatchDevice, int, error) {
	rows := make([]*store.ReleaseBatchDevice, 0, len(s.members[id]))
	for _, row := range s.members[id] {
		if status == "" || row.Status == status {
			rows = append(rows, row)
		}
	}
	total := len(rows)
	start := min((page-1)*size, total)
	return rows[start:min(total, start+size)], total, nil
}

func (s *managementTestStore) GetReleaseBatchDevice(batch, dev string) (*store.ReleaseBatchDevice, error) {
	for _, row := range s.members[batch] {
		if row.DeviceID == dev {
			return row, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *managementTestStore) GetDeviceBatches(dev string) ([]*store.ReleaseBatchDevice, error) {
	var rows []*store.ReleaseBatchDevice
	for _, members := range s.members {
		for _, row := range members {
			if row.DeviceID == dev {
				rows = append(rows, row)
			}
		}
	}
	return rows, nil
}

func (s *managementTestStore) CountReleaseBatchDevicesByStatus(batch string) (int, int, int, int, int, error) {
	counts := make(map[string]int)
	for _, row := range s.members[batch] {
		counts[row.Status]++
	}
	return counts["pending"], counts["downloading"], counts["installing"], counts["installed"], counts["install_failed"], nil
}

func (s *managementTestStore) GetErrorCodeStats(batch string) (map[string]int, error) {
	counts := make(map[string]int)
	for _, row := range s.members[batch] {
		if row.ErrorCode != "" {
			counts[row.ErrorCode]++
		}
	}
	return counts, nil
}

type managementDemoStream struct {
	captureCommandStream
	row *store.ReleaseBatchDevice
}

func (s *managementDemoStream) Send(cmd *v1.Command) error {
	s.row.Status = "installing"
	s.row.UpdatedAt = time.Now().UTC()
	return s.captureCommandStream.Send(cmd)
}

type managementFixture struct {
	srv    *Server
	store  *managementTestStore
	router http.Handler
	stream *captureCommandStream
}

func newManagementFixture(t *testing.T, advance bool) managementFixture {
	t.Helper()
	st := &managementTestStore{newDashboardReleaseStore(t)}
	password, err := bcrypt.GenerateFromPassword([]byte(managementDemoPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []struct{ role, grant, scope string }{
		{"operator", "A", store.ScopeRestricted}, {"viewer", "A", store.ScopeRestricted}, {"admin", "", store.ScopeGlobal},
	} {
		dashboardReleaseTestUser(t, st, store.User{Username: "review-" + account.role, Role: account.role,
			ScopeMode: account.scope, PasswordHash: string(password)}, account.grant)
	}
	const installer = "synthetic-exe"
	if err := st.CreateFile(&store.File{FileID: installer, FileType: "windows_app", FileName: "合成交互安装包.exe",
		FileSize: 11248, ScopeMode: store.FileGlobalShared, OwnerUserID: "review-admin"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	add := func(taskID, batchID, name, id, status string) *store.ReleaseBatchDevice {
		st.tasks[taskID] = &store.ReleaseTask{TaskID: taskID, Name: name, Status: "running", FileID: installer,
			FileType: "windows_app", CreatedAt: now, UpdatedAt: now, TotalDevices: 1}
		st.batches[taskID] = []*store.ReleaseBatch{{TaskID: taskID, BatchID: batchID, BatchNumber: 1, Status: "running",
			Strategy: "manual", TotalDevices: 1, CreatedAt: now, UpdatedAt: now}}
		row := &store.ReleaseBatchDevice{BatchID: batchID, DeviceID: id, FileID: installer, Status: status, UpdatedAt: now}
		st.members[batchID] = []*store.ReleaseBatchDevice{row}
		return row
	}
	attended := add(managementDemoTask, managementDemoBatch, "合成交互安装任务", dashboardReleaseDeviceA, store.ReleaseDeviceStatusNeedsAttended)
	attended.ErrorCode = "NEEDS_ATTENDED"
	st.batches[managementDemoTask][0].Status = "pushing"
	st.tasks[managementDemoTask].NeedsAttendedDevices = 1
	st.tasks[managementDemoTask].TotalDevices = 2
	st.tasks[managementDemoTask].CancelledDevices = 1
	st.batches[managementDemoTask][0].TotalDevices = 2
	st.batches[managementDemoTask][0].CancelledDevices = 1
	st.members[managementDemoBatch] = append(st.members[managementDemoBatch], &store.ReleaseBatchDevice{
		BatchID: managementDemoBatch, DeviceID: dashboardReleaseDeviceA2, FileID: installer, Status: "cancelled", UpdatedAt: now,
	})
	for _, row := range st.members[managementDemoBatch] {
		st.MockStore.SeedReleaseAttendanceForTest(*st.tasks[managementDemoTask], *st.batches[managementDemoTask][0], *row, nil)
	}
	st.batches[managementDemoTask] = append(st.batches[managementDemoTask],
		&store.ReleaseBatch{TaskID: managementDemoTask, BatchID: "synthetic-seed-a", IsSeedBatch: true})
	st.members["synthetic-seed-a"] = []*store.ReleaseBatchDevice{{BatchID: "synthetic-seed-a", DeviceID: dashboardReleaseDeviceA2}}
	add(managementOtherTask, managementOtherBatch, "分区 B 合成任务", dashboardReleaseDeviceB, "pending")
	add(managementMixedTask, "synthetic-visible-batch", "混合 seed 合成任务", dashboardReleaseDeviceA, "pending")
	st.batches[managementMixedTask] = append(st.batches[managementMixedTask],
		&store.ReleaseBatch{TaskID: managementMixedTask, BatchID: "synthetic-seed-b", IsSeedBatch: true})
	st.members["synthetic-seed-b"] = []*store.ReleaseBatchDevice{{BatchID: "synthetic-seed-b", DeviceID: dashboardReleaseDeviceB}}

	cm := NewConnectionManager()
	stream := &managementDemoStream{row: attended}
	if advance {
		cm.Register(dashboardReleaseDeviceA, stream)
	} else {
		cm.Register(dashboardReleaseDeviceA, &stream.captureCommandStream)
	}
	srv := NewServer(st, cm, "")
	srv.recovery = &approvalPreviewLedger{}
	srv.EnableLabRecoveryPreview()
	return managementFixture{srv: srv, store: st, router: srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st)),
		stream: &stream.captureCommandStream}
}

func TestManagementPreviewReadAndWriteContract(t *testing.T) {
	f := newManagementFixture(t, false)
	cookies := dashboardReleaseTestSessions(t, f.store)
	request := func(role, method, path, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
		req := dashboardReleaseRequest(method, path, body, cookies[role])
		for _, change := range edit {
			change(req)
		}
		result := fileACLSend(f.router, req)
		if result.Header().Get("Cache-Control") != "no-store" || result.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("%s %s cache/auth headers %v", method, path, result.Header())
		}
		return result
	}
	get := func(role, path string) *httptest.ResponseRecorder {
		return request(role, http.MethodGet, path, "")
	}
	releases := dashboardReleaseCreatePath
	devices := dashboardDevicesPath
	batch := releases + "/" + managementDemoTask + "/batches/" + managementDemoBatch
	for _, role := range []string{"viewer", "operator", "admin"} {
		for _, path := range []string{releases, releases + "/" + managementDemoTask, batch, devices,
			devices + "/" + dashboardReleaseDeviceA, devices + "/" + dashboardReleaseDeviceA + "/release-batches"} {
			result := get(role, path)
			p001Status(t, result, 200)
			if (result.Header().Get(managementWriteHeader) == "1") != (role != "viewer") {
				t.Fatalf("wrong write hint for %s at %s", role, path)
			}
		}
	}
	for _, role := range []string{"", "expired", "share"} {
		for _, path := range []string{releases, devices, batch, releases + "/draft-files"} {
			p001Status(t, get(role, path), 401)
		}
	}
	p001Status(t, get("ungranted", releases), 403)
	p001Status(t, get("viewer", releases+"/draft-files"), 403)
	const cliToken = "stage2-synthetic-cli-token"
	if err := f.store.CreateToken(store.AuthToken{TokenHash: hashBearerToken(cliToken),
		UserID: "fixture-release-operator", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	asCLI := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cliToken) }
	p001Status(t, request("", http.MethodGet, devices, "", asCLI), 200)
	p001Status(t, request("", http.MethodGet, devices+"/"+dashboardReleaseDeviceA, "", asCLI), 200)
	p001Status(t, request("", http.MethodGet, releases, "", asCLI), 401)
	files := get("operator", releases+"/draft-files")
	p001Status(t, files, 200)
	if strings.Contains(files.Body.String(), dashboardReleaseFileB) || strings.Contains(files.Body.String(), "synthetic/private") {
		t.Fatal("draft catalog leaked scoped or internal fields")
	}
	var list reportTasksResponse
	if err := json.Unmarshal(get("viewer", releases+"?page=1&page_size=1").Body.Bytes(), &list); err != nil ||
		list.Total != 1 || len(list.Tasks) != 1 || list.Tasks[0].TaskID != managementDemoTask {
		t.Fatalf("scope before paging: %+v, %v", list, err)
	}
	if body := get("operator", releases+"/"+managementDemoTask).Body.String(); strings.Contains(body, "synthetic-seed-a") {
		t.Fatal("seed exposed on task page")
	}
	var detail reportBatchDetailResponse
	if err := json.Unmarshal(get("operator", batch).Body.Bytes(), &detail); err != nil ||
		detail.StatusCounts["needs_attended"] != 1 || detail.StatusCounts["cancelled"] != 1 || detail.ErrorCodeStats["NEEDS_ATTENDED"] != 1 {
		t.Fatalf("batch counts: %+v, %v", detail, err)
	}
	for _, path := range []string{releases + "/" + managementMixedTask, releases + "/" + managementOtherTask,
		releases + "/" + managementDemoTask + "/batches/" + managementOtherBatch,
		releases + "/" + managementOtherTask + "/batches/" + managementOtherBatch, devices + "/" + dashboardReleaseDeviceB} {
		p001Status(t, get("operator", path), 404)
	}
	missing := get("operator", releases+"/"+managementDemoTask+"/batches/absent")
	outside := get("operator", releases+"/"+managementOtherTask+"/batches/"+managementOtherBatch)
	if missing.Body.String() != outside.Body.String() {
		t.Fatal("batch existence leaked across scope")
	}
	p001Status(t, get("operator", recoveryPreviewPath+"?view=tasks&batch_id="+managementDemoBatch), 404)
	p001Status(t, get("operator", recoveryPreviewPath+"?view=devices&device_id=DEV-001&device_id=DEV-011"), 404)
	p001Status(t, get("operator", recoveryPreviewPath+"?view=devices&device_id=%E7%BB%88%E7%AB%AF%3A55"), 200)
	p001Status(t, get("operator", devices+"/%E7%BB%88%E7%AB%AF:55"), 404)
	p001Status(t, get("operator", recoveryPreviewPath+"?view=devices&device_id=a%2Fb"), 404)
	for _, path := range []string{batch + "/devices/" + dashboardReleaseDeviceA + "/attend-install/extra",
		dashboardRemoteSessionsPath + "/session/end", releases + "/" + managementDemoTask + "/start/extra"} {
		p001Status(t, request("operator", http.MethodPost, path, "{}"), 401)
	}
	p001Status(t, request("operator", http.MethodPost, dashboardRemoteSessionsPath, "{}", func(r *http.Request) {
		r.Header.Set("Origin", "http://wrong.test")
	}), 403)
	p001Status(t, request("operator", http.MethodPost, dashboardRemoteSessionsPath, "{}", func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}), 403)
	p001Status(t, request("share", http.MethodPost, dashboardRemoteSessionsPath, "{}"), 401)
	p001Status(t, request("viewer", http.MethodPost, dashboardRemoteSessionsPath, "{}"), 403)

	payload := dashboardReleaseBody(dashboardReleaseFileA, "windows_app", "ids", dashboardReleaseDeviceA+","+dashboardReleaseDeviceB)
	p001Status(t, request("operator", http.MethodPost, releases, payload), 403)
	payload = dashboardReleaseBody(dashboardReleaseFileA, "windows_app", "ids", dashboardReleaseDeviceA)
	p001Status(t, request("operator", http.MethodPost, releases, payload[:len(payload)-1]+`,"install_args":"/quiet"}`), 400)
	if len(f.store.tasks) != 3 || len(f.stream.commands) != 0 || f.store.commands+f.store.prefetches != 0 {
		t.Fatal("denials left draft or delivery state")
	}
	p001Status(t, request("operator", http.MethodPost, releases, payload), 201)
	if len(f.store.tasks) != 4 || len(f.stream.commands) != 0 || f.store.commands+f.store.prefetches != 0 {
		t.Fatal("draft improperly dispatched")
	}

	attend := batch + "/devices/" + dashboardReleaseDeviceA + "/attend-install"
	p001Status(t, request("operator", http.MethodPost, attend, `{"revision":"2020-01-01T00:00:00Z"}`), 409)
	rev := f.store.members[managementDemoBatch][0].UpdatedAt
	validAttend, _ := json.Marshal(map[string]any{"revision": rev, "attended_timeout_seconds": 3600})
	p001Status(t, request("viewer", http.MethodPost, attend, string(validAttend)), 403)
	p001Status(t, request("operator", http.MethodPost, attend, string(validAttend)), 200)
	p001Status(t, request("operator", http.MethodPost, attend, string(validAttend)), 409)
	if len(f.stream.commands) != 1 || f.stream.commands[0].CommandType != "install_attended" {
		t.Fatal("repeated or rejected attend sent an extra command")
	}
}

type managementLifecycleStore struct {
	*managementTestStore
}

func (s *managementLifecycleStore) GetDevice(id string) (*device.Device, error) {
	d, err := s.managementTestStore.GetDevice(id)
	if err != nil || d == nil {
		return d, err
	}
	manifest := freshManifestDevice(id, string(capability.FeatureReleaseDownload), string(capability.FeatureReleaseInstallSilent))
	d.Capabilities = manifest.Capabilities
	d.CapabilitiesReceivedAt = manifest.CapabilitiesReceivedAt
	return d, nil
}

func (s *managementLifecycleStore) UpdateReleaseTask(task *store.ReleaseTask) error {
	s.tasks[task.TaskID] = task
	return nil
}

func (s *managementLifecycleStore) UpdateReleaseBatch(batch *store.ReleaseBatch) error {
	for i, existing := range s.batches[batch.TaskID] {
		if existing.BatchID == batch.BatchID {
			s.batches[batch.TaskID][i] = batch
			return nil
		}
	}
	return sql.ErrNoRows
}

func (s *managementLifecycleStore) CheckBatchComplete(batchID string) (bool, error) {
	for _, row := range s.members[batchID] {
		switch row.Status {
		case "downloaded", "installed", "download_failed", "install_failed", "cancelled":
		default:
			return false, nil
		}
	}
	return true, nil
}

func (s *managementLifecycleStore) CreateCommand(cmd device.Command) error {
	return s.MockStore.CreateCommand(cmd)
}

func (s *managementLifecycleStore) MarkReleaseBatchDeviceReadyIfDeliverable(deviceID, batchID string) (bool, error) {
	row, err := s.GetReleaseBatchDevice(batchID, deviceID)
	if err != nil || row.Status != "pending" {
		return false, err
	}
	row.Status = "ready"
	return true, nil
}

func TestManagementPreviewReleaseLifecycle(t *testing.T) {
	for _, base := range []string{dashboardReleaseCreatePath} {
		t.Run(base, func(t *testing.T) {
			t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
			f := newManagementFixture(t, false)
			st := &managementLifecycleStore{f.store}
			oldCommander := store.GetCommanderInstance()
			t.Cleanup(func() { store.SetCommander(oldCommander) })
			commander := &trackingCommander{}
			store.SetCommander(commander)

			f.srv.store = st
			router := f.srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(f.srv), st))
			cookies := dashboardReleaseTestSessions(t, st)
			send := func(suffix, body string, status int, want map[string]any) {
				t.Helper()
				r := dashboardReleaseRequest(http.MethodPost, base+"/"+managementDemoTask+suffix, body, cookies["operator"])
				w := fileACLSend(router, r)
				p001Status(t, w, status)
				var fields map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &fields); err != nil {
					t.Fatal(err)
				}
				for key, value := range want {
					if fields[key] != value {
						t.Fatalf("%s %s=%v, want %v; response %s", suffix, key, fields[key], value, w.Body.String())
					}
				}
			}
			checkCommands := func(count int) {
				t.Helper()
				cmds, err := st.ListCommands(device.CommandFilters{})
				if err != nil || len(cmds) != count || len(commander.sent) != count {
					t.Fatalf("command queue/delivery counts = %d/%d (error %v), want %d each", len(cmds), len(commander.sent), err, count)
				}
				if count == 1 && (cmds[0].CommandType != "download_ready" || cmds[0].DeviceID != dashboardReleaseDeviceA ||
					!strings.Contains(cmds[0].PayloadJSON, managementDemoBatch)) {
					t.Fatalf("wrong release command: %+v", cmds[0])
				}
			}

			task := st.tasks[managementDemoTask]
			task.Status = "draft"
			task.InstallArgs = "/quiet"
			batch := st.batches[managementDemoTask][0]
			batch.Status = "pending"
			batch.BatchNumber = 2
			st.batches[managementDemoTask] = append(st.batches[managementDemoTask], &store.ReleaseBatch{
				TaskID: managementDemoTask, BatchID: "synthetic-first-batch", BatchNumber: 1, Status: "completed",
			})
			row := st.members[managementDemoBatch][0]
			row.Status = "pending"
			torrent, err := os.CreateTemp(t.TempDir(), "cached-torrent")
			if err != nil {
				t.Fatal(err)
			}
			if err := torrent.Close(); err != nil {
				t.Fatal(err)
			}
			if err := st.UpdateFileTorrent(task.FileID, torrent.Name(), "fixture-info-hash"); err != nil {
				t.Fatal(err)
			}

			batchPath := "/batches/" + managementDemoBatch
			push := batchPath + "/push"
			complete := batchPath + "/complete-batch"
			send("/pause", "", 400, map[string]any{"error": "INVALID_STATUS"})
			send("/start", "", 200, map[string]any{"task_id": managementDemoTask, "status": "running"})
			send("/start", "", 400, map[string]any{"error": "INVALID_STATUS"})
			send("/pause", "{}", 200, map[string]any{"task_id": managementDemoTask, "status": "paused"})
			send(push, "{}", 400, map[string]any{"error": "INVALID_STATUS"})
			send("/resume", "", 200, map[string]any{"task_id": managementDemoTask, "status": "running"})
			send(complete, "", 400, map[string]any{"error": "BATCH_NOT_COMPLETE"})
			send(push, "{", 400, map[string]any{"error": "JSON_ERROR"})
			send(push, `{"skip_canary":true}`, 400, map[string]any{"error": "INSTALL_CONFIRM_REQUIRED"})
			send(push, fmt.Sprintf(`{"confirm_task_name":%q}`, task.Name), 409, map[string]any{"error": "CANARY_NOT_READY"})
			checkCommands(0)
			if task.Status != "running" || batch.Status != "pending" || row.Status != "pending" || task.StartedAt == nil || task.PausedAt == nil {
				t.Fatalf("unexpected task/batch/device state before push: %s/%s/%s", task.Status, batch.Status, row.Status)
			}

			confirmed := fmt.Sprintf(`{"confirm_task_name":%q,"skip_canary":true}`, task.Name)
			send(push, confirmed, 200, map[string]any{"batch_id": managementDemoBatch, "total_devices": float64(1),
				"success_count": float64(1), "fail_count": float64(0), "skipped_count": float64(0)})
			if batch.Status != "pushing" || row.Status != "ready" {
				t.Fatalf("push left batch/device state %s/%s", batch.Status, row.Status)
			}
			send(push, confirmed, 400, map[string]any{"error": "NO_PENDING_DEVICES"})
			checkCommands(1)
			row.Status = "installed"
			send(complete, "{}", 200, map[string]any{"batch_id": managementDemoBatch, "status": "completed"})
			if batch.Status != "completed" || task.Status != "completed" || batch.CompletedAt == nil || task.CompletedAt == nil {
				t.Fatalf("completion left batch/task state %s/%s", batch.Status, task.Status)
			}
		})
	}
}

func TestManagementPreviewReleaseLifecycleAuthorization(t *testing.T) {
	f := newManagementFixture(t, false)
	cookies := dashboardReleaseTestSessions(t, f.store)
	const cliToken = "fixture-lifecycle-no-cookie-token"
	if err := f.store.CreateToken(store.AuthToken{TokenHash: hashBearerToken(cliToken),
		UserID: "fixture-release-operator", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	send := func(role, path string, status int, edit func(*http.Request)) string {
		t.Helper()
		req := dashboardReleaseRequest(http.MethodPost, dashboardReleaseCreatePath+path, "{}", cookies[role])
		if edit != nil {
			edit(req)
		}
		w := fileACLSend(f.router, req)
		p001Status(t, w, status)
		return w.Body.String()
	}
	for _, suffix := range []string{"/start", "/pause", "/resume", "/batches/" + managementDemoBatch + "/push",
		"/batches/" + managementDemoBatch + "/complete-batch"} {
		path := "/" + managementDemoTask + suffix
		send("viewer", path, 403, nil)
		send("ungranted", path, 403, nil)
		send("share", path, 401, nil)
		send("expired", path, 401, nil)
		send("", path, 401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cliToken) })
		send("operator", path, 403, func(r *http.Request) { r.Header.Set("Origin", "https://different.test") })
		send("operator", path, 403, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
		send("operator", path, 403, func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") })
	}
	for _, action := range []string{"/start", "/pause", "/resume"} {
		missing := send("operator", "/missing-task"+action, 404, nil)
		if outside := send("operator", "/"+managementOtherTask+action, 404, nil); outside != missing {
			t.Fatalf("%s disclosed out-of-scope task existence", action)
		}
		if mixed := send("operator", "/"+managementMixedTask+action, 404, nil); mixed != missing {
			t.Fatalf("%s disclosed mixed-seed task existence", action)
		}
	}
	for _, action := range []string{"/push", "/complete-batch"} {
		missing := send("operator", "/"+managementDemoTask+"/batches/missing-batch"+action, 404, nil)
		for _, path := range []string{
			"/" + managementOtherTask + "/batches/" + managementOtherBatch,
			"/" + managementMixedTask + "/batches/synthetic-visible-batch",
			"/" + managementDemoTask + "/batches/" + managementOtherBatch,
		} {
			if got := send("operator", path+action, 404, nil); got != missing {
				t.Fatalf("%s disclosed hidden or mismatched batch existence", path+action)
			}
		}
		send("operator", "/"+managementDemoTask+"/batches/"+managementDemoBatch+action+"/extra", 401, nil)
	}
	// A release's file ACL is independent of its visible device membership.
	f.store.tasks[managementDemoTask].FileID = dashboardReleaseFileB
	if got := send("operator", "/"+managementDemoTask+"/start", 404, nil); got !=
		send("operator", "/missing-task/start", 404, nil) {
		t.Fatal("release lifecycle disclosed a task bound to a file outside scope")
	}
	if f.store.tasks[managementDemoTask].Status != "running" || f.store.batches[managementDemoTask][0].Status != "pushing" ||
		len(f.stream.commands) != 0 || f.store.commands != 0 {
		t.Fatal("rejected lifecycle requests changed state or attempted command dispatch")
	}
}

func TestManagementPreviewDesktopContract(t *testing.T) {
	f := newManagementFixture(t, false)
	if err := f.store.UpdateDeviceCapabilities(dashboardReleaseDeviceA, device.DeviceCapability{
		ProtoVersion:      1,
		SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC)},
	}); err != nil {
		t.Fatal(err)
	}
	cookies := dashboardReleaseTestSessions(t, f.store)
	const second = "same-account-second-browser-session"
	if err := f.store.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(second),
		UserID: "fixture-release-operator", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	cookies["second"] = &http.Cookie{Name: dashboardAuthCookieName, Value: second}
	send := func(role, path, body string) *httptest.ResponseRecorder {
		resp := fileACLSend(f.router, dashboardReleaseRequest(http.MethodPost, path, body, cookies[role]))
		if resp.Header().Get("Cache-Control") != "no-store" || resp.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("invalid headers: %v", resp.Header())
		}
		return resp
	}
	deviceBody := func(device string) string { return fmt.Sprintf(`{"device_id":%q,"entry":"dashboard"}`, device) }
	endpoint := dashboardRemoteSessionsPath
	missing := send("operator", endpoint, deviceBody("missing-device"))
	outside := send("operator", endpoint, deviceBody(dashboardReleaseDeviceB))
	p001Status(t, outside, 404)
	if outside.Body.String() != missing.Body.String() {
		t.Fatal("desktop scope denial disclosed device existence")
	}
	start := func() (string, string) {
		pending := send("operator", endpoint, deviceBody(dashboardReleaseDeviceA))
		p001Status(t, pending, 200)
		if strings.Contains(pending.Body.String(), "connect_url") {
			t.Fatal("initiation disclosed a usable URL")
		}
		id := fileACLResponseID(t, pending, "session_id")
		return endpoint + "/" + id + "/confirm", fmt.Sprintf(`{"challenge_id":%q}`, fileACLResponseID(t, pending, "challenge_id"))
	}
	path, body := start()
	p001Status(t, send("second", path, body), 403)
	if row, err := f.store.GetActiveRemoteDesktopSessionForDevice(t.Context(), dashboardReleaseDeviceA); err != nil || row != nil {
		t.Fatalf("wrong login session activated desktop: %+v %v", row, err)
	}
	path, body = start()
	p001Status(t, send("admin", path, body), 404)
	confirmed := send("operator", path, body)
	p001Status(t, confirmed, 200)
	p001Status(t, send("operator", path, body), 409)
	connect := fileACLResponseID(t, confirmed, "connect_url")
	for _, want := range []int{200, 401} {
		r := dashboardReleaseRequest(http.MethodGet, connect, "", nil)
		res := fileACLSend(f.router, r)
		p001Status(t, res, want)
		if res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("nonce bridge exposed cacheable or referable state")
		}
		if want == 200 && (len(res.Result().Cookies()) != 1 || !res.Result().Cookies()[0].HttpOnly) {
			t.Fatal("nonce exchange did not issue an HttpOnly session cookie")
		}
	}
	active, err := f.store.GetActiveRemoteDesktopSessionForDevice(t.Context(), dashboardReleaseDeviceA)
	if err != nil || active == nil || active.InitiatorUsername != "fixture-release-operator" ||
		active.Entry != "dashboard" || len(f.stream.commands) != 0 {
		t.Fatalf("wrong active session audit: %+v %v", active, err)
	}
}

func TestManagementPreviewBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome")
	}
	for _, width := range []string{"1440", "390"} {
		t.Run(width, func(t *testing.T) {
			f := newManagementFixture(t, true)
			if err := f.store.UpdateDeviceCapabilities(dashboardReleaseDeviceA, device.DeviceCapability{
				ProtoVersion:      1,
				SupportedFeatures: []string{string(capability.FeatureManifestV1), string(capability.FeatureRemoteDesktopVNC), string(capability.FeatureReleaseInstallAttended)},
			}); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(f.router)
			defer server.Close()
			cmd := exec.CommandContext(t.Context(), "node", "../../../web/management-browser.mjs")
			cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL, "UI_FIXTURE_PASSWORD="+managementDemoPassword, "UI_WIDTH="+width)
			out, err := cmd.CombinedOutput()
			if len(out) != 0 {
				t.Logf("%s", out)
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(f.stream.commands) != 1 || f.store.prefetches+f.store.commands != 0 || len(f.store.tasks) != 5 {
				t.Fatal("unexpected final synthetic dispatch or draft count")
			}
		})
	}
}

func TestManagementPreviewManual(t *testing.T) {
	port := os.Getenv("DEVICEOPS_MANAGEMENT_DEMO_PORT")
	if port == "" {
		t.Skip("set DEVICEOPS_MANAGEMENT_DEMO_PORT to run the loopback acceptance fixture")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		t.Fatal("invalid preview port")
	}
	f := newManagementFixture(t, true)
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Keep the manual fixture's synthetic devices live while Human reviews the UI.
	ctx := t.Context()
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, id := range []string{dashboardReleaseDeviceA, dashboardReleaseDeviceA2} {
					if err := f.store.TouchLastHeartbeat(id); err != nil {
						t.Errorf("refresh synthetic heartbeat for %s: %v", id, err)
						return
					}
				}
			}
		}
	}()
	t.Cleanup(func() { <-heartbeatDone })
	t.Logf("Synthetic management preview at http://%s%s?view=tasks", listener.Addr(), recoveryPreviewPath)
	server := &http.Server{Handler: f.router, ReadHeaderTimeout: 5 * time.Second}
	t.Fatal(server.Serve(listener))
}
