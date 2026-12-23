package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestReleaseTargetLabelAndTagsResolveDevices(t *testing.T) {
	ctx := context.Background()
	mock := store.NewMockStore()
	srv := NewServer(mock, nil, "")
	for _, key := range []string{"site", "env"} {
		if err := mock.UpsertLabelKey(ctx, store.LabelKey{Key: key, Kind: store.LabelKindDimension}); err != nil {
			t.Fatalf("UpsertLabelKey(%s): %v", key, err)
		}
	}
	for _, id := range []string{"DEV-001", "DEV-002"} {
		if err := mock.UpdateDeviceStatus(id, device.StatusOnline); err != nil {
			t.Fatalf("UpdateDeviceStatus(%s): %v", id, err)
		}
	}
	if err := mock.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertDeviceLabel site: %v", err)
	}
	if err := mock.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: "DEV-001", Key: "env", Value: "prod"}); err != nil {
		t.Fatalf("UpsertDeviceLabel env prod: %v", err)
	}
	if err := mock.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: "DEV-002", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertDeviceLabel site dev2: %v", err)
	}
	if err := mock.UpsertDeviceLabel(ctx, store.DeviceLabel{DeviceID: "DEV-002", Key: "env", Value: "staging"}); err != nil {
		t.Fatalf("UpsertDeviceLabel env staging: %v", err)
	}
	if err := mock.AddDeviceTag(ctx, store.DeviceTag{DeviceID: "DEV-001", Tag: "canary"}); err != nil {
		t.Fatalf("AddDeviceTag canary: %v", err)
	}
	if err := mock.AddDeviceTag(ctx, store.DeviceTag{DeviceID: "DEV-001", Tag: "vip"}); err != nil {
		t.Fatalf("AddDeviceTag vip: %v", err)
	}
	if err := mock.AddDeviceTag(ctx, store.DeviceTag{DeviceID: "DEV-002", Tag: "canary"}); err != nil {
		t.Fatalf("AddDeviceTag dev2 canary: %v", err)
	}

	labels, err := parseLabelTarget("site=hospital-a,env=prod")
	if err != nil {
		t.Fatalf("parseLabelTarget: %v", err)
	}
	labelIDs, err := srv.deviceIDsByFilter(device.DeviceFilters{LabelFilters: labels})
	if err != nil {
		t.Fatalf("deviceIDsByFilter label: %v", err)
	}
	if len(labelIDs) != 1 || labelIDs[0] != "DEV-001" {
		t.Fatalf("label target ids = %v, want DEV-001", labelIDs)
	}

	tagIDs, err := srv.deviceIDsByFilter(device.DeviceFilters{Tags: parseCSV("canary,vip")})
	if err != nil {
		t.Fatalf("deviceIDsByFilter tags: %v", err)
	}
	if len(tagIDs) != 1 || tagIDs[0] != "DEV-001" {
		t.Fatalf("tags target ids = %v, want DEV-001", tagIDs)
	}
}

func TestPushBatchRespectsMaxConcurrentPushes(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true") // 无 token 直连测试:按受信 admin 解析(RV-20260605-28 后默认 viewer)
	fakeStore := newReleasePushStore(2, []string{"dev-1", "dev-2", "dev-3", "dev-4", "dev-5"})
	commander := &trackingCommander{delay: 5 * time.Millisecond}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases/task-1/batches/batch-1/push", nil)
	rr := httptest.NewRecorder()

	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if got := commander.maxActive.Load(); got > 2 {
		t.Fatalf("max concurrent pushes = %d, want <= 2", got)
	}
	commands := fakeStore.commandsSnapshot()
	if got := len(commands); got != len(fakeStore.deviceIDs) {
		t.Fatalf("commands created = %d, want %d", got, len(fakeStore.deviceIDs))
	}
	assertCommandsMatchDevices(t, commands, fakeStore.deviceIDs)
	for _, deviceID := range fakeStore.deviceIDs {
		if got := fakeStore.deviceStatus(deviceID); got != "ready" {
			t.Fatalf("device %s status = %s, want ready", deviceID, got)
		}
	}
	assertPushResponse(t, rr, len(fakeStore.deviceIDs), len(fakeStore.deviceIDs), 0, 0)
}

func TestPushBatchSkipsOpenCircuitDevice(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true") // 无 token 直连测试:按受信 admin 解析(RV-20260605-28 后默认 viewer)
	fakeStore := newReleasePushStore(10, []string{"dev-1", "dev-open", "dev-3"})
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	cb := NewCircuitBreaker(fakeStore, NewRateLimiter(1000, 2000))
	cb.RecordFailure("dev-open")
	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "", cb)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases/task-1/batches/batch-1/push", nil)
	rr := httptest.NewRecorder()

	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if commander.sentTo("dev-open") {
		t.Fatal("open-circuit device received a command")
	}
	if got := len(fakeStore.commandsSnapshot()); got != 2 {
		t.Fatalf("commands created = %d, want 2", got)
	}
	if got := fakeStore.deviceStatus("dev-open"); got != "pending" {
		t.Fatalf("open-circuit device status = %s, want pending", got)
	}
	assertPushResponse(t, rr, 3, 2, 1, 1)
}

func newReleasePushStore(maxConcurrent int, deviceIDs []string) *releasePushStore {
	devices := make([]*store.ReleaseBatchDevice, 0, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		devices = append(devices, &store.ReleaseBatchDevice{
			BatchID:   "batch-1",
			DeviceID:  deviceID,
			FileID:    "file-1",
			Status:    "pending",
			UpdatedAt: time.Now(),
		})
	}
	return &releasePushStore{
		task:      &store.ReleaseTask{TaskID: "task-1", Name: "release", FileID: "file-1", FileType: "apk", Status: "running"},
		file:      &store.File{FileID: "file-1", FileName: "app.apk", FileType: "apk", HTTPURL: "http://example/app.apk", SHA256: "abc", FileSize: 123},
		batch:     &store.ReleaseBatch{TaskID: "task-1", BatchID: "batch-1", BatchNumber: 1, Status: "pending", TotalDevices: len(deviceIDs)},
		devices:   devices,
		deviceIDs: deviceIDs,
		config:    store.RateLimitConfig{BPSLimit: 1000, MaxConcurrentPushes: maxConcurrent},
		statuses:  make(map[string]string),
	}
}

type releasePushStore struct {
	store.MockStore
	mu           sync.Mutex
	task         *store.ReleaseTask
	file         *store.File
	batch        *store.ReleaseBatch
	batches      []*store.ReleaseBatch
	devices      []*store.ReleaseBatchDevice
	deviceIDs    []string
	config       store.RateLimitConfig
	commands     []device.Command
	statuses     map[string]string
	facts        map[string]*device.Device
	getDeviceErr error
}

type releaseDeliveryRevokingStore struct {
	*releasePushStore
	reads int
}

func (s *releaseDeliveryRevokingStore) GetDevice(id string) (*device.Device, error) {
	s.reads++
	return s.releasePushStore.GetDevice(id)
}

func (s *releaseDeliveryRevokingStore) CreateCommand(cmd device.Command) error {
	if err := s.releasePushStore.CreateCommand(cmd); err != nil {
		return err
	}
	if err := s.MockStore.CreateCommand(cmd); err != nil {
		return err
	}
	d := freshManifestDevice(cmd.DeviceID)
	s.facts[cmd.DeviceID] = &d
	return nil
}

type failReleaseDenyStore struct {
	*releasePushStore
	failures int
}

type attendedFinalStore struct {
	*releasePushStore
	reads              int
	finalDevice        *device.Device
	finalErr           error
	finalConfigInvalid bool
	denyErr            error
}

func (s *attendedFinalStore) GetDevice(id string) (*device.Device, error) {
	s.reads++
	if s.reads >= 2 {
		if s.finalConfigInvalid {
			_ = os.Setenv(capability.EnvEnforcement, "invalid-final-mode")
		}
		if s.finalErr != nil {
			return nil, s.finalErr
		}
		if s.finalDevice != nil {
			copy := *s.finalDevice
			return &copy, nil
		}
	}
	return s.releasePushStore.GetDevice(id)
}

func (s *attendedFinalStore) ApplyReleaseCapabilityDeny(req store.ReleaseCapabilityDenyRequest) (store.ReleaseCapabilityDenyResult, error) {
	if s.denyErr != nil {
		return store.ReleaseCapabilityDenyResult{}, s.denyErr
	}
	return s.releasePushStore.ApplyReleaseCapabilityDeny(req)
}

func (s *failReleaseDenyStore) ApplyReleaseCapabilityDeny(req store.ReleaseCapabilityDenyRequest) (store.ReleaseCapabilityDenyResult, error) {
	if s.failures > 0 {
		s.failures--
		return store.ReleaseCapabilityDenyResult{}, errors.New("temporary release deny transaction failure")
	}
	return s.releasePushStore.ApplyReleaseCapabilityDeny(req)
}

func (s *releasePushStore) GetDevice(id string) (*device.Device, error) {
	if s.getDeviceErr != nil {
		return nil, s.getDeviceErr
	}
	if fact := s.facts[id]; fact != nil {
		copy := *fact
		return &copy, nil
	}
	for _, deviceID := range s.deviceIDs {
		if id == deviceID {
			return &device.Device{ID: id, Platform: "windows", Type: "windows"}, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *releasePushStore) FailReleaseBatchDeviceIfDeliverable(deviceID, batchID, status, errorCode, errorMessage string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.DeviceID != deviceID || d.BatchID != batchID {
			continue
		}
		switch d.Status {
		case "pending", "ready", "retrying", store.ReleaseDeviceStatusNeedsAttended:
			d.Status = status
			d.ErrorCode = errorCode
			d.ErrorMessage = errorMessage
			s.statuses[deviceID] = status
			return true, nil
		default:
			return false, nil
		}
	}
	return false, nil
}

func (s *releasePushStore) ApplyReleaseCapabilityDeny(req store.ReleaseCapabilityDenyRequest) (store.ReleaseCapabilityDenyResult, error) {
	s.mu.Lock()
	result := store.ReleaseCapabilityDenyResult{}
	var target *store.ReleaseBatchDevice
	for _, d := range s.devices {
		if d.DeviceID == req.DeviceID && d.BatchID == req.BatchID {
			target = d
			break
		}
	}
	if target == nil {
		s.mu.Unlock()
		return result, os.ErrNotExist
	}
	switch target.Status {
	case "pending", "ready", "retrying", store.ReleaseDeviceStatusNeedsAttended:
		target.Status = req.FailureStatus
		target.ErrorCode = req.ErrorCode
		target.ErrorMessage = req.ErrorMessage
		s.statuses[req.DeviceID] = req.FailureStatus
		result.ReleaseTransitioned = true
	}
	switch target.Status {
	case "download_failed", "install_failed", "cancelled", "installed":
		result.ReleaseTerminal = true
	case "downloaded":
		result.ReleaseTerminal = strings.TrimSpace(s.task.InstallArgs) == ""
	}

	terminal := len(s.devices) > 0
	for _, d := range s.devices {
		if d.BatchID != req.BatchID {
			continue
		}
		isTerminal := d.Status == "download_failed" || d.Status == "install_failed" || d.Status == "cancelled" || d.Status == "installed"
		if strings.TrimSpace(s.task.InstallArgs) == "" && d.Status == "downloaded" {
			isTerminal = true
		}
		terminal = terminal && isTerminal
	}
	if terminal && s.batch.Status != "cancelled" {
		s.batch.Status = "completed"
		if s.task.Status != "cancelled" {
			s.task.Status = "completed"
		}
	}
	for i := range s.commands {
		matches := req.CommandID != "" && s.commands[i].ID == req.CommandID
		if req.CommandID == "" && req.CommandUUID != "" {
			matches = s.commands[i].CommandID == req.CommandUUID
		}
		if matches && s.commands[i].DeviceID == req.DeviceID &&
			(s.commands[i].Status == device.CommandStatusPending || s.commands[i].Status == device.CommandStatusSent) {
			s.commands[i].Status = device.CommandStatusRejected
			s.commands[i].ResultMessage = req.ErrorMessage
			result.CommandRejected = true
		}
	}
	s.mu.Unlock()
	if req.CommandID != "" || req.CommandUUID != "" {
		_, _ = s.MockStore.RejectCommandIfDeliverable(req.CommandID, req.CommandUUID, req.ErrorMessage)
	}
	return result, nil
}

func (s *releasePushStore) MarkReleaseBatchDeviceReadyIfDeliverable(deviceID, batchID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.DeviceID == deviceID && d.BatchID == batchID && (d.Status == "pending" || d.Status == "retrying") {
			d.Status = "ready"
			s.statuses[deviceID] = "ready"
			return true, nil
		}
	}
	return false, nil
}

func (s *releasePushStore) RecalcReleaseBatchStats(string) error { return nil }

func (s *releasePushStore) RecalcReleaseTaskStats(string) error { return nil }

func (s *releasePushStore) UpdateReleaseTask(task *store.ReleaseTask) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.task = task
	return nil
}

func (s *releasePushStore) GetReleaseTask(taskID string) (*store.ReleaseTask, error) {
	return s.task, nil
}

func (s *releasePushStore) GetFileByID(fileID string) (*store.File, error) {
	return s.file, nil
}

func (s *releasePushStore) GetReleaseBatches(taskID string) ([]*store.ReleaseBatch, error) {
	if len(s.batches) > 0 {
		return s.batches, nil
	}
	return []*store.ReleaseBatch{s.batch}, nil
}

func (s *releasePushStore) GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*store.ReleaseBatchDevice, int, error) {
	var filtered []*store.ReleaseBatchDevice
	for _, d := range s.devices {
		if d.BatchID == batchID && (status == "" || d.Status == status) {
			filtered = append(filtered, d)
		}
	}
	return filtered, len(filtered), nil
}

func (s *releasePushStore) GetReleaseBatchDevice(batchID, deviceID string) (*store.ReleaseBatchDevice, error) {
	for _, d := range s.devices {
		if d.BatchID == batchID && d.DeviceID == deviceID {
			return d, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *releasePushStore) GetReleaseBatchByID(batchID string) (*store.ReleaseBatch, error) {
	if s.batch != nil && s.batch.BatchID == batchID {
		return s.batch, nil
	}
	for _, b := range s.batches {
		if b.BatchID == batchID {
			return b, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *releasePushStore) GetRateLimitConfig(ctx context.Context) (store.RateLimitConfig, error) {
	return s.config, nil
}

func (s *releasePushStore) CreateCommand(cmd device.Command) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = append(s.commands, cmd)
	return nil
}

func (s *releasePushStore) UpdateCommandStatus(id string, status string, resultMessage string) error {
	return nil
}

func (s *releasePushStore) UpdateReleaseBatchDeviceStatus(deviceID, batchID string, status v1.ReleaseDeviceStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statuses[deviceID] = store.ReleaseDeviceStatusString(status)
	for _, d := range s.devices {
		if d.DeviceID == deviceID && d.BatchID == batchID {
			d.Status = s.statuses[deviceID]
		}
	}
	return nil
}

func (s *releasePushStore) UpdateReleaseBatch(b *store.ReleaseBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batch = b
	for i, existing := range s.batches {
		if existing.BatchID == b.BatchID {
			s.batches[i] = b
		}
	}
	return nil
}

func (s *releasePushStore) commandsSnapshot() []device.Command {
	s.mu.Lock()
	defer s.mu.Unlock()
	commands := make([]device.Command, len(s.commands))
	copy(commands, s.commands)
	return commands
}

func (s *releasePushStore) deviceStatus(deviceID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if status := s.statuses[deviceID]; status != "" {
		return status
	}
	for _, d := range s.devices {
		if d.DeviceID == deviceID {
			return d.Status
		}
	}
	return ""
}

type trackingCommander struct {
	active    atomic.Int32
	maxActive atomic.Int32
	delay     time.Duration
	mu        sync.Mutex
	sent      []string
}

func (c *trackingCommander) SendCommand(deviceID string, cmd device.Command) bool {
	return c.SendCommandResult(deviceID, cmd).Sent()
}

func (c *trackingCommander) SendCommandResult(deviceID string, cmd device.Command) store.CommandDeliveryResult {
	active := c.active.Add(1)
	defer c.active.Add(-1)
	for {
		maxActive := c.maxActive.Load()
		if active <= maxActive || c.maxActive.CompareAndSwap(maxActive, active) {
			break
		}
	}
	if c.delay > 0 {
		time.Sleep(c.delay)
	}
	c.mu.Lock()
	c.sent = append(c.sent, deviceID)
	c.mu.Unlock()
	return store.CommandDeliveryResult{Status: store.CommandDeliverySent}
}

func (c *trackingCommander) sentTo(deviceID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sent := range c.sent {
		if sent == deviceID {
			return true
		}
	}
	return false
}

func TestS3ReleaseDeliveryDenyDoesNotRestorePending(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, "enforce")
	base := newReleasePushStore(1, []string{"dev-1"})
	d := freshManifestDevice("dev-1", string(capability.FeatureReleaseDownload))
	base.facts = map[string]*device.Device{"dev-1": &d}
	st := &releaseDeliveryRevokingStore{releasePushStore: base}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("dev-1", stream)

	result := NewServer(st, cm, "").pushBatchDevice(nil, "", "batch-1", st.task, st.file, st.devices[0], NewGRPCCommander(st, cm))
	if !result.skipped || result.success {
		t.Fatalf("delivery result = %+v, want deterministic skip", result)
	}
	if len(stream.commands) != 0 {
		t.Fatal("capability denied command must not be sent")
	}
	if got := st.deviceStatus("dev-1"); got != "download_failed" {
		t.Fatalf("release status = %s, want download_failed", got)
	}
	cmds := st.commandsSnapshot()
	if len(cmds) != 1 || cmds[0].Status != device.CommandStatusRejected || cmds[0].ResultMessage != capability.ReasonFeatureMissing {
		t.Fatalf("command closure = %+v, want rejected with stable reason", cmds)
	}
}

func TestS3ReleaseDenyTransactionFailurePreservesRetryCarrier(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, "enforce")
	base := newReleasePushStore(1, []string{"dev-1"})
	d := freshManifestDevice("dev-1")
	base.facts = map[string]*device.Device{"dev-1": &d}
	st := &failReleaseDenyStore{releasePushStore: base, failures: 1}
	cmd := device.Command{
		ID: "tx-command", CommandID: "tx-command-uuid", DeviceID: "dev-1",
		CommandType: "download_ready", PayloadJSON: `{"batch_id":"batch-1"}`, Status: device.CommandStatusPending,
	}
	if err := base.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	if err := base.MockStore.CreateCommand(cmd); err != nil {
		t.Fatal(err)
	}
	cm := NewConnectionManager()
	stream := &captureCommandStream{ctx: context.Background()}
	cm.Register("dev-1", stream)
	commander := NewGRPCCommander(st, cm)

	first := commander.SendCommandResult("dev-1", cmd)
	if first.Status != store.CommandDeliveryInternalError || first.Err == nil {
		t.Fatalf("first delivery = %+v, want internal-error", first)
	}
	pending, err := base.MockStore.GetPendingCommands("dev-1")
	if err != nil || len(pending) != 1 || base.deviceStatus("dev-1") != "pending" {
		t.Fatalf("rollback lost retry carrier: pending=%d err=%v release=%s", len(pending), err, base.deviceStatus("dev-1"))
	}
	if len(stream.commands) != 0 {
		t.Fatal("transaction error must not send")
	}

	second := commander.SendCommandResult("dev-1", cmd)
	if second.Status != store.CommandDeliveryPolicyDenied || second.Reason != capability.ReasonFeatureMissing {
		t.Fatalf("second delivery = %+v, want durable policy-denied", second)
	}
	pending, err = base.MockStore.GetPendingCommands("dev-1")
	if err != nil || len(pending) != 0 || base.deviceStatus("dev-1") != "download_failed" {
		t.Fatalf("recovery did not close state: pending=%d err=%v release=%s", len(pending), err, base.deviceStatus("dev-1"))
	}
	if base.batch.Status != "completed" || base.task.Status != "completed" {
		t.Fatalf("completion not reconciled: batch=%s task=%s", base.batch.Status, base.task.Status)
	}
}

func TestS3ReleaseDenyReconcilesExistingTerminalWithoutOverwrite(t *testing.T) {
	base := newReleasePushStore(1, []string{"dev-1"})
	base.devices[0].Status = "download_failed"
	base.statuses["dev-1"] = "download_failed"
	if err := terminalizeReleaseCapabilityDeny(base, "dev-1", capability.ActionReleaseDownload,
		`{"batch_id":"batch-1"}`, capability.ReasonFeatureMissing); err != nil {
		t.Fatal(err)
	}
	if base.deviceStatus("dev-1") != "download_failed" || base.batch.Status != "completed" || base.task.Status != "completed" {
		t.Fatalf("terminal reconciliation failed: device=%s batch=%s task=%s", base.deviceStatus("dev-1"), base.batch.Status, base.task.Status)
	}

	base = newReleasePushStore(1, []string{"dev-1"})
	base.devices[0].Status = "installed"
	base.statuses["dev-1"] = "installed"
	if err := terminalizeReleaseCapabilityDeny(base, "dev-1", capability.ActionReleaseInstallSilent,
		`{"batch_id":"batch-1"}`, capability.ReasonFeatureMissing); err != nil {
		t.Fatal(err)
	}
	if got := base.deviceStatus("dev-1"); got != "installed" {
		t.Fatalf("existing terminal overwritten: %s", got)
	}
}

func TestS3ReleaseDenyConcurrentFinalDevicesCloseTask(t *testing.T) {
	base := newReleasePushStore(2, []string{"dev-1", "dev-2"})
	var wg sync.WaitGroup
	for _, id := range []string{"dev-1", "dev-2"} {
		wg.Add(1)
		go func(deviceID string) {
			defer wg.Done()
			if err := terminalizeReleaseCapabilityDeny(base, deviceID, capability.ActionReleaseDownload,
				`{"batch_id":"batch-1"}`, capability.ReasonFeatureMissing); err != nil {
				t.Errorf("deny %s: %v", deviceID, err)
			}
		}(id)
	}
	wg.Wait()
	if base.batch.Status != "completed" || base.task.Status != "completed" {
		t.Fatalf("concurrent final deny did not close task: batch=%s task=%s", base.batch.Status, base.task.Status)
	}
}

func onlineConnManager(deviceIDs ...string) *ConnectionManager {
	cm := NewConnectionManager()
	for _, deviceID := range deviceIDs {
		cm.Register(deviceID, nil)
	}
	return cm
}

func assertPushResponse(t *testing.T, rr *httptest.ResponseRecorder, total, success, fail, skipped int) {
	t.Helper()
	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	for key, want := range map[string]int{
		"total_devices": total,
		"success_count": success,
		"fail_count":    fail,
		"skipped_count": skipped,
	} {
		if got := int(body[key].(float64)); got != want {
			t.Fatalf("%s = %d, want %d", key, got, want)
		}
	}
}

func assertErrorCode(t *testing.T, rr *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rr.Code != status {
		t.Fatalf("status = %d, want %d, body = %s", rr.Code, status, rr.Body.String())
	}
	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if got, _ := body["error"].(string); got != code {
		t.Fatalf("error = %q, want %q, body = %#v", got, code, body)
	}
}

func assertCommandsMatchDevices(t *testing.T, commands []device.Command, deviceIDs []string) {
	t.Helper()
	wantDevices := make(map[string]bool, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		wantDevices[deviceID] = true
	}
	seenCommands := make(map[string]bool, len(commands))
	for _, cmd := range commands {
		if !wantDevices[cmd.DeviceID] {
			t.Fatalf("unexpected command device_id = %s", cmd.DeviceID)
		}
		if seenCommands[cmd.CommandID] {
			t.Fatalf("duplicate command_id = %s", cmd.CommandID)
		}
		seenCommands[cmd.CommandID] = true
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(cmd.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode command payload: %v", err)
		}
		if payload["batch_id"] != "batch-1" || payload["file_id"] != "file-1" {
			t.Fatalf("command payload = %#v, want batch/file for push", payload)
		}
	}
}

func TestCreateReleaseNoSuperSeedDoesNotBlock(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newCreateReleaseStore(t, []string{"target-1"}, nil)
	srv := NewServer(fakeStore, nil, "http://server")

	rr := httptest.NewRecorder()
	srv.handleCreateRelease(rr, asGlobalAdminRequest(createReleaseRequest(t, "all", "")))

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if fakeStore.seedBatch != nil {
		t.Fatalf("seed batch created with no seeds: %+v", fakeStore.seedBatch)
	}
	if got := len(fakeStore.formalBatches); got != 1 {
		t.Fatalf("formal batches = %d, want 1", got)
	}
	if fakeStore.task.PendingDevices != 1 || fakeStore.formalBatches[0].PendingDevices != 1 {
		t.Fatalf("legacy create pending counters = %d/%d, want 1/1", fakeStore.task.PendingDevices, fakeStore.formalBatches[0].PendingDevices)
	}
}

func TestCreateReleaseDraftHasZeroSuperSeedPrefetch(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newCreateReleaseStore(t, []string{"target-1"}, []string{"seed-1", "seed-2"})
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager("seed-1", "seed-2"), "http://server")
	rr := httptest.NewRecorder()
	srv.handleCreateRelease(rr, asGlobalAdminRequest(createReleaseRequest(t, "all", "")))

	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if fakeStore.seedBatch == nil || !fakeStore.seedBatch.IsSeedBatch || fakeStore.seedBatch.BatchNumber != store.SeedBatchNumber {
		t.Fatalf("seed batch = %+v, want dedicated seed batch", fakeStore.seedBatch)
	}
	if got := len(fakeStore.commandsSnapshot()); got != 0 || len(commander.sent) != 0 {
		t.Fatalf("draft dispatched %d commands and %d sends", got, len(commander.sent))
	}
	if fakeStore.seedBatch.Status != "pending" || len(fakeStore.batchDevices[fakeStore.seedBatch.BatchID]) != 2 {
		t.Fatalf("seed draft did not preserve pending membership: %+v", fakeStore.seedBatch)
	}

}

func TestCompleteBatchIgnoresSeedBatchForTaskCompletion(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := &completeBatchStore{
		task: &store.ReleaseTask{TaskID: "task-1", Status: "running"},
		batches: []*store.ReleaseBatch{
			{TaskID: "task-1", BatchID: "batch-1", Status: "pending"},
			{TaskID: "task-1", BatchID: "seed-batch", Status: "pushing", IsSeedBatch: true},
		},
	}
	srv := NewServer(fakeStore, nil, "")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases/task-1/batches/batch-1/complete-batch", nil)
	rr := httptest.NewRecorder()

	srv.handleCompleteBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if fakeStore.task.Status != "completed" {
		t.Fatalf("task status = %s, want completed", fakeStore.task.Status)
	}
}

func assertCommandsMatchBatchAndDevices(t *testing.T, commands []device.Command, batchID, fileID string, deviceIDs []string) {
	t.Helper()
	wantDevices := make(map[string]bool, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		wantDevices[deviceID] = true
	}
	for _, cmd := range commands {
		if !wantDevices[cmd.DeviceID] {
			t.Fatalf("unexpected command device_id = %s", cmd.DeviceID)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal([]byte(cmd.PayloadJSON), &payload); err != nil {
			t.Fatalf("decode command payload: %v", err)
		}
		if payload["batch_id"] != batchID || payload["file_id"] != fileID {
			t.Fatalf("command payload = %#v, want batch=%s file=%s", payload, batchID, fileID)
		}
	}
}

func createReleaseRequest(t *testing.T, targetType, targetValue string) *http.Request {
	t.Helper()
	body := []byte(`{"name":"release","file_id":"file-1","file_type":"apk","target":{"type":"` + targetType + `","value":"` + targetValue + `"},"batch_size":10}`)
	return httptest.NewRequest(http.MethodPost, "/api/v1/releases", bytes.NewReader(body))
}

func newCreateReleaseStore(t *testing.T, targetIDs, seedIDs []string) *createReleaseStore {
	t.Helper()
	torrentFile := t.TempDir() + "/file-1.torrent"
	if err := os.WriteFile(torrentFile, []byte("torrent"), 0644); err != nil {
		t.Fatalf("write torrent placeholder: %v", err)
	}
	return &createReleaseStore{
		file:      &store.File{FileID: "file-1", FileName: "app.apk", FileType: "apk", HTTPURL: "http://server/files/file-1", SHA256: "abc", FileSize: 123, TorrentPath: torrentFile, InfoHash: "1234567890123456789012345678901234567890"},
		targetIDs: targetIDs,
		seedIDs:   seedIDs,
		config:    store.RateLimitConfig{BPSLimit: 1000, MaxConcurrentPushes: 10},
		statuses:  map[string]string{},
	}
}

type createReleaseStore struct {
	lanLabels map[string]string
	store.MockStore
	mu            sync.Mutex
	file          *store.File
	task          *store.ReleaseTask
	targetIDs     []string
	seedIDs       []string
	formalBatches []*store.ReleaseBatch
	batchDevices  map[string][]*store.ReleaseBatchDevice
	seedBatch     *store.ReleaseBatch
	config        store.RateLimitConfig
	commands      []device.Command
	statuses      map[string]string
}

func (s *createReleaseStore) GetDevice(id string) (*device.Device, error) {
	for _, deviceID := range append(append([]string(nil), s.targetIDs...), s.seedIDs...) {
		if id == deviceID {
			return &device.Device{ID: id, Platform: "windows", Type: "windows"}, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *createReleaseStore) GetFileByID(fileID string) (*store.File, error) { return s.file, nil }
func (s *createReleaseStore) UpdateFileTorrent(fileID, torrentPath, infoHash string) error {
	return nil
}
func (s *createReleaseStore) GetOnlineDeviceIDs() ([]string, error) {
	return append([]string(nil), s.targetIDs...), nil
}
func (s *createReleaseStore) CreateReleaseTask(t *store.ReleaseTask) error { s.task = t; return nil }
func (s *createReleaseStore) CreateReleaseBatches(taskID string, batches []*store.ReleaseBatch) error {
	for _, b := range batches {
		if b.IsSeedBatch {
			s.seedBatch = b
		} else {
			s.formalBatches = append(s.formalBatches, b)
		}
	}
	return nil
}
func (s *createReleaseStore) CreateReleaseBatchDevices(batchID string, ids []string, fileID string) error {
	if s.batchDevices == nil {
		s.batchDevices = map[string][]*store.ReleaseBatchDevice{}
	}
	for _, id := range ids {
		s.batchDevices[batchID] = append(s.batchDevices[batchID], &store.ReleaseBatchDevice{BatchID: batchID, DeviceID: id, FileID: fileID, Status: "pending"})
	}
	return nil
}
func (s *createReleaseStore) FindSuperSeeds(target store.ReleaseTarget) ([]string, error) {
	return append([]string(nil), s.seedIDs...), nil
}
func (s *createReleaseStore) CreateSeedReleaseBatch(taskID string, batch *store.ReleaseBatch, ids []string, fileID string) error {
	batch.BatchID = "seed-batch"
	s.seedBatch = batch
	return s.CreateReleaseBatchDevices(batch.BatchID, ids, fileID)
}
func (s *createReleaseStore) GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*store.ReleaseBatchDevice, int, error) {
	var out []*store.ReleaseBatchDevice
	for _, d := range s.batchDevices[batchID] {
		if status == "" || d.Status == status {
			out = append(out, d)
		}
	}
	return out, len(out), nil
}
func (s *createReleaseStore) GetRateLimitConfig(ctx context.Context) (store.RateLimitConfig, error) {
	return s.config, nil
}
func (s *createReleaseStore) CreateCommand(cmd device.Command) error {
	s.commands = append(s.commands, cmd)
	return nil
}
func (s *createReleaseStore) UpdateCommandStatus(id string, status string, resultMessage string) error {
	return nil
}
func (s *createReleaseStore) UpdateReleaseBatchDeviceStatus(deviceID, batchID string, status v1.ReleaseDeviceStatus) error {
	s.statuses[deviceID] = store.ReleaseDeviceStatusString(status)
	for _, d := range s.batchDevices[batchID] {
		if d.DeviceID == deviceID {
			d.Status = s.statuses[deviceID]
		}
	}
	return nil
}
func (s *createReleaseStore) MarkReleaseBatchDeviceReadyIfDeliverable(deviceID, batchID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.batchDevices[batchID] {
		if d.DeviceID == deviceID && (d.Status == "pending" || d.Status == "retrying") {
			d.Status = "ready"
			s.statuses[deviceID] = "ready"
			return true, nil
		}
	}
	return false, nil
}
func (s *createReleaseStore) UpdateReleaseBatch(b *store.ReleaseBatch) error {
	if b.IsSeedBatch {
		s.seedBatch = b
	}
	return nil
}
func (s *createReleaseStore) commandsSnapshot() []device.Command {
	return append([]device.Command(nil), s.commands...)
}
func (s *createReleaseStore) deviceStatus(deviceID string) string { return s.statuses[deviceID] }

type completeBatchStore struct {
	store.MockStore
	task    *store.ReleaseTask
	batches []*store.ReleaseBatch
}

func (s *completeBatchStore) CheckBatchComplete(batchID string) (bool, error) { return true, nil }
func (s *completeBatchStore) GetReleaseBatches(taskID string) ([]*store.ReleaseBatch, error) {
	return s.batches, nil
}
func (s *completeBatchStore) GetReleaseTask(taskID string) (*store.ReleaseTask, error) {
	return s.task, nil
}
func (s *completeBatchStore) UpdateReleaseBatch(b *store.ReleaseBatch) error {
	for i := range s.batches {
		if s.batches[i].BatchID == b.BatchID {
			s.batches[i] = b
		}
	}
	return nil
}
func (s *completeBatchStore) UpdateReleaseTask(t *store.ReleaseTask) error { s.task = t; return nil }

func (s *createReleaseStore) ListDeviceLabels(_ context.Context, id string) ([]store.DeviceLabel, error) {
	if value := s.lanLabels[id]; value != "" {
		return []store.DeviceLabel{{DeviceID: id, Key: "lan", Value: value}}, nil
	}
	return nil, nil
}

func TestCreateReleaseDraftPreservesLANAffinityWithoutPrefetch(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newCreateReleaseStore(t, []string{"target-1"}, []string{"seed-1", "seed-2"})
	fakeStore.lanLabels = map[string]string{"target-1": "synthetic-a", "seed-1": "synthetic-b", "seed-2": "synthetic-a"}
	srv := NewServer(fakeStore, nil, "http://server")
	rr := httptest.NewRecorder()
	srv.handleCreateRelease(rr, asGlobalAdminRequest(createReleaseRequest(t, "all", "")))
	if rr.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if got := len(fakeStore.commandsSnapshot()); got != 0 {
		t.Fatalf("draft dispatched %d commands", got)
	}
	if fakeStore.seedBatch == nil {
		t.Fatal("expected pending seed plan")
	}
	seeds := fakeStore.batchDevices[fakeStore.seedBatch.BatchID]
	if len(seeds) != 1 || seeds[0].DeviceID != "seed-2" || seeds[0].Status != "pending" {
		t.Fatalf("LAN-affine seed plan = %+v", seeds)
	}
}

// 安装型 release(windows_app):download_ready payload 带静默安装参数 + 成功退出码。
func TestPushBatchCarriesInstallArgsForInstallType(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-"
	fakeStore.task.InstallSuccessCodes = "0,3010"
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := installPushRequest(t, "batch-1", "release", false)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	payload := singleCommandPayload(t, fakeStore)
	if got, _ := payload["install_args"].(string); got != "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-" {
		t.Fatalf("install_args = %q, want 静默参数", got)
	}
	if got, _ := payload["install_success_codes"].(string); got != "0,3010" {
		t.Fatalf("install_success_codes = %q, want \"0,3010\"", got)
	}
}

func TestPushBatchWindowsPackageExtension(t *testing.T) {
	for _, tc := range []struct{ name, fileType, want string }{
		{"package.zip", "windows_app", ".zip"},
		{"package.ZIP", "windows_app", ".zip"},
		{"setup.exe", "windows_app", ".exe"},
		{"setup.msi", "windows_app", ".msi"},
		{"", "windows_app", ""},
		{"package", "windows_app", ""},
		{"install.bat", "windows_app", ""},
		{"../package.zip", "windows_app", ""},
		{"..\\package.zip", "windows_app", ""},
		{"drive:package.zip", "windows_app", ""},
		{"package\x00.zip", "windows_app", ""},
		{"firmware.zip", "system", ""},
	} {
		t.Run(tc.fileType+"/"+tc.name, func(t *testing.T) {
			st := newReleasePushStore(10, []string{"dev-1"})
			st.task.FileType, st.file.FileType, st.file.FileName = tc.fileType, tc.fileType, tc.name
			commander := &trackingCommander{}
			srv := NewServer(st, onlineConnManager("dev-1"), "")
			if result := srv.pushBatchDevice(nil, "", "batch-1", st.task, st.file, st.devices[0], commander); !result.success {
				t.Fatalf("push result = %+v", result)
			}
			payload := singleCommandPayload(t, st)
			got, present := payload["package_ext"]
			if present != (tc.want != "") || (present && got != tc.want) {
				t.Fatalf("package_ext = %v (present = %t), want %q", got, present, tc.want)
			}
			if _, present := payload["install_args"]; present {
				t.Fatal("download-only command contains install_args")
			}
		})
	}
}

func TestWindowsZIPReleaseRejectsInstall(t *testing.T) {
	st := newReleasePushStore(10, []string{"dev-1"})
	st.task.FileType, st.file.FileType, st.file.FileName = "windows_app", "windows_app", "package.ZIP"
	st.task.InstallArgs = "/quiet"
	cm := NewConnectionManager()
	stream := &captureCommandStream{}
	cm.Register("dev-1", stream)
	srv := NewServer(st, cm, "")

	for idx, req := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/api/v1/releases", strings.NewReader(
			`{"name":"zip install","file_id":"file-1","file_type":"windows_app","install_args":"/quiet"}`)),
		installPushRequest(t, "batch-1", "release", false),
	} {
		rr := httptest.NewRecorder()
		if idx == 0 {
			srv.handleCreateRelease(rr, asGlobalAdminRequest(req))
		} else {
			srv.handlePushBatch(rr, asGlobalAdminRequest(req))
		}
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "ZIP_INSTALL_UNSUPPORTED") {
			t.Fatalf("%s status = %d, body = %s", req.URL, rr.Code, rr.Body.String())
		}
	}
	st.devices[0].Status = store.ReleaseDeviceStatusNeedsAttended
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/releases/task-1/batches/batch-1/devices/dev-1/attend-install", nil)
	serveReleaseAttendanceDomainForTest(srv, rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "ZIP_INSTALL_UNSUPPORTED") {
		t.Fatalf("attended status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if len(stream.commands) != 0 || len(st.commandsSnapshot()) != 0 {
		t.Fatal("ZIP install created or sent a command")
	}
}

// E4b:install 型 release 带 pre_uninstall 配置 ⇒ payload 下发三平铺键(键名逐字对齐 device 端 E4 解析)。
func TestPushBatchCarriesPreUninstallForInstallType(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
	fakeStore.task.PreUninstallCommand = `"C:\App\unins000.exe" /VERYSILENT`
	fakeStore.task.PreUninstallWaitRegistryKeyGone = `HKLM\SOFTWARE\X\Uninstall\Y_is1`
	fakeStore.task.PreUninstallTimeoutSeconds = 90
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := installPushRequest(t, "batch-1", "release", false)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	payload := singleCommandPayload(t, fakeStore)
	if got, _ := payload["pre_uninstall_command"].(string); got != `"C:\App\unins000.exe" /VERYSILENT` {
		t.Fatalf("pre_uninstall_command = %q", got)
	}
	if got, _ := payload["pre_uninstall_wait_registry_key_gone"].(string); got != `HKLM\SOFTWARE\X\Uninstall\Y_is1` {
		t.Fatalf("pre_uninstall_wait_registry_key_gone = %q", got)
	}
	// JSON 数字反序列化为 float64。
	if got, _ := payload["pre_uninstall_timeout_seconds"].(float64); got != 90 {
		t.Fatalf("pre_uninstall_timeout_seconds = %v, want 90", got)
	}
}

// E4b:install 型但未配 pre_uninstall ⇒ payload 绝不带任何 pre_uninstall 键(现状不变)。
func TestPushBatchOmitsPreUninstallWhenUnset(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/VERYSILENT"
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := installPushRequest(t, "batch-1", "release", false)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	payload := singleCommandPayload(t, fakeStore)
	for _, k := range []string{"pre_uninstall_command", "pre_uninstall_wait_registry_key_gone", "pre_uninstall_timeout_seconds"} {
		if _, ok := payload[k]; ok {
			t.Fatalf("未配 pre_uninstall 时 payload 不应带 %s,实得 %v", k, payload[k])
		}
	}
}

func seedLegacyAttendFixture(st *releasePushStore) {
	st.batch.Status = "pushing"
	st.MockStore.SeedReleaseAttendanceForTest(*st.task, *st.batch, *st.devices[0], nil)
}

// Exercise the isolated domain checks without restoring the removed legacy route.
func serveReleaseAttendanceDomainForTest(srv *Server, rr *httptest.ResponseRecorder, req *http.Request) {
	req.SetPathValue("task_id", "task-1")
	req.SetPathValue("batch_id", "batch-1")
	req.SetPathValue("device_id", "dev-1")
	srv.handleAttendInstall(rr, asGlobalAdminRequest(req))
}

func TestAttendInstallPushesInstallAttendedCommand(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.file.FileName = "installer.EXE"
	fakeStore.task.InstallArgs = "/VERYSILENT"
	fakeStore.task.InstallSuccessCodes = "0,3010"
	fakeStore.devices[0].Status = store.ReleaseDeviceStatusNeedsAttended
	seedLegacyAttendFixture(fakeStore)

	cm := NewConnectionManager()
	stream := &captureCommandStream{}
	cm.Register("dev-1", stream)
	srv := NewServer(fakeStore, cm, "")
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/releases/task-1/batches/batch-1/devices/dev-1/attend-install",
		bytes.NewReader([]byte(`{"attended_timeout_seconds":1800}`)))
	rr := httptest.NewRecorder()
	serveReleaseAttendanceDomainForTest(srv, rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if len(stream.commands) != 1 {
		t.Fatalf("sent commands = %d, want 1", len(stream.commands))
	}
	cmd := stream.commands[0]
	if cmd.CommandType != "install_attended" {
		t.Fatalf("CommandType = %q, want install_attended", cmd.CommandType)
	}
	if cmd.DeviceId != "dev-1" {
		t.Fatalf("DeviceId = %q, want dev-1", cmd.DeviceId)
	}
	if cmd.TimeoutSeconds != 1800 {
		t.Fatalf("TimeoutSeconds = %d, want 1800", cmd.TimeoutSeconds)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(cmd.PayloadJson), &payload); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	for key, want := range map[string]string{
		"batch_id":              "batch-1",
		"file_id":               "file-1",
		"file_type":             "windows_app",
		"package_ext":           ".exe",
		"install_success_codes": "0,3010",
	} {
		if got, _ := payload[key].(string); got != want {
			t.Fatalf("payload[%s] = %q, want %q", key, got, want)
		}
	}
	if got, _ := payload["attended_timeout_seconds"].(float64); got != 1800 {
		t.Fatalf("attended_timeout_seconds = %v, want 1800", payload["attended_timeout_seconds"])
	}
}

func TestReleasePreflightDenyClosesDeviceBatchAndTask(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	tests := []struct {
		name        string
		installArgs string
		features    []string
		wantStatus  string
	}{
		{name: "download missing", wantStatus: "download_failed"},
		{name: "silent install missing", installArgs: "/S", features: []string{string(capability.FeatureReleaseDownload)}, wantStatus: "install_failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st := newReleasePushStore(1, []string{"dev-1"})
			st.task.InstallArgs = tc.installArgs
			facts := freshManifestDevice("dev-1", tc.features...)
			st.facts = map[string]*device.Device{"dev-1": &facts}
			commander := &trackingCommander{}
			result := NewServer(st, onlineConnManager("dev-1"), "").pushBatchDevice(nil, "", "batch-1", st.task, st.file, st.devices[0], commander)

			if !result.skipped || result.success {
				t.Fatalf("result=%+v, want terminal skip", result)
			}
			if got := st.deviceStatus("dev-1"); got != tc.wantStatus {
				t.Fatalf("device status=%s, want %s", got, tc.wantStatus)
			}
			if len(st.commandsSnapshot()) != 0 || commander.sentTo("dev-1") {
				t.Fatal("capability deny must happen before command creation/send")
			}
			if st.batch.Status != "completed" || st.task.Status != "completed" {
				t.Fatalf("batch/task status=%s/%s, want completed/completed", st.batch.Status, st.task.Status)
			}
		})
	}
}

func TestReleasePreflightEvaluatorErrorKeepsPending(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	st := newReleasePushStore(1, []string{"dev-1"})
	st.getDeviceErr = errors.New("temporary capability store failure")
	commander := &trackingCommander{}
	result := NewServer(st, onlineConnManager("dev-1"), "").pushBatchDevice(nil, "", "batch-1", st.task, st.file, st.devices[0], commander)

	if result.success || result.skipped {
		t.Fatalf("result=%+v, want retryable failure", result)
	}
	if got := st.deviceStatus("dev-1"); got != "pending" {
		t.Fatalf("device status=%s, want pending", got)
	}
	if len(st.commandsSnapshot()) != 0 || commander.sentTo("dev-1") {
		t.Fatal("facts error must not create or send a command")
	}
}

func TestAttendInstallCapabilityDenyTerminalizesWithoutSend(t *testing.T) {
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	st := newReleasePushStore(1, []string{"dev-1"})
	st.task.FileType = "windows_app"
	st.task.InstallArgs = "/S"
	st.devices[0].Status = store.ReleaseDeviceStatusNeedsAttended
	seedLegacyAttendFixture(st)
	facts := freshManifestDevice("dev-1", string(capability.FeatureReleaseDownload))
	st.facts = map[string]*device.Device{"dev-1": &facts}
	cm := NewConnectionManager()
	stream := &captureCommandStream{}
	cm.Register("dev-1", stream)
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/releases/task-1/batches/batch-1/devices/dev-1/attend-install", nil)
	rr := httptest.NewRecorder()
	serveReleaseAttendanceDomainForTest(NewServer(st, cm, ""), rr, req)

	assertErrorCode(t, rr, http.StatusConflict, "COMMAND_UNSUPPORTED")
	if len(stream.commands) != 0 {
		t.Fatalf("denied attended install sent %d commands", len(stream.commands))
	}
	if got := st.deviceStatus("dev-1"); got != "install_failed" {
		t.Fatalf("device status=%s, want install_failed", got)
	}
}

func TestAttendInstallFinalRecheckBranches(t *testing.T) {
	for _, tc := range []struct {
		name          string
		configure     func(*attendedFinalStore)
		wantHTTP      int
		wantError     string
		wantStatus    string
		wantSent      int
		wantFactsRead int
	}{
		{
			name: "allow sends once", wantHTTP: http.StatusOK,
			wantStatus: store.ReleaseDeviceStatusNeedsAttended, wantSent: 1, wantFactsRead: 2,
		},
		{
			name: "feature revoked", configure: func(st *attendedFinalStore) {
				d := freshManifestDevice("dev-1")
				st.finalDevice = &d
			},
			wantHTTP: http.StatusConflict, wantError: "COMMAND_UNSUPPORTED", wantStatus: "install_failed", wantFactsRead: 2,
		},
		{
			name: "manifest stale", configure: func(st *attendedFinalStore) {
				d := freshManifestDevice("dev-1", string(capability.FeatureReleaseInstallAttended))
				stale := time.Now().Add(-capability.DefaultMaxAge - time.Second)
				d.CapabilitiesReceivedAt = &stale
				st.finalDevice = &d
			},
			wantHTTP: http.StatusConflict, wantError: "COMMAND_UNSUPPORTED", wantStatus: "install_failed", wantFactsRead: 2,
		},
		{
			name: "device lookup error", configure: func(st *attendedFinalStore) {
				st.finalErr = errors.New("temporary final facts error")
			},
			wantHTTP: http.StatusInternalServerError, wantError: "CAPABILITY_RECHECK_FAILED",
			wantStatus: store.ReleaseDeviceStatusNeedsAttended, wantFactsRead: 2,
		},
		{
			name: "config error", configure: func(st *attendedFinalStore) {
				st.finalConfigInvalid = true
			},
			wantHTTP: http.StatusInternalServerError, wantError: "CAPABILITY_RECHECK_FAILED",
			wantStatus: store.ReleaseDeviceStatusNeedsAttended, wantFactsRead: 2,
		},
		{
			name: "deny transaction error", configure: func(st *attendedFinalStore) {
				d := freshManifestDevice("dev-1")
				st.finalDevice = &d
				st.denyErr = errors.New("temporary deny transaction error")
			},
			wantHTTP: http.StatusInternalServerError, wantError: "CAPABILITY_RECHECK_FAILED",
			wantStatus: store.ReleaseDeviceStatusNeedsAttended, wantFactsRead: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(capability.EnvEnforcement, string(capability.EnforcementEnforce))
			t.Setenv(authTrustChannelsAsAdminEnv, "true")
			base := newReleasePushStore(1, []string{"dev-1"})
			base.task.FileType = "windows_app"
			base.task.InstallArgs = "/S"
			base.devices[0].Status = store.ReleaseDeviceStatusNeedsAttended
			seedLegacyAttendFixture(base)
			facts := freshManifestDevice("dev-1", string(capability.FeatureReleaseInstallAttended))
			base.facts = map[string]*device.Device{"dev-1": &facts}
			st := &attendedFinalStore{releasePushStore: base}
			if tc.configure != nil {
				tc.configure(st)
			}
			cm := NewConnectionManager()
			stream := &captureCommandStream{ctx: context.Background()}
			cm.Register("dev-1", stream)
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost,
				"/api/v1/releases/task-1/batches/batch-1/devices/dev-1/attend-install", nil)
			serveReleaseAttendanceDomainForTest(NewServer(st, cm, ""), rr, req)

			if rr.Code != tc.wantHTTP {
				t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
			}
			if tc.wantError != "" {
				var body map[string]interface{}
				if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body["error"] != tc.wantError {
					t.Fatalf("error=%v want=%s body=%v", body["error"], tc.wantError, body)
				}
			}
			if got := base.deviceStatus("dev-1"); got != tc.wantStatus {
				t.Fatalf("release status=%s want=%s", got, tc.wantStatus)
			}
			if len(stream.commands) != tc.wantSent || st.reads != tc.wantFactsRead {
				t.Fatalf("sent=%d reads=%d want sent=%d reads=%d", len(stream.commands), st.reads, tc.wantSent, tc.wantFactsRead)
			}
		})
	}
}

func TestAttendInstallRejectsNonNeedsAttendedDevice(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/VERYSILENT"
	fakeStore.devices[0].Status = "installing"
	cm := NewConnectionManager()
	cm.Register("dev-1", &captureCommandStream{})
	srv := NewServer(fakeStore, cm, "")
	req := httptest.NewRequest(http.MethodPost,
		"/api/v1/releases/task-1/batches/batch-1/devices/dev-1/attend-install", nil)
	rr := httptest.NewRecorder()
	serveReleaseAttendanceDomainForTest(srv, rr, req)

	assertErrorCode(t, rr, http.StatusBadRequest, "INVALID_STATUS")
}

// 纯下载 release(apk,默认无 install_args):payload 绝不带 install_args(D5:APK/system 现状不变)。
func TestPushBatchOmitsInstallArgsForDownloadOnly(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"}) // 默认 apk,无 install args
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases/task-1/batches/batch-1/push", nil)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	payload := singleCommandPayload(t, fakeStore)
	if _, ok := payload["install_args"]; ok {
		t.Fatalf("纯下载 payload 不应带 install_args,实得 %v", payload["install_args"])
	}
	if _, ok := payload["install_success_codes"]; ok {
		t.Fatalf("纯下载 payload 不应带 install_success_codes")
	}
}

func TestPushBatchInstallRequiresConfirm(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/S"
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/releases/task-1/batches/batch-1/push", nil)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	assertErrorCode(t, rr, http.StatusBadRequest, "INSTALL_CONFIRM_REQUIRED")
	if got := len(fakeStore.commandsSnapshot()); got != 0 {
		t.Fatalf("commands = %d, want 0", got)
	}
}

func TestPushBatchInstallRejectsWrongConfirm(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/S"
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := installPushRequest(t, "batch-1", "wrong-release", false)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	assertErrorCode(t, rr, http.StatusBadRequest, "INSTALL_CONFIRM_REQUIRED")
	if got := len(fakeStore.commandsSnapshot()); got != 0 {
		t.Fatalf("commands = %d, want 0", got)
	}
}

// install_args 非空但未给成功码 ⇒ 服务端缺省补 "0"。
func TestPushBatchDefaultsInstallSuccessCodes(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-1"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/S"
	fakeStore.task.InstallSuccessCodes = "" // 未给
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := installPushRequest(t, "batch-1", "release", false)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	payload := singleCommandPayload(t, fakeStore)
	if got, _ := payload["install_success_codes"].(string); got != "0" {
		t.Fatalf("install_success_codes 缺省 = %q, want \"0\"", got)
	}
}

func TestPushBatchInstallCanaryRequiresEarlierInstalledDevice(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	fakeStore := newReleasePushStore(10, []string{"dev-2"})
	fakeStore.task.FileType = "windows_app"
	fakeStore.task.InstallArgs = "/S"
	fakeStore.batches = []*store.ReleaseBatch{
		{TaskID: "task-1", BatchID: "batch-1", BatchNumber: 1, Status: "pushing", TotalDevices: 1},
		{TaskID: "task-1", BatchID: "batch-2", BatchNumber: 2, Status: "pending", TotalDevices: 1},
	}
	fakeStore.batch = fakeStore.batches[1]
	fakeStore.devices = []*store.ReleaseBatchDevice{
		{BatchID: "batch-1", DeviceID: "dev-1", FileID: "file-1", Status: "downloaded", UpdatedAt: time.Now()},
		{BatchID: "batch-2", DeviceID: "dev-2", FileID: "file-1", Status: "pending", UpdatedAt: time.Now()},
	}
	fakeStore.deviceIDs = []string{"dev-2"}
	commander := &trackingCommander{}
	prevCommander := store.GetCommanderInstance()
	store.SetCommander(commander)
	defer store.SetCommander(prevCommander)

	srv := NewServer(fakeStore, onlineConnManager(fakeStore.deviceIDs...), "")
	req := installPushRequest(t, "batch-2", "release", false)
	rr := httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	assertErrorCode(t, rr, http.StatusConflict, "CANARY_NOT_READY")
	if got := len(fakeStore.commandsSnapshot()); got != 0 {
		t.Fatalf("commands = %d, want 0", got)
	}

	req = installPushRequest(t, "batch-2", "release", true)
	rr = httptest.NewRecorder()
	srv.handlePushBatch(rr, asGlobalAdminRequest(req))

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	if got := len(fakeStore.commandsSnapshot()); got != 1 {
		t.Fatalf("commands = %d, want 1", got)
	}
}

func installPushRequest(t *testing.T, batchID, confirmName string, skipCanary bool) *http.Request {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{
		"confirm_task_name": confirmName,
		"skip_canary":       skipCanary,
	})
	if err != nil {
		t.Fatalf("marshal install push request: %v", err)
	}
	return httptest.NewRequest(http.MethodPost, "/api/v1/releases/task-1/batches/"+batchID+"/push", bytes.NewReader(body))
}

func singleCommandPayload(t *testing.T, s *releasePushStore) map[string]interface{} {
	t.Helper()
	commands := s.commandsSnapshot()
	if len(commands) != 1 {
		t.Fatalf("commands = %d, want 1", len(commands))
	}
	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(commands[0].PayloadJSON), &payload); err != nil {
		t.Fatalf("payload unmarshal: %v", err)
	}
	return payload
}
