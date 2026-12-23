package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type fakeReportStore struct {
	store.MockStore
	tasks        []*store.ReleaseTask
	batches      map[string]*store.ReleaseBatch
	batchDevices map[string][]*store.ReleaseBatchDevice
	devices      map[string]*device.Device
	config       store.RateLimitConfig
	samples      []*store.RateLimitSample
	errorStats   map[string]map[string]int
	p2pStats     store.P2PStats
	p2pQuery     store.P2PStatsQuery
}

func newFakeReportStore(now time.Time) *fakeReportStore {
	return &fakeReportStore{
		tasks: []*store.ReleaseTask{
			{TaskID: "task-1", Name: "Release 1", Status: "running", TotalDevices: 5, DownloadingDevices: 2, CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-1 * time.Hour)},
			{TaskID: "task-2", Name: "Release 2", Status: "running", TotalDevices: 3, DownloadingDevices: 1, CreatedAt: now.Add(-3 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour)},
			{TaskID: "task-3", Name: "Release 3", Status: "completed", TotalDevices: 1, CreatedAt: now.Add(-4 * time.Hour), UpdatedAt: now.Add(-3 * time.Hour)},
		},
		batches: map[string]*store.ReleaseBatch{
			"batch-1": {TaskID: "task-1", BatchID: "batch-1", BatchNumber: 1, Status: "pushing", TotalDevices: 3, DownloadingDevices: 1, FailedDevices: 1, CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-1 * time.Hour)},
		},
		batchDevices: map[string][]*store.ReleaseBatchDevice{
			"batch-1": {
				{BatchID: "batch-1", DeviceID: "dev-1", FileID: "file-1", Status: "downloading", DownloadedBytes: 1024, UpdatedAt: now.Add(-1 * time.Minute)},
				{BatchID: "batch-1", DeviceID: "dev-2", FileID: "file-1", Status: "download_failed", ErrorCode: "NETWORK_ERROR", UpdatedAt: now.Add(-2 * time.Minute)},
				{BatchID: "batch-1", DeviceID: "dev-3", FileID: "file-1", Status: "installed", UpdatedAt: now.Add(-3 * time.Minute)},
			},
			"batch-2": {
				{BatchID: "batch-2", DeviceID: "dev-1", FileID: "file-2", Status: "installed", UpdatedAt: now.Add(-10 * time.Minute)},
			},
		},
		devices: map[string]*device.Device{
			"dev-1": {ID: "dev-1", Name: "Device 1", Status: device.StatusOnline, LastHeartbeat: now, InstalledAt: now.AddDate(-1, 0, 0)},
		},
		config: store.RateLimitConfig{
			BPSLimit:            2048,
			MaxConcurrentPushes: 7,
			UpdatedAt:           now,
		},
		samples: []*store.RateLimitSample{
			{ID: 1, SampleTime: now.Add(-5 * time.Minute), BPSLimit: 2048, CurrentRateBPS: 1000, ActiveConnections: 2, TokensAvailable: 8},
			{ID: 2, SampleTime: now.Add(-2 * time.Minute), BPSLimit: 2048, CurrentRateBPS: 1200, ActiveConnections: 3, TokensAvailable: 7},
		},
		errorStats: map[string]map[string]int{
			"batch-1": {"NETWORK_ERROR": 1},
		},
		p2pStats: store.P2PStats{
			From:           now.Add(-time.Hour),
			To:             now,
			TotalCompleted: 2,
			Paths: []store.P2PCompletionPathStat{
				{Path: "p2p_primary", Count: 1, DownloadedBytes: 1000, Ratio: 0.5},
				{Path: "web_seed_primary", Count: 1, DownloadedBytes: 2000, Ratio: 0.5},
			},
			P2PHitRate:         0.5,
			SavedBytesExact:    store.P2PSavedBytesExact{Bytes: 700, Estimate: false, Basis: "test-exact"},
			SavedBytesEstimate: store.P2PSavedBytesEstimate{Bytes: 1000, Estimate: true, Basis: "test"},
		},
	}
}

func (s *fakeReportStore) ListReleaseTasks(status string, page, pageSize int) ([]*store.ReleaseTask, int, error) {
	var filtered []*store.ReleaseTask
	for _, task := range s.tasks {
		if status == "" || task.Status == status {
			filtered = append(filtered, task)
		}
	}
	total := len(filtered)
	start, end := pageBounds(page, pageSize, total)
	return filtered[start:end], total, nil
}

func (s *fakeReportStore) GetReleaseTask(taskID string) (*store.ReleaseTask, error) {
	for _, task := range s.tasks {
		if task.TaskID == taskID {
			return task, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *fakeReportStore) GetReleaseBatchByID(batchID string) (*store.ReleaseBatch, error) {
	batch := s.batches[batchID]
	if batch == nil {
		return nil, sql.ErrNoRows
	}
	return batch, nil
}

func (s *fakeReportStore) CountReleaseBatchDevicesByStatus(batchID string) (int, int, int, int, int, error) {
	var pending, downloading, installing, succeeded, failed int
	for _, d := range s.batchDevices[batchID] {
		switch d.Status {
		case "pending", "ready":
			pending++
		case "downloading":
			downloading++
		case "installing":
			installing++
		case "downloaded", "installed":
			succeeded++
		case "download_failed", "install_failed", "retrying":
			failed++
		}
	}
	return pending, downloading, installing, succeeded, failed, nil
}

func (s *fakeReportStore) GetErrorCodeStats(batchID string) (map[string]int, error) {
	stats := s.errorStats[batchID]
	if stats == nil {
		return map[string]int{}, nil
	}
	return stats, nil
}

func (s *fakeReportStore) GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*store.ReleaseBatchDevice, int, error) {
	var filtered []*store.ReleaseBatchDevice
	for _, d := range s.batchDevices[batchID] {
		if status == "" || d.Status == status {
			filtered = append(filtered, d)
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		return filtered[i].UpdatedAt.After(filtered[j].UpdatedAt)
	})
	total := len(filtered)
	start, end := pageBounds(page, pageSize, total)
	return filtered[start:end], total, nil
}

func (s *fakeReportStore) GetDevice(id string) (*device.Device, error) {
	dev := s.devices[id]
	if dev == nil {
		return nil, sql.ErrNoRows
	}
	return dev, nil
}

func (s *fakeReportStore) GetDeviceBatches(deviceID string) ([]*store.ReleaseBatchDevice, error) {
	var batches []*store.ReleaseBatchDevice
	for _, devices := range s.batchDevices {
		for _, d := range devices {
			if d.DeviceID == deviceID {
				batches = append(batches, d)
			}
		}
	}
	sort.Slice(batches, func(i, j int) bool {
		return batches[i].UpdatedAt.After(batches[j].UpdatedAt)
	})
	return batches, nil
}

func (s *fakeReportStore) GetRateLimitConfig(ctx context.Context) (store.RateLimitConfig, error) {
	return s.config, nil
}

func (s *fakeReportStore) GetLatestRateLimitSample(ctx context.Context) (*store.RateLimitSample, error) {
	if len(s.samples) == 0 {
		return nil, sql.ErrNoRows
	}
	latest := s.samples[0]
	for _, sample := range s.samples[1:] {
		if sample.SampleTime.After(latest.SampleTime) {
			latest = sample
		}
	}
	return latest, nil
}

func (s *fakeReportStore) GetRateLimitSamples(ctx context.Context, since time.Time, limit int) ([]*store.RateLimitSample, error) {
	var samples []*store.RateLimitSample
	for _, sample := range s.samples {
		if sample.SampleTime.After(since) {
			samples = append(samples, sample)
		}
	}
	sort.Slice(samples, func(i, j int) bool {
		return samples[i].SampleTime.After(samples[j].SampleTime)
	})
	if len(samples) > limit {
		samples = samples[:limit]
	}
	return samples, nil
}

func (s *fakeReportStore) GetP2PStats(ctx context.Context, q store.P2PStatsQuery) (store.P2PStats, error) {
	s.p2pQuery = q
	stats := s.p2pStats
	stats.From = q.From
	stats.To = q.To
	stats.LabelSelector = q.LabelSelector
	return stats, nil
}

func pageBounds(page, pageSize, total int) (int, int) {
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return start, end
}

func newReportTestServer(t *testing.T) (*httptest.Server, *fakeReportStore) {
	t.Helper()
	fake := newFakeReportStore(time.Now())
	srv := NewServer(fake, nil, "")
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(srv)))
	t.Cleanup(ts.Close)
	return ts, fake
}

func getReportJSON(t *testing.T, ts *httptest.Server, path string) (int, map[string]interface{}) {
	t.Helper()
	resp, err := http.Get(ts.URL + path)
	if err != nil {
		t.Fatalf("GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	var body map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp.StatusCode, body
}

func TestReportTasks(t *testing.T) {
	ts, _ := newReportTestServer(t)

	status, body := getReportJSON(t, ts, "/api/v1/reports/tasks?status=running&page=1&page_size=200")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%v", status, body)
	}
	if body["total"].(float64) != 2 || body["page"].(float64) != 1 || body["page_size"].(float64) != maxReportPageSize {
		t.Fatalf("pagination body = %v, want total=2 page=1 page_size=100", body)
	}
	tasks := body["tasks"].([]interface{})
	if len(tasks) != 2 {
		t.Fatalf("tasks len = %d, want 2", len(tasks))
	}
	first := tasks[0].(map[string]interface{})
	if first["status"] != "running" || first["downloading_devices"].(float64) != 2 {
		t.Fatalf("first task = %v, want running with downloading_devices=2", first)
	}
}

func TestReportInvalidPagination(t *testing.T) {
	ts, _ := newReportTestServer(t)

	status, body := getReportJSON(t, ts, "/api/v1/reports/tasks?page=zero")
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 body=%v", status, body)
	}
	if body["error"] != "INVALID_PAGINATION" {
		t.Fatalf("error = %v, want INVALID_PAGINATION", body["error"])
	}
}

func TestReportBatchDetail(t *testing.T) {
	ts, _ := newReportTestServer(t)

	status, body := getReportJSON(t, ts, "/api/v1/reports/tasks/task-1/batches/batch-1?status=download_failed&page_size=1")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%v", status, body)
	}
	batch := body["batch"].(map[string]interface{})
	if batch["batch_id"] != "batch-1" || batch["task_id"] != "task-1" {
		t.Fatalf("batch = %v, want task-1/batch-1", batch)
	}
	statusCounts := body["status_counts"].(map[string]interface{})
	if statusCounts["downloading"].(float64) != 1 || statusCounts["failed"].(float64) != 1 {
		t.Fatalf("status_counts = %v, want downloading=1 failed=1", statusCounts)
	}
	errorStats := body["error_code_stats"].(map[string]interface{})
	if errorStats["NETWORK_ERROR"].(float64) != 1 {
		t.Fatalf("error_code_stats = %v, want NETWORK_ERROR=1", errorStats)
	}
	if body["total"].(float64) != 1 {
		t.Fatalf("total = %v, want 1", body["total"])
	}
	devices := body["devices"].([]interface{})
	if len(devices) != 1 || devices[0].(map[string]interface{})["error_code"] != "NETWORK_ERROR" {
		t.Fatalf("devices = %v, want one NETWORK_ERROR device", devices)
	}

	status, body = getReportJSON(t, ts, "/api/v1/reports/tasks/task-1/batches/missing")
	if status != http.StatusNotFound {
		t.Fatalf("missing status = %d, want 404 body=%v", status, body)
	}
	if body["error"] != "BATCH_NOT_FOUND" {
		t.Fatalf("missing error = %v, want BATCH_NOT_FOUND", body["error"])
	}
}

func TestReportDeviceDetailAndNotFound(t *testing.T) {
	ts, _ := newReportTestServer(t)

	status, body := getReportJSON(t, ts, "/api/v1/reports/devices/dev-1")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%v", status, body)
	}
	dev := body["device"].(map[string]interface{})
	if dev["id"] != "dev-1" {
		t.Fatalf("device = %v, want dev-1", dev)
	}
	batches := body["batches"].([]interface{})
	if len(batches) != 2 {
		t.Fatalf("batches len = %d, want 2", len(batches))
	}

	status, body = getReportJSON(t, ts, "/api/v1/reports/devices/missing")
	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 body=%v", status, body)
	}
	if body["error"] != "DEVICE_NOT_FOUND" {
		t.Fatalf("error = %v, want DEVICE_NOT_FOUND", body["error"])
	}
}

func TestReportBandwidth(t *testing.T) {
	ts, fake := newReportTestServer(t)

	status, body := getReportJSON(t, ts, "/api/v1/reports/bandwidth")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%v", status, body)
	}
	config := body["config"].(map[string]interface{})
	if config["bps_limit"].(float64) != 2048 || config["max_concurrent_pushes"].(float64) != 7 {
		t.Fatalf("config = %v, want bps_limit=2048 max_concurrent_pushes=7", config)
	}
	current := body["current"].(map[string]interface{})
	if current["active_connections"].(float64) != 3 {
		t.Fatalf("current = %v, want active_connections=3", current)
	}
	samples := body["samples"].([]interface{})
	if len(samples) != 2 || samples[0].(map[string]interface{})["id"].(float64) != 2 {
		t.Fatalf("samples = %v, want newest sample first", samples)
	}

	fake.samples = nil
	status, body = getReportJSON(t, ts, "/api/v1/reports/bandwidth")
	if status != http.StatusOK {
		t.Fatalf("empty status = %d, want 200 body=%v", status, body)
	}
	if body["current"] != nil {
		t.Fatalf("empty current = %v, want nil", body["current"])
	}
	if len(body["samples"].([]interface{})) != 0 {
		t.Fatalf("empty samples = %v, want []", body["samples"])
	}
}

func TestReportP2P(t *testing.T) {
	ts, fake := newReportTestServer(t)
	from := time.Date(2026, 6, 11, 10, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)

	status, body := getReportJSON(t, ts, "/api/v1/reports/p2p?from="+from.Format(time.RFC3339)+"&to="+to.Format(time.RFC3339)+"&label.site=hospital-a")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%v", status, body)
	}
	if body["total_completed"].(float64) != 2 || body["p2p_hit_rate"].(float64) != 0.5 {
		t.Fatalf("body = %v, want total=2 hit_rate=0.5", body)
	}
	saved := body["saved_bytes_estimate"].(map[string]interface{})
	if saved["estimate"] != true || saved["bytes"].(float64) != 1000 {
		t.Fatalf("saved estimate = %v, want estimate bytes=1000", saved)
	}
	exact := body["saved_bytes_exact"].(map[string]interface{})
	if exact["estimate"] != false || exact["bytes"].(float64) != 700 {
		t.Fatalf("saved exact = %v, want exact bytes=700", exact)
	}
	if fake.p2pQuery.LabelSelector["site"] != "hospital-a" {
		t.Fatalf("label selector = %+v, want site=hospital-a", fake.p2pQuery.LabelSelector)
	}
}

func TestReportP2PLabelGrantRejectsCrossScopeSelector(t *testing.T) {
	fake := newFakeReportStore(time.Now())
	srv := NewServer(fake, nil, "")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/p2p?label.site=outside", nil)
	req = req.WithContext(withUser(req.Context(), &store.User{
		PrincipalKind: store.PrincipalHuman,
		Role:          "viewer",
		LabelGrants:   []store.UserLabelGrant{{Key: "site", Value: "hospital-a"}},
	}))
	rr := httptest.NewRecorder()

	srv.handleReportP2P(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}
}

// 蜂窝上传守门段:reports/p2p 响应必须携带 cellular_upload_guard,且违例设备可见。
func TestReportP2PIncludesCellularUploadGuard(t *testing.T) {
	fake := newFakeReportStore(time.Now())
	if _, err := fake.AccumulateDeviceP2PUpload(context.Background(), "DEV-001", 800, 64); err != nil {
		t.Fatalf("accumulate err = %v", err)
	}
	srv := NewServer(fake, nil, "")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/p2p", nil)
	req = req.WithContext(withUser(req.Context(), &store.User{PrincipalKind: store.PrincipalHuman, ScopeMode: store.ScopeGlobal, Role: "admin"}))
	rr := httptest.NewRecorder()

	srv.handleReportP2P(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if !strings.Contains(body, `"cellular_upload_guard"`) {
		t.Fatalf("响应缺 cellular_upload_guard: %s", body)
	}
	if !strings.Contains(body, `"device_count":1`) || !strings.Contains(body, `"DEV-001"`) || !strings.Contains(body, `"total_bytes":64`) {
		t.Fatalf("守门段缺违例设备 DEV-001/64: %s", body)
	}
}
