package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type fakeFileLogStore struct {
	store.MockStore
	mu   sync.Mutex
	logs []*store.FileDownloadLog
	file *store.File
}

func (f *fakeFileLogStore) GetFileByID(fileID string) (*store.File, error) {
	if f.file == nil {
		return nil, os.ErrNotExist
	}
	return f.file, nil
}

func (f *fakeFileLogStore) CreateFile(file *store.File) error {
	f.mu.Lock()
	f.file = file
	f.mu.Unlock()
	return nil
}

func (f *fakeFileLogStore) CreateFileDownloadLog(l *store.FileDownloadLog) error {
	f.mu.Lock()
	f.logs = append(f.logs, l)
	f.mu.Unlock()
	return nil
}

func (f *fakeFileLogStore) logCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.logs)
}

func (f *fakeFileLogStore) copyLogs() []*store.FileDownloadLog {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := make([]*store.FileDownloadLog, len(f.logs))
	copy(c, f.logs)
	return c
}

func makeTempFile(t *testing.T, content []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "testfile.bin")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	return dir, path
}

func newTestServer(t *testing.T, content []byte, fileID string) (*Server, *fakeFileLogStore) {
	t.Helper()
	_, path := makeTempFile(t, content)

	store := &fakeFileLogStore{
		file: &store.File{
			FileID:      fileID,
			FileName:    "testfile.bin",
			FileSize:    int64(len(content)),
			FileType:    "system",
			SHA256:      "abc",
			StoragePath: path,
		},
	}

	srv := NewServer(store, nil, "")
	return srv, store
}

func TestUploadFileTypeWindowsApp(t *testing.T) {
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	fakeStore := &fakeFileLogStore{}
	authStore := store.NewMockStore()
	operatorToken := makeUserToken(t, authStore, "upload-operator", "operator", nil)
	srv := NewServer(fakeStore, nil, "http://127.0.0.1:18080")
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(srv), authStore))
	t.Cleanup(ts.Close)

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("file_type", "windows_app"); err != nil {
		t.Fatalf("write file_type: %v", err)
	}
	part, err := writer.CreateFormFile("file", "installer.exe")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write([]byte("fake windows installer")); err != nil {
		t.Fatalf("write form file: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/files/upload", &body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+operatorToken)
	req.Header.Set("Content-Type", writer.FormDataContentType())

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("upload request: %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201, body=%s", resp.StatusCode, string(respBody))
	}

	var out map[string]any
	if err := json.Unmarshal(respBody, &out); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, string(respBody))
	}
	if got := out["file_type"]; got != "windows_app" {
		t.Fatalf("response file_type = %v, want windows_app", got)
	}
	if fakeStore.file == nil {
		t.Fatal("CreateFile was not called")
	}
	if fakeStore.file.FileType != "windows_app" {
		t.Fatalf("stored file_type = %s, want windows_app", fakeStore.file.FileType)
	}
}

func TestHandleFileDownload_Normal(t *testing.T) {
	content := []byte("hello world download test")
	fileID := "file-1"

	srv, fakeStore := newTestServer(t, content, fileID)
	ts := httptest.NewServer(SetupRouter(srv))
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/files/"+fileID+"/download", nil)
	req.Header.Set("X-Device-ID", "device-1")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d, body=%s", resp.StatusCode, string(body))
	}

	time.Sleep(100 * time.Millisecond)

	fakeStore.mu.Lock()
	defer fakeStore.mu.Unlock()
	if len(fakeStore.logs) != 1 {
		t.Fatalf("expected exactly 1 log, got %d", len(fakeStore.logs))
	}
	log := fakeStore.logs[0]
	if log.FileID != fileID {
		t.Errorf("FileID = %s, want %s", log.FileID, fileID)
	}
	if log.DeviceID != "device-1" {
		t.Errorf("DeviceID = %s, want device-1", log.DeviceID)
	}
	if log.BytesDownloaded != int64(len(content)) {
		t.Errorf("BytesDownloaded = %d, want %d", log.BytesDownloaded, len(content))
	}
	if log.TotalBytes != int64(len(content)) {
		t.Errorf("TotalBytes = %d, want %d", log.TotalBytes, len(content))
	}
	if log.Source != "center" {
		t.Errorf("Source = %s, want center", log.Source)
	}
	if log.DurationMs < 0 {
		t.Errorf("DurationMs = %d, want >= 0", log.DurationMs)
	}
}

func TestHandleFileDownload_NoDeviceID(t *testing.T) {
	content := []byte("hello world download test")
	fileID := "file-2"

	srv, fakeStore := newTestServer(t, content, fileID)
	ts := httptest.NewServer(SetupRouter(srv))
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/files/"+fileID+"/download", nil)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	time.Sleep(100 * time.Millisecond)

	if fakeStore.logCount() != 0 {
		t.Fatalf("expected 0 logs without deviceID, got %d", fakeStore.logCount())
	}
}

func TestHandleFileDownload_ClientInterrupt(t *testing.T) {
	content := make([]byte, 512*1024)
	for i := range content {
		content[i] = 'A'
	}
	fileID := "file-3"

	srv, fakeStore := newTestServer(t, content, fileID)
	ts := httptest.NewServer(SetupRouter(srv))
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/files/"+fileID+"/download", nil)
	req.Header.Set("X-Device-ID", "device-1")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	buf := make([]byte, 2048)
	resp.Body.Read(buf)
	resp.Body.Close()

	time.Sleep(500 * time.Millisecond)

	logs := fakeStore.copyLogs()
	if len(logs) != 1 {
		t.Fatalf("expected exactly 1 log on interrupt, got %d", len(logs))
	}
	if logs[0].BytesDownloaded >= int64(len(content)) {
		t.Errorf("BytesDownloaded (%d) should be < fileSize (%d) on interrupt",
			logs[0].BytesDownloaded, len(content))
	}
	if logs[0].BytesDownloaded <= 0 {
		t.Errorf("BytesDownloaded (%d) should be > 0", logs[0].BytesDownloaded)
	}
}

func TestHandleFileDownload_Range(t *testing.T) {
	content := []byte("0123456789ABCDEFG")
	fileID := "file-4"

	srv, fakeStore := newTestServer(t, content, fileID)
	ts := httptest.NewServer(SetupRouter(srv))
	defer ts.Close()

	startAt := int64(5)
	expectedContentLen := int64(len(content)) - startAt

	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/files/"+fileID+"/download", nil)
	req.Header.Set("X-Device-ID", "device-1")
	req.Header.Set("Range", "bytes=5-")

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d, body=%s", resp.StatusCode, string(body))
	}

	time.Sleep(100 * time.Millisecond)

	if fakeStore.logCount() != 1 {
		t.Fatalf("expected exactly 1 log for Range request, got %d", fakeStore.logCount())
	}

	log := fakeStore.copyLogs()[0]
	if log.BytesDownloaded != expectedContentLen {
		t.Errorf("BytesDownloaded = %d, want contentLength %d", log.BytesDownloaded, expectedContentLen)
	}
	if log.BytesDownloaded == int64(len(content)) {
		t.Errorf("BytesDownloaded (%d) should NOT equal fileSize (%d) for Range request",
			log.BytesDownloaded, len(content))
	}
}
