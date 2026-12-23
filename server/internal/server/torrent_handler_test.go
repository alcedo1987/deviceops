package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestHandleFileTorrentServesCachedTorrent(t *testing.T) {
	dir := t.TempDir()
	torrentPath := filepath.Join(dir, "file-1.torrent")
	if err := os.WriteFile(torrentPath, []byte("d4:infodee"), 0644); err != nil {
		t.Fatal(err)
	}
	st := &singleFileStore{file: &store.File{FileID: "file-1", TorrentPath: torrentPath, InfoHash: "abc"}}
	ts := httptest.NewServer(SetupRouter(NewServer(st, nil, "http://server")))
	t.Cleanup(ts.Close)

	resp, err := http.Get(ts.URL + "/api/v1/files/file-1/torrent")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-bittorrent" {
		t.Fatalf("Content-Type = %q, want application/x-bittorrent", ct)
	}
}

func TestEnsureFileTorrentCachesAndReuses(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "app.apk")
	if err := os.WriteFile(source, []byte("payload"), 0644); err != nil {
		t.Fatal(err)
	}
	st := &singleFileStore{file: &store.File{
		FileID:      "file-1",
		FileName:    "app.apk",
		FileSize:    7,
		StoragePath: source,
		HTTPURL:     "http://server/api/v1/files/file-1/download",
	}}
	t.Setenv("FILE_STORAGE_DIR", dir)
	srv := NewServer(st, nil, "http://server")

	u1 := srv.ensureFileTorrent(st.file)
	if u1 != "http://server/api/v1/files/file-1/torrent" {
		t.Fatalf("torrent url = %q", u1)
	}
	if st.updateCount != 1 || st.file.TorrentPath == "" || st.file.InfoHash == "" {
		t.Fatalf("cache not updated: count=%d file=%+v", st.updateCount, st.file)
	}
	u2 := srv.ensureFileTorrent(st.file)
	if u2 != u1 {
		t.Fatalf("reuse url = %q, want %q", u2, u1)
	}
	if st.updateCount != 1 {
		t.Fatalf("second ensure regenerated torrent: updateCount=%d", st.updateCount)
	}
}

func TestPushBatchDeviceLeavesTorrentURLBlankWhenGenerationFails(t *testing.T) {
	st := newReleasePushStore(1, []string{"dev-1"})
	st.file.StoragePath = filepath.Join(t.TempDir(), "missing.apk")
	srv := NewServer(st, nil, "http://server")

	_ = srv.pushBatchDevice(nil, "", "batch-1", st.task, st.file, st.devices[0], &trackingCommander{})
	commands := st.commandsSnapshot()
	if len(commands) != 1 {
		t.Fatalf("commands = %d, want 1", len(commands))
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(commands[0].PayloadJSON), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["torrent_url"] != "" {
		t.Fatalf("torrent_url = %v, want blank on generation failure", payload["torrent_url"])
	}
}

type singleFileStore struct {
	store.MockStore
	file        *store.File
	updateCount int
}

func (s *singleFileStore) GetFileByID(fileID string) (*store.File, error) {
	if s.file != nil && s.file.FileID == fileID {
		return s.file, nil
	}
	return nil, os.ErrNotExist
}

func (s *singleFileStore) UpdateFileTorrent(fileID, torrentPath, infoHash string) error {
	s.updateCount++
	s.file.TorrentPath = torrentPath
	s.file.InfoHash = infoHash
	return nil
}
