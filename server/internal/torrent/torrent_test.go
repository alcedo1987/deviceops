package torrent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPieceLength(t *testing.T) {
	tests := []struct {
		name string
		size int64
		want int64
	}{
		{"small", 199 * MiB, PieceLenSmall},
		{"boundary200MB", 200 * MiB, PieceLenMedium},
		{"medium", 1024 * MiB, PieceLenMedium},
		{"large", 1024*MiB + 1, PieceLenLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PieceLength(tt.size); got != tt.want {
				t.Fatalf("PieceLength(%d) = %d, want %d", tt.size, got, tt.want)
			}
		})
	}
}

func TestBuildSingleFileTorrent(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("hello torrent web seed")
	source := filepath.Join(dir, "app.apk")
	if err := os.WriteFile(source, payload, 0644); err != nil {
		t.Fatal(err)
	}

	got, err := BuildSingleFileTorrent(source, 4, "http://server/api/v1/files/file-1/download", "", "app.apk")
	if err != nil {
		t.Fatalf("BuildSingleFileTorrent error = %v", err)
	}
	got2, err := BuildSingleFileTorrent(source, 4, "http://server/api/v1/files/file-1/download", "", "app.apk")
	if err != nil {
		t.Fatalf("BuildSingleFileTorrent second error = %v", err)
	}
	if got.InfoHash != got2.InfoHash || !bytes.Equal(got.Bytes, got2.Bytes) {
		t.Fatalf("torrent build is not stable")
	}
	if len(got.InfoHash) != 40 {
		t.Fatalf("infohash length = %d, want 40", len(got.InfoHash))
	}
	body := string(got.Bytes)
	for _, want := range []string{
		"d10:created by18:terminal-agent-dev4:info",
		"8:url-list42:http://server/api/v1/files/file-1/download",
		"4:name7:app.apk",
		"12:piece lengthi4e",
		"6:pieces",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("torrent bytes missing %q in %q", want, body)
		}
	}
}

// announce 注入(ADR-20260613-01):非空 announceURL 必须写入 torrent 的 "announce" 键;
// 空时不注入(行为同今天纯 web seed)。
func TestBuildSingleFileTorrentAnnounceInjection(t *testing.T) {
	source := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(source, []byte("hello tracker world payload"), 0644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	announce := "http://server/api/v1/tracker/announce"

	withAnnounce, err := BuildSingleFileTorrent(source, 4, "http://server/dl", announce, "app.apk")
	if err != nil {
		t.Fatalf("with announce err = %v", err)
	}
	wantAnnounce := fmt.Sprintf("8:announce%d:%s", len(announce), announce)
	if !bytes.Contains(withAnnounce.Bytes, []byte(wantAnnounce)) {
		t.Fatalf("torrent 缺 announce 键: %q", string(withAnnounce.Bytes))
	}

	without, err := BuildSingleFileTorrent(source, 4, "http://server/dl", "", "app.apk")
	if err != nil {
		t.Fatalf("without announce err = %v", err)
	}
	if bytes.Contains(without.Bytes, []byte("8:announce")) {
		t.Fatalf("空 announceURL 不应注入 announce 键: %q", string(without.Bytes))
	}
	// info_hash 不应因 announce 改变(announce 在 info 字典外)。
	if withAnnounce.InfoHash != without.InfoHash {
		t.Fatalf("announce 不应影响 info_hash: %s vs %s", withAnnounce.InfoHash, without.InfoHash)
	}
}
