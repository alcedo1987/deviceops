package server

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileStorageDir(t *testing.T) {
	homeVar := "HOME"
	if runtime.GOOS == "windows" {
		homeVar = "USERPROFILE"
	}
	home := t.TempDir()
	t.Setenv(homeVar, home)
	t.Setenv("FILE_STORAGE_DIR", "")
	want := filepath.Join(home, "Alcedo", "agent", "files")
	if got, err := FileStorageDir(); err != nil || got != want {
		t.Fatalf("home default = %q, %v", got, err)
	}
	if got, err := torrentStorageDir("payload.bin"); err != nil || got != want {
		t.Fatalf("bare torrent source = %q, %v", got, err)
	}
	sourceDir := t.TempDir()
	source := filepath.Join(sourceDir, "payload.bin")
	if got, err := torrentStorageDir(source); err != nil || got != sourceDir {
		t.Fatalf("torrent next to payload = %q, %v", got, err)
	}

	t.Setenv(homeVar, "relative-home")
	if got, err := FileStorageDir(); err == nil || got != "" {
		t.Fatalf("unsafe home fallback = %q, %v", got, err)
	}
	explicit := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", explicit)
	if got, err := FileStorageDir(); err != nil || got != explicit {
		t.Fatalf("explicit storage = %q, %v", got, err)
	}
	if got, err := torrentStorageDir(source); err != nil || got != explicit {
		t.Fatalf("explicit torrent storage = %q, %v", got, err)
	}
}
