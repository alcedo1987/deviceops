package server

import (
	"context"
	"crypto/sha256"
	download "github.com/QF1987/terminal-agent-go/gen/terminal_agent/download/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"google.golang.org/grpc/metadata"
	"os"
	"path/filepath"
	"testing"
)

func TestStrictDownloadRead(t *testing.T) {
	dir := t.TempDir()
	data := []byte("sample")
	g := &store.DownloadGrant{DownloadKey: store.DownloadKey{File: uuid.NewString()}, Size: int64(len(data)), Digest: sha256.Sum256(data)}
	name := filepath.Join(dir, g.File+".txt")
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := readDownload(dir, g); err != nil || string(b) != "sample" {
		t.Fatal("valid content rejected")
	}
	for _, changed := range []string{"sampl", "samply", "sample!"} {
		if err := os.WriteFile(name, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readDownload(dir, g); err == nil {
			t.Fatal("bad file returned")
		}
	}
	if err := os.Rename(name, name+".orig"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name+".orig", data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name+".orig", name); err != nil {
		t.Fatal(err)
	}
	if _, err := readDownload(dir, g); err == nil {
		t.Fatal("followed symlink")
	}
}
func TestStrictDownloadBoundary(t *testing.T) {
	if strictCommandTypeAllowed("download_ready") || strictCommandTypeAllowed(store.StrictDownload) || ordinaryCommandCandidate(store.StrictDownload) {
		t.Fatal("wrong carrier")
	}
	b := &download.Binding{DeviceId: "d", CommandId: uuid.NewString(), TaskId: uuid.NewString(), BatchId: uuid.NewString(), FileId: uuid.NewString()}
	if _, err := downloadKey(b); err != nil {
		t.Fatal(err)
	}
	b.FileId = "../escape"
	if _, err := downloadKey(b); err == nil {
		t.Fatal("invalid id")
	}
	c := &downloadCarrier{guard: &labEnrollmentGuard{}}
	for _, md := range []metadata.MD{nil, metadata.Pairs(deviceIDMetadataKey, "other", deviceTokenMetadataKey, "invalid"), metadata.Pairs(deviceIDMetadataKey, "d", deviceTokenMetadataKey, "x", deviceTokenMetadataKey, "x")} {
		if _, err := c.Next(metadata.NewIncomingContext(context.Background(), md), &download.Poll{DeviceId: "d", Version: 1}); err == nil {
			t.Fatal("bad identity")
		}
	}
}
