package server

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestSetupArtifactConfinementAndVerifiedBytes(t *testing.T) {
	root := t.TempDir()
	content := []byte("synthetic setup artifact")
	id := uuid.NewString()
	name := filepath.Join(root, id+".apk")
	if err := os.WriteFile(name, content, 0600); err != nil {
		t.Fatal(err)
	}
	kit := store.SetupArtifact{FileID: id, StoragePath: name, Size: int64(len(content)), SHA256: fmt.Sprintf("%x", sha256.Sum256(content))}
	verified, err := openVerifiedSetupArtifact(t.Context(), root, kit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(verified.Name()) })
	copyBytes, err := io.ReadAll(verified)
	closeErr := verified.Close()
	if err != nil || closeErr != nil || string(copyBytes) != string(content) {
		t.Fatal("artifact descriptor did not contain the verified bytes")
	}
	otherDir := t.TempDir()
	escape := filepath.Join(otherDir, id+".apk")
	if err := os.WriteFile(escape, content, 0600); err != nil {
		t.Fatal(err)
	}
	outside := kit
	outside.StoragePath = escape
	if _, err := openVerifiedSetupArtifact(t.Context(), root, outside); err == nil {
		t.Fatal("artifact outside the approved root was accepted")
	}
	tampered := kit
	tampered.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("other bytes")))
	if _, err := openVerifiedSetupArtifact(t.Context(), root, tampered); err == nil {
		t.Fatal("digest mismatch was accepted")
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(escape, name); err != nil {
		t.Fatal(err)
	}
	if _, err := openVerifiedSetupArtifact(t.Context(), root, kit); err == nil {
		t.Fatal("a redirected artifact was accepted")
	}
}
