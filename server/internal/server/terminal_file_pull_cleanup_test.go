package server

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestTerminalFileStorageRejectsAliasedAndWeakDirectory(t *testing.T) {
	root := c4UploadRoot(t)
	c4 := filepath.Join(root, "c4")
	legacy := filepath.Join(root, "legacy")
	weak := filepath.Join(root, "weak")
	for path, mode := range map[string]os.FileMode{c4: 0700, legacy: 0700, weak: 0755, filepath.Join(c4, "nested"): 0700} {
		if err := os.MkdirAll(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(c4, alias); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, storage, old string }{
		{"identical", c4, c4}, {"c4-below-legacy", filepath.Join(c4, "nested"), c4},
		{"legacy-below-c4", c4, filepath.Join(c4, "nested")}, {"legacy-lexical-child-missing", c4, filepath.Join(c4, "not-created")},
		{"alias-same-root", c4, alias}, {"alias-storage", alias, legacy}, {"alias-ancestor", filepath.Join(alias, "nested"), legacy},
		{"relative", "c4", legacy}, {"weak-mode", weak, legacy}, {"missing", filepath.Join(root, "unknown"), legacy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewTerminalFilePullStorage(tc.storage, tc.old)
			if got != nil || !errors.Is(err, errTerminalFileStorage) {
				if got != nil {
					_ = got.Close()
				}
				t.Fatal("invalid storage isolation was accepted")
			}
		})
	}
	got, err := NewTerminalFilePullStorage(c4, legacy)
	if err != nil {
		t.Fatal(err)
	}
	got.Close()
}

func TestTerminalFileStorageStableHandleAndNoReplace(t *testing.T) {
	storage, dir := c4UploadStorage(t)
	key := uuid.NewString()
	identity := c4PublishFixture(t, storage, key, "abc")
	info, err := os.Stat(filepath.Join(dir, key+".blob"))
	if err != nil || info.Mode().Perm() != 0400 {
		t.Fatalf("immutable object is not a private read-only inode: %v", err)
	}
	part, err := storage.createPart(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, "def"); err != nil {
		part.Close()
		t.Fatal(err)
	}
	if _, err := storage.publish(key, part, 3); err == nil {
		t.Fatal("object publication replaced an existing immutable name")
	}
	part.Close()
	storage.discardPart(key)
	fd, err := storage.Open(key, 3, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if _, err := storage.Open(key, 4, identity); err == nil {
		t.Fatal("mismatched expected size opened storage")
	}
	if err := storage.remove(key); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(fd); err != nil || string(got) != "abc" {
		t.Fatalf("previously bound immutable handle changed after unlink: %q, %v", got, err)
	}
	key2 := uuid.NewString()
	identity2 := c4PublishFixture(t, storage, key2, "abc")
	path := filepath.Join(dir, key2+".blob")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("abc"), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Open(key2, 3, identity2); err == nil {
		t.Fatal("replacement inode opened with an old identity")
	}
	key3 := uuid.NewString()
	if err := os.Symlink(path, filepath.Join(dir, key3+".blob")); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Open(key3, 3, identity2); err == nil {
		t.Fatal("symbolic link was accepted as an object")
	}
	if err := storage.remove("../escape"); !errors.Is(err, errTerminalFileStorage) {
		t.Fatal("cleanup accepted a non-object path")
	}
}

func c4PublishFixture(t *testing.T, storage *TerminalFilePullStorage, key, content string) string {
	t.Helper()
	part, err := storage.createPart(key)
	if err != nil {
		t.Fatal(err)
	}
	defer part.Close()
	if _, err := io.WriteString(part, content); err != nil {
		t.Fatal(err)
	}
	identity, err := storage.publish(key, part, int64(len(content)))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

type c4CleanupBackend struct {
	initialCalls []string
	items        []store.TerminalFileGCItem
	status       []bool
	check        func(store.TerminalFileGCItem, bool)
}

func (b *c4CleanupBackend) ExpireTerminalFiles(_ context.Context, limit int) error {
	if limit != terminalFileCleanupBatch {
		return errors.New("expiry did not use a bounded batch")
	}
	b.initialCalls = append(b.initialCalls, "expire")
	return nil
}

func (b *c4CleanupBackend) LeaseTerminalFileGC(_ context.Context, limit int, lease time.Duration) ([]store.TerminalFileGCItem, error) {
	if limit != terminalFileCleanupBatch || lease != terminalFileCleanupLease {
		return nil, errors.New("lease did not use a bounded batch")
	}
	b.initialCalls = append(b.initialCalls, "lease")
	return b.items, nil
}

func (b *c4CleanupBackend) FinishTerminalFileGC(_ context.Context, item store.TerminalFileGCItem, success bool) error {
	if b.check != nil {
		b.check(item, success)
	}
	b.status = append(b.status, success)
	return nil
}

func TestTerminalFileCleanupLeasedSuccessFailureAndRetry(t *testing.T) {
	storage, dir := c4UploadStorage(t)
	clean, retry, stale := uuid.NewString(), uuid.NewString(), uuid.NewString()
	ready, orphan := uuid.NewString(), uuid.NewString()
	c4PublishFixture(t, storage, clean, "selected-for-gc")
	c4PublishFixture(t, storage, stale, "lease-expired")
	c4PublishFixture(t, storage, ready, "not-leased")
	if err := os.Mkdir(filepath.Join(dir, retry+".part"), 0700); err != nil {
		t.Fatal(err)
	}
	part, err := storage.createPart(orphan)
	if err != nil {
		t.Fatal(err)
	}
	if err := part.Close(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	item := func(key string, expiry time.Time) store.TerminalFileGCItem {
		return store.TerminalFileGCItem{ObjectKey: key, LeaseID: uuid.NewString(), LeaseUntil: expiry}
	}
	future := now.Add(time.Hour)
	b := &c4CleanupBackend{
		items: []store.TerminalFileGCItem{item(clean, future), item(retry, future), item(stale, now.Add(-time.Second)), item(orphan, future)},
		check: func(row store.TerminalFileGCItem, success bool) {
			if success {
				for _, ext := range []string{".part", ".blob"} {
					if _, err := os.Lstat(filepath.Join(dir, row.ObjectKey+ext)); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("cleanup completion was recorded before removal", err)
					}
				}
			}
		},
	}
	if err := terminalFileCleanupOnce(t.Context(), storage, b); err == nil {
		t.Fatal("fixture must report its unlink error")
	}
	if !reflect.DeepEqual(b.initialCalls, []string{"expire", "lease"}) || !reflect.DeepEqual(b.status, []bool{true, false, true}) {
		t.Fatalf("unexpected worker calls: %v / %v", b.initialCalls, b.status)
	}
	for _, key := range []string{ready, stale} {
		if _, err := os.Stat(filepath.Join(dir, key+".blob")); err != nil {
			t.Fatal("worker touched an unleased object", err)
		}
	}
	if err := os.Remove(filepath.Join(dir, retry+".part")); err != nil {
		t.Fatal(err)
	}
	b.items = []store.TerminalFileGCItem{item(retry, future)}
	if err := terminalFileCleanupOnce(t.Context(), storage, b); err != nil || !reflect.DeepEqual(b.status, []bool{true, false, true, true}) {
		t.Fatalf("cleanup retry did not confirm absence: %v", err)
	}
}
