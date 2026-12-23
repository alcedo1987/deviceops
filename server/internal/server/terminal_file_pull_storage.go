package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errTerminalFileStorage = errors.New("terminal file storage unavailable or unsafe")

// TerminalFilePullStorage holds the trusted directory open for the service
// lifetime. Object operations accept only server-issued UUIDs.
type TerminalFilePullStorage struct {
	dir *os.File
}

func NewTerminalFilePullStorage(storageDir, legacyFileStorageDir string) (*TerminalFilePullStorage, error) {
	if !filepath.IsAbs(storageDir) || filepath.Clean(storageDir) != storageDir || storageDir == filepath.VolumeName(storageDir)+string(filepath.Separator) {
		return nil, errTerminalFileStorage
	}
	if legacyFileStorageDir == "" {
		legacyFileStorageDir = "uploads"
	}
	legacy, err := filepath.Abs(legacyFileStorageDir)
	if err != nil || terminalFilePathWithin(storageDir, legacy) || terminalFilePathWithin(legacy, storageDir) {
		return nil, errTerminalFileStorage
	}

	dir, ancestors, err := openTerminalFileDirectory(storageDir, false)
	if err != nil {
		return nil, errTerminalFileStorage
	}
	valid := false
	defer func() {
		if !valid {
			_ = dir.Close()
		}
	}()
	if !isPrivateTerminalFileDirectory(dir) {
		return nil, errTerminalFileStorage
	}

	legacyDir, legacyAncestors, err := openTerminalFileDirectory(legacy, true)
	if err != nil {
		return nil, errTerminalFileStorage
	}
	if legacyDir != nil {
		defer legacyDir.Close()
		for _, ancestor := range ancestors {
			if os.SameFile(ancestor, legacyAncestors[len(legacyAncestors)-1]) {
				return nil, errTerminalFileStorage
			}
		}
	}
	for _, ancestor := range legacyAncestors {
		if os.SameFile(ancestor, ancestors[len(ancestors)-1]) {
			return nil, errTerminalFileStorage
		}
	}
	valid = true
	return &TerminalFilePullStorage{dir: dir}, nil
}

func terminalFilePathWithin(child, parent string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func (s *TerminalFilePullStorage) Close() error {
	if s == nil || s.dir == nil {
		return nil
	}
	return s.dir.Close()
}

// Open binds a read-only immutable file handle. Callers can release
// ScopeAuthority before streaming this handle.
func (s *TerminalFilePullStorage) Open(objectKey string, expectedSize int64, identity string) (*os.File, error) {
	if s == nil || s.dir == nil || !validTerminalFileUUID(objectKey) || expectedSize < 0 || expectedSize > terminalFileMaxBytes || identity == "" {
		return nil, errTerminalFileStorage
	}
	file, err := openTerminalFileObject(s.dir, objectKey+".blob")
	if err != nil {
		return nil, errTerminalFileStorage
	}
	if actual, err := terminalFileObjectIdentity(file, expectedSize); err != nil || actual != identity {
		_ = file.Close()
		return nil, errTerminalFileStorage
	}
	return file, nil
}

func (s *TerminalFilePullStorage) createPart(key string) (*os.File, error) {
	if s == nil || s.dir == nil || !validTerminalFileUUID(key) {
		return nil, errTerminalFileStorage
	}
	return createTerminalFilePart(s.dir, key+".part")
}

func (s *TerminalFilePullStorage) discardPart(key string) {
	if s != nil && s.dir != nil && validTerminalFileUUID(key) {
		_ = removeTerminalFileName(s.dir, key+".part")
	}
}

func (s *TerminalFilePullStorage) publish(key string, file *os.File, size int64) (string, error) {
	if s == nil || s.dir == nil || file == nil || !validTerminalFileUUID(key) {
		return "", errTerminalFileStorage
	}
	if err := file.Chmod(0400); err != nil {
		return "", err
	}
	if err := file.Sync(); err != nil {
		return "", err
	}
	if err := linkTerminalFileObject(s.dir, key+".part", key+".blob"); err != nil {
		return "", err
	}
	if err := removeTerminalFileName(s.dir, key+".part"); err != nil {
		return "", err
	}
	if err := s.dir.Sync(); err != nil {
		return "", err
	}
	// Link and unlink change ctime. Capture it after the published name is
	// the only link and verify that this name still identifies our open file.
	identity, err := terminalFileObjectIdentity(file, size)
	if err != nil {
		return "", err
	}
	bound, err := s.Open(key, size, identity)
	if err != nil {
		return "", err
	}
	return identity, bound.Close()
}

func (s *TerminalFilePullStorage) remove(key string) error {
	if s == nil || s.dir == nil || !validTerminalFileUUID(key) {
		return errTerminalFileStorage
	}
	if err := removeTerminalFileName(s.dir, key+".part"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := removeTerminalFileName(s.dir, key+".blob"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.dir.Sync()
}
