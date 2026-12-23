package server

import (
	"errors"
	"os"
	"path/filepath"
)

// FileStorageDir resolves the same root for serve, uploads and private configs.
func FileStorageDir() (string, error) {
	if dir := os.Getenv("FILE_STORAGE_DIR"); dir != "" {
		return dir, nil
	}
	return defaultFileStorageDir()
}

func defaultFileStorageDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("cannot determine an absolute home directory, set FILE_STORAGE_DIR")
	}
	// Preserve the existing home-relative layout for upgrades.
	return filepath.Join(home, "Alcedo", "agent", "files"), nil
}

func torrentStorageDir(source string) (string, error) {
	dir := os.Getenv("FILE_STORAGE_DIR")
	if dir == "" {
		dir = filepath.Dir(source)
	}
	if dir == "." {
		return defaultFileStorageDir()
	}
	return dir, nil
}
