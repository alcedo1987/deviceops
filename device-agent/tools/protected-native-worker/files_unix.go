//go:build rs4dev && (darwin || linux)

package main

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

func preparePrivate(path string) error {
	dir := filepath.Dir(path)
	if p, e := filepath.EvalSymlinks(dir); e != nil || p != dir {
		return errors.New("private directory symlink")
	}
	f, e := os.Stat(dir)
	if e != nil || f.Mode().Perm()&0077 != 0 {
		return errors.New("private directory mode")
	}
	return nil
}
func checkPrivate(path string) error {
	if e := preparePrivate(path); e != nil {
		return e
	}
	f, e := os.Lstat(path)
	if e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 {
		return errors.New("private witness file")
	}
	return nil
}
func checkImage(path, digest string) error {
	p, e := filepath.EvalSymlinks(path)
	if e != nil || p != path {
		return errors.New("image canonical")
	}
	f, e := os.Stat(p)
	if e != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0022 != 0 {
		return errors.New("image mode")
	}
	b, e := os.ReadFile(p)
	if e != nil || hex.EncodeToString(sum(b)) != digest {
		return errors.New("image digest")
	}
	return nil
}
func syncPrivateParent(path string) error {
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
